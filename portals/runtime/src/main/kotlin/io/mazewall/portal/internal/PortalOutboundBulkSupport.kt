// @ref: docs/architecture/portals.md
@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.portal.internal

import io.mazewall.ffi.Layouts
import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.memory.ManagedSegment
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.ffi.memory.PollFdSegment
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.engine.NativeEngine
import io.mazewall.platform.engine.NativeSyscallException
import io.mazewall.platform.engine.getFdPairOrThrow
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.fd.ResourceRetirement
import io.mazewall.platform.fd.close
import io.mazewall.platform.lifecycle.Deadline
import io.mazewall.portal.Capability
import io.mazewall.portal.PortalBlob
import io.mazewall.portal.PortalCallException
import io.mazewall.portal.PortalInvocationEvidence
import io.mazewall.portal.PortalMalformedPayloadException
import io.mazewall.portal.wire.PortalCodec
import io.mazewall.portal.wire.PortalMethod
import io.mazewall.portal.wire.PortalReplyBudget
import java.io.OutputStream
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

internal const val DEFAULT_MAX_BULK_OUTPUT_BYTES: Long = 256L * 1024L * 1024L
private const val PIPE_READ_CHUNK_BYTES = 64 * 1024
private const val PIPE_POLL_SLICE_MS = 50L
private const val PIPE_CANCEL_JOIN_MS = 250L

private typealias OwnedPipeFd = FileDescriptor<FileDescriptorRole.Pipe, FdState.Open, FdOwnership.Owned>

internal data class PipeStreamOutcome<T>(
    val reply: T,
    val bytesStreamed: Long,
)

/**
 * Broker-side zero-copy outbound `PortalBlob` RPC:
 * 1. Mints an unallocated sealable `memfd` (`masterFd`) and sends a duplicate inbound via `SCM_RIGHTS`.
 * 2. Worker replies with `bytesWritten: Long` (`fdCount == 0` enforced by `PortalChannel.receiveReply`).
 * 3. Inside `decodeReply` (before releasing the worker slot), seals `masterFd` with `F_SEAL_WRITE`
 *    and verifies `fstat(2)` size, retiring the worker immediately on `EBUSY` or any mismatch.
 */
@Suppress("TooGenericExceptionCaught") // SUPPRESSION-RATIONALE: [cleanup-boundary] Closes masterFd or unreturned PortalBlob on any failure without masking the primary Throwable.
internal fun callWithOutboundMemfd(
    context: BrokerCallContext,
    method: PortalMethod,
    payload: ByteArray,
    deadline: Deadline,
    fds: List<Capability.ReadFd> = emptyList(),
    maxBulkOutputBytes: Long = DEFAULT_MAX_BULK_OUTPUT_BYTES,
    replyLease: PortalReplyBudget.ReplyLease? = null,
    engine: NativeEngine = LinuxNative,
    decodeBytesWritten: (ByteArray) -> Long = ::decodeOutboundBytesWritten,
): PortalBlob {
    require(maxBulkOutputBytes >= 0L) { "maxBulkOutputBytes must not be negative: $maxBulkOutputBytes" }
    val masterFd = PortalBlob.createOutboundMemfd(engine)
    var sealedBlob: PortalBlob? = null
    var returned = false
    var primaryFailure: Throwable? = null
    return try {
        callAdmittedFlow(
            context = context,
            method = method,
            payload = payload,
            fds = fds,
            decodeReply = { replyBytes ->
                val bytesWritten = decodeBytesWritten(replyBytes)
                PortalBlob.sealOutboundMemfd(masterFd, bytesWritten, maxBulkOutputBytes, engine).also {
                    sealedBlob = it
                }
            },
            deadline = deadline,
            replyLease = replyLease,
            auxiliaryFds = listOf(masterFd),
        ).also { returned = true }
    } catch (failure: Throwable) {
        primaryFailure = failure
        throw failure
    } finally {
        if (!returned) {
            closeUnreturnedMemfd(sealedBlob, masterFd, engine, primaryFailure)
        }
    }
}

private fun closeUnreturnedMemfd(
    sealedBlob: PortalBlob?,
    masterFd: FileDescriptor<FileDescriptorRole.Memfd, FdState.Open, FdOwnership.Owned>,
    engine: NativeEngine,
    primaryFailure: Throwable?,
) {
    val retirement = ResourceRetirement()
    retirement.attempt {
        if (sealedBlob != null) {
            sealedBlob.close()
        } else {
            masterFd.close(engine.fileSystem)
        }
    }
    if (primaryFailure == null) {
        retirement.finish()
    } else {
        retirement.finishFailure()?.let { secondary ->
            if (secondary !== primaryFailure) primaryFailure.addSuppressed(secondary)
        }
    }
}

internal fun decodeOutboundBytesWritten(replyBytes: ByteArray): Long {
    if (replyBytes.size != Long.SIZE_BYTES) {
        throw PortalMalformedPayloadException("expected 8-byte outbound memfd byte count, got ${replyBytes.size}")
    }
    val reader = PortalCodec.Reader(replyBytes)
    return reader.long().also { reader.requireExhausted() }
}

/**
 * Broker-side outbound `pipe2(O_CLOEXEC)` streaming RPC:
 * mints `(readEnd, writeEnd)`, sends `writeEnd` inbound, closes the broker's local `writeEnd`
 * immediately after dispatch so worker close/crash delivers EOF, drains `readEnd` concurrently
 * on a platform thread under [deadline], and closes both ends deterministically in `finally`.
 */
@Suppress("TooGenericExceptionCaught") // SUPPRESSION-RATIONALE: [cleanup-boundary] Cancels/joins the pipe reader thread and closes both pipe ends in finally without masking the primary Throwable.
internal fun <T> callWithOutboundPipe(
    context: BrokerCallContext,
    method: PortalMethod,
    payload: ByteArray,
    deadline: Deadline,
    sink: OutputStream,
    maxBytes: Long = DEFAULT_MAX_BULK_OUTPUT_BYTES,
    fds: List<Capability.ReadFd> = emptyList(),
    replyLease: PortalReplyBudget.ReplyLease? = null,
    engine: NativeEngine = LinuxNative,
    decodeReply: (ByteArray) -> T,
): PipeStreamOutcome<T> {
    require(maxBytes >= 0L) { "maxBytes must not be negative: $maxBytes" }
    val (readEnd, writeEnd) = mintCloseOnExecPipe(engine, "portal-outbound")
    val session = PipeDrainSession(engine, readEnd, writeEnd, sink, maxBytes, deadline)
    var primaryFailure: Throwable? = null
    return try {
        val reply =
            callAdmittedFlow(
                context = context,
                method = method,
                payload = payload,
                fds = fds,
                decodeReply = { replyBytes ->
                    val decoded = decodeReply(replyBytes)
                    session.awaitAndValidateDrain()
                    decoded
                },
                deadline = deadline,
                replyLease = replyLease,
                auxiliaryFds = listOf(writeEnd),
                onDispatched = session::startDrain,
            )
        PipeStreamOutcome(reply = reply, bytesStreamed = session.bytesRead())
    } catch (failure: Throwable) {
        primaryFailure = failure
        throw failure
    } finally {
        session.close(primaryFailure)
    }
}

private fun mintCloseOnExecPipe(
    engine: NativeEngine,
    label: String,
): Pair<OwnedPipeFd, OwnedPipeFd> =
    NativeArena.ofConfined().use { arena ->
        val fdsOut = arena.allocate(2L * Int.SIZE_BYTES)
        engine.subprocess
            .pipe2(fdsOut, NativeConstants.O_CLOEXEC)
            .getFdPairOrThrow("pipe2($label)", FileDescriptorRole.Pipe, engine.fileSystem)
    }

private sealed interface PollPipeStep {
    data object Continue : PollPipeStep

    data object Readable : PollPipeStep

    data class Failed(
        val cause: Throwable,
    ) : PollPipeStep
}

// SUPPRESSION-RATIONALE: [cleanup-boundary] Captures any Throwable thrown while draining pipe bytes so it propagates deterministically to the waiting caller.
@Suppress("TooGenericExceptionCaught")
private class PipeDrainSession(
    private val engine: NativeEngine,
    private val readEnd: OwnedPipeFd,
    private val writeEnd: OwnedPipeFd,
    private val sink: OutputStream,
    private val maxBytes: Long,
    private val deadline: Deadline,
) {
    private val cancelled = AtomicBoolean(false)
    private val bytesCount = AtomicLong(0L)
    private val drainFailure = AtomicReference<Throwable?>()
    private var writeEndOpen = true
    private var readEndOpen = true
    private var readerThread: Thread? = null

    fun bytesRead(): Long = bytesCount.get()

    fun startDrain() {
        closeWriteEnd()
        readerThread =
            Thread
                .ofPlatform()
                .daemon(true)
                .name("portal-outbound-pipe-reader")
                .inheritInheritableThreadLocals(false)
                .start(::drainLoop)
    }

    fun awaitAndValidateDrain() {
        val thread = readerThread ?: return
        while (thread.isAlive) {
            val remaining = deadline.remainingMillis()
            if (remaining <= 0L) {
                cancelled.set(true)
                throw PortalCallException("outbound pipe did not reach EOF before call deadline", PortalInvocationEvidence.UNKNOWN_COMPLETION)
            }
            thread.join(minOf(remaining.toLong(), PIPE_POLL_SLICE_MS))
        }
        val failure = drainFailure.get() ?: return
        throw if (failure is PortalCallException) {
            failure
        } else {
            PortalCallException("outbound pipe drain failed", PortalInvocationEvidence.UNKNOWN_COMPLETION, failure)
        }
    }

    fun close(primaryFailure: Throwable?) {
        cancelled.set(true)
        val retirement = ResourceRetirement()
        if (writeEndOpen) {
            retirement.attempt(::closeWriteEnd)
        }
        awaitReaderShutdown(retirement)
        if (readEndOpen) {
            retirement.attempt(::closeReadEnd)
        }
        if (primaryFailure == null) {
            retirement.finish()
        } else {
            retirement.finishFailure()?.let { secondary ->
                if (secondary !== primaryFailure) primaryFailure.addSuppressed(secondary)
            }
        }
    }

    private fun awaitReaderShutdown(retirement: ResourceRetirement) {
        val thread = readerThread ?: return
        retirement.attempt {
            if (thread.isAlive) {
                thread.join(PIPE_CANCEL_JOIN_MS)
            }
            if (thread.isAlive) {
                thread.interrupt()
                thread.join(PIPE_CANCEL_JOIN_MS)
            }
        }
    }

    private fun closeWriteEnd() {
        writeEndOpen = false
        writeEnd.close(engine.fileSystem)
    }

    private fun closeReadEnd() {
        readEndOpen = false
        readEnd.close(engine.fileSystem)
    }

    private fun drainLoop() {
        try {
            NativeArena.ofConfined().use { arena ->
                val pollFd = PollFdSegment.of(arena.allocate(Layouts.POLLFD_SIZE))
                pollFd.setFd(readEnd.value)
                pollFd.setEvents(NativeConstants.POLLIN)
                val scratch = arena.allocate(PIPE_READ_CHUNK_BYTES.toLong())
                val buffer = ByteArray(PIPE_READ_CHUNK_BYTES)
                pumpUntilEof(pollFd, scratch, buffer)
            }
        } catch (failure: Throwable) {
            val _ = drainFailure.compareAndSet(null, failure)
        }
    }

    private fun pumpUntilEof(
        pollFd: PollFdSegment,
        scratch: ManagedSegment,
        buffer: ByteArray,
    ) {
        while (!cancelled.get()) {
            val remainingMs = deadline.remainingMillis()
            if (remainingMs <= 0L) {
                val _ = drainFailure.compareAndSet(null, PortalCallException("outbound pipe read exceeded call deadline", PortalInvocationEvidence.UNKNOWN_COMPLETION))
                return
            }
            when (val step = pollPipe(pollFd, minOf(remainingMs.toLong(), PIPE_POLL_SLICE_MS).toInt().coerceAtLeast(1))) {
                PollPipeStep.Continue -> Unit
                PollPipeStep.Readable -> if (!readChunk(scratch, buffer)) return
                is PollPipeStep.Failed -> {
                    val _ = drainFailure.compareAndSet(null, step.cause)
                    return
                }
            }
        }
    }

    private fun pollPipe(
        pollFd: PollFdSegment,
        timeoutMs: Int,
    ): PollPipeStep {
        pollFd.setRevents(0)
        return when (val result = engine.raw.poll(pollFd.managed, 1L, timeoutMs)) {
            is LinuxNative.SyscallResult.Error ->
                if (result.errno == NativeConstants.EINTR) {
                    PollPipeStep.Continue
                } else {
                    PollPipeStep.Failed(NativeSyscallException(result.errno, message = "poll outbound pipe failed (errno=${result.errno})"))
                }
            is LinuxNative.SyscallResult.Success -> classifyPollRevents(result.value, pollFd.getRevents().toInt())
        }
    }

    private fun classifyPollRevents(
        readyCount: Long,
        revents: Int,
    ): PollPipeStep {
        if (readyCount <= 0L) return PollPipeStep.Continue
        if ((revents and NativeConstants.POLLNVAL.toInt()) != 0) {
            return PollPipeStep.Failed(PortalMalformedPayloadException("outbound pipe descriptor became invalid"))
        }
        val readableMask = NativeConstants.POLLIN.toInt() or NativeConstants.POLLHUP.toInt() or NativeConstants.POLLERR.toInt()
        return if ((revents and readableMask) != 0) PollPipeStep.Readable else PollPipeStep.Continue
    }

    private fun readChunk(
        scratch: ManagedSegment,
        buffer: ByteArray,
    ): Boolean {
        return when (val read = engine.memory.read(readEnd, scratch, PIPE_READ_CHUNK_BYTES.toLong())) {
            is LinuxNative.SyscallResult.Error ->
                if (read.errno == NativeConstants.EINTR) {
                    true
                } else {
                    val _ = drainFailure.compareAndSet(null, NativeSyscallException(read.errno, message = "read outbound pipe failed (errno=${read.errno})"))
                    false
                }
            is LinuxNative.SyscallResult.Success -> consumeBytes(scratch, buffer, read.value.toInt())
        }
    }

    private fun consumeBytes(
        scratch: ManagedSegment,
        buffer: ByteArray,
        count: Int,
    ): Boolean {
        if (count == 0) return false
        val total = bytesCount.get() + count.toLong()
        if (total < 0L || total > maxBytes) {
            val _ = drainFailure.compareAndSet(null, PortalMalformedPayloadException("outbound pipe exceeded limit of $maxBytes bytes"))
            return false
        }
        ManagedSegment.copy(scratch, 0L, buffer, 0, count)
        sink.write(buffer, 0, count)
        bytesCount.set(total)
        return true
    }
}
