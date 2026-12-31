// @ref: docs/architecture/portals.md
@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.portal.internal

import dev.mazewall.ffi.Layouts
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.PollFdSegment
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.engine.NativeSyscallException
import dev.mazewall.platform.engine.getFdPairOrThrow
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.fd.ResourceRetirement
import dev.mazewall.platform.fd.close
import dev.mazewall.platform.lifecycle.Deadline
import dev.mazewall.portal.Capability
import dev.mazewall.portal.PortalBlob
import dev.mazewall.portal.PortalBlobSupport
import dev.mazewall.portal.PortalCallException
import dev.mazewall.portal.PortalContainmentPolicy
import dev.mazewall.portal.PortalInvocationEvidence
import dev.mazewall.portal.PortalMalformedPayloadException
import dev.mazewall.portal.PortalRuntimeLimits
import dev.mazewall.portal.wire.PortalAuxiliaryDescriptors
import dev.mazewall.portal.wire.PortalCallbackSpec
import dev.mazewall.portal.wire.PortalCodec
import dev.mazewall.portal.wire.PortalMethod
import dev.mazewall.portal.wire.PortalReplyBudget
import dev.mazewall.portal.wire.PortalRequestWriter
import dev.mazewall.portal.wire.ReplyBudgetProfile
import java.io.OutputStream
import java.util.concurrent.atomic.AtomicReference

internal const val DEFAULT_MAX_BULK_OUTPUT_BYTES: Long = 256L * 1024L * 1024L
private const val PIPE_READ_CHUNK_BYTES = 64 * 1024
private const val PIPE_POLL_SLICE_MS = 50L
private const val PIPE_CANCEL_JOIN_MS = 250L
private const val PIPE_CANCEL_JOIN_ATTEMPTS = 4

private typealias OwnedPipeFd = FileDescriptor<FileDescriptorRole.Pipe, FdState.Open, FdOwnership.Owned>

internal data class PipeStreamOutcome<T>(
    val reply: T,
    val bytesStreamed: Long,
)

private data class OutboundMemfdCall(
    val context: BrokerCallContext,
    val method: PortalMethod,
    val payload: ByteArray,
    val deadline: Deadline,
    val fds: List<Capability.ReadFd> = emptyList(),
    val maxBulkOutputBytes: Long = DEFAULT_MAX_BULK_OUTPUT_BYTES,
    val replyLease: PortalReplyBudget.ReplyLease? = null,
    val engine: NativeEngine = LinuxNative,
    val decodeBytesWritten: (ByteArray) -> Long = ::decodeOutboundBytesWritten,
    val auxiliaryBlobs: List<PortalBlob> = emptyList(),
    val callbackSpec: PortalCallbackSpec? = null,
    val slotTarget: SlotTarget = SlotTarget.Any,
)

/**
 * Broker-side zero-copy outbound `PortalBlob` RPC:
 * 1. Mints an unallocated sealable `memfd` (`masterFd`) and sends a duplicate inbound via `SCM_RIGHTS`.
 * 2. Worker replies with `bytesWritten: Long` (`fdCount == 0` enforced by `PortalChannel.receiveReply`).
 * 3. Inside `decodeReply` (before releasing the worker slot or mux permit), seals `masterFd` with
 *    `F_SEAL_WRITE` and verifies `fstat(2)` size, retiring the worker immediately on `EBUSY` or mismatch.
 */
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
    auxiliaryBlobs: List<PortalBlob> = emptyList(),
): PortalBlob =
    callWithOutboundMemfdSpec(
        OutboundMemfdCall(
            context = context,
            method = method,
            payload = payload,
            deadline = deadline,
            fds = fds,
            maxBulkOutputBytes = maxBulkOutputBytes,
            replyLease = replyLease,
            engine = engine,
            decodeBytesWritten = decodeBytesWritten,
            auxiliaryBlobs = auxiliaryBlobs,
        ),
    )

@Suppress("TooGenericExceptionCaught") // SUPPRESSION-RATIONALE: [cleanup-boundary] Closes masterFd or unreturned PortalBlob on any failure without masking the primary Throwable.
private fun callWithOutboundMemfdSpec(spec: OutboundMemfdCall): PortalBlob {
    require(spec.maxBulkOutputBytes >= 0L) { "maxBulkOutputBytes must not be negative: ${spec.maxBulkOutputBytes}" }
    val masterFd = PortalBlob.createOutboundMemfd(spec.engine)
    var sealedBlob: PortalBlob? = null
    var returned = false
    var primaryFailure: Throwable? = null
    return try {
        callAdmittedWithDispatch(
            context = spec.context,
            method = spec.method,
            payload = spec.payload,
            fds = spec.fds,
            decodeReply = { replyBytes ->
                val bytesWritten = spec.decodeBytesWritten(replyBytes)
                PortalBlob.sealOutboundMemfd(masterFd, bytesWritten, spec.maxBulkOutputBytes, spec.engine).also {
                    sealedBlob = it
                }
            },
            deadline = spec.deadline,
            replyLease = spec.replyLease,
            dispatch = AuxiliaryDispatch(blobs = spec.auxiliaryBlobs, fds = listOf(masterFd), holdPermitThroughReplyValidation = true, slotTarget = spec.slotTarget),
            callbackSpec = spec.callbackSpec,
        ).also { returned = true }
    } catch (failure: Throwable) {
        primaryFailure = failure
        throw failure
    } finally {
        if (!returned) {
            closeUnreturnedMemfd(sealedBlob, masterFd, spec.engine, primaryFailure)
        }
    }
}

internal class OutboundBlobRequest(
    val method: PortalMethod,
    val granted: Array<out Capability.ReadFd>,
    val encode: ((PortalRequestWriter) -> Unit)?,
    val maxBulkOutputBytes: Long,
    val callbackSpec: PortalCallbackSpec? = null,
    val slotTarget: SlotTarget = SlotTarget.Any,
)

// SUPPRESSION-RATIONALE: [ownership-transfer] Returned PortalBlob transfers ownership to the caller.
@Suppress("MissingUseCall")
internal fun invokeOutboundBlobFlow(
    callContext: BrokerCallContext,
    policy: PortalBrokerPolicy,
    limits: PortalRuntimeLimits,
    admission: PortalCallAdmission,
    ownedWireCopies: Long,
    newRequestWriter: () -> PortalRequestWriter,
    isBrokerRunning: () -> Boolean,
    request: OutboundBlobRequest,
): PortalBlob {
    require(request.maxBulkOutputBytes >= 0L) { "maxBulkOutputBytes must not be negative: ${request.maxBulkOutputBytes}" }
    val deadline = PortalInvocationRetirement.deadline(callContext.broker)
    val useLinuxMemfd =
        when (policy.containmentPolicy) {
            PortalContainmentPolicy.LinuxKernelStrict,
            PortalContainmentPolicy.LinuxContainerSeccompOnly,
            -> PortalAuxiliaryDescriptors.isLinuxHost
            PortalContainmentPolicy.CrossPlatformDevOnly -> false
        }
    val env =
        EncodedCallEnv(
            admission = admission,
            requestBytes = policy.requestBytes,
            ownedWireCopies = ownedWireCopies,
            maxCapabilities = limits.maxCapabilities,
            newWriter = newRequestWriter,
            allowAuxiliaryFds = useLinuxMemfd,
            extraReservedFds = if (useLinuxMemfd) 1 else 0,
            isBrokerRunning = isBrokerRunning,
        )
    return invokeEncodedWithAuxiliary(
        env = env,
        granted = request.granted,
        ownedDeadline = deadline,
        encode = request.encode ?: {},
        callAdmitted = { payload, fds, auxBlobs, callDeadline, replyLease ->
            if (useLinuxMemfd) {
                callWithOutboundMemfdSpec(
                    OutboundMemfdCall(
                        context = callContext,
                        method = request.method,
                        payload = payload,
                        deadline = callDeadline,
                        fds = fds,
                        maxBulkOutputBytes = request.maxBulkOutputBytes,
                        replyLease = replyLease,
                        auxiliaryBlobs = auxBlobs,
                        callbackSpec = request.callbackSpec,
                        slotTarget = request.slotTarget,
                    ),
                )
            } else {
                callAdmittedWithDispatch(
                    context = callContext,
                    method = request.method,
                    payload = payload,
                    fds = fds,
                    decodeReply = { replyBytes -> decodeDevOutboundBlob(replyBytes, request.maxBulkOutputBytes) },
                    deadline = callDeadline,
                    replyLease = replyLease,
                    dispatch = AuxiliaryDispatch(slotTarget = request.slotTarget),
                    callbackSpec = request.callbackSpec,
                )
            }
        },
        replyProfile = if (useLinuxMemfd) ReplyBudgetProfile.FLAT_SCALAR else ReplyBudgetProfile.STRUCTURED,
        finish = { it },
    )
}

// SUPPRESSION-RATIONALE: [ownership-transfer] Returned PortalBlob transfers ownership to the caller.
@Suppress("MissingUseCall")
private fun decodeDevOutboundBlob(
    replyBytes: ByteArray,
    maxBulkOutputBytes: Long,
): PortalBlob {
    val mode = replyBytes.firstOrNull() ?: malformedDevOutbound("empty dev outbound portal blob reply")
    return when (mode) {
        PortalRequestWriter.BLOB_MODE_INLINE -> {
            val inlineSize = replyBytes.size - 1
            if (inlineSize.toLong() > maxBulkOutputBytes) {
                malformedDevOutbound("outbound portal blob size $inlineSize exceeds maxBulkOutputBytes $maxBulkOutputBytes")
            }
            PortalBlob.fromInlineBytes(replyBytes.copyOfRange(1, replyBytes.size))
        }
        PortalRequestWriter.BLOB_MODE_DEV_FILE -> {
            val reader = PortalCodec.Reader(replyBytes)
            val _ = reader.byte()
            val rawPath = reader.string()
            val sizeBytes = reader.long()
            reader.requireExhausted()
            val adopted =
                PortalBlobSupport.adoptOutboundDevBlobFile(
                    rawPath = rawPath,
                    expectedSizeBytes = sizeBytes,
                    maxBulkOutputBytes = maxBulkOutputBytes,
                    isActiveDevDir = CrossPlatformDevEndpoint::isActiveDirectory,
                )
            PortalBlob.fromDevTransferFile(adopted, sizeBytes, deleteOnClose = true)
        }
        else -> malformedDevOutbound("invalid dev outbound portal blob mode tag: $mode")
    }
}

private fun malformedDevOutbound(message: String): Nothing = throw PortalMalformedPayloadException(message)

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
 * mints `(readEnd, writeEnd)` with `O_NONBLOCK` on `readEnd` only (keeping `writeEnd` blocking),
 * sends `writeEnd` inbound, closes the broker's local `writeEnd` immediately after dispatch,
 * drains `readEnd` concurrently on a platform thread that exclusively owns closing `readEnd`
 * (aborting the pipe and RPC immediately on overflow/error), validates drain before caller
 * `decodeReply` and on `RemoteError`, and holds any multiplexed permit across validation.
 */
@Suppress("TooGenericExceptionCaught") // SUPPRESSION-RATIONALE: [cleanup-boundary] Cancels/joins the pipe reader thread and cleans up pipe ends without masking the primary Throwable.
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
            callAdmittedWithDispatch(
                context = context,
                method = method,
                payload = payload,
                fds = fds,
                decodeReply = { replyBytes ->
                    session.awaitAndValidateDrain()
                    decodeReply(replyBytes)
                },
                deadline = deadline,
                replyLease = replyLease,
                dispatch =
                    AuxiliaryDispatch(
                        fds = listOf(writeEnd),
                        onDispatched = session::startDrain,
                        beforeReleaseOnRemoteError = session::awaitAndValidateDrain,
                        bindAbort = session::bindAbort,
                        holdPermitThroughReplyValidation = true,
                    ),
            )
        PipeStreamOutcome(reply = reply, bytesStreamed = session.bytesRead())
    } catch (failure: Throwable) {
        val effective = session.reconcilePrimaryFailure(failure)
        primaryFailure = effective
        throw effective
    } finally {
        session.close(primaryFailure)
    }
}

private fun mintCloseOnExecPipe(
    engine: NativeEngine,
    label: String,
): Pair<OwnedPipeFd, OwnedPipeFd> {
    val (readEnd, writeEnd) =
        NativeArena.ofConfined().use { arena ->
            val fdsOut = arena.allocate(2L * Int.SIZE_BYTES)
            engine.subprocess
                .pipe2(fdsOut, NativeConstants.O_CLOEXEC)
                .getFdPairOrThrow("pipe2($label)", FileDescriptorRole.Pipe, engine.fileSystem)
        }
    return ResourceRetirement.runWithFailureRollback(
        action = {
            val currentFlags = engine.raw.fcntl(readEnd, NativeConstants.F_GETFL, 0L).getOrThrow("fcntl(F_GETFL) $label readEnd")
            engine.raw
                .fcntl(readEnd, NativeConstants.F_SETFL, currentFlags or NativeConstants.O_NONBLOCK)
                .getOrThrow("fcntl(F_SETFL) $label readEnd")
            readEnd to writeEnd
        },
        rollback = {
            attempt { readEnd.close(engine.fileSystem) }
            attempt { writeEnd.close(engine.fileSystem) }
        },
    )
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
    private data class DrainState(
        val cancelled: Boolean = false,
        val bytesRead: Long = 0L,
        val failure: Throwable? = null,
        val closeFailure: Throwable? = null,
        val abortIo: (() -> Unit)? = null,
    )

    private data class CallerPipeState(
        val writeEndOpen: Boolean = true,
        val readEndOwnedByReader: Boolean = false,
        val readEndClosedByCaller: Boolean = false,
        val readerThread: Thread? = null,
    )

    private val drainState = AtomicReference(DrainState())
    private val callerState = AtomicReference(CallerPipeState())

    fun bytesRead(): Long = drainState.get().bytesRead

    fun bindAbort(abort: () -> Unit) {
        val _ = drainState.updateAndGet { it.copy(abortIo = abort) }
    }

    fun startDrain() {
        closeWriteEnd()
        val thread =
            Thread
                .ofPlatform()
                .daemon(true)
                .name("portal-outbound-pipe-reader")
                .inheritInheritableThreadLocals(false)
                .unstarted(::drainLoop)
        val _ = callerState.updateAndGet { it.copy(readEndOwnedByReader = true) }
        try {
            thread.start()
            val _ = callerState.updateAndGet { it.copy(readerThread = thread) }
        } catch (startFailure: Throwable) {
            val _ = callerState.updateAndGet { it.copy(readEndOwnedByReader = false) }
            throw startFailure
        }
    }

    fun reconcilePrimaryFailure(rpcFailure: Throwable): Throwable {
        val recorded = drainState.get().failure ?: return rpcFailure
        val effective = asPropagatedDrainFailure(recorded)
        if (rpcFailure is PortalCallException && effective is PortalCallException) {
            rpcFailure.workerCrash?.let(effective::attachWorkerCrash)
        }
        if (effective !== rpcFailure) {
            effective.addSuppressed(rpcFailure)
        }
        return effective
    }

    fun awaitAndValidateDrain() {
        val thread = callerState.get().readerThread ?: return
        awaitThreadWithinDeadline(thread)
        val state = drainState.get()
        val failure = state.failure ?: state.closeFailure ?: return
        throw asPropagatedDrainFailure(failure)
    }

    private fun awaitThreadWithinDeadline(thread: Thread) {
        while (thread.isAlive) {
            val remaining = deadline.remainingMillis()
            if (remaining <= 0L) {
                val _ = drainState.updateAndGet { it.copy(cancelled = true) }
                throw PortalCallException("outbound pipe did not reach EOF before call deadline", PortalInvocationEvidence.UNKNOWN_COMPLETION)
            }
            thread.join(minOf(remaining.toLong(), PIPE_POLL_SLICE_MS))
        }
    }

    private fun asPropagatedDrainFailure(failure: Throwable): Throwable =
        when (failure) {
            is Error -> failure
            is PortalCallException -> failure
            else -> PortalCallException("outbound pipe drain failed", PortalInvocationEvidence.UNKNOWN_COMPLETION, failure)
        }

    fun close(primaryFailure: Throwable?) {
        val _ = drainState.updateAndGet { it.copy(cancelled = true) }
        val retirement = ResourceRetirement()
        if (callerState.get().writeEndOpen) {
            retirement.attempt(::closeWriteEnd)
        }
        awaitReaderShutdown(retirement)
        val caller = callerState.get()
        if (!caller.readEndOwnedByReader && !caller.readEndClosedByCaller) {
            retirement.attempt(::closeReadEndOnCaller)
        }
        val state = drainState.get()
        state.closeFailure?.let { closeError ->
            if (closeError !== state.failure) {
                retirement.record(closeError)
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

    private fun awaitReaderShutdown(retirement: ResourceRetirement) {
        val thread = callerState.get().readerThread ?: return
        retirement.attempt {
            var wasInterrupted = Thread.interrupted()
            try {
                joinReaderWithInterrupts(thread) { wasInterrupted = true }
            } finally {
                if (wasInterrupted) Thread.currentThread().interrupt()
            }
        }
    }

    private fun joinReaderWithInterrupts(
        thread: Thread,
        onInterrupted: () -> Unit,
    ) {
        var attempts = 0
        while (thread.isAlive && attempts < PIPE_CANCEL_JOIN_ATTEMPTS) {
            if (attempts > 0) thread.interrupt()
            try {
                thread.join(PIPE_CANCEL_JOIN_MS)
                attempts++
            } catch (_: InterruptedException) {
                onInterrupted()
                thread.interrupt()
                attempts++
            }
        }
    }

    private fun closeWriteEnd() {
        val _ = callerState.updateAndGet { it.copy(writeEndOpen = false) }
        writeEnd.close(engine.fileSystem)
    }

    private fun closeReadEndOnCaller() {
        val _ = callerState.updateAndGet { it.copy(readEndClosedByCaller = true) }
        readEnd.close(engine.fileSystem)
    }

    private fun recordDrainFailure(failure: Throwable) {
        val _ = drainState.updateAndGet { if (it.failure == null) it.copy(failure = failure) else it }
    }

    private fun recordCloseFailure(failure: Throwable) {
        val _ = drainState.updateAndGet { if (it.closeFailure == null) it.copy(closeFailure = failure) else it }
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
        } catch (failure: Error) {
            recordDrainFailure(failure)
            throw failure
        } catch (failure: Exception) {
            recordDrainFailure(failure)
        } finally {
            // Exclusive owner of readEnd once started: closing here guarantees zero FD reuse inside poll/read
            // and delivers immediate EPIPE to a worker still flooding after overflow or error.
            dev.mazewall.platform.fd.FailureBoundary
                .captureThrowable { readEnd.close(engine.fileSystem) }
                ?.let(::recordCloseFailure)
            val state = drainState.get()
            if (state.failure != null) {
                state.abortIo?.invoke()
            }
        }
    }

    private fun pumpUntilEof(
        pollFd: PollFdSegment,
        scratch: ManagedSegment,
        buffer: ByteArray,
    ) {
        while (!drainState.get().cancelled) {
            val remainingMs = deadline.remainingMillis()
            if (remainingMs <= 0L) {
                recordDrainFailure(PortalCallException("outbound pipe read exceeded call deadline", PortalInvocationEvidence.UNKNOWN_COMPLETION))
                return
            }
            when (val step = pollPipe(pollFd, minOf(remainingMs.toLong(), PIPE_POLL_SLICE_MS).toInt().coerceAtLeast(1))) {
                PollPipeStep.Continue -> Unit
                PollPipeStep.Readable -> if (!readChunk(scratch, buffer)) return
                is PollPipeStep.Failed -> {
                    recordDrainFailure(step.cause)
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
    ): Boolean =
        when (val read = engine.memory.read(readEnd, scratch, PIPE_READ_CHUNK_BYTES.toLong())) {
            is LinuxNative.SyscallResult.Error ->
                if (read.errno == NativeConstants.EINTR || read.errno == NativeConstants.EAGAIN) {
                    true
                } else {
                    recordDrainFailure(NativeSyscallException(read.errno, message = "read outbound pipe failed (errno=${read.errno})"))
                    false
                }
            is LinuxNative.SyscallResult.Success -> consumeBytes(scratch, buffer, read.value.toInt())
        }

    private fun consumeBytes(
        scratch: ManagedSegment,
        buffer: ByteArray,
        count: Int,
    ): Boolean {
        if (count == 0) return false
        val total = drainState.get().bytesRead + count.toLong()
        if (total < 0L || total > maxBytes) {
            recordDrainFailure(PortalMalformedPayloadException("outbound pipe exceeded limit of $maxBytes bytes"))
            return false
        }
        ManagedSegment.copy(scratch, 0L, buffer, 0, count)
        sink.write(buffer, 0, count)
        val _ = drainState.updateAndGet { it.copy(bytesRead = total) }
        return true
    }
}
