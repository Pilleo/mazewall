package io.mazewall.ffi.enforcer.networking

import io.mazewall.enforcer.*
import io.mazewall.enforcer.diagnostics.*
import io.mazewall.enforcer.engine.*
import io.mazewall.enforcer.internal.supervisor.JvmVerdict
import io.mazewall.enforcer.internal.supervisor.SupervisorNotificationMachine
import io.mazewall.enforcer.state.*
import io.mazewall.ffi.Layouts
import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.memory.ManagedSegment
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.ffi.memory.PollFdSegment
import io.mazewall.ffi.memory.SupervisorResponseSegment
import io.mazewall.ffi.memory.readByte
import io.mazewall.ffi.memory.writeByte
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.engine.NativeEngine
import io.mazewall.platform.fd.*
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.lifecycle.Deadline
import io.mazewall.platform.socket.NonblockingUnixStream
import java.io.DataInputStream
import java.io.IOException
import java.io.InputStream
import java.io.InterruptedIOException

/**
 * Encapsulates the FFM/Arena details and response structures for the Supervisor JVM Validation process.
 * This class exposes a high-level safe interface to the enforcer packages, hiding MemorySegments and Arenas.
 */
internal class SupervisorValidationChannel(
    private val socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
    private val native: NativeEngine,
    private val timeoutMillis: Long = SupervisorInstallTimeout.configuredMillis(),
) : AutoCloseable {
    private val arena: NativeArena
    private val stopping = java.util.concurrent.atomic
        .AtomicBoolean(false)
    private var requestRead: RequestRead? = null

    private sealed interface RequestRead {
        data object Idle : RequestRead

        data class Receiving(
            val deadline: Deadline,
        ) : RequestRead
    }

    private class AllocatedBuffers(
        val singleByteInput: ManagedSegment,
        val bulkInput: ManagedSegment,
        val execRewriteAckBuf: ManagedSegment,
        val pollFd: PollFdSegment,
        val responseSegment: SupervisorResponseSegment,
    )

    private val singleByteInput: ManagedSegment
    private val bulkInput: ManagedSegment
    private val execRewriteAckBuf: ManagedSegment
    private val pollFd: PollFdSegment
    private val responseSegment: SupervisorResponseSegment

    init {
        val (allocatedArena, buffers) =
            ResourceRetirement.runWithFailureRollback(
                action = {
                    configureSocketNonblocking()
                    // SUPPRESSION-RATIONALE: [ownership-transfer] Owned by SupervisorValidationChannel.arena and closed in close().
                    @Suppress("MissingUseCall")
                    val sharedArena = NativeArena.ofShared()
                    val allocated =
                        ResourceRetirement.runWithRollback(
                            action = {
                                val singleByte = sharedArena.allocate(1)
                                val bulk = sharedArena.allocate(INPUT_BUFFER_SIZE.toLong())
                                val ackBuf = sharedArena.allocate(1)
                                val poll =
                                    PollFdSegment.of(sharedArena.allocate(Layouts.POLLFD)).apply {
                                        setFd(socketFd.value)
                                        setEvents(NativeConstants.POLLIN)
                                    }
                                val response = with(sharedArena) { SupervisorResponseSegment.allocate() }
                                AllocatedBuffers(singleByte, bulk, ackBuf, poll, response)
                            },
                            rollback = sharedArena::close,
                        )
                    sharedArena to allocated
                },
                rollback = {
                    attempt { socketFd.close(native.fileSystem) }
                },
            )
        arena = allocatedArena
        singleByteInput = buffers.singleByteInput
        bulkInput = buffers.bulkInput
        execRewriteAckBuf = buffers.execRewriteAckBuf
        pollFd = buffers.pollFd
        responseSegment = buffers.responseSegment
    }

    public val inputStream: InputStream = object : InputStream() {
        override fun read(): Int {
            return readBounded(singleByteInput, 1) { singleByteInput.readByte(0).toInt() and 0xff }
        }

        override fun read(
            bytes: ByteArray,
            offset: Int,
            length: Int,
        ): Int {
            java.util.Objects.checkFromIndexSize(offset, length, bytes.size)
            if (length == 0) return 0
            val count = minOf(length, INPUT_BUFFER_SIZE).toLong()
            return readBounded(bulkInput, count) { read ->
                io.mazewall.ffi.memory.ManagedSegment
                    .copy(bulkInput, 0, bytes, offset, read.toInt())
                read.toInt()
            }
        }
    }

    /** Requests reactor-owned cleanup without closing an arena under an active native read. */
    internal fun requestStop() {
        stopping.set(true)
    }

    internal fun <T> readRequest(
        input: DataInputStream,
        decode: (DataInputStream) -> T,
    ): T? {
        check(requestRead == null && input.markSupported())
        input.mark(1)
        requestRead = RequestRead.Idle
        try {
            if (input.read() < 0) return null
            requestRead = RequestRead.Receiving(Deadline.afterMillis(timeoutMillis))
            input.reset()
            return decode(input)
        } finally {
            requestRead = null
        }
    }

    private fun readBounded(
        buffer: io.mazewall.ffi.memory.ManagedSegment,
        count: Long,
        decode: (Long) -> Int,
    ): Int {
        val deadline = when (val phase = requestRead) {
            RequestRead.Idle -> null
            is RequestRead.Receiving -> phase.deadline
            null -> Deadline.afterMillis(timeoutMillis)
        }
        while (true) {
            awaitReady(NativeConstants.POLLIN, deadline)
            when (val result = native.memory.read(socketFd, buffer, count)) {
                is LinuxNative.SyscallResult.Success -> {
                    if (result.value < 0 || result.value > count) throw IOException("invalid validation read ${result.value}")
                    return if (result.value == 0L) -1 else decode(result.value)
                }
                is LinuxNative.SyscallResult.Error -> when (result.errno) {
                    NativeConstants.EINTR, NativeConstants.EAGAIN -> Unit
                    else -> throw IOException("validation read errno=${result.errno}")
                }
            }
        }
    }

    private fun configureSocketNonblocking() {
        val result = NonblockingUnixStream.setNonblocking(native.raw, socketFd)
        if (result is LinuxNative.SyscallResult.Error) {
            throw java.io.IOException("validation fcntl nonblocking errno=${result.errno}")
        }
    }

    public fun sendResponse(
        id: Long,
        decision: Byte,
        errorNr: Int,
        path: String? = null,
    ) {
        sendResponse(
            id,
            SupervisorNotificationMachine.parseJvmVerdict(decision.toInt(), errorNr),
            path,
        )
    }

    internal fun sendResponse(
        id: Long,
        verdict: JvmVerdict,
        path: String? = null,
    ) {
        val resp = SupervisorResponseSegment.of(responseSegment.managed)
        resp.setId(id)
        resp.setDecision(verdict.toWire().toByte())
        val errorNr = when (verdict) {
            is JvmVerdict.Deny -> verdict.errorNr
            is JvmVerdict.Allow, is JvmVerdict.InjectFd -> 0
        }
        resp.setErrorNr(errorNr)
        resp.setPath(path)
        writeFully(responseSegment.managed, Layouts.SUPERVISOR_RESPONSE_SIZE)
    }

    private fun writeFully(
        buf: io.mazewall.ffi.memory.ManagedSegment,
        total: Long,
    ) {
        val deadline = Deadline.afterMillis(timeoutMillis)
        var written = 0L
        while (written < total) {
            awaitReady(NativeConstants.POLLOUT, deadline)
            val remaining = total - written
            when (val res = native.memory.write(socketFd, buf.asSlice(written, remaining), remaining)) {
                is LinuxNative.SyscallResult.Error<*> -> when (res.errno) {
                    NativeConstants.EINTR, NativeConstants.EAGAIN -> Unit
                    else -> throw java.io.IOException("Supervisor validation write failed errno=${res.errno}")
                }
                is LinuxNative.SyscallResult.Success -> {
                    if (res.value <= 0 || res.value > remaining) {
                        throw java.io.IOException("Supervisor validation short write ${res.value}")
                    }
                    written += res.value
                }
            }
        }
    }

    private fun awaitReady(
        event: Short,
        deadline: Deadline?,
    ) {
        while (true) {
            when (val outcome = pollOnce(event, deadline)) {
                ValidationPollOutcome.Ready -> return
                ValidationPollOutcome.Retry -> Unit
                is ValidationPollOutcome.Failure -> throw outcome.toException()
            }
        }
    }

    private fun pollOnce(
        event: Short,
        deadline: Deadline?,
    ): ValidationPollOutcome {
        val preflightFailure = checkWaitPreflight()
        if (preflightFailure != null) return preflightFailure
        val remaining = deadline?.remainingMillis()
        val pollTimeout = computePollTimeout(remaining) ?: return ValidationPollOutcome.Failure.TimedOut
        pollFd.setEvents(event)
        pollFd.setRevents(0)
        val result = native.raw.poll(pollFd.managed, 1, pollTimeout)
        return classifyPollResult(result, pollFd.getRevents().toInt(), event, pollTimeout, remaining)
    }

    private fun checkWaitPreflight(): ValidationPollOutcome.Failure? =
        when {
            stopping.get() -> ValidationPollOutcome.Failure.OwnerTerminated
            Thread.currentThread().isInterrupted -> {
                Thread.currentThread().interrupt()
                ValidationPollOutcome.Failure.Interrupted
            }
            else -> null
        }

    internal sealed interface ValidationPollOutcome {
        data object Ready : ValidationPollOutcome

        data object Retry : ValidationPollOutcome

        sealed interface Failure : ValidationPollOutcome {
            fun toException(): IOException

            data object OwnerTerminated : Failure {
                override fun toException(): IOException = IOException("supervisor installation owner terminated")
            }

            data object Interrupted : Failure {
                override fun toException(): IOException = InterruptedIOException("validation readiness interrupted")
            }

            data object TimedOut : Failure {
                override fun toException(): IOException = IOException("supervisor validation readiness timed out")
            }

            data object PeerClosed : Failure {
                override fun toException(): IOException = IOException("validation peer closed during readiness wait")
            }

            data class PollError(
                val errno: Int,
            ) : Failure {
                override fun toException(): IOException = IOException("validation poll errno=$errno")
            }
        }
    }

    public fun sendExecRewriteAck(ok: Boolean) {
        execRewriteAckBuf.writeByte(0, if (ok) 1.toByte() else 0.toByte())
        writeFully(execRewriteAckBuf, 1)
    }

    override fun close() {
        try {
            native.fileSystem.close(socketFd).getOrThrow("close validation socket")
        } finally {
            arena.close()
        }
    }

    internal companion object {
        private const val STOP_CHECK_INTERVAL_MILLIS = 100
        private const val INPUT_BUFFER_SIZE = 8192

        internal fun computePollTimeout(remaining: Int?): Int? =
            when {
                remaining == null -> STOP_CHECK_INTERVAL_MILLIS
                remaining <= 0 -> null
                else -> minOf(remaining, STOP_CHECK_INTERVAL_MILLIS)
            }

        internal fun classifyPollResult(
            result: LinuxNative.SyscallResult<Long, *>,
            reventsRaw: Int,
            expectedEvent: Short,
            pollTimeout: Int,
            remaining: Int?,
        ): ValidationPollOutcome =
            when (result) {
                is LinuxNative.SyscallResult.Success ->
                    classifyPollSuccess(result.value, reventsRaw, expectedEvent, pollTimeout, remaining)
                is LinuxNative.SyscallResult.Error ->
                    if (result.errno == NativeConstants.EINTR) {
                        ValidationPollOutcome.Retry
                    } else {
                        ValidationPollOutcome.Failure.PollError(result.errno)
                    }
            }

        private fun classifyPollSuccess(
            readyCount: Long,
            reventsRaw: Int,
            expectedEvent: Short,
            pollTimeout: Int,
            remaining: Int?,
        ): ValidationPollOutcome {
            if (readyCount == 0L) {
                return if (pollTimeout == remaining) {
                    ValidationPollOutcome.Failure.TimedOut
                } else {
                    ValidationPollOutcome.Retry
                }
            }
            return if (NonblockingUnixStream.isPollEventReady(reventsRaw, expectedEvent)) {
                ValidationPollOutcome.Ready
            } else {
                ValidationPollOutcome.Failure.PeerClosed
            }
        }
    }
}
