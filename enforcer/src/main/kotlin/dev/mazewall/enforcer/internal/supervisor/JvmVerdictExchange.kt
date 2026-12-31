package dev.mazewall.enforcer.internal.supervisor

import dev.mazewall.ffi.Layouts
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.enforcer.SupervisorResponseLayout
import dev.mazewall.ffi.enforcer.SupervisorResponseSegment
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.PollFdSegment
import dev.mazewall.ffi.memory.readInt
import dev.mazewall.ffi.supervisor.JvmVerdictRequestEncoder
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.fd.FailureBoundary
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.lifecycle.Deadline
import dev.mazewall.platform.socket.SocketIo
import dev.mazewall.platform.socket.SocketManager

internal sealed interface JvmExchangeResult {
    val cleanupFailure: Exception? get() = null

    data class Verdict(
        val route: SupervisorRoute,
        val path: String?,
    ) : JvmExchangeResult

    data class Timeout(
        override val cleanupFailure: Exception? = null,
    ) : JvmExchangeResult

    data class Malformed(
        val reason: String,
        override val cleanupFailure: Exception? = null,
    ) : JvmExchangeResult

    data class TransportFailed(
        val errno: Int,
        override val cleanupFailure: Exception? = null,
    ) : JvmExchangeResult
}

/** The existing fixed-size JVM protocol, with one deadline and no kernel-reply capability. */
internal enum class ControlSocketOwnership { Owned, Borrowed }

internal class JvmVerdictExchange(
    private val engine: NativeEngine,
    private val socket: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
    private val sockets: SocketManager,
    private val ownership: ControlSocketOwnership,
    private val nanoTime: () -> Long = System::nanoTime,
) {
    constructor(
        engine: NativeEngine,
        socket: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        sockets: SocketManager,
    ) : this(engine, socket, sockets, ControlSocketOwnership.Owned)

    context(arena: NativeArena)
    fun begin(
        request: JvmVerdictRequest,
        deadline: Deadline,
    ): dev.mazewall.platform.seccomp.daemon.ControlSocketExchange {
        val header = request.header
        val encoded = JvmVerdictRequestEncoder.encode(request.id, header.tid.value, header.audit, header.ppid, header.nr, header.args, request.path, request.sockaddrBytes)
        val bytes = ByteArray(encoded.size.toInt())
        ManagedSegment.copy(encoded.buffer, 0, bytes, 0, bytes.size)
        return dev.mazewall.platform.seccomp.daemon
            .ControlSocketExchange(
                engine.raw,
                engine.memory,
                socket,
                bytes,
                SupervisorResponseLayout.SIZE.toInt(),
                deadline,
                nanoTime = nanoTime,
            )
    }

    context(arena: NativeArena)
    fun decode(
        request: JvmVerdictRequest,
        bytes: ByteArray,
    ): JvmExchangeResult {
        val buffer = arena.allocate(bytes.size.toLong())
        ManagedSegment.copy(bytes, 0, buffer, 0, bytes.size)
        return decode(request, buffer)
    }

    context(arena: NativeArena)
    fun send(request: JvmVerdictRequest): Boolean {
        val header = request.header
        val encoded = JvmVerdictRequestEncoder.encode(
            request.id,
            header.tid.value,
            header.audit,
            header.ppid,
            header.nr,
            header.args,
            request.path,
            request.sockaddrBytes,
        )
        return SocketIo.writeFully(engine.memory, socket, encoded.buffer, encoded.size) is LinuxNative.SyscallResult.Success
    }

    context(arena: NativeArena)
    fun receive(request: JvmVerdictRequest): JvmExchangeResult {
        val poll = PollFdSegment.of(arena.allocate(Layouts.POLLFD))
        poll.setFd(socket.value)
        poll.setEvents(NativeConstants.POLLIN)
        val buffer = arena.allocate(SupervisorResponseLayout.SIZE)
        val deadline = Deadline.afterMillis(TIMEOUT_MILLIS)
        val pollBuffer = poll.managed
        val result = SocketIo.readFully(engine.memory, socket, buffer, SupervisorResponseLayout.SIZE, deadline) { timeout ->
            if (Thread.currentThread().isInterrupted) {
                LinuxNative.SyscallResult.Error(NativeConstants.EIO, -1L)
            } else {
                engine.raw.poll(pollBuffer, 1L, timeout)
            }
        }
        val decoded = when (result) {
            is LinuxNative.SyscallResult.Error ->
                if (result.errno == NativeConstants.ETIMEDOUT) JvmExchangeResult.Timeout() else JvmExchangeResult.TransportFailed(result.errno)
            is LinuxNative.SyscallResult.Success -> decode(request, buffer)
        }
        return closeUnusableExchange(decoded)
    }

    /** Cleanup evidence accompanies, and can never replace, the unusable exchange outcome. */
    private fun closeUnusableExchange(result: JvmExchangeResult): JvmExchangeResult =
        when (result) {
            is JvmExchangeResult.Verdict -> result
            is JvmExchangeResult.Timeout -> result.copy(cleanupFailure = closeForFailure())
            is JvmExchangeResult.Malformed -> result.copy(cleanupFailure = closeForFailure())
            is JvmExchangeResult.TransportFailed -> result.copy(cleanupFailure = closeForFailure())
        }

    private fun closeForFailure(): Exception? = FailureBoundary.captureNonFatal(::close)

    private fun decode(
        request: JvmVerdictRequest,
        buffer: ManagedSegment,
    ): JvmExchangeResult {
        val response = SupervisorResponseSegment.of(buffer)
        val pathLength = buffer.readInt(SupervisorResponseLayout.PATH_LEN_OFFSET)
        if (pathLength !in 0..SupervisorResponseLayout.PATH_CAP.toInt()) return JvmExchangeResult.Malformed("invalid exec path length: $pathLength")
        val route = SupervisorJvmVerdictResolver.route(
            request.id,
            request.header.nr,
            request.header.arch,
            response.getId(),
            response.getDecision().toInt(),
            response.getErrorNr(),
        ) ?: return JvmExchangeResult.Malformed("notification ID mismatch")
        val bytes = ByteArray(pathLength)
        ManagedSegment.copy(buffer, SupervisorResponseLayout.PATH_OFFSET, bytes, 0, pathLength)
        val path = if (bytes.isEmpty()) null else decodePath(bytes)
        return if (bytes.isNotEmpty() && path == null) JvmExchangeResult.Malformed("invalid UTF-8 exec path") else JvmExchangeResult.Verdict(route, path)
    }

    private fun decodePath(bytes: ByteArray): String? =
        try {
            dev.mazewall.platform.socket.StrictUtf8
                .decode(bytes)
                .takeIf { '\u0000' !in it }
        } catch (_: java.nio.charset.CharacterCodingException) {
            null
        }

    fun close() {
        if (ownership == ControlSocketOwnership.Owned && socket.isLiveForIo()) sockets.close(socket)
    }

    private companion object {
        const val TIMEOUT_MILLIS = 30_000L
    }
}
