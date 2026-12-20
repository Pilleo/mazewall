package io.mazewall.ffi.networking

import io.mazewall.ffi.Layouts
import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.memory.CmsghdrSegment
import io.mazewall.ffi.memory.ConfinedSegment
import io.mazewall.ffi.memory.IovecSegment
import io.mazewall.ffi.memory.ManagedSegment
import io.mazewall.ffi.memory.MsghdrSegment
import io.mazewall.ffi.memory.SockaddrUnSegment
import io.mazewall.ffi.memory.unwrap
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.engine.NativeEngine
import io.mazewall.platform.engine.NativeFileSystem
import io.mazewall.platform.engine.NativeNetworking
import io.mazewall.platform.engine.getFdOrThrow
import io.mazewall.platform.fd.*
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.lifecycle.MazewallInternal
import java.lang.foreign.MemorySegment
import java.lang.foreign.ValueLayout
import java.nio.charset.StandardCharsets

/**
 * Shared utilities for SCM_RIGHTS descriptor passing and AF_UNIX socket connections.
 */
@MazewallInternal
public object SupervisorSocketUtils {
    public const val AF_UNIX: Int = 1
    public const val SOCK_STREAM: Int = 1
    public const val BACKLOG_SIZE: Int = 128
    public const val SOCKADDR_UN_SIZE: Int = 110

    // LP64: CMSG_LEN(sizeof(int)) = CMSG_ALIGN(sizeof(cmsghdr)) + sizeof(int) = 16 + 4
    public const val CMSG_RIGHTS_LEN: Long = 20L

    // LP64: CMSG_SPACE(sizeof(int)) = CMSG_ALIGN(sizeof(cmsghdr)) + CMSG_ALIGN(sizeof(int)) = 16 + 8
    public const val MSG_CONTROL_BUF_SIZE: Long = 24L
    public const val SOL_SOCKET: Int = 1
    public const val SCM_RIGHTS: Int = NativeConstants.SCM_RIGHTS
    private const val SUN_PATH_MAX_BYTES = 108
    private const val MSG_DONTWAIT = NativeConstants.MSG_DONTWAIT

    public fun setupSockAddrUn(
        arena: io.mazewall.ffi.memory.NativeArena,
        socketPath: String,
    ): SockaddrUnSegment {
        val sockaddrUn = SockaddrUnSegment(arena.allocate(Layouts.SOCKADDR_UN).unwrap)
        sockaddrUn.segment.fill(0)
        sockaddrUn.setSunFamily(AF_UNIX.toShort())
        val pathBytes = socketPath.toByteArray(StandardCharsets.UTF_8)
        // Strict bounds check to prevent native buffer overflow / OutOfBoundsException on long paths
        require(pathBytes.size < SUN_PATH_MAX_BYTES) {
            "Socket path too long: $socketPath (length: ${pathBytes.size}, max: ${SUN_PATH_MAX_BYTES - 1})"
        }
        val pathSeg = sockaddrUn.getSunPath()
        MemorySegment.copy(pathBytes, 0, pathSeg, ValueLayout.JAVA_BYTE, 0L, pathBytes.size)
        return sockaddrUn
    }

    // SUPPRESSION-RATIONALE: Binary migration parameters remain callable, but this raw-ownership entry always rejects before native acquisition.
    @Deprecated("Use connectDescriptorWithRetry to preserve descriptor ownership")
    @Suppress("UnusedParameter")
    public fun connectWithRetry(
        socketPath: String,
        maxRetries: Int = 500,
        delayMs: Long = 10L,
    ): Int = error("Raw descriptor transport is disabled; use connectDescriptorWithRetry")

    // SUPPRESSION-RATIONALE: Each native acquisition and interruption failure is reported at its boundary; collapsing throws would obscure which owner needs cleanup.
    public fun connectDescriptorWithRetry(
        socketPath: String,
        maxRetries: Int = 500,
        delayMs: Long = 10L,
    ): FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned> = connectDescriptorWithRetry(socketPath, LinuxNative.snapshot(), maxRetries, delayMs)

    /**
     * Connects with native authority captured by the caller, so retries never observe a
     * mutable process-global runtime half way through a socket handshake.
     */
    public fun connectDescriptorWithRetry(
        socketPath: String,
        native: NativeEngine,
        maxRetries: Int = 500,
        delayMs: Long = 10L,
    ): FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned> {
        io.mazewall.ffi.memory.NativeArena.ofConfined().use { arena ->
            val sockaddrUn = setupSockAddrUn(arena, socketPath)
            var lastErrno = 0
            repeat(maxRetries) {
                val (connected, errno) = tryConnectOnce(native, sockaddrUn)
                if (connected != null) return connected
                lastErrno = errno
                sleepBeforeRetry(delayMs, socketPath)
            }
            error(
                "Failed to connect to socket at $socketPath after $maxRetries retries. Last errno=$lastErrno",
            )
        }
    }

    private fun tryConnectOnce(
        native: NativeEngine,
        sockaddrUn: SockaddrUnSegment,
    ): Pair<FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>?, Int> {
        val fdRes = native.networking.socket(AF_UNIX, SOCK_STREAM or NativeConstants.SOCK_CLOEXEC, 0)
        if (fdRes is LinuxNative.SyscallResult.Error) return null to fdRes.errno
        val fd = fdRes.getFdOrThrow("socket", FileDescriptorRole.UnixSocket)
        var transferred = false
        try {
            val connRes = native.networking.connect(fd, ConfinedSegment(sockaddrUn.segment), SOCKADDR_UN_SIZE)
            if (connRes is LinuxNative.SyscallResult.Success) {
                transferred = true
                return fd to 0
            }
            return null to (connRes as LinuxNative.SyscallResult.Error).errno
        } finally {
            if (!transferred) native.fileSystem.close(fd)
        }
    }

    private fun sleepBeforeRetry(
        delayMs: Long,
        socketPath: String,
    ) {
        try {
            Thread.sleep(delayMs)
        } catch (e: InterruptedException) {
            Thread.currentThread().interrupt()
            throw IllegalStateException("Interrupted while waiting to retry socket connection for $socketPath", e)
        }
    }

    public fun sendDescriptor(
        socketFd: Int,
        fdToSend: Int,
    ): Boolean = sendDescriptor(socketFd, fdToSend, LinuxNative.snapshot().networking)

    /** Raw compatibility entrypoint. The caller owns both integer lifetimes. */
    @io.mazewall.platform.lifecycle.MazewallInternal
    public fun sendDescriptor(
        socketFd: Int,
        fdToSend: Int,
        networking: NativeNetworking,
        beforeAttempt: (() -> Unit)? = null,
    ): Boolean =
        sendDescriptorMessage(beforeAttempt) { cmsg, msg, flags ->
            cmsg.setDataFd(fdToSend)
            networking.sendmsg(FileDescriptor.unixSocket(socketFd), msg, flags)
        }

    /** Uses the original tracked generations through each native send attempt. */
    @io.mazewall.platform.lifecycle.MazewallInternal
    public fun sendDescriptor(
        socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership>,
        fdToSend: FileDescriptor<*, FdState.Open, FdOwnership>,
        networking: NativeNetworking,
        beforeAttempt: (() -> Unit)? = null,
    ): Boolean =
        sendDescriptorMessage(beforeAttempt) { cmsg, msg, flags ->
            FdEpoch.withLivePair(socketFd, fdToSend) {
                cmsg.setDataFd(fdToSend.value)
                networking.sendmsg(socketFd, msg, flags)
            }
        }

    private fun sendDescriptorMessage(
        beforeAttempt: (() -> Unit)?,
        send: (CmsghdrSegment, ManagedSegment, Int) -> LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled>?,
    ): Boolean {
        io.mazewall.ffi.memory.NativeArena.ofConfined().use { nativeArena ->
            val arena = nativeArena.arena
            val controlBuf = arena.allocate(MSG_CONTROL_BUF_SIZE)
            val cmsg = prepareRightsCmsg(controlBuf)
            val msg = prepareSingleByteMsg(arena, controlBuf, CMSG_RIGHTS_LEN)
            val message = ConfinedSegment(msg.segment)
            val flags = if (beforeAttempt == null) 0 else MSG_DONTWAIT
            return sendRightsLoop(beforeAttempt, cmsg, message, flags, send)
        }
    }

    private fun prepareRightsCmsg(controlBuf: MemorySegment): CmsghdrSegment {
        controlBuf.fill(0)
        return CmsghdrSegment(controlBuf).apply {
            setCmsgLen(CMSG_RIGHTS_LEN)
            setCmsgLevel(SOL_SOCKET)
            setCmsgType(SCM_RIGHTS)
        }
    }

    private fun prepareSingleByteMsg(
        arena: java.lang.foreign.Arena,
        controlBuf: MemorySegment,
        controlLen: Long,
    ): MsghdrSegment {
        val dummyByte = arena.allocate(ValueLayout.JAVA_BYTE).apply {
            set(ValueLayout.JAVA_BYTE, 0L, 0.toByte())
        }
        val iov = IovecSegment(arena.allocate(Layouts.IOVEC)).apply {
            setIovBase(dummyByte)
            setIovLen(1L)
        }
        return MsghdrSegment(arena.allocate(Layouts.MSGHDR)).apply {
            setMsgIov(iov.segment)
            setMsgIovlen(1L)
            setMsgControl(controlBuf)
            setMsgControllen(controlLen)
        }
    }

    private fun sendRightsLoop(
        beforeAttempt: (() -> Unit)?,
        cmsg: CmsghdrSegment,
        message: ManagedSegment,
        flags: Int,
        send: (CmsghdrSegment, ManagedSegment, Int) -> LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled>?,
    ): Boolean {
        val nonBlocking = beforeAttempt != null
        while (true) {
            beforeAttempt?.invoke()
            when (val result = send(cmsg, message, flags)) {
                null -> return false
                is LinuxNative.SyscallResult.Success -> return result.value == 1L
                is LinuxNative.SyscallResult.Error -> if (!isRetryableSocketErrno(result.errno, nonBlocking)) return false
            }
        }
    }

    private fun isRetryableSocketErrno(
        errno: Int,
        nonBlocking: Boolean,
    ): Boolean = errno == NativeConstants.EINTR || (nonBlocking && errno == NativeConstants.EAGAIN)

    public fun recvDescriptor(socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership>): FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>? =
        recvDescriptor(socketFd, FileDescriptorRole.SeccompNotif)

    public fun <R : FileDescriptorRole> recvDescriptor(
        socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership>,
        role: R,
        beforeAttempt: (() -> Unit)? = null,
    ): FileDescriptor<R, FdState.Open, FdOwnership.Owned>? = recvDescriptor(socketFd, role, LinuxNative.snapshot(), beforeAttempt)

    /** Receives a descriptor with native authority captured by the caller. */
    public fun <R : FileDescriptorRole> recvDescriptor(
        socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership>,
        role: R,
        native: NativeEngine,
        beforeAttempt: (() -> Unit)? = null,
    ): FileDescriptor<R, FdState.Open, FdOwnership.Owned>? {
        io.mazewall.ffi.memory.NativeArena.ofConfined().use { nativeArena ->
            val arena = nativeArena.arena
            val controlBuf = arena.allocate(MSG_CONTROL_BUF_SIZE)
            val msg = prepareSingleByteMsg(arena, controlBuf, MSG_CONTROL_BUF_SIZE)
            val flags = NativeConstants.MSG_CMSG_CLOEXEC or if (beforeAttempt == null) 0 else MSG_DONTWAIT
            return recvRightsLoop(socketFd, role, native, controlBuf, msg, flags, beforeAttempt)
        }
    }

    private fun <R : FileDescriptorRole> recvRightsLoop(
        socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership>,
        role: R,
        native: NativeEngine,
        controlBuf: MemorySegment,
        msg: MsghdrSegment,
        flags: Int,
        beforeAttempt: (() -> Unit)?,
    ): FileDescriptor<R, FdState.Open, FdOwnership.Owned>? {
        val nonBlocking = beforeAttempt != null
        while (true) {
            beforeAttempt?.invoke()
            // recvmsg mutates these in/out fields; restore capacity for EINTR retries.
            controlBuf.fill(0)
            msg.setMsgControllen(MSG_CONTROL_BUF_SIZE)
            msg.setMsgFlags(0)
            when (val res = native.networking.recvmsg(socketFd, ConfinedSegment(msg.segment), flags)) {
                is LinuxNative.SyscallResult.Success -> return validateReceivedDescriptor(
                    bytesReceived = res.value,
                    message = msg,
                    control = controlBuf,
                    role = role,
                    fileSystem = native.fileSystem,
                )
                is LinuxNative.SyscallResult.Error -> if (!isRetryableSocketErrno(res.errno, nonBlocking)) return null
            }
        }
    }

    // Receipt validation owns every integer decoded from SCM_RIGHTS before any rejection path.
    public fun rejectUnexpectedAncillary(
        message: MsghdrSegment,
        control: MemorySegment,
        fileSystem: NativeFileSystem,
    ) {
        val length = message.getMsgControllen()
        val truncated = message.getMsgFlags() and (NativeConstants.MSG_CTRUNC or NativeConstants.MSG_TRUNC) != 0
        if (length == 0L && !truncated) return
        val descriptors = decodeAllDescriptors(control, length)
        closeRejectedDescriptors(descriptors, FileDescriptorRole.Generic, fileSystem)
        throw java.io.IOException("Unexpected or truncated helper ancillary data")
    }

    public fun <R : FileDescriptorRole> validateReceivedDescriptor(
        bytesReceived: Long,
        message: MsghdrSegment,
        control: MemorySegment,
        role: R,
        fileSystem: NativeFileSystem,
    ): FileDescriptor<R, FdState.Open, FdOwnership.Owned>? {
        val cmsg = CmsghdrSegment(control)
        val controlLength = message.getMsgControllen()
        val descriptors = decodeAllDescriptors(control, controlLength)
        val truncated = message.getMsgFlags() and (NativeConstants.MSG_CTRUNC or NativeConstants.MSG_TRUNC) != 0
        val hasSingleRightsHeader =
            controlLength in CMSG_RIGHTS_LEN..MSG_CONTROL_BUF_SIZE &&
                cmsg.getCmsgLen() == CMSG_RIGHTS_LEN &&
                cmsg.getCmsgLevel() == SOL_SOCKET &&
                cmsg.getCmsgType() == SCM_RIGHTS &&
                CmsghdrSegment.align8(cmsg.getCmsgLen()) >= controlLength
        val valid = bytesReceived == 1L && !truncated && hasSingleRightsHeader && descriptors.size == 1
        if (valid) return FileDescriptor.acquired(descriptors.single(), role)
        closeRejectedDescriptors(descriptors, role, fileSystem)
        return null
    }

    public fun decodeAllDescriptors(
        control: MemorySegment,
        controlLength: Long,
    ): List<Int> {
        val bound = minOf(controlLength, control.byteSize())
        if (bound < Layouts.CMSGHDR_DATA_OFFSET) return emptyList()
        val result = ArrayList<Int>()
        var offset = 0L
        var malformed = false
        while (!malformed && offset + Layouts.CMSGHDR_DATA_OFFSET <= bound) {
            val header = CmsghdrSegment(control.asSlice(offset))
            val cmsgLen = header.getCmsgLen()
            val step = CmsghdrSegment.align8(cmsgLen)
            if (cmsgLen < Layouts.CMSGHDR_DATA_OFFSET || step <= 0L) {
                malformed = true
            } else {
                val dataEnd = minOf(offset + cmsgLen, bound)
                if (header.getCmsgLevel() == SOL_SOCKET && header.getCmsgType() == SCM_RIGHTS) {
                    appendRightsFds(control, offset + Layouts.CMSGHDR_DATA_OFFSET, dataEnd, result)
                }
                if (offset > bound - step) {
                    malformed = true
                } else {
                    offset += step
                }
            }
        }
        return result
    }

    public fun hasOnlyRightsHeaders(
        control: MemorySegment,
        controlLength: Long,
    ): Boolean {
        val bound = minOf(controlLength, control.byteSize())
        if (bound < Layouts.CMSGHDR_DATA_OFFSET) return false
        var offset = 0L
        var valid = true
        while (valid && offset < bound) {
            if (offset + Layouts.CMSGHDR_DATA_OFFSET > bound) {
                valid = false
            } else {
                val header = CmsghdrSegment(control.asSlice(offset))
                val cmsgLen = header.getCmsgLen()
                val step = CmsghdrSegment.align8(cmsgLen)
                val isRights = header.getCmsgLevel() == SOL_SOCKET && header.getCmsgType() == SCM_RIGHTS
                if (!isRights || cmsgLen < Layouts.CMSGHDR_DATA_OFFSET || offset + cmsgLen > bound || step <= 0L) {
                    valid = false
                } else {
                    offset += step
                }
            }
        }
        return valid && offset == bound
    }

    private fun appendRightsFds(
        control: MemorySegment,
        dataStart: Long,
        dataEnd: Long,
        out: MutableList<Int>,
    ) {
        var pos = dataStart
        while (pos + Int.SIZE_BYTES <= dataEnd) {
            out.add(control.get(ValueLayout.JAVA_INT, pos))
            pos += Int.SIZE_BYTES
        }
    }

    // Independent received FDs must be closed before fatal/cancellation failures
    // propagate. Broad capture here never converts failure to success.
    @Suppress("TooGenericExceptionCaught")
    public fun closeRejectedDescriptors(
        descriptors: List<Int>,
        role: FileDescriptorRole,
        fileSystem: NativeFileSystem,
    ) {
        var cleanupFailure: Throwable? = null
        descriptors.forEach { received ->
            try {
                fileSystem.close(FileDescriptor.acquired(received, role)).getOrThrow("close rejected SCM_RIGHTS descriptor")
            } catch (fatal: Error) {
                val previous = cleanupFailure
                if (previous == null) {
                    cleanupFailure = fatal
                } else if (previous !is Error) {
                    // Preserve fatal identity for callers that distinguish JVM
                    // failures from ordinary transport/session cleanup exceptions.
                    fatal.addSuppressed(previous)
                    cleanupFailure = fatal
                } else if (previous !== fatal) {
                    previous.addSuppressed(fatal)
                }
            } catch (failure: Throwable) {
                val previous = cleanupFailure
                if (previous == null) {
                    cleanupFailure = failure
                } else if (previous !== failure) {
                    previous.addSuppressed(failure)
                }
            }
        }
        cleanupFailure?.let { throw it }
    }
}
