package dev.mazewall.ffi.networking

import dev.mazewall.ffi.Layouts
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.CmsghdrSegment
import dev.mazewall.ffi.memory.ConfinedSegment
import dev.mazewall.ffi.memory.IovecSegment
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.ffi.memory.MsghdrSegment
import dev.mazewall.ffi.memory.SockaddrUnSegment
import dev.mazewall.ffi.memory.unwrap
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.engine.NativeFileSystem
import dev.mazewall.platform.engine.NativeNetworking
import dev.mazewall.platform.engine.getFdOrThrow
import dev.mazewall.platform.fd.FdEpoch
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.fd.ResourceRetirement
import dev.mazewall.platform.fd.close
import dev.mazewall.platform.lifecycle.MazewallInternal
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
    public val IOVEC_BYTE_SIZE: Long = Layouts.IOVEC.byteSize()
    private const val SUN_PATH_MAX_BYTES = 108
    private const val MSG_DONTWAIT = NativeConstants.MSG_DONTWAIT
    private const val MAX_CONTROL_EXTRA_BYTES = 128L

    /** Result of a single nonblocking `recvmsg` attempt on an `AF_UNIX` `SOCK_STREAM` socket. */
    @MazewallInternal
    public sealed interface StreamRecvResult {
        public data class Received(
            public val bytesRead: Long,
            public val descriptors: List<Int>,
        ) : StreamRecvResult

        public data class Error(
            public val errno: Int,
        ) : StreamRecvResult
    }

    public fun setupSockAddrUn(
        arena: dev.mazewall.ffi.memory.NativeArena,
        socketPath: String,
    ): SockaddrUnSegment {
        val sockaddrUn = SockaddrUnSegment(arena.allocate(Layouts.SOCKADDR_UN).unwrap)
        sockaddrUn.segment.fill(0)
        sockaddrUn.setSunFamily(AF_UNIX.toShort())
        require('\u0000' !in socketPath) { "Socket path must not contain NUL bytes" }
        val pathBytes = socketPath.toByteArray(StandardCharsets.UTF_8)
        // Strict bounds check to prevent native buffer overflow / OutOfBoundsException on long paths
        require(pathBytes.size < SUN_PATH_MAX_BYTES) {
            "Socket path too long: $socketPath (length: ${pathBytes.size}, max: ${SUN_PATH_MAX_BYTES - 1})"
        }
        val pathSeg = sockaddrUn.getSunPath()
        MemorySegment.copy(pathBytes, 0, pathSeg, ValueLayout.JAVA_BYTE, 0L, pathBytes.size)
        return sockaddrUn
    }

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
        dev.mazewall.ffi.memory.NativeArena.ofConfined().use { arena ->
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
            return when (connRes) {
                is LinuxNative.SyscallResult.Success -> {
                    transferred = true
                    fd to 0
                }
                is LinuxNative.SyscallResult.Error -> null to connRes.errno
            }
        } finally {
            if (!transferred) {
                val _ = native.fileSystem.close(fd)
            }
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

    /**
     * Populates 1 or 2 `struct iovec` entries in [iov] covering the remaining unread bytes of
     * [first] and [second] starting at combined offset [position].
     */
    public fun populateWriteIov(
        iov: ManagedSegment,
        first: ManagedSegment?,
        firstLen: Int,
        second: ManagedSegment?,
        secondLen: Int,
        position: Int,
    ): Int {
        var count = 0
        if (first != null && position < firstLen) {
            val slice = first.asSlice(position.toLong(), (firstLen - position).toLong())
            IovecSegment(iov.unwrap.asSlice(0L, IOVEC_BYTE_SIZE)).apply {
                setIovBase(slice.unwrap)
                setIovLen(slice.byteSize())
            }
            count++
            if (second != null && secondLen > 0) {
                IovecSegment(iov.unwrap.asSlice(IOVEC_BYTE_SIZE, IOVEC_BYTE_SIZE)).apply {
                    setIovBase(second.unwrap)
                    setIovLen(secondLen.toLong())
                }
                count++
            }
        } else if (second != null && secondLen > 0) {
            val secondPos = position - firstLen
            val slice = second.asSlice(secondPos.toLong(), (secondLen - secondPos).toLong())
            IovecSegment(iov.unwrap.asSlice(0L, IOVEC_BYTE_SIZE)).apply {
                setIovBase(slice.unwrap)
                setIovLen(slice.byteSize())
            }
            count++
        }
        return count
    }

    /**
     * Reusable off-heap frame buffers for coalesced `sendmsg(2)` retries and `writev(2)` partial
     * write draining. Prevents repeated arena allocations and payload re-copies under backpressure.
     */
    @MazewallInternal
    public class PreparedFrameSend internal constructor(
        public val headerSeg: ManagedSegment,
        public val headerLen: Int,
        public val payloadSeg: ManagedSegment?,
        public val payloadLen: Int,
        public val iovSeg: ManagedSegment,
        private val msgSeg: ManagedSegment,
        private val controlBuf: MemorySegment,
        private val descriptors: List<FileDescriptor<*, FdState.Open, FdOwnership>>,
    ) {
        private var ancillaryQueued = false
        public val totalBytes: Int get() = headerLen + payloadLen

        /**
         * Attempts a single `sendmsg(2)` using the pre-copied segments. Must not be called again
         * after returning `Success(count)` with `count > 0` (the kernel already queued `SCM_RIGHTS`).
         */
        public fun sendOnce(
            socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership>,
            networking: NativeNetworking,
            flags: Int = NativeConstants.MSG_NOSIGNAL or MSG_DONTWAIT,
        ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled>? {
            check(!ancillaryQueued) { "sendOnce must not retry sendmsg after ancillary descriptors were queued" }
            val cmsg = CmsghdrSegment(controlBuf)
            val pinned = ArrayList<FileDescriptor<*, FdState.Open, FdOwnership>>(descriptors.size + 1).apply {
                addAll(descriptors)
                add(socketFd)
            }
            val result =
                FdEpoch.withLiveDescriptors(pinned) {
                    descriptors.forEachIndexed { index, fd -> cmsg.setDataFd(index, fd.value) }
                    networking.sendmsg(socketFd, msgSeg, flags)
                }
            if (result is LinuxNative.SyscallResult.Success && result.value > 0L) {
                ancillaryQueued = true
            }
            return result
        }
    }

    /**
     * Allocates and copies [header], optional [payload], `iovec`, `cmsghdr`, and `msghdr` once
     * inside [nativeArena] for reuse across `sendmsg(2)` retries and `writev(2)` remainder draining.
     */
    public fun prepareFrameSend(
        nativeArena: dev.mazewall.ffi.memory.NativeArena,
        header: ByteArray,
        payload: ByteArray,
        descriptors: List<FileDescriptor<*, FdState.Open, FdOwnership>>,
    ): PreparedFrameSend {
        require(header.isNotEmpty()) { "frame header must not be empty" }
        require(descriptors.isNotEmpty()) { "batched sendmsg requires at least one descriptor" }
        val arena = nativeArena.arena
        val headerSeg = nativeArena.allocate(header.size.toLong()).also {
            ManagedSegment.copy(header, 0, it, 0L, header.size)
        }
        val payloadSeg =
            if (payload.isNotEmpty()) {
                nativeArena.allocate(payload.size.toLong()).also {
                    ManagedSegment.copy(payload, 0, it, 0L, payload.size)
                }
            } else {
                null
            }
        val iovcnt = if (payloadSeg != null) 2 else 1
        val iovSeg = nativeArena.allocate(IOVEC_BYTE_SIZE * iovcnt)
        val _ = populateWriteIov(iovSeg, headerSeg, header.size, payloadSeg, payload.size, 0)
        val controlLen = CmsghdrSegment.cmsgLen(descriptors.size)
        val controlSpace = CmsghdrSegment.cmsgSpace(descriptors.size)
        val controlBuf = arena.allocate(controlSpace).also { buf ->
            buf.fill(0)
            CmsghdrSegment(buf).apply {
                setCmsgLen(controlLen)
                setCmsgLevel(SOL_SOCKET)
                setCmsgType(SCM_RIGHTS)
            }
        }
        val msg = MsghdrSegment(arena.allocate(Layouts.MSGHDR)).apply {
            setMsgIov(iovSeg.unwrap)
            setMsgIovlen(iovcnt.toLong())
            setMsgControl(controlBuf)
            setMsgControllen(controlSpace)
            setMsgFlags(0)
        }
        return PreparedFrameSend(
            headerSeg = headerSeg,
            headerLen = header.size,
            payloadSeg = payloadSeg,
            payloadLen = payload.size,
            iovSeg = iovSeg,
            msgSeg = ConfinedSegment(msg.segment),
            controlBuf = controlBuf,
            descriptors = descriptors,
        )
    }

    /**
     * Performs a single coalesced `sendmsg(2)` carrying [header], optional [payload], and batched
     * `SCM_RIGHTS` [descriptors] attached to byte 0 of the stream.
     *
     * On partial `SOCK_STREAM` writes (`0 < result < header.size + payload.size`), the kernel has
     * already queued the ancillary descriptors; callers MUST drain the remainder with `writev(2)`
     * rather than retrying `sendmsg(2)`.
     */
    public fun sendFrameWithDescriptors(
        socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership>,
        header: ByteArray,
        payload: ByteArray,
        descriptors: List<FileDescriptor<*, FdState.Open, FdOwnership>>,
        networking: NativeNetworking,
        flags: Int = NativeConstants.MSG_NOSIGNAL or MSG_DONTWAIT,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled>? =
        dev.mazewall.ffi.memory.NativeArena.ofConfined().use { arena ->
            prepareFrameSend(arena, header, payload, descriptors).sendOnce(socketFd, networking, flags)
        }

    /**
     * Performs a single `recvmsg(2)` into [buf] with `MSG_CMSG_CLOEXEC`, decoding up to [maxFds]
     * batched `SCM_RIGHTS` descriptors attached to byte 0. Closes all decoded descriptors and throws
     * `IOException` fail-closed on truncation, non-`SCM_RIGHTS` ancillary headers, EOF with FDs,
     * or descriptor counts exceeding [maxFds].
     */
    public fun recvStreamWithDescriptors(
        socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership>,
        buf: ManagedSegment,
        maxFds: Int,
        networking: NativeNetworking,
        fileSystem: NativeFileSystem,
        flags: Int = NativeConstants.MSG_CMSG_CLOEXEC or MSG_DONTWAIT,
    ): StreamRecvResult {
        require(maxFds >= 0) { "maxFds must be non-negative: $maxFds" }
        val controlCapacity = CmsghdrSegment.cmsgSpace(maxOf(maxFds, 1)) + MAX_CONTROL_EXTRA_BYTES
        dev.mazewall.ffi.memory.NativeArena.ofConfined().use { nativeArena ->
            val arena = nativeArena.arena
            val controlBuf = arena.allocate(controlCapacity).also { it.fill(0) }
            val iov = IovecSegment(arena.allocate(Layouts.IOVEC)).apply {
                setIovBase(buf.unwrap)
                setIovLen(buf.byteSize())
            }
            val msg = MsghdrSegment(arena.allocate(Layouts.MSGHDR)).apply {
                setMsgIov(iov.segment)
                setMsgIovlen(1L)
                setMsgControl(controlBuf)
                setMsgControllen(controlCapacity)
                setMsgFlags(0)
            }
            return when (val res = networking.recvmsg(socketFd, ConfinedSegment(msg.segment), flags)) {
                is LinuxNative.SyscallResult.Error -> StreamRecvResult.Error(res.errno)
                is LinuxNative.SyscallResult.Success -> validateStreamRecv(res.value, msg, controlBuf, maxFds, fileSystem)
            }
        }
    }

    private fun validateStreamRecv(
        bytesRead: Long,
        msg: MsghdrSegment,
        controlBuf: MemorySegment,
        maxFds: Int,
        fileSystem: NativeFileSystem,
    ): StreamRecvResult {
        val controlLength = msg.getMsgControllen()
        val msgFlags = msg.getMsgFlags()
        val decodedFds = decodeAllDescriptors(controlBuf, controlLength)
        val truncated = (msgFlags and (NativeConstants.MSG_TRUNC or NativeConstants.MSG_CTRUNC)) != 0
        val rejection =
            when {
                truncated -> "stream message or control buffer truncated"
                bytesRead == 0L && controlLength != 0L -> "unexpected SCM_RIGHTS descriptors on EOF"
                controlLength > 0L && !hasOnlyRightsHeaders(controlBuf, controlLength) ->
                    "unexpected non-SCM_RIGHTS control header on stream channel"
                decodedFds.size > maxFds -> "too many SCM_RIGHTS descriptors received: ${decodedFds.size} > $maxFds"
                else -> null
            }
        if (rejection != null) {
            closeRejectedDescriptors(decodedFds, FileDescriptorRole.Granted, fileSystem)
            throw java.io.IOException(rejection)
        }
        return StreamRecvResult.Received(bytesRead, decodedFds)
    }

    public fun sendDescriptor(
        socketFd: Int,
        fdToSend: Int,
    ): Boolean = sendRawDescriptor(socketFd, fdToSend, LinuxNative.snapshot().networking)

    private fun sendRawDescriptor(
        socketFd: Int,
        fdToSend: Int,
        networking: NativeNetworking,
    ): Boolean =
        sendDescriptorMessage(beforeAttempt = null) { cmsg, msg, flags ->
            cmsg.setDataFd(fdToSend)
            networking.sendmsg(FileDescriptor.unixSocket(socketFd), msg, flags)
        }

    /** Uses the original tracked generations through each native send attempt. */
    @dev.mazewall.platform.lifecycle.MazewallInternal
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
        dev.mazewall.ffi.memory.NativeArena.ofConfined().use { nativeArena ->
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
        dev.mazewall.ffi.memory.NativeArena.ofConfined().use { nativeArena ->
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
        while (offset < bound) {
            val step = rightsHeaderStep(control, offset, bound) ?: return false
            offset += step
        }
        return offset == bound
    }

    private fun rightsHeaderStep(
        control: MemorySegment,
        offset: Long,
        bound: Long,
    ): Long? {
        val remaining = bound - offset
        if (remaining < Layouts.CMSGHDR_DATA_OFFSET) return null
        val header = CmsghdrSegment(control.asSlice(offset))
        val cmsgLen = header.getCmsgLen()
        val isRights = header.getCmsgLevel() == SOL_SOCKET && header.getCmsgType() == SCM_RIGHTS
        if (!isRights || cmsgLen < Layouts.CMSGHDR_DATA_OFFSET || cmsgLen > remaining) return null
        val step = CmsghdrSegment.align8(cmsgLen)
        return step.takeIf { it > 0L && it <= remaining }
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

    public fun closeRejectedDescriptors(
        descriptors: List<Int>,
        role: FileDescriptorRole,
        fileSystem: NativeFileSystem,
    ) {
        val cleanup = ResourceRetirement()
        descriptors.forEach { received ->
            cleanup.attempt {
                FileDescriptor.acquired(received, role).close(fileSystem)
            }
        }
        cleanup.finish()
    }
}
