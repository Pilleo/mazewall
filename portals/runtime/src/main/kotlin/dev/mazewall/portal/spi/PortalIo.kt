package dev.mazewall.portal.spi
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.PollFdSegment
import dev.mazewall.ffi.networking.SupervisorSocketUtils
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.lifecycle.Deadline
import dev.mazewall.platform.socket.NonblockingUnixStream
import dev.mazewall.platform.socket.RealSocketManager
import dev.mazewall.platform.subprocess.SubprocessEpollPoller
import dev.mazewall.portal.Capability
import java.io.IOException

/**
 * Exclusively owned portal sockets are nonblocking.
 *
 * When [useEpollWait] is `true`, readiness waits register lazily on [SubprocessEpollPoller.shared]
 * only after `EAGAIN`, keeping worker `/proc/self/fd` startup checks clean and parking virtual
 * threads in Java without pinning carrier threads. When `false` (used inside worker JVMs), waits
 * use plain `poll(2)` via [NonblockingUnixStream] and never initialize or register on the shared
 * epoll poller. Callers must invoke [unregister] before closing [socket].
 */
internal class PortalIo(
    private val socket: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
    private val closing: () -> Boolean,
    private val engine: NativeEngine = LinuxNative,
    private val useEpollWait: Boolean = true,
) {
    private val sockets = RealSocketManager.capture(engine)
    private val pollStream: NonblockingUnixStream? =
        if (useEpollWait) null else NonblockingUnixStream(engine.raw, engine.memory, socket, POLL_SLICE_MS)
    private val sharedBuffers = PortalIoBufferOwner()
    private val epollWaiter = PortalIoEpollWaiter(socket, closing, POLL_SLICE_MS)

    init {
        NonblockingUnixStream.setNonblocking(engine.raw, socket).getOrThrow("portal O_NONBLOCK")
    }

    fun writeFrame(
        header: ByteArray,
        payload: ByteArray,
        deadline: Deadline,
    ) {
        writeVectored(header, payload, deadline = deadline)
    }

    private fun writeVectored(
        header: ByteArray,
        payload: ByteArray,
        deadline: Deadline,
    ) {
        val slice = NonblockingUnixStream.vectoredSlice(header, payload, startOffset = 0)
        if (slice.remainingTotal == 0) return
        if (slice.headerLen <= PortalFrame.HEADER_SIZE && slice.payloadLen <= PORTAL_IO_STAGING_BYTES) {
            val buffers = sharedBuffers.acquire()
            val hSeg =
                if (slice.headerLen > 0) {
                    ManagedSegment.copy(header, slice.headerStart, buffers.writeHeader, 0L, slice.headerLen)
                    buffers.writeHeader
                } else {
                    null
                }
            val pSeg =
                if (slice.payloadLen > 0) {
                    ManagedSegment.copy(payload, slice.payloadStart, buffers.writePayload, 0L, slice.payloadLen)
                    buffers.writePayload
                } else {
                    null
                }
            drainWritevSegments(buffers.writeIov, hSeg, slice.headerLen, pSeg, slice.payloadLen, startPosition = 0, deadline = deadline)
            return
        }
        NativeArena.ofConfined().use { arena ->
            val hSeg = NonblockingUnixStream.copyRangeOrNull(arena, header, slice.headerStart, slice.headerLen)
            val pSeg = NonblockingUnixStream.copyRangeOrNull(arena, payload, slice.payloadStart, slice.payloadLen)
            val iovSeg = arena.allocate(SupervisorSocketUtils.IOVEC_BYTE_SIZE * slice.maxIov)
            drainWritevSegments(iovSeg, hSeg, slice.headerLen, pSeg, slice.payloadLen, startPosition = 0, deadline = deadline)
        }
    }

    private fun drainWritevSegments(
        iovSeg: ManagedSegment,
        hSeg: ManagedSegment?,
        hLen: Int,
        pSeg: ManagedSegment?,
        pLen: Int,
        startPosition: Int,
        deadline: Deadline,
    ) {
        val total = hLen + pLen
        var position = startPosition
        while (position < total) {
            checkActive()
            if (deadline.isExpired()) timeout(idleAllowed = false)
            val iovcnt = SupervisorSocketUtils.populateWriteIov(iovSeg, hSeg, hLen, pSeg, pLen, position)
            position += writevOnce(iovSeg, iovcnt, total - position, deadline)
        }
    }

    private fun writevOnce(
        iovSeg: ManagedSegment,
        iovcnt: Int,
        remaining: Int,
        deadline: Deadline,
    ): Int =
        when (val result = engine.memory.writev(socket, iovSeg, iovcnt)) {
            is LinuxNative.SyscallResult.Success -> validateTransfer(result.value, remaining)
            is LinuxNative.SyscallResult.Error -> handleRetryableError(result.errno, WRITE_EVENTS, deadline, idleAllowed = false)
        }

    fun sendFrameWithDescriptors(
        header: ByteArray,
        payload: ByteArray,
        descriptors: List<FileDescriptor<*, FdState.Open, FdOwnership>>,
        deadline: Deadline,
    ) {
        NativeArena.ofConfined().use { arena ->
            val prepared = SupervisorSocketUtils.prepareFrameSend(arena, header, payload, descriptors)
            val sent = awaitInitialSendmsg(prepared, deadline)
            if (sent < prepared.totalBytes) {
                drainWritevSegments(
                    iovSeg = prepared.iovSeg,
                    hSeg = prepared.headerSeg,
                    hLen = prepared.headerLen,
                    pSeg = prepared.payloadSeg,
                    pLen = prepared.payloadLen,
                    startPosition = sent,
                    deadline = deadline,
                )
            }
        }
    }

    private fun awaitInitialSendmsg(
        prepared: SupervisorSocketUtils.PreparedFrameSend,
        deadline: Deadline,
    ): Int {
        while (true) {
            checkActive()
            if (deadline.isExpired()) timeout(idleAllowed = false)
            val result = prepared.sendOnce(socket, engine.networking) ?: failIo("portal channel or capability closed before SCM_RIGHTS send")
            when (result) {
                is LinuxNative.SyscallResult.Success -> return validateTransfer(result.value, prepared.totalBytes)
                is LinuxNative.SyscallResult.Error ->
                    when (result.errno) {
                        NativeConstants.EINTR -> continue
                        NativeConstants.EAGAIN -> awaitReady(WRITE_EVENTS, deadline, idleAllowed = false)
                        else -> failIo("portal SCM_RIGHTS send errno=${result.errno}")
                    }
            }
        }
    }

    fun readHeaderWithDescriptors(
        size: Int,
        maxFds: Int,
        deadline: Deadline,
        idleAllowed: Boolean,
        onAdoptDescriptors: (List<Int>) -> Unit,
    ): ByteArray {
        require(size > 0 && maxFds > 0)
        val bytes = ByteArray(size)
        if (size <= PORTAL_IO_STAGING_BYTES) {
            val buffer = sharedBuffers.acquire().readBuffer
            readHeaderIntoSegment(buffer, size, maxFds, deadline, idleAllowed, onAdoptDescriptors)
            ManagedSegment.copy(buffer, 0L, bytes, 0, size)
        } else {
            NativeArena.ofConfined().use { arena ->
                val buffer = arena.allocate(size.toLong())
                readHeaderIntoSegment(buffer, size, maxFds, deadline, idleAllowed, onAdoptDescriptors)
                ManagedSegment.copy(buffer, 0L, bytes, 0, size)
            }
        }
        return bytes
    }

    /** Drains buffered bytes first when transitioning from `fdLimit == 0` to `fdLimit > 0` without losing or misaligning bytes. */
    fun readBufferedTransitionHeader(
        state: BufferedReaderState,
        size: Int,
        deadline: Deadline,
    ): ByteArray {
        require(size > 0 && state.available > 0)
        val bytes = ByteArray(size)
        val buffer = sharedBuffers.acquire().readBuffer
        val copied = state.drainInto(buffer, bytes, 0, size)
        val remaining = size - copied
        if (remaining > 0) {
            readHeaderIntoSegment(buffer, remaining, maxFds = 0, deadline = deadline, idleAllowed = false) {}
            ManagedSegment.copy(buffer, 0L, bytes, copied, remaining)
        }
        return bytes
    }

    private fun readHeaderIntoSegment(
        buffer: ManagedSegment,
        size: Int,
        maxFds: Int,
        deadline: Deadline,
        idleAllowed: Boolean,
        onAdoptDescriptors: (List<Int>) -> Unit,
    ) {
        var position = 0
        while (position < size) {
            val allowedFds = if (position == 0) maxFds else 0
            val beforeFrame = idleAllowed && position == 0
            position += readHeaderStep(buffer, position, size - position, allowedFds, deadline, beforeFrame, onAdoptDescriptors)
        }
    }

    private fun readHeaderStep(
        buffer: ManagedSegment,
        position: Int,
        remaining: Int,
        allowedFds: Int,
        deadline: Deadline,
        beforeFrame: Boolean,
        onAdoptDescriptors: (List<Int>) -> Unit,
    ): Int {
        checkActive()
        if (deadline.isExpired()) timeout(beforeFrame)
        val slice = buffer.asSlice(position.toLong(), remaining.toLong())
        return when (
            val result =
                SupervisorSocketUtils.recvStreamWithDescriptors(socket, slice, allowedFds, engine.networking, engine.fileSystem)
        ) {
            is SupervisorSocketUtils.StreamRecvResult.Received -> {
                if (result.descriptors.isNotEmpty()) onAdoptDescriptors(result.descriptors)
                if (result.bytesRead == 0L && beforeFrame) throw PortalPeerClosedException()
                validateTransfer(result.bytesRead, remaining)
            }
            is SupervisorSocketUtils.StreamRecvResult.Error -> handleRetryableError(result.errno, READ_EVENTS, deadline, beforeFrame)
        }
    }

    fun readBuffered(
        state: BufferedReaderState,
        size: Int,
        deadline: Deadline,
        idleAllowed: Boolean,
    ): ByteArray {
        require(size >= 0) { "read size must be non-negative" }
        val bytes = ByteArray(size)
        if (size == 0) return bytes
        val buffer = sharedBuffers.acquire().readBuffer
        var copied = state.drainInto(buffer, bytes, 0, size)
        val remaining = size - copied
        if (remaining > PORTAL_IO_STAGING_BYTES) {
            readUnbufferedInto(bytes, copied, remaining, deadline, idleAllowed && copied == 0)
        } else {
            while (copied < size) {
                val beforeFrame = idleAllowed && copied == 0
                val readCount = readOnceOrAwait(buffer, 0, PORTAL_IO_STAGING_BYTES, deadline, beforeFrame)
                if (readCount > 0) {
                    val take = minOf(readCount, size - copied)
                    ManagedSegment.copy(buffer, 0L, bytes, copied, take)
                    copied += take
                    state.retainUnread(take, readCount)
                }
            }
        }
        return bytes
    }

    fun readDrainingBufferedUnbuffered(
        state: BufferedReaderState,
        size: Int,
        deadline: Deadline,
        idleAllowed: Boolean,
    ): ByteArray {
        require(size >= 0) { "read size must be non-negative" }
        val bytes = ByteArray(size)
        if (size == 0) return bytes
        val copied =
            if (state.available > 0) {
                state.drainInto(sharedBuffers.acquire().readBuffer, bytes, 0, size)
            } else {
                0
            }
        val remaining = size - copied
        if (remaining > 0) {
            readUnbufferedInto(bytes, copied, remaining, deadline, idleAllowed && copied == 0)
        }
        return bytes
    }

    fun read(
        size: Int,
        deadline: Deadline,
        idleAllowed: Boolean,
    ): ByteArray {
        require(size >= 0) { "read size must be non-negative" }
        val bytes = ByteArray(size)
        if (size == 0) return bytes
        readUnbufferedInto(bytes, 0, size, deadline, idleAllowed)
        return bytes
    }

    private fun readUnbufferedInto(
        dest: ByteArray,
        destOffset: Int,
        length: Int,
        deadline: Deadline,
        idleAllowed: Boolean,
    ) {
        if (length <= PORTAL_IO_STAGING_BYTES) {
            val buffer = sharedBuffers.acquire().readBuffer
            readExactIntoSegment(buffer, length, deadline, idleAllowed)
            ManagedSegment.copy(buffer, 0L, dest, destOffset, length)
            return
        }
        NativeArena.ofConfined().use { arena ->
            val buffer = arena.allocate(length.toLong())
            readExactIntoSegment(buffer, length, deadline, idleAllowed)
            ManagedSegment.copy(buffer, 0L, dest, destOffset, length)
        }
    }

    private fun readExactIntoSegment(
        buffer: ManagedSegment,
        length: Int,
        deadline: Deadline,
        idleAllowed: Boolean,
    ) {
        var position = 0
        while (position < length) {
            val beforeFrame = idleAllowed && position == 0
            position += readOnceOrAwait(buffer, position, length - position, deadline, beforeFrame)
        }
    }

    private fun readOnceOrAwait(
        buffer: ManagedSegment,
        position: Int,
        remaining: Int,
        deadline: Deadline,
        beforeFrame: Boolean,
    ): Int {
        checkActive()
        if (deadline.isExpired()) timeout(beforeFrame)
        val slice = buffer.asSlice(position.toLong(), remaining.toLong())
        return when (val result = engine.memory.read(socket, slice, slice.byteSize())) {
            is LinuxNative.SyscallResult.Success -> {
                if (result.value == 0L && beforeFrame) throw PortalPeerClosedException()
                validateTransfer(result.value, remaining)
            }
            is LinuxNative.SyscallResult.Error -> handleRetryableError(result.errno, READ_EVENTS, deadline, beforeFrame)
        }
    }

    private fun handleRetryableError(
        errno: Int,
        events: Int,
        deadline: Deadline,
        idleAllowed: Boolean,
    ): Int {
        when (errno) {
            NativeConstants.EINTR -> Unit
            NativeConstants.EAGAIN -> awaitReady(events, deadline, idleAllowed)
            else -> failIo("portal transfer errno=$errno")
        }
        return 0
    }

    fun closeRejectedDescriptors(rawFds: List<Int>) {
        SupervisorSocketUtils.closeRejectedDescriptors(rawFds, FileDescriptorRole.Granted, engine.fileSystem)
    }

    fun sendDescriptor(
        fd: FileDescriptor<*, FdState.Open, FdOwnership>,
        deadline: Deadline,
    ) {
        var attempted = false
        if (!SupervisorSocketUtils.sendDescriptor(
                socket,
                fd,
                engine.networking,
            ) {
                if (attempted) {
                    awaitReady(WRITE_EVENTS, deadline, idleAllowed = false)
                } else {
                    checkActive()
                    attempted = true
                }
            }
        ) {
            throw IOException("portal SCM_RIGHTS send failed")
        }
    }

    fun receiveDescriptor(deadline: Deadline): Capability.ReadFd {
        val fd = receiveDescriptor(FileDescriptorRole.Granted, deadline)
        return dev.mazewall.platform.fd.ResourceRetirement.runWithRollback(
            action = { Capability.readFd(fd) },
            rollback = { sockets.close(fd) },
        )
    }

    fun <R : FileDescriptorRole> receiveDescriptor(
        role: R,
        deadline: Deadline,
    ): FileDescriptor<R, FdState.Open, FdOwnership.Owned> {
        var attempted = false
        return SupervisorSocketUtils.recvDescriptor(socket, role, engine) {
            if (attempted) {
                awaitReady(READ_EVENTS, deadline, idleAllowed = false)
            } else {
                checkActive()
                attempted = true
            }
        } ?: throw IOException("portal expected descriptor role=$role")
    }

    fun pollPeerDisconnected(): Boolean {
        val pfd = PollFdSegment.of(sharedBuffers.acquire().disconnectPollFd)
        pfd.setFd(socket.value)
        pfd.setEvents(0)
        pfd.setRevents(0)
        return when (val result = engine.raw.poll(pfd.managed, 1, 0)) {
            is LinuxNative.SyscallResult.Error -> result.errno != NativeConstants.EINTR
            is LinuxNative.SyscallResult.Success -> {
                if (result.value <= 0L) {
                    false
                } else {
                    (pfd.getRevents().toInt() and PEER_DISCONNECT_EVENTS) != 0
                }
            }
        }
    }

    /** Closes the channel's shared arena strictly after [PortalChannel] marks `socketRetired = true`. */
    fun closeSharedBuffers() {
        sharedBuffers.retire()
    }

    // SUPPRESSION-RATIONALE: [watchdog-boundary] Invoked only immediately before Runtime.halt(1); closeSharedForHalt bounds join latency and skips FD close/dangling checks, while unexpected errors must not delay halt(1).
    @Suppress("TooGenericExceptionCaught")
    fun stopPollerForHalt() {
        if (!useEpollWait) return
        try {
            SubprocessEpollPoller.closeSharedForHalt()
        } catch (_: Throwable) {
            // Proceed immediately to halt(1).
            Runtime.getRuntime().halt(1)
        }
    }

    fun cancelWait() {
        epollWaiter.cancelWait()
    }

    fun unregister() {
        epollWaiter.unregister()
    }

    private fun awaitReady(
        events: Int,
        deadline: Deadline,
        idleAllowed: Boolean,
    ) {
        checkActive()
        val plainPoll = pollStream
        if (plainPoll != null) {
            val isWrite = (events and NativeConstants.EPOLLOUT) != 0
            val pollEvent = if (isWrite) NativeConstants.POLLOUT else NativeConstants.POLLIN
            val buffers = sharedBuffers.acquire()
            plainPoll.awaitReady(
                event = pollEvent,
                deadline = deadline,
                checkAbort = ::checkActive,
                onTimeout = { timeout(idleAllowed) },
                onPollFailure = ::failIo,
                reusablePollFd = if (isWrite) buffers.writePollFd else buffers.readPollFd,
            )
            return
        }
        epollWaiter.await(events, deadline, idleAllowed, ::checkActive, ::timeout)
    }

    private fun checkActive() {
        if (Thread.currentThread().isInterrupted) throw InterruptedException("portal I/O interrupted")
        if (closing()) failIo("portal channel is closing")
    }

    private companion object {
        const val POLL_SLICE_MS = 50
        val PEER_DISCONNECT_EVENTS: Int =
            NativeConstants.POLLHUP.toInt() or NativeConstants.POLLERR.toInt() or NativeConstants.POLLNVAL.toInt()
    }
}

private const val READ_EVENTS: Int = EPOLL_READ_EVENTS
private const val WRITE_EVENTS: Int = EPOLL_WRITE_EVENTS

private fun validateTransfer(
    count: Long,
    remaining: Int,
): Int {
    if (count <= 0L || count > remaining.toLong()) failIo("portal transfer count=$count remaining=$remaining")
    return count.toInt()
}

private fun failIo(message: String): Nothing = throw IOException(message)

private fun timeout(idleAllowed: Boolean): Nothing = if (idleAllowed) throw PortalReadTimeoutException() else throw PortalIncompleteFrameException()
