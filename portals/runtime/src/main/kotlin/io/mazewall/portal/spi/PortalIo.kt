package io.mazewall.portal.spi
import io.mazewall.ffi.Layouts
import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.memory.ManagedSegment
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.ffi.memory.PollFdSegment
import io.mazewall.ffi.networking.SupervisorSocketUtils
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.engine.NativeEngine
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.fd.ResourceRetirement
import io.mazewall.platform.lifecycle.Deadline
import io.mazewall.platform.socket.NonblockingUnixStream
import io.mazewall.platform.socket.RealSocketManager
import io.mazewall.platform.subprocess.PollerRegistration
import io.mazewall.platform.subprocess.SubprocessEpollPoller
import io.mazewall.portal.Capability
import java.io.IOException
import java.util.concurrent.CancellationException
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ExecutionException
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException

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
    private val epollLock = Any()
    private var epollState: EpollState = EpollState.Idle

    private sealed interface EpollState {
        data object Idle : EpollState

        data class Registered(
            val poller: SubprocessEpollPoller,
            val token: Long,
            val pendingWait: PendingWait? = null,
        ) : EpollState

        data object Retired : EpollState
    }

    private class PendingWait(
        val ready: CompletableFuture<Int> = CompletableFuture(),
    )

    private val registration = PollerRegistration.Socket { revents ->
        val waiter = synchronized(epollLock) {
            val current = epollState
            if (current is EpollState.Registered && current.pendingWait != null) {
                epollState = current.copy(pendingWait = null)
                current.pendingWait
            } else {
                null
            }
        }
        waiter?.ready?.complete(revents)
    }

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
        NativeArena.ofConfined().use { arena ->
            val buffer = arena.allocate(size.toLong())
            var position = 0
            while (position < size) {
                val allowedFds = if (position == 0) maxFds else 0
                val beforeFrame = idleAllowed && position == 0
                position += readHeaderStep(buffer, position, size - position, allowedFds, deadline, beforeFrame, onAdoptDescriptors)
            }
            ManagedSegment.copy(buffer, 0L, bytes, 0, size)
        }
        return bytes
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

    fun read(
        size: Int,
        deadline: Deadline,
        idleAllowed: Boolean,
    ): ByteArray {
        require(size >= 0) { "read size must be non-negative" }
        val bytes = ByteArray(size)
        if (size == 0) return bytes
        NativeArena.ofConfined().use { arena ->
            val buffer = arena.allocate(size.toLong())
            var position = 0
            while (position < size) {
                val beforeFrame = idleAllowed && position == 0
                position += readOnceOrAwait(buffer, position, size - position, deadline, beforeFrame)
            }
            ManagedSegment.copy(buffer, 0L, bytes, 0, size)
        }
        return bytes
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
        return io.mazewall.platform.fd.ResourceRetirement.runWithRollback(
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

    fun pollPeerDisconnected(): Boolean =
        NativeArena.ofConfined().use { arena ->
            val pfd = PollFdSegment.of(arena.allocate(Layouts.POLLFD))
            pfd.setFd(socket.value)
            pfd.setEvents(0)
            pfd.setRevents(0)
            when (val result = engine.raw.poll(pfd.managed, 1, 0)) {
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

    // SUPPRESSION-RATIONALE: [watchdog-boundary] Invoked only immediately before Runtime.halt(1); closeSharedForHalt bounds join latency and skips FD close/dangling checks, while unexpected errors must not delay halt(1).
    @Suppress("TooGenericExceptionCaught")
    fun stopPollerForHalt() {
        if (!useEpollWait) return
        try {
            SubprocessEpollPoller.closeSharedForHalt()
        } catch (_: Throwable) {
            // Proceed immediately to halt(1).
        }
    }

    fun cancelWait() {
        val waiter = synchronized(epollLock) {
            val current = epollState
            if (current is EpollState.Registered && current.pendingWait != null) {
                epollState = current.copy(pendingWait = null)
                current.pendingWait
            } else {
                null
            }
        }
        waiter?.ready?.cancel(false)
    }

    fun unregister() {
        val previous = synchronized(epollLock) {
            epollState.also { epollState = EpollState.Retired }
        }
        when (previous) {
            EpollState.Idle, EpollState.Retired -> Unit
            is EpollState.Registered -> {
                previous.pendingWait?.ready?.cancel(false)
                previous.poller.unregister(previous.token, socket)
            }
        }
    }

    private fun awaitReady(
        events: Int,
        deadline: Deadline,
        idleAllowed: Boolean,
    ) {
        checkActive()
        val plainPoll = pollStream
        if (plainPoll != null) {
            val pollEvent =
                if ((events and NativeConstants.EPOLLOUT) != 0) NativeConstants.POLLOUT else NativeConstants.POLLIN
            plainPoll.awaitReady(
                event = pollEvent,
                deadline = deadline,
                checkAbort = ::checkActive,
                onTimeout = { timeout(idleAllowed) },
                onPollFailure = ::failIo,
            )
            return
        }
        val waiter = armWait(events)
        try {
            val revents = awaitWaiter(waiter, deadline, idleAllowed)
            checkActive()
            if (deadline.isExpired()) timeout(idleAllowed)
            validateReadyEvents(revents, events)
        } finally {
            synchronized(epollLock) {
                val current = epollState
                if (current is EpollState.Registered && current.pendingWait === waiter) {
                    epollState = current.copy(pendingWait = null)
                }
            }
        }
    }

    private fun armWait(events: Int): PendingWait {
        val waiter = PendingWait()
        val mask = events or NativeConstants.EPOLLONESHOT
        val existingPoller = synchronized(epollLock) {
            when (val current = epollState) {
                EpollState.Retired -> failIo("portal channel is closing")
                EpollState.Idle -> {
                    if (closing()) failIo("portal channel is closing")
                    null
                }
                is EpollState.Registered -> {
                    if (closing()) failIo("portal channel is closing")
                    current.poller
                }
            }
        }
        val resolvedPoller = existingPoller ?: SubprocessEpollPoller.shared()
        synchronized(epollLock) {
            if (closing()) failIo("portal channel is closing")
            when (val current = epollState) {
                EpollState.Retired -> failIo("portal channel is closing")
                EpollState.Idle -> {
                    val token = resolvedPoller.allocateToken()
                    epollState = EpollState.Registered(resolvedPoller, token, waiter)
                    ResourceRetirement.runWithRollback(
                        action = { resolvedPoller.register(token, socket, mask, registration) },
                        rollback = { epollState = EpollState.Idle },
                    )
                }
                is EpollState.Registered -> {
                    val previous = current.pendingWait
                    epollState = current.copy(pendingWait = waiter)
                    ResourceRetirement.runWithRollback(
                        action = { current.poller.rearm(current.token, socket, mask) },
                        rollback = { epollState = current.copy(pendingWait = previous) },
                    )
                }
            }
        }
        return waiter
    }

    private fun awaitWaiter(
        waiter: PendingWait,
        deadline: Deadline,
        idleAllowed: Boolean,
    ): Int {
        while (true) {
            checkActive()
            val remaining = deadline.remainingMillis()
            if (remaining <= 0) timeout(idleAllowed)
            try {
                return waiter.ready.get(minOf(remaining, POLL_SLICE_MS).toLong(), TimeUnit.MILLISECONDS)
            } catch (_: TimeoutException) {
                // Re-check closing() and shared deadline without re-arming epoll.
            } catch (_: CancellationException) {
                checkActive()
                failIo("portal wait cancelled")
            } catch (failed: ExecutionException) {
                throw (failed.cause ?: failed)
            } catch (interrupted: InterruptedException) {
                Thread.currentThread().interrupt()
                throw interrupted
            }
        }
    }

    private fun validateReadyEvents(
        revents: Int,
        expectedEvents: Int,
    ) {
        val expectingWrite = (expectedEvents and NativeConstants.EPOLLOUT) != 0
        if (expectingWrite) {
            if ((revents and NativeConstants.EPOLLOUT) != 0) return
            if ((revents and (NativeConstants.EPOLLERR or NativeConstants.EPOLLHUP)) != 0) {
                failIo("portal epoll write closed revents=$revents")
            }
            failIo("portal epoll unexpected revents=$revents")
        }
        if ((revents and (READ_EVENTS or NativeConstants.EPOLLERR or NativeConstants.EPOLLHUP)) == 0) {
            failIo("portal epoll unexpected revents=$revents")
        }
    }

    private fun validateTransfer(
        count: Long,
        remaining: Int,
    ): Int {
        if (count <= 0L || count > remaining.toLong()) failIo("portal transfer count=$count remaining=$remaining")
        return count.toInt()
    }

    private fun checkActive() {
        if (Thread.currentThread().isInterrupted) throw InterruptedException("portal I/O interrupted")
        if (closing()) failIo("portal channel is closing")
    }

    private fun failIo(message: String): Nothing = throw IOException(message)

    private fun timeout(idleAllowed: Boolean): Nothing = if (idleAllowed) throw PortalReadTimeoutException() else throw PortalIncompleteFrameException()

    private companion object {
        const val POLL_SLICE_MS = 50
        const val READ_EVENTS: Int = NativeConstants.EPOLLIN or NativeConstants.EPOLLRDHUP
        const val WRITE_EVENTS: Int = NativeConstants.EPOLLOUT
        val PEER_DISCONNECT_EVENTS: Int =
            NativeConstants.POLLHUP.toInt() or NativeConstants.POLLERR.toInt() or NativeConstants.POLLNVAL.toInt()
    }
}
