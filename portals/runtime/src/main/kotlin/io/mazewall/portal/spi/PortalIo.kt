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
            val pendingRead: PendingWait? = null,
            val pendingWrite: PendingWait? = null,
        ) : EpollState

        data object Retired : EpollState
    }

    private val registration = PollerRegistration.Socket { revents ->
        var readWaiter: PendingWait? = null
        var writeWaiter: PendingWait? = null
        var failedRead: PendingWait? = null
        var failedWrite: PendingWait? = null
        synchronized(epollLock) {
            val current = epollState
            if (current is EpollState.Registered) {
                val wakeRead = current.pendingRead != null && (revents and (READ_EVENTS or ERROR_HUP_EVENTS)) != 0
                val wakeWrite = current.pendingWrite != null && (revents and (WRITE_EVENTS or ERROR_HUP_EVENTS)) != 0
                readWaiter = if (wakeRead) current.pendingRead else null
                writeWaiter = if (wakeWrite) current.pendingWrite else null
                val nextRead = if (wakeRead) null else current.pendingRead
                val nextWrite = if (wakeWrite) null else current.pendingWrite
                epollState = current.copy(pendingRead = nextRead, pendingWrite = nextWrite)
                val rearmMask = combinedMask(nextRead, nextWrite)
                if (rearmMask != 0 && !current.poller.tryRearm(current.token, socket, rearmMask)) {
                    failedRead = nextRead
                    failedWrite = nextWrite
                    epollState = current.copy(pendingRead = null, pendingWrite = null)
                }
            }
        }
        readWaiter?.ready?.complete(revents)
        writeWaiter?.ready?.complete(revents)
        failOrphanedWaiters(failedRead, failedWrite)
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
            Runtime.getRuntime().halt(1)
        }
    }

    fun cancelWait() {
        val (readWaiter, writeWaiter) = synchronized(epollLock) {
            val current = epollState
            if (current is EpollState.Registered && (current.pendingRead != null || current.pendingWrite != null)) {
                epollState = current.copy(pendingRead = null, pendingWrite = null)
                current.pendingRead to current.pendingWrite
            } else {
                null to null
            }
        }
        readWaiter?.ready?.cancel(false)
        writeWaiter?.ready?.cancel(false)
    }

    fun unregister() {
        val previous = synchronized(epollLock) {
            epollState.also { epollState = EpollState.Retired }
        }
        when (previous) {
            EpollState.Idle, EpollState.Retired -> Unit
            is EpollState.Registered -> {
                previous.pendingRead?.ready?.cancel(false)
                previous.pendingWrite?.ready?.cancel(false)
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
        val isWrite = (events and NativeConstants.EPOLLOUT) != 0
        val waiter = armWait(events, isWrite)
        try {
            val revents = awaitWaiter(waiter, deadline, idleAllowed)
            checkActive()
            if (deadline.isExpired()) timeout(idleAllowed)
            validateReadyEvents(revents, events)
        } finally {
            clearWaiter(waiter, isWrite)
        }
    }

    private fun armWait(
        events: Int,
        isWrite: Boolean,
    ): PendingWait {
        val waiter = PendingWait()
        val initialMask = events or NativeConstants.EPOLLONESHOT
        val resolvedPoller = resolveActivePoller() ?: SubprocessEpollPoller.shared()
        synchronized(epollLock) {
            if (closing()) failIo("portal channel is closing")
            when (val current = epollState) {
                EpollState.Retired -> failIo("portal channel is closing")
                EpollState.Idle -> registerIdleWaiter(resolvedPoller, initialMask, waiter, isWrite)
                is EpollState.Registered -> rearmRegisteredWaiter(current, waiter, isWrite)
            }
        }
        return waiter
    }

    private fun resolveActivePoller(): SubprocessEpollPoller? =
        synchronized(epollLock) {
            if (closing()) failIo("portal channel is closing")
            when (val current = epollState) {
                EpollState.Retired -> failIo("portal channel is closing")
                EpollState.Idle -> null
                is EpollState.Registered -> current.poller
            }
        }

    private fun registerIdleWaiter(
        poller: SubprocessEpollPoller,
        initialMask: Int,
        waiter: PendingWait,
        isWrite: Boolean,
    ) {
        val token = poller.allocateToken()
        epollState =
            if (isWrite) {
                EpollState.Registered(poller, token, pendingWrite = waiter)
            } else {
                EpollState.Registered(poller, token, pendingRead = waiter)
            }
        ResourceRetirement.runWithRollback(
            action = { poller.register(token, socket, initialMask, registration) },
            rollback = { epollState = EpollState.Idle },
        )
    }

    private fun rearmRegisteredWaiter(
        current: EpollState.Registered,
        waiter: PendingWait,
        isWrite: Boolean,
    ) {
        val nextRead = if (isWrite) current.pendingRead else waiter
        val nextWrite = if (isWrite) waiter else current.pendingWrite
        val mask = combinedMask(nextRead, nextWrite)
        epollState = current.copy(pendingRead = nextRead, pendingWrite = nextWrite)
        ResourceRetirement.runWithRollback(
            action = { current.poller.rearm(current.token, socket, mask) },
            rollback = { epollState = current },
        )
    }

    private fun clearWaiter(
        waiter: PendingWait,
        isWrite: Boolean,
    ) {
        var failedRead: PendingWait? = null
        var failedWrite: PendingWait? = null
        synchronized(epollLock) {
            val current = epollState as? EpollState.Registered
            val updated = current?.let { removeMatchingWaiter(it, waiter, isWrite) }
            if (updated != null) {
                val (orphanedRead, orphanedWrite) = applyWaiterRemoval(updated)
                failedRead = orphanedRead
                failedWrite = orphanedWrite
            }
        }
        failOrphanedWaiters(failedRead, failedWrite)
    }

    private fun removeMatchingWaiter(
        current: EpollState.Registered,
        waiter: PendingWait,
        isWrite: Boolean,
    ): EpollState.Registered? =
        when {
            isWrite && current.pendingWrite === waiter -> current.copy(pendingWrite = null)
            !isWrite && current.pendingRead === waiter -> current.copy(pendingRead = null)
            else -> null
        }

    private fun applyWaiterRemoval(updated: EpollState.Registered): Pair<PendingWait?, PendingWait?> {
        val remainingMask = combinedMask(updated.pendingRead, updated.pendingWrite)
        if (remainingMask != 0 && !updated.poller.tryRearm(updated.token, socket, remainingMask)) {
            epollState = updated.copy(pendingRead = null, pendingWrite = null)
            return updated.pendingRead to updated.pendingWrite
        }
        epollState = updated
        return null to null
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

private const val READ_EVENTS: Int = NativeConstants.EPOLLIN or NativeConstants.EPOLLRDHUP
private const val WRITE_EVENTS: Int = NativeConstants.EPOLLOUT
private const val ERROR_HUP_EVENTS: Int = NativeConstants.EPOLLERR or NativeConstants.EPOLLHUP

private class PendingWait(
    val ready: CompletableFuture<Int> = CompletableFuture(),
)

private fun combinedMask(
    pendingRead: PendingWait?,
    pendingWrite: PendingWait?,
): Int {
    var mask = 0
    if (pendingRead != null) mask = mask or READ_EVENTS
    if (pendingWrite != null) mask = mask or WRITE_EVENTS
    return if (mask == 0) 0 else mask or NativeConstants.EPOLLONESHOT
}

private fun failOrphanedWaiters(
    failedRead: PendingWait?,
    failedWrite: PendingWait?,
) {
    if (failedRead == null && failedWrite == null) return
    val error = IOException("portal epoll rearm failed")
    failedRead?.ready?.completeExceptionally(error)
    failedWrite?.ready?.completeExceptionally(error)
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

private fun failIo(message: String): Nothing = throw IOException(message)

private fun timeout(idleAllowed: Boolean): Nothing = if (idleAllowed) throw PortalReadTimeoutException() else throw PortalIncompleteFrameException()
