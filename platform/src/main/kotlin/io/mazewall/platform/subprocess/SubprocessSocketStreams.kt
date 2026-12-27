package io.mazewall.platform.subprocess

import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.memory.ManagedSegment
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.ffi.memory.readByte
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.engine.NativeEngine
import io.mazewall.platform.fd.FdEpoch
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.fd.ResourceRetirement
import io.mazewall.platform.fd.Retireable
import io.mazewall.platform.fd.close
import io.mazewall.platform.lifecycle.MazewallInternal
import io.mazewall.platform.syscall.ErrnoMapping
import java.io.IOException
import java.io.InputStream
import java.io.InterruptedIOException
import java.io.OutputStream
import java.lang.ref.Reference
import java.util.Objects
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.locks.LockSupport
import java.util.concurrent.locks.ReentrantLock

@MazewallInternal
public enum class SocketDirection {
    READ,
    WRITE,
}

// Orthogonal full-duplex read/write axes + inFlightIo refcount stay an immutable snapshot rather than a cross-product sealed FSM.
private data class SocketState(
    val closing: Boolean = false,
    val readClosed: Boolean = false,
    val writeClosed: Boolean = false,
    val registered: Boolean = false,
    val readReady: Boolean = false,
    val writeReady: Boolean = false,
    val inFlightIo: Int = 0,
    val readWaiter: Thread? = null,
    val writeWaiter: Thread? = null,
) {
    fun isDirectionClosed(direction: SocketDirection): Boolean =
        when (direction) {
            SocketDirection.READ -> closing || readClosed
            SocketDirection.WRITE -> closing || writeClosed
        }

    fun isReady(direction: SocketDirection): Boolean =
        when (direction) {
            SocketDirection.READ -> readReady
            SocketDirection.WRITE -> writeReady
        }

    fun combinedEpollMask(): Int {
        val readMask = if (readWaiter != null && !readReady && !closing && !readClosed) READ_EVENTS else 0
        val writeMask = if (writeWaiter != null && !writeReady && !closing && !writeClosed) NativeConstants.EPOLLOUT else 0
        val combined = readMask or writeMask
        return if (combined == 0) 0 else combined or NativeConstants.EPOLLONESHOT
    }

    fun shouldCloseDescriptor(): Boolean = (closing || (readClosed && writeClosed)) && inFlightIo == 0

    private companion object {
        const val READ_EVENTS = NativeConstants.EPOLLIN or NativeConstants.EPOLLRDHUP
    }
}

private enum class WaitOutcome { READY, CLOSED, PARK }

/**
 * Full-duplex Loom-safe `EPOLLONESHOT` readiness coordinator for a non-blocking `AF_UNIX` `SOCK_STREAM`.
 *
 * Uses three locks so concurrent full-duplex reads and writes never block each other, `LockSupport.park`
 * never pins Virtual Thread carriers, and `epoll_ctl` / `fd.close` ordering stays free of ABA races:
 * - [readLock] serializes concurrent readers (held across `park`, acquired via `lockInterruptibly`).
 * - [writeLock] serializes concurrent writers (held across `park`, acquired via `lockInterruptibly`).
 * - [epollStateLock] is short-held only around state transitions and `epoll_ctl` calls (never held across `park` or I/O).
 */
@MazewallInternal
public class SocketReadinessCoordinator(
    private val engine: NativeEngine,
    private val poller: SubprocessEpollPoller,
    private val fd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
) : Runnable {
    private val token: Long = poller.allocateToken()
    private val readLock = ReentrantLock()
    private val writeLock = ReentrantLock()
    private val epollStateLock = ReentrantLock()
    private val descriptorClosed = AtomicBoolean(false)
    private val explicitClose = AtomicBoolean(false)
    private val allocatedInTest: String? =
        if (System.getProperty("mazewall.leakAudit")?.equals("true", ignoreCase = true) == true) {
            FdEpoch.currentTestDisplayName
        } else {
            null
        }
    private val registration = PollerRegistration.Socket(::onEpollEvents)

    internal fun markExplicitClose() {
        explicitClose.set(true)
    }

    private var state = SocketState()

    public fun enterIo(direction: SocketDirection) {
        acquireDirectionLock(direction)
        val accepted =
            ResourceRetirement.runWithRollback(
                action = {
                    withEpollStateLock {
                        if (state.isDirectionClosed(direction)) {
                            false
                        } else {
                            state = state.copy(inFlightIo = state.inFlightIo + 1)
                            true
                        }
                    }
                },
                rollback = { directionLock(direction).unlock() },
            )
        if (!accepted) {
            directionLock(direction).unlock()
            throw IOException(closedMessage(direction))
        }
    }

    public fun leaveIo(direction: SocketDirection) {
        val cleanup = ResourceRetirement()
        var closeNow = false
        try {
            closeNow =
                withEpollStateLock {
                    state = state.copy(inFlightIo = maxOf(0, state.inFlightIo - 1))
                    val shouldClose = state.shouldCloseDescriptor()
                    if (shouldClose && state.registered) {
                        state = state.copy(registered = false)
                        cleanup.attempt { poller.unregister(token, fd) }
                    }
                    shouldClose
                }
        } finally {
            directionLock(direction).unlock()
        }
        if (closeNow) {
            cleanup.attempt { closeDescriptorOnce() }
        }
        cleanup.finish()
    }

    public fun awaitReady(
        direction: SocketDirection,
        operation: String,
    ) {
        checkNotInterrupted(operation)
        armWaiterAndEpoll(direction)
        while (true) {
            when (checkWaitOutcome(direction)) {
                WaitOutcome.CLOSED -> throw IOException(closedMessage(direction))
                WaitOutcome.READY -> return
                WaitOutcome.PARK -> Unit
            }
            LockSupport.park(this)
            if (Thread.currentThread().isInterrupted) {
                clearWaiterAndRearm(direction)
                throw interruptedException(operation)
            }
        }
    }

    public fun shutdownHalf(direction: SocketDirection) {
        var waiterToWake: Thread? = null
        var otherWaiterToWake: Thread? = null
        val acquired =
            withEpollStateLock {
                if (state.isDirectionClosed(direction)) {
                    false
                } else {
                    waiterToWake = markHalfClosedLocked(direction)
                    state = state.copy(inFlightIo = state.inFlightIo + 1)
                    otherWaiterToWake = rearmRemainingAfterHalfCloseLocked()
                    true
                }
            }
        waiterToWake?.let(LockSupport::unpark)
        otherWaiterToWake?.let(LockSupport::unpark)
        if (!acquired) return
        dispatchShutdownAndRelease(direction)
    }

    public fun close() {
        var rWaiter: Thread? = null
        var wWaiter: Thread? = null
        val cleanup = ResourceRetirement()
        val closeNow =
            try {
                withEpollStateLock {
                    if (state.closing) {
                        return@withEpollStateLock false
                    }
                    rWaiter = state.readWaiter
                    wWaiter = state.writeWaiter
                    val wasRegistered = state.registered
                    state =
                        state.copy(
                            closing = true,
                            readClosed = true,
                            writeClosed = true,
                            readReady = true,
                            writeReady = true,
                            readWaiter = null,
                            writeWaiter = null,
                            registered = false,
                        )
                    if (wasRegistered) {
                        cleanup.attempt { poller.unregister(token, fd) }
                    }
                    state.inFlightIo == 0
                }
            } finally {
                rWaiter?.let(LockSupport::unpark)
                wWaiter?.let(LockSupport::unpark)
            }
        if (closeNow) {
            cleanup.attempt { closeDescriptorOnce() }
        }
        cleanup.finish()
    }

    override fun run() {
        if (!explicitClose.get() && fd.isLiveForIo()) {
            SubprocessPipeCleaner.recordGcRescue(allocatedInTest)
        }
        close()
    }

    private fun armWaiterAndEpoll(direction: SocketDirection) {
        val currentThread = Thread.currentThread()
        withEpollStateLock {
            if (state.isDirectionClosed(direction)) {
                throw IOException(closedMessage(direction))
            }
            val needAdd = !state.registered
            state = armDirectionState(state, direction, currentThread)
            val mask = state.combinedEpollMask()
            ResourceRetirement.runWithRollback(
                action = {
                    if (needAdd) {
                        poller.register(token, fd, mask, registration)
                    } else {
                        poller.rearm(token, fd, mask)
                    }
                },
                rollback = {
                    state = clearWaiterState(state, direction).copy(registered = if (needAdd) false else state.registered)
                },
            )
        }
    }

    private fun checkWaitOutcome(direction: SocketDirection): WaitOutcome =
        withEpollStateLock {
            if (state.isDirectionClosed(direction)) {
                state = clearWaiterState(state, direction)
                WaitOutcome.CLOSED
            } else if (state.isReady(direction)) {
                state = clearWaiterState(state, direction)
                WaitOutcome.READY
            } else {
                WaitOutcome.PARK
            }
        }

    private fun clearWaiterAndRearm(direction: SocketDirection) {
        var otherWaiter: Thread? = null
        withEpollStateLock {
            state = clearWaiterState(state, direction)
            if (!state.closing && state.registered) {
                val remainingMask = state.combinedEpollMask()
                if (remainingMask != 0 && !poller.tryRearm(token, fd, remainingMask)) {
                    otherWaiter = state.readWaiter ?: state.writeWaiter
                    state = state.copy(readWaiter = null, writeWaiter = null, readReady = true, writeReady = true)
                }
            }
        }
        otherWaiter?.let(LockSupport::unpark)
    }

    private fun onEpollEvents(revents: Int) {
        var rWaiter: Thread? = null
        var wWaiter: Thread? = null
        withEpollStateLock {
            if (state.closing) return@withEpollStateLock
            val readHit = (revents and READ_WAKE_EVENTS) != 0
            val writeHit = (revents and WRITE_WAKE_EVENTS) != 0
            if (readHit) {
                rWaiter = state.readWaiter
                state = state.copy(readWaiter = null, readReady = true)
            }
            if (writeHit) {
                wWaiter = state.writeWaiter
                state = state.copy(writeWaiter = null, writeReady = true)
            }
            val remainingMask = state.combinedEpollMask()
            if (remainingMask != 0 && !poller.tryRearm(token, fd, remainingMask)) {
                rWaiter = rWaiter ?: state.readWaiter
                wWaiter = wWaiter ?: state.writeWaiter
                state = state.copy(readWaiter = null, writeWaiter = null, readReady = true, writeReady = true)
            }
        }
        rWaiter?.let(LockSupport::unpark)
        wWaiter?.let(LockSupport::unpark)
    }

    private fun markHalfClosedLocked(direction: SocketDirection): Thread? =
        when (direction) {
            SocketDirection.READ -> {
                val waiter = state.readWaiter
                state = state.copy(readClosed = true, readReady = true, readWaiter = null)
                waiter
            }
            SocketDirection.WRITE -> {
                val waiter = state.writeWaiter
                state = state.copy(writeClosed = true, writeReady = true, writeWaiter = null)
                waiter
            }
        }

    private fun rearmRemainingAfterHalfCloseLocked(): Thread? {
        if (!state.registered) return null
        val remainingMask = state.combinedEpollMask()
        if (remainingMask == 0 || poller.tryRearm(token, fd, remainingMask)) {
            return null
        }
        val extraWaiter = state.readWaiter ?: state.writeWaiter
        state = state.copy(readWaiter = null, writeWaiter = null, readReady = true, writeReady = true)
        return extraWaiter
    }

    private fun dispatchShutdownAndRelease(direction: SocketDirection) {
        try {
            val how = if (direction == SocketDirection.READ) NativeConstants.SHUT_RD else NativeConstants.SHUT_WR
            when (val res = engine.networking.shutdown(fd, how)) {
                is LinuxNative.SyscallResult.Success -> Unit
                is LinuxNative.SyscallResult.Error ->
                    if (res.errno != NativeConstants.ENOTCONN && res.errno != NativeConstants.EBADF) {
                        throw socketIoException("shutdown($how)", res.errno)
                    }
            }
        } finally {
            val cleanup = ResourceRetirement()
            val closeNow =
                withEpollStateLock {
                    state = state.copy(inFlightIo = maxOf(0, state.inFlightIo - 1))
                    val shouldClose = state.shouldCloseDescriptor()
                    if (shouldClose && state.registered) {
                        state = state.copy(registered = false)
                        cleanup.attempt { poller.unregister(token, fd) }
                    }
                    shouldClose
                }
            if (closeNow) {
                cleanup.attempt { closeDescriptorOnce() }
            }
            cleanup.finish()
        }
    }

    private fun closeDescriptorOnce() {
        if (!descriptorClosed.compareAndSet(false, true)) return
        if (fd.isLiveForIo()) {
            fd.close(engine.fileSystem)
        }
    }

    private fun directionLock(direction: SocketDirection): ReentrantLock =
        when (direction) {
            SocketDirection.READ -> readLock
            SocketDirection.WRITE -> writeLock
        }

    private fun acquireDirectionLock(direction: SocketDirection) {
        try {
            directionLock(direction).lockInterruptibly()
        } catch (interrupted: InterruptedException) {
            Thread.currentThread().interrupt()
            val error = InterruptedIOException("Interrupted waiting for socket I/O")
            error.initCause(interrupted)
            throw error
        }
    }

    private fun <T> withEpollStateLock(block: () -> T): T {
        val deadlineNanos = System.nanoTime() + TimeUnit.SECONDS.toNanos(EPOLL_STATE_LOCK_TIMEOUT_SECONDS)
        var wasInterrupted = Thread.interrupted()
        var acquired = false
        try {
            while (!acquired) {
                val remainingNanos = deadlineNanos - System.nanoTime()
                if (remainingNanos <= 0L) break
                try {
                    acquired = epollStateLock.tryLock(remainingNanos, TimeUnit.NANOSECONDS)
                } catch (_: InterruptedException) {
                    wasInterrupted = true
                }
            }
            if (!acquired) {
                throw IOException("Timed out acquiring socket epoll state lock")
            }
            return block()
        } finally {
            if (acquired) {
                epollStateLock.unlock()
            }
            if (wasInterrupted) {
                Thread.currentThread().interrupt()
            }
        }
    }

    private fun checkNotInterrupted(operation: String) {
        if (Thread.currentThread().isInterrupted) {
            throw interruptedException(operation)
        }
    }

    private fun interruptedException(operation: String): InterruptedIOException {
        Thread.currentThread().interrupt()
        return InterruptedIOException("Interrupted during socket $operation")
    }

    private fun closedMessage(direction: SocketDirection): String =
        when (direction) {
            SocketDirection.READ -> "Socket input closed"
            SocketDirection.WRITE -> "Socket output shut down"
        }

    private companion object {
        const val EPOLL_STATE_LOCK_TIMEOUT_SECONDS = 5L
        const val READ_WAKE_EVENTS =
            NativeConstants.EPOLLIN or NativeConstants.EPOLLRDHUP or NativeConstants.EPOLLHUP or NativeConstants.EPOLLERR
        const val WRITE_WAKE_EVENTS =
            NativeConstants.EPOLLOUT or NativeConstants.EPOLLHUP or NativeConstants.EPOLLERR

        fun armDirectionState(
            current: SocketState,
            direction: SocketDirection,
            thread: Thread,
        ): SocketState =
            when (direction) {
                SocketDirection.READ -> current.copy(readWaiter = thread, readReady = false, registered = true)
                SocketDirection.WRITE -> current.copy(writeWaiter = thread, writeReady = false, registered = true)
            }

        fun clearWaiterState(
            current: SocketState,
            direction: SocketDirection,
        ): SocketState =
            when (direction) {
                SocketDirection.READ -> current.copy(readWaiter = null)
                SocketDirection.WRITE -> current.copy(writeWaiter = null)
            }
    }
}

/**
 * Full-duplex Loom-safe `AF_UNIX` stream channel backed by one [SubprocessEpollPoller] registration
 * and a single shared [SubprocessPipeCleaner.CLEANER] lifecycle anchor.
 */
@MazewallInternal
public class SubprocessSocketChannel(
    engine: NativeEngine,
    poller: SubprocessEpollPoller,
    public val fd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
) : Retireable {
    private val coordinator = SocketReadinessCoordinator(engine, poller, fd)
    private val cleanable = SubprocessPipeCleaner.CLEANER.register(this, coordinator)

    public val inputStream: InputStream = SubprocessSocketInputStream(engine, coordinator, fd, this)
    public val outputStream: OutputStream = SubprocessSocketOutputStream(engine, coordinator, fd, this)

    @Throws(IOException::class)
    public fun shutdownOutput() {
        try {
            coordinator.shutdownHalf(SocketDirection.WRITE)
        } finally {
            Reference.reachabilityFence(this)
        }
    }

    @Throws(IOException::class)
    override fun retire() {
        coordinator.markExplicitClose()
        cleanable.clean()
    }
}

private class SubprocessSocketInputStream(
    private val engine: NativeEngine,
    private val coordinator: SocketReadinessCoordinator,
    private val fd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
    private val owner: SubprocessSocketChannel,
) : InputStream() {
    override fun read(): Int = SubprocessStreamIo.readSingleByte(::read)

    override fun read(
        b: ByteArray,
        off: Int,
        len: Int,
    ): Int {
        Objects.checkFromIndexSize(off, len, b.size)
        if (len == 0) return 0
        coordinator.enterIo(SocketDirection.READ)
        try {
            return SubprocessStreamIo.readWithPoller(
                engine = engine,
                fd = fd,
                dest = b,
                off = off,
                chunkLen = minOf(len, SubprocessStreamIo.BUFFER_SIZE),
                label = "socket",
                awaitReady = { coordinator.awaitReady(SocketDirection.READ, "read") },
                mapExtraErrno = { errno ->
                    if (errno == NativeConstants.ECONNRESET) {
                        throw IOException("Connection reset by peer")
                    }
                    throw socketIoException("read", errno)
                },
            )
        } finally {
            coordinator.leaveIo(SocketDirection.READ)
            Reference.reachabilityFence(owner)
        }
    }

    override fun close() {
        try {
            coordinator.shutdownHalf(SocketDirection.READ)
        } finally {
            Reference.reachabilityFence(owner)
        }
    }
}

private class SubprocessSocketOutputStream(
    private val engine: NativeEngine,
    private val coordinator: SocketReadinessCoordinator,
    private val fd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
    private val owner: SubprocessSocketChannel,
) : OutputStream() {
    override fun write(b: Int) {
        write(byteArrayOf(b.toByte()), 0, 1)
    }

    override fun write(
        b: ByteArray,
        off: Int,
        len: Int,
    ) {
        Objects.checkFromIndexSize(off, len, b.size)
        if (len == 0) return
        coordinator.enterIo(SocketDirection.WRITE)
        try {
            SubprocessStreamIo.writeAllWithPoller(
                engine = engine,
                fd = fd,
                src = b,
                off = off,
                len = len,
                label = "socket",
                awaitReady = { coordinator.awaitReady(SocketDirection.WRITE, "write") },
                mapExtraErrno = { errno ->
                    if (errno == NativeConstants.ECONNRESET) {
                        throw IOException("Connection reset by peer")
                    }
                    throw socketIoException("write", errno)
                },
            )
        } finally {
            coordinator.leaveIo(SocketDirection.WRITE)
            Reference.reachabilityFence(owner)
        }
    }

    override fun close() {
        owner.shutdownOutput()
    }
}

private fun socketIoException(
    operation: String,
    errno: Int,
): IOException = SubprocessStreamIo.ioException("Socket", operation, errno)
