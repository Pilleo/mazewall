package io.mazewall.platform.subprocess

import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.memory.ManagedSegment
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.ffi.memory.readByte
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.engine.NativeEngine
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.fd.ResourceRetirement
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

private data class WaitDecision(
    val ready: Boolean,
    val directionClosed: Boolean,
)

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
    private val registration = PollerRegistration.Socket(::onEpollEvents)
    private var state = SocketState()

    public fun enterIo(direction: SocketDirection) {
        acquireDirectionLock(direction)
        val accepted =
            withEpollStateLock {
                if (state.isDirectionClosed(direction)) {
                    false
                } else {
                    state = state.copy(inFlightIo = state.inFlightIo + 1)
                    true
                }
            }
        if (!accepted) {
            directionLock(direction).unlock()
            throw IOException(closedMessage(direction))
        }
    }

    public fun leaveIo(direction: SocketDirection) {
        val closeNow =
            withEpollStateLock {
                state = state.copy(inFlightIo = maxOf(0, state.inFlightIo - 1))
                val shouldClose = state.shouldCloseDescriptor()
                if (shouldClose && state.registered) {
                    poller.unregister(token, fd.value)
                    state = state.copy(registered = false)
                }
                shouldClose
            }
        directionLock(direction).unlock()
        if (closeNow) {
            closeDescriptorOnce()
        }
    }

    public fun awaitReady(
        direction: SocketDirection,
        operation: String,
    ) {
        checkNotInterrupted(operation)
        armWaiterAndEpoll(direction)
        while (true) {
            val decision = checkWaitDecision(direction)
            if (decision.directionClosed) {
                throw IOException(closedMessage(direction))
            }
            if (decision.ready) {
                return
            }
            LockSupport.park(this)
            if (Thread.currentThread().isInterrupted) {
                clearWaiter(direction)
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
        val closeNow =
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
                    poller.unregister(token, fd.value)
                }
                state.inFlightIo == 0
            }
        rWaiter?.let(LockSupport::unpark)
        wWaiter?.let(LockSupport::unpark)
        if (closeNow) {
            closeDescriptorOnce()
        }
    }

    override fun run() {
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
                        poller.register(token, fd.value, mask, registration)
                    } else {
                        poller.rearm(token, fd.value, mask)
                    }
                },
                rollback = {
                    state = clearWaiterState(state, direction).copy(registered = if (needAdd) false else state.registered)
                },
            )
        }
    }

    private fun checkWaitDecision(direction: SocketDirection): WaitDecision =
        withEpollStateLock {
            if (state.isDirectionClosed(direction)) {
                state = clearWaiterState(state, direction)
                WaitDecision(ready = false, directionClosed = true)
            } else if (state.isReady(direction)) {
                state = clearWaiterState(state, direction)
                WaitDecision(ready = true, directionClosed = false)
            } else {
                WaitDecision(ready = false, directionClosed = false)
            }
        }

    private fun clearWaiter(direction: SocketDirection) {
        withEpollStateLock {
            state = clearWaiterState(state, direction)
        }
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
            if (remainingMask != 0 && !poller.tryRearm(token, fd.value, remainingMask)) {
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
        if (remainingMask == 0 || poller.tryRearm(token, fd.value, remainingMask)) {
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
            val closeNow =
                withEpollStateLock {
                    state = state.copy(inFlightIo = maxOf(0, state.inFlightIo - 1))
                    val shouldClose = state.shouldCloseDescriptor()
                    if (shouldClose && state.registered) {
                        poller.unregister(token, fd.value)
                        state = state.copy(registered = false)
                    }
                    shouldClose
                }
            if (closeNow) {
                closeDescriptorOnce()
            }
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
        val acquired =
            try {
                epollStateLock.tryLock(EPOLL_STATE_LOCK_TIMEOUT_SECONDS, TimeUnit.SECONDS)
            } catch (interrupted: InterruptedException) {
                Thread.currentThread().interrupt()
                error("Interrupted acquiring socket epoll state lock (${interrupted.message ?: interrupted.javaClass.simpleName})")
            }
        check(acquired) { "Timed out acquiring socket epoll state lock" }
        try {
            return block()
        } finally {
            epollStateLock.unlock()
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
) : AutoCloseable {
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
    override fun close() {
        cleanable.clean()
    }
}

private class SubprocessSocketInputStream(
    private val engine: NativeEngine,
    private val coordinator: SocketReadinessCoordinator,
    private val fd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
    private val owner: SubprocessSocketChannel,
) : InputStream() {
    override fun read(): Int {
        val single = ByteArray(1)
        val count = read(single, 0, 1)
        return if (count < 0) -1 else single[0].toInt() and BYTE_MASK
    }

    override fun read(
        b: ByteArray,
        off: Int,
        len: Int,
    ): Int {
        Objects.checkFromIndexSize(off, len, b.size)
        if (len == 0) return 0
        coordinator.enterIo(SocketDirection.READ)
        try {
            return readWithPoller(b, off, minOf(len, BUFFER_SIZE))
        } finally {
            coordinator.leaveIo(SocketDirection.READ)
            Reference.reachabilityFence(owner)
        }
    }

    private fun readWithPoller(
        dest: ByteArray,
        off: Int,
        chunkLen: Int,
    ): Int {
        while (true) {
            if (Thread.currentThread().isInterrupted) {
                Thread.currentThread().interrupt()
                throw InterruptedIOException("Interrupted during socket read")
            }
            val outcome = tryReadNonBlocking(dest, off, chunkLen)
            when {
                outcome >= -1 -> return outcome
                outcome == RETRY_EAGAIN -> coordinator.awaitReady(SocketDirection.READ, "read")
            }
        }
    }

    private fun tryReadNonBlocking(
        dest: ByteArray,
        off: Int,
        chunkLen: Int,
    ): Int {
        NativeArena.ofConfined().use { arena ->
            val buf = arena.allocate(chunkLen.toLong())
            return when (val res = engine.memory.read(fd, buf, chunkLen.toLong())) {
                is LinuxNative.SyscallResult.Success -> copyReadBytes(buf, dest, off, chunkLen, res.value)
                is LinuxNative.SyscallResult.Error -> mapReadErrno(res.errno)
            }
        }
    }

    private fun copyReadBytes(
        buf: ManagedSegment,
        dest: ByteArray,
        off: Int,
        chunkLen: Int,
        bytesRead: Long,
    ): Int {
        check(bytesRead in 0L..chunkLen.toLong()) { "Invalid socket read count $bytesRead for $chunkLen" }
        if (bytesRead == 0L) return -1
        if (bytesRead == 1L) {
            dest[off] = buf.readByte(0L)
        } else {
            ManagedSegment.copy(buf, 0L, dest, off, bytesRead.toInt())
        }
        return bytesRead.toInt()
    }

    private fun mapReadErrno(errno: Int): Int =
        when (errno) {
            NativeConstants.EINTR -> RETRY_IMMEDIATE
            NativeConstants.EAGAIN -> RETRY_EAGAIN
            NativeConstants.ECONNRESET -> throw IOException("Connection reset by peer")
            else -> throw socketIoException("read", errno)
        }

    override fun close() {
        try {
            coordinator.shutdownHalf(SocketDirection.READ)
        } finally {
            Reference.reachabilityFence(owner)
        }
    }

    private companion object {
        const val BUFFER_SIZE = 8192
        const val BYTE_MASK = 0xFF
        const val RETRY_EAGAIN = -2
        const val RETRY_IMMEDIATE = -3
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
            writeAllWithPoller(b, off, len)
        } finally {
            coordinator.leaveIo(SocketDirection.WRITE)
            Reference.reachabilityFence(owner)
        }
    }

    private fun writeAllWithPoller(
        src: ByteArray,
        off: Int,
        len: Int,
    ) {
        var cursor = off
        var remaining = len
        while (remaining > 0) {
            if (Thread.currentThread().isInterrupted) {
                Thread.currentThread().interrupt()
                throw InterruptedIOException("Interrupted during socket write")
            }
            val chunk = minOf(remaining, BUFFER_SIZE)
            val written = tryWriteOnce(src, cursor, chunk)
            when {
                written > 0 -> {
                    cursor += written
                    remaining -= written
                }
                written == WAIT_EPOLLOUT -> coordinator.awaitReady(SocketDirection.WRITE, "write")
            }
        }
    }

    private fun tryWriteOnce(
        src: ByteArray,
        off: Int,
        chunk: Int,
    ): Int {
        NativeArena.ofConfined().use { arena ->
            val buf = arena.allocate(chunk.toLong())
            ManagedSegment.copy(src, off, buf, 0L, chunk)
            return when (val res = engine.memory.write(fd, buf, chunk.toLong())) {
                is LinuxNative.SyscallResult.Success -> res.value.toInt()
                is LinuxNative.SyscallResult.Error -> mapWriteErrno(res.errno)
            }
        }
    }

    private fun mapWriteErrno(errno: Int): Int =
        when (errno) {
            NativeConstants.EINTR -> RETRY_WRITE
            NativeConstants.EAGAIN -> WAIT_EPOLLOUT
            NativeConstants.EPIPE -> throw IOException("Broken pipe")
            NativeConstants.ECONNRESET -> throw IOException("Connection reset by peer")
            else -> throw socketIoException("write", errno)
        }

    override fun close() {
        owner.shutdownOutput()
    }

    private companion object {
        const val BUFFER_SIZE = 8192
        const val WAIT_EPOLLOUT = -1
        const val RETRY_WRITE = 0
    }
}

private fun socketIoException(
    operation: String,
    errno: Int,
): IOException {
    val symbol = ErrnoMapping.getSymbolicName(errno)?.let { " ($it)" }.orEmpty()
    return IOException("Socket $operation failed with errno=$errno$symbol")
}
