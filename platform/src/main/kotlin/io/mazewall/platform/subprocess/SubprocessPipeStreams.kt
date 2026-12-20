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
import java.lang.ref.Cleaner
import java.util.Objects
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference
import java.util.concurrent.locks.LockSupport
import java.util.concurrent.locks.ReentrantLock

@MazewallInternal
public object SubprocessPipeCleaner {
    public val CLEANER: Cleaner = Cleaner.create()
}

private data class PipeState(
    val closing: Boolean = false,
    val registered: Boolean = false,
    val ready: Boolean = false,
    val inFlightIo: Int = 0,
    val waiter: Thread? = null,
)

/**
 * Shared Loom-safe `EPOLLONESHOT` readiness coordinator used by pipe streams.
 *
 * Coordinates state transitions lock-free via [AtomicReference] CAS and serializes callers
 * via interruptible [ReentrantLock.lockInterruptibly] without holding any lock across
 * [LockSupport.park]. Publishes the waiter thread **before** arming `EPOLLONESHOT` so
 * wakeups cannot be lost, and never registers with `epoll` until an I/O call hits `EAGAIN`.
 */
@MazewallInternal
public class PipeReadinessCoordinator(
    private val engine: NativeEngine,
    private val poller: SubprocessEpollPoller,
    private val fd: FileDescriptor<FileDescriptorRole.Pipe, FdState.Open, FdOwnership.Owned>,
    private val epollEvents: Int,
) : Runnable {
    private val token: Long = poller.allocateToken()
    private val ioLock = ReentrantLock()
    private val stateRef = AtomicReference(PipeState())
    private val descriptorClosed = AtomicBoolean(false)

    private val registration = PollerRegistration.Pipe(::onEpollReady)

    public fun enterIo() {
        try {
            ioLock.lockInterruptibly()
        } catch (interrupted: InterruptedException) {
            Thread.currentThread().interrupt()
            val error = InterruptedIOException("Interrupted waiting for pipe I/O")
            error.initCause(interrupted)
            throw error
        }
        val updated = stateRef.updateAndGet { current ->
            if (current.closing) current else current.copy(inFlightIo = current.inFlightIo + 1)
        }
        if (updated.closing) {
            ioLock.unlock()
            throw IOException("Stream closed")
        }
    }

    public fun leaveIo() {
        val updated = stateRef.updateAndGet { current ->
            current.copy(inFlightIo = maxOf(0, current.inFlightIo - 1))
        }
        ioLock.unlock()
        if (updated.closing && updated.inFlightIo == 0) {
            closeDescriptorOnce()
        }
    }

    public fun awaitReady(operation: String) {
        checkNotInterrupted(operation)
        armWaiterAndEpoll()
        while (true) {
            val state = stateRef.get()
            if (state.closing) {
                clearWaiter()
                throw IOException("Stream closed")
            }
            if (state.ready) {
                clearWaiter()
                return
            }
            LockSupport.park(this)
            if (Thread.currentThread().isInterrupted) {
                clearWaiter()
                throw interruptedException(operation)
            }
        }
    }

    private fun checkNotInterrupted(operation: String) {
        if (Thread.currentThread().isInterrupted) {
            throw interruptedException(operation)
        }
    }

    public fun close() {
        val previous = stateRef.getAndUpdate { current ->
            current.copy(closing = true, ready = true)
        }
        if (previous.closing) return
        previous.waiter?.let(LockSupport::unpark)
        if (previous.registered) {
            poller.unregister(token, fd.value)
        }
        if (previous.inFlightIo == 0) {
            closeDescriptorOnce()
        }
    }

    override fun run() {
        close()
    }

    private fun armWaiterAndEpoll() {
        val currentThread = Thread.currentThread()
        var needAdd = false
        val updated = stateRef.updateAndGet { current ->
            if (current.closing) {
                current
            } else {
                needAdd = !current.registered
                current.copy(waiter = currentThread, ready = false, registered = true)
            }
        }
        if (updated.closing) {
            throw IOException("Stream closed")
        }
        val mask = epollEvents or NativeConstants.EPOLLONESHOT
        ResourceRetirement.runWithRollback(
            action = {
                if (needAdd) {
                    poller.register(token, fd.value, mask, registration)
                } else {
                    poller.rearm(token, fd.value, mask)
                }
            },
            rollback = {
                stateRef.updateAndGet { state ->
                    state.copy(waiter = null, registered = if (needAdd) false else state.registered)
                }
            },
        )
    }

    private fun clearWaiter() {
        stateRef.updateAndGet { it.copy(waiter = null) }
    }

    private fun onEpollReady() {
        val updated = stateRef.updateAndGet { it.copy(ready = true) }
        updated.waiter?.let(LockSupport::unpark)
    }

    private fun closeDescriptorOnce() {
        if (!descriptorClosed.compareAndSet(false, true)) return
        if (stateRef.get().registered) {
            poller.unregister(token, fd.value)
        }
        if (fd.isLiveForIo()) {
            fd.close(engine.fileSystem)
        }
    }

    private fun interruptedException(operation: String): InterruptedIOException {
        Thread.currentThread().interrupt()
        return InterruptedIOException("Interrupted during pipe $operation")
    }
}

/**
 * Loom-safe non-blocking pipe [InputStream] backed by [SubprocessEpollPoller].
 *
 * Keeps the read descriptor open until EOF or [close] so `process.waitFor(); readAllBytes()`
 * never drops buffered kernel pipe output after the child exits.
 */
@MazewallInternal
public class SubprocessPipeInputStream(
    private val engine: NativeEngine,
    poller: SubprocessEpollPoller,
    private val fd: FileDescriptor<FileDescriptorRole.Pipe, FdState.Open, FdOwnership.Owned>,
) : InputStream() {
    private val coordinator =
        PipeReadinessCoordinator(
            engine = engine,
            poller = poller,
            fd = fd,
            epollEvents = NativeConstants.EPOLLIN or NativeConstants.EPOLLRDHUP,
        )
    private val cleanable = SubprocessPipeCleaner.CLEANER.register(this, coordinator)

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
        coordinator.enterIo()
        return try {
            readWithPoller(b, off, minOf(len, BUFFER_SIZE))
        } finally {
            coordinator.leaveIo()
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
                throw InterruptedIOException("Interrupted during pipe read")
            }
            val outcome = tryReadNonBlocking(dest, off, chunkLen)
            when {
                outcome >= -1 -> return outcome
                outcome == RETRY_EAGAIN -> coordinator.awaitReady("read")
            }
        }
    }

    private fun handleReadSuccess(
        buf: ManagedSegment,
        dest: ByteArray,
        off: Int,
        chunkLen: Int,
        bytesRead: Long,
    ): Int {
        check(bytesRead in 0L..chunkLen.toLong()) { "Invalid pipe read count $bytesRead for $chunkLen" }
        if (bytesRead == 0L) return -1
        if (bytesRead == 1L) {
            dest[off] = buf.readByte(0L)
        } else {
            ManagedSegment.copy(buf, 0L, dest, off, bytesRead.toInt())
        }
        return bytesRead.toInt()
    }

    private fun tryReadNonBlocking(
        dest: ByteArray,
        off: Int,
        chunkLen: Int,
    ): Int {
        NativeArena.ofConfined().use { arena ->
            val buf = arena.allocate(chunkLen.toLong())
            return when (val res = engine.memory.read(fd, buf, chunkLen.toLong())) {
                is LinuxNative.SyscallResult.Success -> handleReadSuccess(buf, dest, off, chunkLen, res.value)
                is LinuxNative.SyscallResult.Error ->
                    when (res.errno) {
                        NativeConstants.EINTR -> RETRY_IMMEDIATE
                        NativeConstants.EAGAIN -> RETRY_EAGAIN
                        else -> throw pipeIoException("read", res.errno)
                    }
            }
        }
    }

    override fun close() {
        cleanable.clean()
    }

    private companion object {
        const val BUFFER_SIZE = 8192
        const val BYTE_MASK = 0xFF
        const val RETRY_EAGAIN = -2
        const val RETRY_IMMEDIATE = -3
    }
}

/**
 * Loom-safe non-blocking pipe [OutputStream] backed by [SubprocessEpollPoller].
 *
 * Translates `EPIPE` into `IOException("Broken pipe")` and leaves `EPOLLOUT` disarmed
 * whenever no write is suspended.
 */
@MazewallInternal
public class SubprocessPipeOutputStream(
    private val engine: NativeEngine,
    poller: SubprocessEpollPoller,
    private val fd: FileDescriptor<FileDescriptorRole.Pipe, FdState.Open, FdOwnership.Owned>,
) : OutputStream() {
    private val coordinator =
        PipeReadinessCoordinator(
            engine = engine,
            poller = poller,
            fd = fd,
            epollEvents = NativeConstants.EPOLLOUT,
        )
    private val cleanable = SubprocessPipeCleaner.CLEANER.register(this, coordinator)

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
        coordinator.enterIo()
        try {
            writeAllWithPoller(b, off, len)
        } finally {
            coordinator.leaveIo()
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
                throw InterruptedIOException("Interrupted during pipe write")
            }
            val chunk = minOf(remaining, BUFFER_SIZE)
            val written = tryWriteOnce(src, cursor, chunk)
            when {
                written > 0 -> {
                    cursor += written
                    remaining -= written
                }
                written == WAIT_EPOLLOUT -> coordinator.awaitReady("write")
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
                is LinuxNative.SyscallResult.Error ->
                    when (res.errno) {
                        NativeConstants.EINTR -> RETRY_WRITE
                        NativeConstants.EAGAIN -> WAIT_EPOLLOUT
                        NativeConstants.EPIPE -> throw IOException("Broken pipe")
                        else -> throw pipeIoException("write", res.errno)
                    }
            }
        }
    }

    override fun close() {
        cleanable.clean()
    }

    private companion object {
        const val BUFFER_SIZE = 8192
        const val WAIT_EPOLLOUT = -1
        const val RETRY_WRITE = 0
    }
}

private fun pipeIoException(
    operation: String,
    errno: Int,
): IOException {
    val symbol = ErrnoMapping.getSymbolicName(errno)?.let { " ($it)" }.orEmpty()
    return IOException("Pipe $operation failed with errno=$errno$symbol")
}
