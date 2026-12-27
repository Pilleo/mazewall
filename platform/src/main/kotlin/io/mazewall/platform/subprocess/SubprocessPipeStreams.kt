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
    private val gcRescues =
        java.util.concurrent.atomic
            .AtomicLong(0L)
    private val rescueTestNames =
        java.util.concurrent.ConcurrentHashMap
            .newKeySet<String>()

    /** Records that the GC Cleaner rescued an unclosed descriptor (called only from Cleaner runnables). */
    public fun recordGcRescue(testDisplayName: String? = null) {
        if (System.getProperty("mazewall.leakAudit")?.equals("true", ignoreCase = true) == true) {
            gcRescues.incrementAndGet()
            if (testDisplayName != null) {
                rescueTestNames.add(testDisplayName)
            }
        }
    }

    /** Returns and resets the number of unclosed descriptors rescued by the Cleaner. */
    public fun drainGcRescues(): Long = gcRescues.getAndSet(0L)

    /** Returns and clears the test display names attributed to GC Cleaner rescues. */
    public fun drainGcRescueTestNames(): Set<String> {
        val snapshot = rescueTestNames.toSet()
        rescueTestNames.removeAll(snapshot)
        return snapshot
    }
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
    private val explicitClose = AtomicBoolean(false)
    private val allocatedInTest: String? =
        if (System.getProperty("mazewall.leakAudit")?.equals("true", ignoreCase = true) == true) {
            FdEpoch.currentTestDisplayName
        } else {
            null
        }

    internal fun markExplicitClose() {
        explicitClose.set(true)
    }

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
        val cleanup = ResourceRetirement()
        previous.waiter?.let(LockSupport::unpark)
        if (previous.registered) {
            cleanup.attempt { poller.unregister(token, fd) }
        }
        if (previous.inFlightIo == 0) {
            cleanup.attempt { closeDescriptorOnce() }
        }
        cleanup.finish()
    }

    override fun run() {
        if (!explicitClose.get() && !descriptorClosed.get()) {
            SubprocessPipeCleaner.recordGcRescue(allocatedInTest)
        }
        close()
    }

    private fun armWaiterAndEpoll() {
        val currentThread = Thread.currentThread()
        var needAdd: Boolean
        while (true) {
            val current = stateRef.get()
            if (current.closing) {
                throw IOException("Stream closed")
            }
            val next = current.copy(waiter = currentThread, ready = false, registered = true)
            if (stateRef.compareAndSet(current, next)) {
                needAdd = !current.registered
                break
            }
        }
        val mask = epollEvents or NativeConstants.EPOLLONESHOT
        ResourceRetirement.runWithRollback(
            action = {
                if (needAdd) {
                    poller.register(token, fd, mask, registration)
                } else {
                    poller.rearm(token, fd, mask)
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
        val cleanup = ResourceRetirement()
        if (stateRef.get().registered) {
            cleanup.attempt { poller.unregister(token, fd) }
        }
        if (fd.isLiveForIo()) {
            cleanup.attempt { fd.close(engine.fileSystem) }
        }
        cleanup.finish()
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

    override fun read(): Int = SubprocessStreamIo.readSingleByte(::read)

    override fun read(
        b: ByteArray,
        off: Int,
        len: Int,
    ): Int {
        Objects.checkFromIndexSize(off, len, b.size)
        if (len == 0) return 0
        coordinator.enterIo()
        return try {
            SubprocessStreamIo.readWithPoller(
                engine = engine,
                fd = fd,
                dest = b,
                off = off,
                chunkLen = minOf(len, SubprocessStreamIo.BUFFER_SIZE),
                label = "pipe",
                awaitReady = { coordinator.awaitReady("read") },
                mapExtraErrno = { errno -> throw pipeIoException("read", errno) },
            )
        } finally {
            coordinator.leaveIo()
        }
    }

    override fun close() {
        coordinator.markExplicitClose()
        cleanable.clean()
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
            SubprocessStreamIo.writeAllWithPoller(
                engine = engine,
                fd = fd,
                src = b,
                off = off,
                len = len,
                label = "pipe",
                awaitReady = { coordinator.awaitReady("write") },
                mapExtraErrno = { errno -> throw pipeIoException("write", errno) },
            )
        } finally {
            coordinator.leaveIo()
        }
    }

    override fun close() {
        coordinator.markExplicitClose()
        cleanable.clean()
    }
}

private fun pipeIoException(
    operation: String,
    errno: Int,
): IOException = SubprocessStreamIo.ioException("Pipe", operation, errno)
