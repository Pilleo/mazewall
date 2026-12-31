package dev.mazewall.platform.subprocess

import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.EpollEventSegment
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.writeLong
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.engine.getFdOrThrow
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.fd.ResourceRetirement
import dev.mazewall.platform.fd.Retireable
import dev.mazewall.platform.fd.close
import dev.mazewall.platform.lifecycle.MazewallInternal
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.Executor
import java.util.concurrent.ForkJoinPool
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

@MazewallInternal
public sealed interface PollerRegistration {
    public data class Pipe(
        val onReady: () -> Unit,
    ) : PollerRegistration

    public data class Socket(
        val onReady: (revents: Int) -> Unit,
    ) : PollerRegistration

    public data class PidFd(
        val onReadable: () -> Unit,
        val onFailure: (Throwable) -> Unit = {},
    ) : PollerRegistration
}

/**
 * Single unrestricted daemon `epoll` loop shared across active sandboxed subprocesses.
 *
 * Uses `eventfd` wakeup to terminate cleanly and dispatches all user-visible completions
 * on [completionExecutor] — never on the `epoll` thread.
 */
@MazewallInternal
public class SubprocessEpollPoller public constructor(
    private val engine: NativeEngine,
    private val completionExecutor: Executor = ForkJoinPool.commonPool(),
    threadName: String = "mazewall-subprocess-epoll",
) : Retireable {
    private val registrations = ConcurrentHashMap<Long, PollerRegistration>()
    private val pendingUnrestrictedTasks = ConcurrentLinkedQueue<Runnable>()
    private val nextToken = AtomicLong(FIRST_USER_TOKEN)
    private val stopped = AtomicBoolean(false)

    private val epollLock = ReentrantLock()
    private var controlArenaClosed = false
    private val controlArena: NativeArena
    private val controlEvent: EpollEventSegment
    private val epfd: FileDescriptor<FileDescriptorRole.Epoll, FdState.Open, FdOwnership.Owned>
    private val wakeupFd: FileDescriptor<FileDescriptorRole.Generic, FdState.Open, FdOwnership.Owned>
    private val pollerThread: Thread

    init {
        epfd = openEpoll(engine)
        wakeupFd = openWakeupWithRollback(engine, epfd)
        // SUPPRESSION-RATIONALE: [ownership-transfer] Poller-owned shared arena closed deterministically in closePairSafely() under epollLock.
        @Suppress("MissingUseCall")
        val allocatedControl =
            ResourceRetirement.runWithFailureRollback(
                action = {
                    val arena = NativeArena.ofShared()
                    ResourceRetirement.runWithFailureRollback(
                        action = { arena to EpollEventSegment.allocate(arena) },
                        rollback = { attempt { arena.close() } },
                    )
                },
                rollback = {
                    attempt { if (wakeupFd.isLiveForIo()) wakeupFd.close(engine.fileSystem) }
                    attempt { if (epfd.isLiveForIo()) epfd.close(engine.fileSystem) }
                },
            )
        controlArena = allocatedControl.first
        controlEvent = allocatedControl.second
        registerWakeupWithRollback()
        pollerThread =
            ResourceRetirement.runWithRollback(
                action = {
                    Thread
                        .ofPlatform()
                        .name(threadName)
                        .daemon(true)
                        .start(::runLoop)
                },
                rollback = ::closePairSafely,
            )
    }

    public fun allocateToken(): Long = nextToken.getAndIncrement()

    public fun register(
        token: Long,
        fd: FileDescriptor<*, FdState.Open, *>,
        events: Int,
        registration: PollerRegistration,
    ) {
        registrations[token] = registration
        ResourceRetirement.runWithRollback(
            action = { controlEpoll(NativeConstants.EPOLL_CTL_ADD, fd.value, events, token) },
            rollback = { registrations.remove(token, registration) },
        )
    }

    public fun rearm(
        token: Long,
        fd: FileDescriptor<*, FdState.Open, *>,
        events: Int,
    ) {
        controlEpoll(NativeConstants.EPOLL_CTL_MOD, fd.value, events, token)
    }

    /** Non-throwing `EPOLL_CTL_MOD` safe for use inside the singleton poller loop. */
    public fun tryRearm(
        token: Long,
        fd: FileDescriptor<*, FdState.Open, *>,
        events: Int,
    ): Boolean =
        epollLock.withLock {
            if (controlArenaClosed || !epfd.isLiveForIo()) return false
            controlEvent.setEvents(events)
            controlEvent.setData(token)
            engine.subprocess.epollCtl(epfd, NativeConstants.EPOLL_CTL_MOD, fd.value, controlEvent.managed) is LinuxNative.SyscallResult.Success
        }

    public fun unregister(
        token: Long,
        fd: FileDescriptor<*, FdState.Open, *>,
    ) {
        registrations.remove(token)
        if (!epfd.isLiveForIo()) return
        val result = engine.subprocess.epollCtl(epfd, NativeConstants.EPOLL_CTL_DEL, fd.value, ManagedSegment.NULL)
        if (result is LinuxNative.SyscallResult.Error &&
            result.errno != NativeConstants.ENOENT &&
            result.errno != NativeConstants.EBADF
        ) {
            result.throwErrno("epoll_ctl(DEL)")
        }
    }

    public fun dispatchCompletion(action: () -> Unit) {
        completionExecutor.execute(action)
    }

    /**
     * Enqueues cleanup/completion work to be dispatched from the unrestricted epoll thread onto
     * [completionExecutor], avoiding lazy pool worker creation on seccomp-restricted spawn threads.
     */
    public fun enqueueUnrestrictedTask(action: () -> Unit) {
        val task = Runnable(action)
        if (stopped.get()) {
            completionExecutor.execute(task)
            return
        }
        pendingUnrestrictedTasks.add(task)
        signalWakeup()
        if (stopped.get() && pendingUnrestrictedTasks.remove(task)) {
            completionExecutor.execute(task)
        }
    }

    private fun controlEpoll(
        op: Int,
        fd: Int,
        events: Int,
        token: Long,
    ) {
        epollLock.withLock {
            check(!controlArenaClosed) { "SubprocessEpollPoller is closed" }
            controlEvent.setEvents(events)
            controlEvent.setData(token)
            engine.subprocess.epollCtl(epfd, op, fd, controlEvent.managed).getOrThrow("epoll_ctl($op)")
        }
    }

    // SUPPRESSION-RATIONALE: [cleanup-boundary] Fatal poller loop exit must mark stopped, evict sharedRef, and notify registrations before rethrowing.
    @Suppress("TooGenericExceptionCaught")
    private fun runLoop() {
        var fatalExit: Throwable? = null
        try {
            NativeArena.ofConfined().use { arena ->
                val events = EpollEventSegment.allocateArray(arena, MAX_EVENTS)
                val wakeupDrainBuf = arena.allocate(WAKEUP_COUNTER_BYTES)
                while (!stopped.get()) {
                    drainPendingUnrestrictedTasks()
                    val readyCount = waitForEvents(events)
                    if (readyCount < 0) {
                        drainPendingUnrestrictedTasks()
                        return
                    }
                    dispatchReadyEvents(events, readyCount, wakeupDrainBuf)
                    drainPendingUnrestrictedTasks()
                }
                drainPendingUnrestrictedTasks()
            }
        } catch (failure: Throwable) {
            fatalExit = failure
            handleFatalLoopExit(failure)
            throw failure
        } finally {
            if (fatalExit == null && stopped.get()) {
                sharedRef.compareAndSet(this, null)
            }
        }
    }

    // SUPPRESSION-RATIONALE: [cleanup-boundary] Continue notifying all remaining registrations during fatal poller eviction.
    @Suppress("TooGenericExceptionCaught")
    private fun handleFatalLoopExit(failure: Throwable) {
        stopped.set(true)
        sharedRef.compareAndSet(this, null)
        val snapshot = ArrayList(registrations.values)
        registrations.clear()
        for (registration in snapshot) {
            when (registration) {
                is PollerRegistration.PidFd ->
                    try {
                        registration.onFailure(failure)
                    } catch (_: RuntimeException) {
                        // Continue notifying remaining registrations during fatal poller eviction.
                    }
                is PollerRegistration.Pipe ->
                    try {
                        registration.onReady()
                    } catch (_: RuntimeException) {
                        // Continue notifying remaining registrations during fatal poller eviction.
                    }
                is PollerRegistration.Socket ->
                    try {
                        registration.onReady(NativeConstants.EPOLLERR)
                    } catch (_: RuntimeException) {
                        // Continue notifying remaining registrations during fatal poller eviction.
                    }
            }
        }
        System.err.println("SubprocessEpollPoller terminated fatally and evicted shared instance: ${failure.message ?: failure.javaClass.simpleName}")
    }

    private fun waitForEvents(events: EpollEventSegment): Int {
        while (!stopped.get()) {
            when (val res = engine.subprocess.epollWait(epfd, events.managed, MAX_EVENTS, WAIT_FOREVER)) {
                is LinuxNative.SyscallResult.Success -> return res.value.toInt()
                is LinuxNative.SyscallResult.Error -> {
                    if (res.errno == NativeConstants.EINTR) continue
                    if (stopped.get() || res.errno == NativeConstants.EBADF) return -1
                    res.throwErrno("epoll_wait")
                }
            }
        }
        return -1
    }

    private fun dispatchReadyEvents(
        events: EpollEventSegment,
        readyCount: Int,
        wakeupDrainBuf: ManagedSegment,
    ) {
        for (index in 0 until readyCount) {
            val token = events.getData(index)
            if (token == WAKEUP_TOKEN) {
                drainWakeup(wakeupDrainBuf)
            } else {
                dispatchRegistration(token, events.getEvents(index))
            }
        }
    }

    // SUPPRESSION-RATIONALE: [cleanup-boundary] Isolate per-callback RuntimeExceptions so one failing registration cannot kill the shared epoll daemon.
    @Suppress("TooGenericExceptionCaught")
    private fun dispatchRegistration(
        token: Long,
        readyEvents: Int,
    ) {
        try {
            when (val registration = registrations[token]) {
                is PollerRegistration.Pipe -> registration.onReady()
                is PollerRegistration.Socket -> registration.onReady(readyEvents)
                is PollerRegistration.PidFd -> registration.onReadable()
                null -> Unit
            }
        } catch (failure: java.io.IOException) {
            System.err.println("SubprocessEpollPoller callback failed for token=$token: ${failure.message ?: failure.javaClass.simpleName}")
        } catch (failure: RuntimeException) {
            System.err.println("SubprocessEpollPoller callback failed for token=$token: ${failure.message ?: failure.javaClass.simpleName}")
        }
    }

    private fun drainWakeup(buffer: ManagedSegment) {
        var keepReading = true
        while (keepReading && !stopped.get()) {
            when (val res = engine.memory.read(wakeupFd, buffer, WAKEUP_COUNTER_BYTES)) {
                is LinuxNative.SyscallResult.Success -> if (res.value <= 0L) keepReading = false
                is LinuxNative.SyscallResult.Error -> {
                    if (res.errno == NativeConstants.EINTR) continue
                    keepReading = false
                }
            }
        }
        drainPendingUnrestrictedTasks()
    }

    // SUPPRESSION-RATIONALE: [cleanup-boundary] Isolate per-task RuntimeExceptions so one rejected completion cannot kill the shared epoll daemon.
    @Suppress("TooGenericExceptionCaught")
    private fun drainPendingUnrestrictedTasks() {
        while (true) {
            val task = pendingUnrestrictedTasks.poll() ?: return
            try {
                completionExecutor.execute(task)
            } catch (failure: RuntimeException) {
                System.err.println("SubprocessEpollPoller completion task failed: ${failure.message ?: failure.javaClass.simpleName}")
            }
        }
    }

    override fun retire() {
        val firstStop = stopped.compareAndSet(false, true)
        if (firstStop) {
            signalWakeup()
        }
        var interrupted = false
        if (Thread.currentThread() !== pollerThread && pollerThread.isAlive) {
            try {
                pollerThread.join(JOIN_TIMEOUT_MILLIS)
            } catch (_: InterruptedException) {
                interrupted = true
            }
        }
        try {
            // Avoid FD-reuse races if the poller thread is still blocked in epoll_wait.
            if (!pollerThread.isAlive || Thread.currentThread() === pollerThread) {
                closePairSafely()
            }
        } finally {
            if (interrupted) Thread.currentThread().interrupt()
        }
    }

    private fun stopForHalt(joinTimeoutMillis: Long) {
        if (stopped.compareAndSet(false, true)) {
            signalWakeup()
        }
        if (Thread.currentThread() !== pollerThread && pollerThread.isAlive && joinTimeoutMillis > 0L) {
            try {
                pollerThread.join(joinTimeoutMillis)
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
            }
        }
    }

    private fun signalWakeup() {
        if (!wakeupFd.isLiveForIo()) return
        NativeArena.ofConfined().use { arena ->
            val buf = arena.allocate(WAKEUP_COUNTER_BYTES)
            buf.writeLong(0L, 1L)
            while (true) {
                val res = engine.memory.write(wakeupFd, buf, WAKEUP_COUNTER_BYTES)
                if (res is LinuxNative.SyscallResult.Error && res.errno == NativeConstants.EINTR) continue
                return
            }
        }
    }

    private fun closePairSafely() {
        val retirement = ResourceRetirement()
        retirement.attempt { closeControlArenaSafely() }
        retirement.attempt {
            if (wakeupFd.isLiveForIo()) wakeupFd.close(engine.fileSystem)
        }
        retirement.attempt {
            if (epfd.isLiveForIo()) epfd.close(engine.fileSystem)
        }
        retirement.finish()
    }

    private fun closeControlArenaSafely() {
        epollLock.withLock {
            if (!controlArenaClosed) {
                controlArenaClosed = true
                controlArena.close()
            }
        }
    }

    private fun registerWakeupWithRollback() {
        ResourceRetirement.runWithRollback(
            action = { controlEpoll(NativeConstants.EPOLL_CTL_ADD, wakeupFd.value, NativeConstants.EPOLLIN, WAKEUP_TOKEN) },
            rollback = ::closePairSafely,
        )
    }

    public companion object {
        private const val WAKEUP_TOKEN = 0L
        private const val FIRST_USER_TOKEN = 1L
        private const val MAX_EVENTS = 64
        private const val WAIT_FOREVER = -1
        private const val WAKEUP_COUNTER_BYTES = 8L
        private const val JOIN_TIMEOUT_MILLIS = 5000L
        private const val HALT_JOIN_TIMEOUT_MILLIS = 50L

        private val sharedRef = AtomicReference<SubprocessEpollPoller?>()

        public fun shared(): SubprocessEpollPoller {
            while (true) {
                val existing = sharedRef.get()
                if (existing != null && !existing.stopped.get() && existing.pollerThread.isAlive) {
                    return existing
                }
                if (existing != null) {
                    sharedRef.compareAndSet(existing, null)
                }
                val created = SubprocessEpollPoller(LinuxNative.snapshot())
                if (sharedRef.compareAndSet(null, created)) {
                    return created
                }
                created.retire()
            }
        }

        /**
         * Closes the shared poller daemon if it was initialized in this JVM (e.g., at test-suite
         * shutdown), failing if any user registrations were left dangling.
         */
        @MazewallInternal
        public fun closeSharedIfInitialized() {
            val instance = sharedRef.getAndSet(null) ?: return
            val dangling = instance.registrations.size
            instance.retire()
            check(dangling == 0) { "SubprocessEpollPoller.shared() closed with $dangling dangling registration(s)" }
        }

        /**
         * Stops the shared poller daemon immediately before `Runtime.halt` with a short bounded
         * join, skipping FD close and dangling-registration checks because the JVM is halting.
         */
        @MazewallInternal
        public fun closeSharedForHalt(joinTimeoutMillis: Long = HALT_JOIN_TIMEOUT_MILLIS) {
            require(joinTimeoutMillis >= 0L) { "joinTimeoutMillis must be non-negative" }
            val instance = sharedRef.getAndSet(null) ?: return
            instance.stopForHalt(joinTimeoutMillis)
        }

        private fun openEpoll(engine: NativeEngine): FileDescriptor<FileDescriptorRole.Epoll, FdState.Open, FdOwnership.Owned> =
            engine.subprocess
                .epollCreate1(NativeConstants.EPOLL_CLOEXEC)
                .getFdOrThrow("epoll_create1", FileDescriptorRole.Epoll)

        private fun openWakeupWithRollback(
            engine: NativeEngine,
            epfd: FileDescriptor<FileDescriptorRole.Epoll, FdState.Open, FdOwnership.Owned>,
        ): FileDescriptor<FileDescriptorRole.Generic, FdState.Open, FdOwnership.Owned> =
            ResourceRetirement.runWithRollback(
                action = { returnEventfd(engine) },
                rollback = { epfd.close(engine.fileSystem) },
            )

        private fun returnEventfd(engine: NativeEngine): FileDescriptor<FileDescriptorRole.Generic, FdState.Open, FdOwnership.Owned> =
            engine.subprocess
                .eventfd(0, NativeConstants.EFD_CLOEXEC or NativeConstants.EFD_NONBLOCK)
                .getFdOrThrow("eventfd(wakeup)", FileDescriptorRole.Generic)
    }
}
