package io.mazewall.platform.subprocess

import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.memory.EpollEventSegment
import io.mazewall.ffi.memory.ManagedSegment
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.ffi.memory.writeLong
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.engine.NativeEngine
import io.mazewall.platform.engine.getFdOrThrow
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.fd.ResourceRetirement
import io.mazewall.platform.fd.close
import io.mazewall.platform.lifecycle.MazewallInternal
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.Executor
import java.util.concurrent.ForkJoinPool
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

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
) : AutoCloseable {
    private val registrations = ConcurrentHashMap<Long, PollerRegistration>()
    private val pendingUnrestrictedTasks = ConcurrentLinkedQueue<Runnable>()
    private val nextToken = AtomicLong(FIRST_USER_TOKEN)
    private val stopped = AtomicBoolean(false)

    private val epfd: FileDescriptor<FileDescriptorRole.Epoll, FdState.Open, FdOwnership.Owned>
    private val wakeupFd: FileDescriptor<FileDescriptorRole.Generic, FdState.Open, FdOwnership.Owned>
    private val pollerThread: Thread

    init {
        epfd = openEpoll(engine)
        wakeupFd = openWakeupWithRollback(engine, epfd)
        registerWakeupWithRollback()
        pollerThread = Thread
            .ofPlatform()
            .name(threadName)
            .daemon(true)
            .start(::runLoop)
    }

    public fun allocateToken(): Long = nextToken.getAndIncrement()

    public fun register(
        token: Long,
        fd: Int,
        events: Int,
        registration: PollerRegistration,
    ) {
        registrations[token] = registration
        ResourceRetirement.runWithRollback(
            action = { controlEpoll(NativeConstants.EPOLL_CTL_ADD, fd, events, token) },
            rollback = { registrations.remove(token, registration) },
        )
    }

    public fun rearm(
        token: Long,
        fd: Int,
        events: Int,
    ) {
        controlEpoll(NativeConstants.EPOLL_CTL_MOD, fd, events, token)
    }

    /** Non-throwing `EPOLL_CTL_MOD` safe for use inside the singleton poller loop. */
    public fun tryRearm(
        token: Long,
        fd: Int,
        events: Int,
    ): Boolean {
        if (!epfd.isLiveForIo()) return false
        return NativeArena.ofConfined().use { arena ->
            val ev = EpollEventSegment.allocate(arena)
            ev.setEvents(events)
            ev.setData(token)
            engine.subprocess.epollCtl(epfd, NativeConstants.EPOLL_CTL_MOD, fd, ev.managed) is LinuxNative.SyscallResult.Success
        }
    }

    public fun unregister(
        token: Long,
        fd: Int,
    ) {
        registrations.remove(token)
        if (!epfd.isLiveForIo()) return
        val result = engine.subprocess.epollCtl(epfd, NativeConstants.EPOLL_CTL_DEL, fd, ManagedSegment.NULL)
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
        NativeArena.ofConfined().use { arena ->
            val ev = EpollEventSegment.allocate(arena)
            ev.setEvents(events)
            ev.setData(token)
            engine.subprocess.epollCtl(epfd, op, fd, ev.managed).getOrThrow("epoll_ctl($op)")
        }
    }

    private fun runLoop() {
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
                when (val registration = registrations[token]) {
                    is PollerRegistration.Pipe -> registration.onReady()
                    is PollerRegistration.Socket -> registration.onReady(events.getEvents(index))
                    is PollerRegistration.PidFd -> registration.onReadable()
                    null -> Unit
                }
            }
        }
    }

    private fun drainWakeup(buffer: ManagedSegment) {
        var keepReading = true
        while (keepReading) {
            when (val res = engine.memory.read(wakeupFd, buffer, WAKEUP_COUNTER_BYTES)) {
                is LinuxNative.SyscallResult.Success -> continue
                is LinuxNative.SyscallResult.Error -> {
                    if (res.errno == NativeConstants.EINTR) continue
                    keepReading = false
                }
            }
        }
        drainPendingUnrestrictedTasks()
    }

    private fun drainPendingUnrestrictedTasks() {
        while (true) {
            val task = pendingUnrestrictedTasks.poll() ?: return
            completionExecutor.execute(task)
        }
    }

    override fun close() {
        if (!stopped.compareAndSet(false, true)) return
        signalWakeup()
        if (Thread.currentThread() !== pollerThread) {
            pollerThread.join(JOIN_TIMEOUT_MILLIS)
        }
        closePairSafely()
    }

    private fun signalWakeup() {
        if (!wakeupFd.isLiveForIo()) return
        NativeArena.ofConfined().use { arena ->
            val buf = arena.allocate(WAKEUP_COUNTER_BYTES)
            buf.writeLong(0L, 1L)
            engine.memory.write(wakeupFd, buf, WAKEUP_COUNTER_BYTES)
        }
    }

    private fun closePairSafely() {
        val retirement = ResourceRetirement()
        retirement.attempt {
            if (wakeupFd.isLiveForIo()) wakeupFd.close(engine.fileSystem)
        }
        retirement.attempt {
            if (epfd.isLiveForIo()) epfd.close(engine.fileSystem)
        }
        retirement.finish()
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

        private val sharedInstance: SubprocessEpollPoller by lazy {
            SubprocessEpollPoller(LinuxNative.snapshot())
        }

        public fun shared(): SubprocessEpollPoller = sharedInstance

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
