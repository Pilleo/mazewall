package dev.mazewall.platform.subprocess

import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.SigInfoSegment
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.engine.getFdOrThrow
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.fd.ResourceRetirement
import dev.mazewall.platform.fd.close
import dev.mazewall.platform.lifecycle.MazewallInternal
import dev.mazewall.platform.lifecycle.Pid
import dev.mazewall.platform.process.collectDescendantPidsFast
import dev.mazewall.platform.process.snapshotDescendants
import java.util.Optional
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ExecutionException
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.concurrent.locks.ReentrantLock

/** Closed reap lifecycle state for a child process monitored via `pidfd_open` + `waitid`. */
@MazewallInternal
public sealed interface ReapState {
    public data object Alive : ReapState

    public data class Reaped(
        val exitCode: Int,
    ) : ReapState

    public data object Detached : ReapState
}

/**
 * Decodes Linux `waitid(2)` `siginfo_t` exit metadata using OpenJDK-compatible semantics.
 *
 * - Normal exit (`CLD_EXITED`): low 8 bits of `si_status` (`siStatus and 0xFF`)
 * - Signal termination (`CLD_KILLED` / `CLD_DUMPED`): `128 + si_status`
 */
@MazewallInternal
public fun decodeWaitidExitCode(
    siCode: Int,
    siStatus: Int,
): Int =
    when (siCode) {
        NativeConstants.CLD_EXITED -> siStatus and EXIT_CODE_MASK
        NativeConstants.CLD_KILLED, NativeConstants.CLD_DUMPED -> SIGNAL_EXIT_OFFSET + siStatus
        else -> SIGNAL_EXIT_OFFSET + siStatus
    }

private const val EXIT_CODE_MASK = 0xFF
private const val SIGNAL_EXIT_OFFSET = 128

/**
 * Unrestricted `pidfd_open` + `epoll` + `waitid(P_PIDFD)` process reaper.
 *
 * Eagerly captures [processHandle] before `waitid` can reap [childPid], protects signal
 * delivery against PGID reuse via [reaperLock], and completes [exitFuture] on the poller's
 * off-reactor executor.
 */
@MazewallInternal
public class SubprocessReaper private constructor(
    private val engine: NativeEngine,
    private val poller: SubprocessEpollPoller,
    private val childPid: Int,
    private val pidfd: FileDescriptor<FileDescriptorRole.Pid, FdState.Open, FdOwnership.Owned>,
    public val processHandle: ProcessHandle?,
    private val useKillForDirectSignal: Boolean = false,
    private val descendantCollector: (Int) -> List<Int>? = ::collectDescendantPidsFast,
) {
    private val reaperLock = ReentrantLock()
    private val pidfdToken: Long = poller.allocateToken()
    private val exitFuture = CompletableFuture<Int>()

    @Volatile
    private var state: ReapState = ReapState.Alive

    public val pid: Long get() = childPid.toLong()

    public fun isAlive(): Boolean = state is ReapState.Alive

    public fun exitValue(): Int =
        when (val current = state) {
            ReapState.Alive -> throw IllegalThreadStateException("Process $childPid has not exited")
            is ReapState.Reaped -> current.exitCode
            ReapState.Detached -> error("Process $childPid reaper was detached")
        }

    @Throws(InterruptedException::class)
    public fun waitFor(): Int =
        try {
            exitFuture.get()
        } catch (execution: ExecutionException) {
            throw IllegalStateException("Process $childPid waitid reaper failed", execution)
        }

    @Throws(InterruptedException::class)
    public fun waitFor(
        timeout: Long,
        unit: TimeUnit,
    ): Boolean {
        if (state is ReapState.Reaped) return true
        return try {
            exitFuture.get(timeout, unit)
            true
        } catch (_: TimeoutException) {
            false
        } catch (execution: ExecutionException) {
            throw IllegalStateException("Process $childPid waitid reaper failed", execution)
        }
    }

    public fun onExitFuture(): CompletableFuture<Int> = exitFuture

    public fun destroy() {
        signalLocked(NativeConstants.SIGTERM, killGroupAndDescendants = false)
    }

    public fun destroyForcibly() {
        signalLocked(NativeConstants.SIGKILL, killGroupAndDescendants = true)
    }

    /**
     * Detaches this reaper from a live child without signaling it, unregistering its `pidfd`
     * from the poller and closing the owned descriptor.
     */
    public fun detach() {
        var detached = false
        try {
            withReaperLock {
                if (state is ReapState.Alive) {
                    state = ReapState.Detached
                    detached = true
                    unregisterAndClosePidfd()
                }
            }
        } finally {
            if (detached) {
                exitFuture.completeExceptionally(
                    IllegalStateException("SubprocessReaper detached for parent-pinned process $childPid"),
                )
            }
        }
    }

    /**
     * Test/poller hook invoked when `pidfd` becomes readable in `epoll`.
     *
     * SUPPRESSION-RATIONALE: [cleanup-boundary] Re-arm transient lock timeouts and fail exitFuture terminally on any other failure so waitFor() never deadlocks.
     */
    @Suppress("TooGenericExceptionCaught")
    public fun onPidfdReadable() {
        var reapedCode: Int? = null
        try {
            withReaperLock {
                if (state !is ReapState.Alive) return@withReaperLock
                reapedCode = tryReapLocked()
            }
        } catch (failure: RuntimeException) {
            handleReadableFailure(failure)
            return
        } catch (failure: Error) {
            failTerminally(failure)
            throw failure
        }
        reapedCode?.let { code ->
            poller.dispatchCompletion { exitFuture.complete(code) }
        }
    }

    private fun handleReadableFailure(failure: RuntimeException) {
        if (state !is ReapState.Alive) return
        if (failure is IllegalStateException && failure.message?.startsWith("Timed out acquiring subprocess reaper lock") == true) {
            val rearmed = poller.tryRearm(pidfdToken, pidfd, NativeConstants.EPOLLIN or NativeConstants.EPOLLONESHOT)
            if (rearmed) return
        }
        failTerminally(failure)
    }

    // SUPPRESSION-RATIONALE: [cleanup-boundary] Best-effort unregister/close of pidfd while preserving the terminal failure on exitFuture.
    @Suppress("TooGenericExceptionCaught")
    private fun failTerminally(failure: Throwable) {
        var closeAttempted = false
        try {
            if (reaperLock.tryLock()) {
                try {
                    if (state is ReapState.Alive) {
                        state = ReapState.Reaped(-1)
                        closeAttempted = true
                        unregisterAndClosePidfd()
                    }
                } finally {
                    reaperLock.unlock()
                }
            }
        } finally {
            if (!closeAttempted) {
                try {
                    poller.unregister(pidfdToken, pidfd)
                } catch (_: RuntimeException) {
                    // Best-effort unregister during terminal reaper failure.
                }
                if (pidfd.isLiveForIo()) {
                    try {
                        pidfd.close(engine.fileSystem)
                    } catch (_: RuntimeException) {
                        // Preserve original terminal failure on exitFuture.
                    }
                }
            }
            exitFuture.completeExceptionally(failure)
        }
    }

    private fun tryReapLocked(): Int? {
        NativeArena.ofConfined().use { arena ->
            val siginfo = SigInfoSegment.allocate(arena)
            val options = NativeConstants.WEXITED or NativeConstants.WNOHANG
            while (true) {
                when (val res = engine.subprocess.waitidPidfd(pidfd, siginfo.managed, options)) {
                    is LinuxNative.SyscallResult.Success -> {
                        val reapedPid = siginfo.getSiPid()
                        if (reapedPid == 0) {
                            poller.rearm(pidfdToken, pidfd, NativeConstants.EPOLLIN or NativeConstants.EPOLLONESHOT)
                            return null
                        }
                        val code = decodeWaitidExitCode(siginfo.getSiCode(), siginfo.getSiStatus())
                        state = ReapState.Reaped(code)
                        unregisterAndClosePidfd()
                        return code
                    }
                    is LinuxNative.SyscallResult.Error -> {
                        if (res.errno == NativeConstants.EINTR) continue
                        res.throwErrno("waitid(P_PIDFD, pid=$childPid)")
                    }
                }
            }
        }
    }

    private fun signalLocked(
        signal: Int,
        killGroupAndDescendants: Boolean,
    ) {
        if (state !is ReapState.Alive) return
        // Collect descendants before taking reaperLock so /proc traversal never starves onPidfdReadable().
        val descendantPids =
            if (killGroupAndDescendants) {
                descendantCollector(childPid)
            } else {
                null
            }
        var signaled = false
        withReaperLock {
            if (state !is ReapState.Alive) return@withReaperLock
            deliverDirectSignal(signal)
            if (killGroupAndDescendants) {
                val pgrpRes = engine.process.kill(-childPid, signal)
                if (pgrpRes is LinuxNative.SyscallResult.Error && pgrpRes.errno != NativeConstants.ESRCH) {
                    pgrpRes.throwErrno("kill(-$childPid, $signal)")
                }
            }
            signaled = true
        }
        if (signaled && killGroupAndDescendants) {
            killDescendantsOutsideLock(descendantPids, signal)
        }
    }

    private fun killDescendantsOutsideLock(
        descendantPids: List<Int>?,
        signal: Int,
    ) {
        if (descendantPids != null) {
            for (descPid in descendantPids) {
                val res = engine.process.kill(descPid, signal)
                if (res is LinuxNative.SyscallResult.Error && res.errno != NativeConstants.ESRCH) {
                    res.throwErrno("kill($descPid, $signal)")
                }
            }
        } else {
            processHandle?.snapshotDescendants()?.forEach { descendant ->
                descendant.destroyForcibly()
            }
        }
    }

    private fun deliverDirectSignal(signal: Int) {
        val sigRes =
            if (useKillForDirectSignal) {
                engine.process.kill(childPid, signal)
            } else {
                engine.subprocess.pidfdSendSignal(pidfd, signal)
            }
        if (sigRes is LinuxNative.SyscallResult.Error && sigRes.errno != NativeConstants.ESRCH) {
            sigRes.throwErrno(if (useKillForDirectSignal) "kill($childPid, $signal)" else "pidfd_send_signal($signal)")
        }
    }

    private fun withReaperLock(block: () -> Unit) {
        val deadlineNanos = System.nanoTime() + TimeUnit.SECONDS.toNanos(REAPER_LOCK_TIMEOUT_SECONDS)
        var wasInterrupted = Thread.interrupted()
        var acquired = false
        try {
            while (!acquired) {
                val remainingNanos = deadlineNanos - System.nanoTime()
                if (remainingNanos <= 0L) break
                try {
                    acquired = reaperLock.tryLock(remainingNanos, TimeUnit.NANOSECONDS)
                } catch (_: InterruptedException) {
                    wasInterrupted = true
                }
            }
            check(acquired) { "Timed out acquiring subprocess reaper lock for pid $childPid" }
            block()
        } finally {
            if (acquired) {
                reaperLock.unlock()
            }
            if (wasInterrupted) {
                Thread.currentThread().interrupt()
            }
        }
    }

    private fun unregisterAndClosePidfd() {
        val retirement = ResourceRetirement()
        retirement.attempt { poller.unregister(pidfdToken, pidfd) }
        retirement.attempt {
            if (pidfd.isLiveForIo()) {
                pidfd.close(engine.fileSystem)
            }
        }
        retirement.finish()
    }

    private fun registerPidfd() {
        poller.register(
            pidfdToken,
            pidfd,
            NativeConstants.EPOLLIN or NativeConstants.EPOLLONESHOT,
            PollerRegistration.PidFd(
                onReadable = ::onPidfdReadable,
                onFailure = ::failTerminally,
            ),
        )
    }

    public companion object {
        private const val REAPER_LOCK_TIMEOUT_SECONDS = 5L

        public fun attach(
            engine: NativeEngine,
            poller: SubprocessEpollPoller,
            childPid: Int,
            useKillForDirectSignal: Boolean = false,
            descendantCollector: (Int) -> List<Int>? = ::collectDescendantPidsFast,
            handleLookup: (Long) -> Optional<ProcessHandle> = ProcessHandle::of,
        ): SubprocessReaper {
            val pidfd = openPidfd(engine, childPid)
            val handle =
                ResourceRetirement.runWithRollback(
                    action = { handleLookup(childPid.toLong()).orElse(null) },
                    rollback = {
                        if (pidfd.isLiveForIo()) {
                            pidfd.close(engine.fileSystem)
                        }
                    },
                )
            val reaper = SubprocessReaper(engine, poller, childPid, pidfd, handle, useKillForDirectSignal, descendantCollector)
            return ResourceRetirement.runWithRollback(
                action = {
                    reaper.registerPidfd()
                    reaper
                },
                rollback = { reaper.unregisterAndClosePidfd() },
            )
        }

        private fun openPidfd(
            engine: NativeEngine,
            childPid: Int,
        ): FileDescriptor<FileDescriptorRole.Pid, FdState.Open, FdOwnership.Owned> = engine.process.pidfdOpen(Pid(childPid), 0).getFdOrThrow("pidfd_open($childPid)", FileDescriptorRole.Pid)
    }
}
