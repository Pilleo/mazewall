package io.mazewall.platform.subprocess

import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.ffi.memory.SigInfoSegment
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.engine.NativeEngine
import io.mazewall.platform.engine.getFdOrThrow
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.fd.ResourceRetirement
import io.mazewall.platform.fd.close
import io.mazewall.platform.process.snapshotDescendants
import java.util.Optional
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ExecutionException
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.concurrent.locks.ReentrantLock

/** Closed reap lifecycle state for a child process monitored via `pidfd_open` + `waitid`. */
internal sealed interface ReapState {
    data object Alive : ReapState

    data class Reaped(
        val exitCode: Int,
    ) : ReapState
}

/**
 * Decodes Linux `waitid(2)` `siginfo_t` exit metadata using OpenJDK-compatible semantics.
 *
 * - Normal exit (`CLD_EXITED`): low 8 bits of `si_status` (`siStatus and 0xFF`)
 * - Signal termination (`CLD_KILLED` / `CLD_DUMPED`): `128 + si_status`
 */
internal fun decodeWaitidExitCode(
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
internal class SubprocessReaper private constructor(
    private val engine: NativeEngine,
    private val poller: SubprocessEpollPoller,
    private val childPid: Int,
    private val pidfd: FileDescriptor<FileDescriptorRole.Pid, FdState.Open, FdOwnership.Owned>,
    public val processHandle: ProcessHandle?,
) {
    private val reaperLock = ReentrantLock()
    private val pidfdToken: Long = poller.allocateToken()
    private val exitFuture = CompletableFuture<Int>()

    @Volatile
    private var state: ReapState = ReapState.Alive

    public val pid: Long get() = childPid.toLong()

    fun isAlive(): Boolean = state is ReapState.Alive

    fun exitValue(): Int =
        when (val current = state) {
            ReapState.Alive -> throw IllegalThreadStateException("Process $childPid has not exited")
            is ReapState.Reaped -> current.exitCode
        }

    @Throws(InterruptedException::class)
    fun waitFor(): Int =
        try {
            exitFuture.get()
        } catch (execution: ExecutionException) {
            throw IllegalStateException("Process $childPid waitid reaper failed", execution)
        }

    @Throws(InterruptedException::class)
    fun waitFor(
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

    fun onExitFuture(): CompletableFuture<Int> = exitFuture

    fun destroy() {
        signalLocked(NativeConstants.SIGTERM, killGroupAndDescendants = false)
    }

    fun destroyForcibly() {
        signalLocked(NativeConstants.SIGKILL, killGroupAndDescendants = true)
    }

    /** Test/poller hook invoked when `pidfd` becomes readable in `epoll`. */
    internal fun onPidfdReadable() {
        var reapedCode: Int? = null
        withReaperLock {
            if (state !is ReapState.Alive) return@withReaperLock
            reapedCode = tryReapLocked()
        }
        reapedCode?.let { code ->
            poller.dispatchCompletion { exitFuture.complete(code) }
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
                            poller.rearm(pidfdToken, pidfd.value, NativeConstants.EPOLLIN or NativeConstants.EPOLLONESHOT)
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
        withReaperLock {
            if (state is ReapState.Reaped) return@withReaperLock
            val sigRes = engine.subprocess.pidfdSendSignal(pidfd, signal)
            if (sigRes is LinuxNative.SyscallResult.Error && sigRes.errno != NativeConstants.ESRCH) {
                sigRes.throwErrno("pidfd_send_signal($signal)")
            }
            if (killGroupAndDescendants) {
                val pgrpRes = engine.process.kill(-childPid, signal)
                if (pgrpRes is LinuxNative.SyscallResult.Error && pgrpRes.errno != NativeConstants.ESRCH) {
                    pgrpRes.throwErrno("kill(-$childPid, $signal)")
                }
                processHandle?.snapshotDescendants()?.forEach { descendant ->
                    descendant.destroyForcibly()
                }
            }
        }
    }

    private fun withReaperLock(block: () -> Unit) {
        val acquired =
            try {
                reaperLock.tryLock(REAPER_LOCK_TIMEOUT_SECONDS, TimeUnit.SECONDS)
            } catch (interrupted: InterruptedException) {
                Thread.currentThread().interrupt()
                error("Interrupted acquiring subprocess reaper lock for pid $childPid (${interrupted.message ?: interrupted.javaClass.simpleName})")
            }
        check(acquired) { "Timed out acquiring subprocess reaper lock for pid $childPid" }
        try {
            block()
        } finally {
            reaperLock.unlock()
        }
    }

    private fun unregisterAndClosePidfd() {
        poller.unregister(pidfdToken, pidfd.value)
        if (pidfd.isLiveForIo()) {
            pidfd.close(engine.fileSystem)
        }
    }

    private fun registerPidfd() {
        poller.register(
            pidfdToken,
            pidfd.value,
            NativeConstants.EPOLLIN or NativeConstants.EPOLLONESHOT,
            PollerRegistration.PidFd(::onPidfdReadable),
        )
    }

    companion object {
        private const val REAPER_LOCK_TIMEOUT_SECONDS = 5L

        fun attach(
            engine: NativeEngine,
            poller: SubprocessEpollPoller,
            childPid: Int,
            handleLookup: (Long) -> Optional<ProcessHandle> = ProcessHandle::of,
        ): SubprocessReaper {
            val pidfd = openPidfd(engine, childPid)
            val handle = handleLookup(childPid.toLong()).orElse(null)
            val reaper = SubprocessReaper(engine, poller, childPid, pidfd, handle)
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
        ): FileDescriptor<FileDescriptorRole.Pid, FdState.Open, FdOwnership.Owned> = engine.process.pidfdOpen(childPid, 0).getFdOrThrow("pidfd_open($childPid)", FileDescriptorRole.Pid)
    }
}
