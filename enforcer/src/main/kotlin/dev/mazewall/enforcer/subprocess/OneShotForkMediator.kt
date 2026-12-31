package dev.mazewall.enforcer.subprocess

import dev.mazewall.ffi.Layouts
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.readInt
import dev.mazewall.ffi.memory.readLong
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.fd.ResourceRetirement
import dev.mazewall.platform.fd.close
import dev.mazewall.platform.lifecycle.Tid
import dev.mazewall.platform.seccomp.UserNotifReply
import dev.mazewall.platform.seccomp.UserNotifReplyResult
import dev.mazewall.platform.seccomp.daemon.ReceiveOutcome
import dev.mazewall.platform.seccomp.daemon.UserNotifReceive
import dev.mazewall.platform.subprocess.PollerRegistration
import dev.mazewall.platform.subprocess.SubprocessEpollPoller
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.Syscall
import java.io.Closeable
import java.util.concurrent.atomic.AtomicBoolean

/**
 * One-shot ephemeral `SECCOMP_RET_USER_NOTIF` mediator for `denyChildProcessFork`.
 *
 * Services the listener FD on [SubprocessEpollPoller] with zero tracee memory reads:
 * - Allows `clone(CLONE_VM | CLONE_VFORK)` **only** once when `notif.pid == spawnerTid`.
 *   `consumed` is set strictly when `SECCOMP_IOCTL_NOTIF_SEND` returns `0` (`Sent`),
 *   preserving signal-restart (`ENOENT` / `ERESTARTSYS`) liveness.
 * - When [gateInitialExec] is `true` (no `extraExecutables`), also allows the child's
 *   single initial `execve`/`execveat` once (`notif.pid != spawnerTid && !execConsumed`).
 * - Replies `-EPERM` to every other notification.
 * - [close] unregisters and closes `notifFd` immediately when `posix_spawn` returns (0 steady-state FDs).
 */
internal class OneShotForkMediator private constructor(
    private val engine: NativeEngine,
    private val poller: SubprocessEpollPoller,
    private val token: Long,
    private val notifFd: OwnedNotifFd,
    private val spawnerTid: Tid,
    private val cloneNr: Int,
    private val execveNr: Int,
    private val execveatNr: Int,
    private val setpgidNr: Int,
    private val gateInitialExec: Boolean,
) : Closeable,
    () -> Unit {
    private val lock = Any()
    private val closed = AtomicBoolean(false)
    private var cloneConsumed: Boolean = false
    private var setpgidConsumed: Boolean = false
    private var execConsumed: Boolean = false

    override fun invoke() {
        onReadable()
    }

    internal fun isCloneConsumed(): Boolean = synchronized(lock) { cloneConsumed }

    internal fun isExecConsumed(): Boolean = synchronized(lock) { execConsumed }

    internal fun onReadable() {
        synchronized(lock) {
            if (closed.get() || !notifFd.isLiveForIo()) return
            NativeArena.ofConfined().use { arena ->
                val notifBuf = arena.allocate(Layouts.SECCOMP_NOTIF)
                val respBuf = arena.allocate(Layouts.SECCOMP_NOTIF_RESP)
                while (!closed.get() && notifFd.isLiveForIo()) {
                    when (UserNotifReceive.receiveOne(engine.raw, notifFd, notifBuf)) {
                        ReceiveOutcome.Received -> handleNotification(notifBuf, respBuf)
                        ReceiveOutcome.NotReady,
                        ReceiveOutcome.RetryAfterPoll,
                        ReceiveOutcome.Closed,
                        is ReceiveOutcome.Failed,
                        -> return
                    }
                }
            }
        }
    }

    private fun handleNotification(
        notifBuf: dev.mazewall.ffi.memory.ManagedSegment,
        respBuf: dev.mazewall.ffi.memory.ManagedSegment,
    ) {
        val notifId = notifBuf.readLong(Layouts.SECCOMP_NOTIF_ID_OFFSET)
        val notifPid = notifBuf.readInt(Layouts.SECCOMP_NOTIF_PID_OFFSET)
        val syscallNr = notifBuf.readInt(Layouts.SECCOMP_NOTIF_NR_OFFSET)
        val isSpawner = notifPid == spawnerTid.value

        if (tryAllowOneShot(syscallNr, isSpawner, respBuf, notifId)) {
            return
        }
        UserNotifReply.encodeError(respBuf, notifId, NativeConstants.EPERM)
        val _ = UserNotifReply.send(engine.raw, notifFd, respBuf)
    }

    private fun tryAllowOneShot(
        syscallNr: Int,
        isSpawner: Boolean,
        respBuf: dev.mazewall.ffi.memory.ManagedSegment,
        notifId: Long,
    ): Boolean =
        when {
            syscallNr == cloneNr && isSpawner && !cloneConsumed -> {
                if (sendContinue(respBuf, notifId)) cloneConsumed = true
                true
            }
            syscallNr == setpgidNr && !isSpawner && !setpgidConsumed -> {
                if (sendContinue(respBuf, notifId)) setpgidConsumed = true
                true
            }
            gateInitialExec && isExecSyscall(syscallNr) && !isSpawner && !execConsumed -> {
                if (sendContinue(respBuf, notifId)) execConsumed = true
                true
            }
            else -> false
        }

    private fun isExecSyscall(syscallNr: Int): Boolean = syscallNr == execveNr || syscallNr == execveatNr

    private fun sendContinue(
        respBuf: dev.mazewall.ffi.memory.ManagedSegment,
        notifId: Long,
    ): Boolean {
        UserNotifReply.encodeContinue(respBuf, notifId)
        return UserNotifReply.send(engine.raw, notifFd, respBuf) is UserNotifReplyResult.Sent
    }

    override fun close() {
        if (!closed.compareAndSet(false, true)) return
        synchronized(lock) {
            val retirement = ResourceRetirement()
            retirement.attempt { poller.unregister(token, notifFd) }
            retirement.attempt {
                if (notifFd.isLiveForIo()) {
                    notifFd.close(engine.fileSystem)
                }
            }
            retirement.finish()
        }
    }

    companion object {
        fun register(
            engine: NativeEngine,
            poller: SubprocessEpollPoller,
            notifFd: OwnedNotifFd,
            spawnerTid: Tid,
            arch: Arch,
            gateInitialExec: Boolean,
        ): OneShotForkMediator {
            val token = poller.allocateToken()
            val mediator =
                OneShotForkMediator(
                    engine = engine,
                    poller = poller,
                    token = token,
                    notifFd = notifFd,
                    spawnerTid = spawnerTid,
                    cloneNr = Syscall.CLONE.numberFor(arch),
                    execveNr = Syscall.EXECVE.numberFor(arch),
                    execveatNr = Syscall.EXECVEAT.numberFor(arch),
                    setpgidNr = Syscall.SETPGID.numberFor(arch),
                    gateInitialExec = gateInitialExec,
                )
            poller.register(
                token = token,
                fd = notifFd,
                events = NativeConstants.EPOLLIN,
                registration = PollerRegistration.Pipe(mediator),
            )
            return mediator
        }
    }
}
