package dev.mazewall.enforcer.internal.supervisor

import dev.mazewall.enforcer.api.*
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.engine.NativeProcess
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.lifecycle.*
import dev.mazewall.platform.process.*
import dev.mazewall.platform.seccomp.SeccompNotification
import dev.mazewall.platform.seccomp.SupervisedKind
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.syscall.*
import dev.mazewall.platform.syscall.Arch
import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path

/** Host-safe native contracts use only this process and owned temporary files; no filter is installed. */
class TraceeAuthorityNativeContractTest {
    @TempDir lateinit var root: Path

    @Test
    fun `captured open honors authorization flags and descriptor ownership`() {
        val target = Files.writeString(root.resolve("target"), "captured contents")
        NativeArena.ofConfined().use { arena ->
            with(arena) {
            val notification = notification(Arch.current()[Syscall.OPENAT], longArrayOf(-100, arena.allocateFrom(target.toString()).address(), NativeConstants.O_CLOEXEC.toLong(), 0, 0, 0))
            TraceeProcAuthority.capture(notification.pid, LinuxNative).retireAfter { authority ->
                assertEquals(notification.pid, authority.task.tid)
                assertEquals(ProcessHandle.current().pid().toInt(), authority.task.tgid)
                val execution = TraceeAuthorityExecution(LinuxNative, authority, notification, emptyList())
                val snapshot = execution.prepare()
                assertEquals(SupervisorRoute.AskJvm, snapshot.route)
                assertEquals(target.toRealPath().toString(), snapshot.resolvedPath)
                assertEquals(SupervisorReplyEffect.Error(13), execution.execute(TraceeAuthorityDecision(SupervisorRoute.Abort(13, "policy"), null)))
                val opened = assertInstanceOf(SupervisorReplyEffect.AddFdAndReply::class.java, execution.execute(TraceeAuthorityDecision(SupervisorRoute.InjectFd, null)))
                val descriptor = opened.descriptor.handle.value
                opened.descriptor.retireAfter {
                    assertEquals("captured contents", Files.readString(Path.of("/proc/self/fd/$descriptor")))
                    assertEquals(NativeConstants.O_CLOEXEC, opened.flags.value)
                }
                assertFalse(Files.exists(Path.of("/proc/self/fd/$descriptor")))
            }
        }
        }
    }

    @Test
    fun `missing bypass target is denied before descriptor injection`() {
        NativeArena.ofConfined().use { arena ->
            with(arena) {
            val target = root.resolve("missing.class")
            val notification = notification(Arch.current()[Syscall.OPENAT], longArrayOf(-100, arena.allocateFrom(target.toString()).address(), 0, 0, 0, 0))
            TraceeProcAuthority.capture(notification.pid, LinuxNative).retireAfter { authority ->
                val execution = TraceeAuthorityExecution(LinuxNative, authority, notification, listOf(root.toString()))
                val route = assertInstanceOf(SupervisorRoute.Abort::class.java, execution.prepare().route)
                assertEquals(NativeConstants.EPERM, route.errno)
            }
        }
        }
    }

    @Test
    fun `exec fails closed with EPERM without opening executable or scanning proc maps`() {
        NativeArena.ofConfined().use { arena ->
            with(arena) {
            val notification = notification(Arch.current()[Syscall.EXECVE], longArrayOf(arena.allocateFrom("/bin/true").address(), 12, 13, 0, 0, 0))
            TraceeProcAuthority.capture(notification.pid, LinuxNative).retireAfter { authority ->
                val execution = TraceeAuthorityExecution(LinuxNative, authority, notification, emptyList())
                assertEquals(SupervisorRoute.AskJvm, execution.prepare().route)
                val denied = assertInstanceOf(
                    SupervisorReplyEffect.Error::class.java,
                    execution.execute(TraceeAuthorityDecision(SupervisorRoute.Abort(NativeConstants.EPERM, "exec supervision unsupported via USER_NOTIF"), null)),
                )
                assertEquals(NativeConstants.EPERM, denied.errno)
            }
        }
        }
    }

    @Test
    fun `scalar spawn alone accepts continue while unknown and pointer routes deny it`() {
        NativeArena.ofConfined().use { arena ->
            with(arena) {
            TraceeProcAuthority.capture(LinuxNative.process.gettid().value, LinuxNative).retireAfter { authority ->
                for (nr in listOf(Arch.current()[Syscall.CLONE], Int.MAX_VALUE, Arch.current()[Syscall.ACCEPT4])) {
                    val execution = TraceeAuthorityExecution(LinuxNative, authority, notification(nr, LongArray(6)), emptyList())
                    val prepared = execution.prepare()
                    if (nr == Int.MAX_VALUE) {
                        assertInstanceOf(SupervisorRoute.Abort::class.java, prepared.route)
                    } else {
                        assertEquals(SupervisorRoute.AskJvm, prepared.route)
                    }
                    val continued = nr == Arch.current()[Syscall.CLONE] || nr == Arch.current()[Syscall.ACCEPT4]
                    assertEquals(
                        if (continued) SupervisorReplyEffect.Continue else SupervisorReplyEffect.Error(),
                        execution.execute(TraceeAuthorityDecision(SupervisorRoute.Continue, null)),
                    )
                }
            }
        }
        }
    }

    @Test
    fun `approved accept continues in the tracee and denial stays terminal`() {
        NativeArena.ofConfined().use { arena ->
            with(arena) {
                TraceeProcAuthority.capture(LinuxNative.process.gettid().value, LinuxNative).retireAfter { authority ->
                    verifyAcceptDecisions(arena, authority)
                    verifyNonAcceptRefusesContinue(arena, authority)
                }
            }
        }
    }

    private fun verifyAcceptDecisions(
        arena: NativeArena,
        authority: TraceeProcAuthority,
    ) {
        for (nr in listOf(Arch.current()[Syscall.ACCEPT], Arch.current()[Syscall.ACCEPT4])) {
            for (peer in longArrayOf(0, 1)) {
                verifyAcceptCase(arena, authority, nr, peer)
            }
        }
    }

    private fun verifyAcceptCase(
        arena: NativeArena,
        authority: TraceeProcAuthority,
        nr: Int,
        peer: Long,
    ) {
        with(arena) {
            val execution = TraceeAuthorityExecution(LinuxNative, authority, notification(nr, longArrayOf(-1, peer, 0, 0, 0, 0)), emptyList())
            assertEquals(SupervisorRoute.AskJvm, execution.prepare().route)
            for (verdict in listOf(JvmVerdict.Allow, JvmVerdict.InjectFd)) {
                val decided = TraceeAuthorityDecisionPolicy.evaluate(SupervisorRoute.AskJvm, SupervisorNotificationRouter.evaluateJvm(SupervisedKind.Accept, verdict))
                assertEquals(SupervisorRoute.Continue, decided)
                assertEquals(SupervisorReplyEffect.Continue, execution.execute(TraceeAuthorityDecision(decided, null)))
            }
            val denied = TraceeAuthorityDecisionPolicy.evaluate(SupervisorRoute.AskJvm, SupervisorNotificationRouter.evaluateJvm(SupervisedKind.Accept, JvmVerdict.Deny(1)))
            assertEquals(SupervisorReplyEffect.Error(1), execution.execute(TraceeAuthorityDecision(denied, null)))
        }
    }

    private fun verifyNonAcceptRefusesContinue(
        arena: NativeArena,
        authority: TraceeProcAuthority,
    ) {
        with(arena) {
            for ((kind, nr) in listOf(
                SupervisedKind.Open to Arch.current()[Syscall.OPENAT],
                SupervisedKind.Connect to Arch.current()[Syscall.CONNECT],
                SupervisedKind.Exec to Arch.current()[Syscall.EXECVE],
                SupervisedKind.Unknown to Int.MAX_VALUE,
            )) {
                val execution = TraceeAuthorityExecution(LinuxNative, authority, notification(nr, LongArray(6)), emptyList())
                val decided = TraceeAuthorityDecisionPolicy.evaluate(SupervisorRoute.AskJvm, SupervisorNotificationRouter.evaluateJvm(kind, JvmVerdict.Allow))
                assertEquals(SupervisorReplyEffect.Error(), execution.execute(TraceeAuthorityDecision(SupervisorRoute.Continue, null)))
                assertNotEquals(SupervisorRoute.Continue, decided)
            }
        }
    }

    @Test
    fun `unsupported accept output and invalid path fail before descriptor import`() {
        NativeArena.ofConfined().use { arena ->
            with(arena) {
            TraceeProcAuthority.capture(LinuxNative.process.gettid().value, LinuxNative).retireAfter { authority ->
                val accept = TraceeAuthorityExecution(LinuxNative, authority, notification(Arch.current()[Syscall.ACCEPT4], longArrayOf(-1, 1, 0, 0, 0, 0)), emptyList())
                accept.prepare()
                assertEquals(SupervisorReplyEffect.Continue, accept.execute(TraceeAuthorityDecision(SupervisorRoute.InjectFd, null)))
                val open = TraceeAuthorityExecution(LinuxNative, authority, notification(Arch.current()[Syscall.OPENAT], longArrayOf(-100, 0, 0, 0, 0, 0)), emptyList())
                assertInstanceOf(SupervisorRoute.Abort::class.java, open.prepare().route)
                assertEquals(14, assertThrows(TraceeAuthorityFailure::class.java) { authority.readPath(1) }.errno)
                assertEquals(9, assertThrows(TraceeAuthorityFailure::class.java) { authority.directory(TraceeDirFd(Int.MIN_VALUE)) }.errno)
                assertSame(authority.directory(TraceeDirFd.CurrentWorkingDirectory), authority.directory(TraceeDirFd.CurrentWorkingDirectory))
            }
        }
        }
    }

    @Test
    fun `unsupported thread pidfd makes authority capture fail closed`() {
        val tid = LinuxNative.process.gettid().value
        val process = object : NativeProcess by LinuxNative.process {
            override fun pidfdOpen(
                pid: dev.mazewall.platform.lifecycle.Pid,
                flags: Int,
            ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                assertEquals(tid, pid.value)
                assertEquals(NativeConstants.PIDFD_THREAD, flags)
                return LinuxNative.SyscallResult.Error(NativeConstants.EINVAL, -1)
            }
        }
        val engine = object : NativeEngine by LinuxNative {
            override val process: NativeProcess = process
        }

        NativeArena.ofConfined().use { arena ->
            val failure = assertThrows(TraceeAuthorityFailure::class.java) {
                with(arena) { TraceeProcAuthority.capture(tid, engine) }
            }
            assertEquals(NativeConstants.EINVAL, failure.errno)
        }
    }

    private fun notification(
        nr: Int,
        args: LongArray,
    ) = SeccompNotification(42, LinuxNative.process.gettid().value, Arch.current().audit, nr, args)
}
