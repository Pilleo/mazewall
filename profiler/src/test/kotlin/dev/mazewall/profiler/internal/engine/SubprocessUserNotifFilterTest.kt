package dev.mazewall.profiler.internal.engine

import dev.mazewall.ffi.NativeConstants
import dev.mazewall.platform.seccomp.BpfSimulator
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.Syscall
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test

class SubprocessUserNotifFilterTest {
    @Test
    fun `traps observed syscalls and io_uring while allowing benign syscalls and rejecting x32`() {
        val arch = Arch.AMD64
        val program = SubprocessUserNotifFilter.compile(arch)

        val trappedSyscalls =
            listOf(
                Syscall.OPENAT,
                Syscall.OPENAT2,
                Syscall.EXECVE,
                Syscall.EXECVEAT,
                Syscall.SOCKET,
                Syscall.CONNECT,
                Syscall.BIND,
                Syscall.IO_URING_SETUP,
                Syscall.IO_URING_ENTER,
                Syscall.IO_URING_REGISTER,
            )
        for (trapped in trappedSyscalls) {
            val verdict = BpfSimulator.simulate(program.instructions, syscallNr = trapped.numberFor(arch), arch = arch)
            assertEquals(NativeConstants.SECCOMP_RET_USER_NOTIF, verdict, "Expected USER_NOTIF for ${trapped.name}")
        }

        for (allowed in listOf(Syscall.READ, Syscall.WRITE, Syscall.FUTEX, Syscall.FSTATAT, Syscall.STATX, Syscall.READLINKAT, Syscall.CLONE)) {
            val verdict = BpfSimulator.simulate(program.instructions, syscallNr = allowed.numberFor(arch), arch = arch)
            assertEquals(NativeConstants.SECCOMP_RET_ALLOW, verdict, "Expected ALLOW for ${allowed.name}")
        }

        val x32Verdict = BpfSimulator.simulate(program.instructions, syscallNr = Syscall.READ.numberFor(arch), auditToken = 0x40000000)
        assertEquals(NativeConstants.SECCOMP_RET_KILL_PROCESS, x32Verdict)
    }
}
