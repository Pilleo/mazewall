package dev.mazewall.platform.seccomp

import dev.mazewall.platform.lifecycle.SyscallNumber
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.Syscall
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs

class SupervisedSyscallTest {
    @Test
    fun `parses AMD64 supervised syscalls`() {
        val open = assertIs<SupervisedSyscall.Open.Plain>(SupervisedSyscall.parse(Arch.AUDIT_ARCH_X86_64, Arch.AMD64[Syscall.OPEN]))
        assertEquals(SupervisedKind.Open, open.kind)
        assertEquals(Arch.AMD64, open.arch)

        assertIs<SupervisedSyscall.Open.At>(SupervisedSyscall.parse(Arch.AMD64, SyscallNumber(Arch.AMD64[Syscall.OPENAT])))
        assertIs<SupervisedSyscall.Open.At2>(SupervisedSyscall.parse(Arch.AMD64, SyscallNumber(Arch.AMD64[Syscall.OPENAT2])))
        assertIs<SupervisedSyscall.Connect>(SupervisedSyscall.parse(Arch.AMD64, SyscallNumber(Arch.AMD64[Syscall.CONNECT])))
        assertIs<SupervisedSyscall.Accept.Plain>(SupervisedSyscall.parse(Arch.AMD64, SyscallNumber(Arch.AMD64[Syscall.ACCEPT])))
        assertIs<SupervisedSyscall.Accept.Accept4>(SupervisedSyscall.parse(Arch.AMD64, SyscallNumber(Arch.AMD64[Syscall.ACCEPT4])))
        assertIs<SupervisedSyscall.Exec.Execve>(SupervisedSyscall.parse(Arch.AMD64, SyscallNumber(Arch.AMD64[Syscall.EXECVE])))
        assertIs<SupervisedSyscall.Exec.Execveat>(SupervisedSyscall.parse(Arch.AMD64, SyscallNumber(Arch.AMD64[Syscall.EXECVEAT])))
        assertIs<SupervisedSyscall.Spawn.Fork>(SupervisedSyscall.parse(Arch.AMD64, SyscallNumber(Arch.AMD64[Syscall.FORK])))
        assertIs<SupervisedSyscall.Spawn.Vfork>(SupervisedSyscall.parse(Arch.AMD64, SyscallNumber(Arch.AMD64[Syscall.VFORK])))
        assertIs<SupervisedSyscall.Unknown>(SupervisedSyscall.parse(Arch.AMD64, SyscallNumber(Arch.AMD64[Syscall.ACCESS])))
        assertIs<SupervisedSyscall.Unknown>(SupervisedSyscall.parse(Arch.AMD64, SyscallNumber(Arch.AMD64[Syscall.FACCESSAT])))
        assertIs<SupervisedSyscall.Unknown>(SupervisedSyscall.parse(Arch.AMD64, SyscallNumber(Arch.AMD64[Syscall.FACCESSAT2])))
        assertEquals(SupervisedKind.Unknown, SupervisedKind.classify(SyscallNumber(Arch.AMD64[Syscall.ACCESS]), Arch.AMD64))
        assertEquals(SupervisedKind.Unknown, SupervisedKind.classify(SyscallNumber(Arch.AMD64[Syscall.FACCESSAT]), Arch.AMD64))
        assertEquals(SupervisedKind.Unknown, SupervisedKind.classify(SyscallNumber(Arch.AMD64[Syscall.FACCESSAT2]), Arch.AMD64))
        assertIs<SupervisedSyscall.Spawn.Clone>(SupervisedSyscall.parse(Arch.AMD64, SyscallNumber(Arch.AMD64[Syscall.CLONE])))
    }

    @Test
    fun `parses AARCH64 supervised syscalls and never matches unavailable -1`() {
        assertIs<SupervisedSyscall.Open.At>(SupervisedSyscall.parse(Arch.AUDIT_ARCH_AARCH64, Arch.AARCH64[Syscall.OPENAT]))
        assertIs<SupervisedSyscall.Connect>(SupervisedSyscall.parse(Arch.AARCH64, SyscallNumber(Arch.AARCH64[Syscall.CONNECT])))
        assertIs<SupervisedSyscall.Spawn.Clone>(SupervisedSyscall.parse(Arch.AARCH64, SyscallNumber(Arch.AARCH64[Syscall.CLONE])))

        assertEquals(-1, Arch.AARCH64[Syscall.OPEN])
        assertEquals(-1, Arch.AARCH64[Syscall.FORK])
        assertEquals(-1, Arch.AARCH64[Syscall.VFORK])
        val unknown = assertIs<SupervisedSyscall.Unknown>(SupervisedSyscall.parse(Arch.AARCH64, SyscallNumber(-1)))
        assertEquals(SupervisedKind.Unknown, unknown.kind)
        assertIs<SupervisedSyscall.Unknown>(SupervisedSyscall.parse(Arch.AMD64, SyscallNumber(999)))
    }
}
