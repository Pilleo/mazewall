@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.seccomp

import io.mazewall.ffi.NativeConstants
import io.mazewall.platform.seccomp.BpfInstruction
import io.mazewall.platform.seccomp.BpfSimulator
import io.mazewall.platform.syscall.Arch
import io.mazewall.platform.syscall.Syscall
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.MethodSource
import java.util.stream.Stream

internal class SealedSpawnerSeccompComposerTest {
    private val hostTarget = ProtectedProcessTarget(tgid = 2222, pgid = 3333)

    private companion object {
        const val PROT_READ = 0x1L
        const val PROT_WRITE = 0x2L
        const val PROT_EXEC = 0x4L
        const val MAP_PRIVATE = 0x02L
        const val MAP_ANONYMOUS = 0x20L
        const val CLONE_VM_VFORK_SIGCHLD = 0x00004111L
        const val CLONE_THREAD = 0x00010000L
        const val CLONE_NEWUSER = 0x10000000L
        const val SIGCHLD = 17L
        const val HIGH_WORD_SPOOF = 1L shl 32

        @JvmStatic
        fun arches(): Stream<Arch> = Stream.of(Arch.AMD64, Arch.AARCH64)
    }

    private fun eperm(): Int = NativeConstants.SECCOMP_RET_ERRNO or NativeConstants.EPERM

    private fun enosys(): Int = NativeConstants.SECCOMP_RET_ERRNO or NativeConstants.ENOSYS

    private fun simulate(
        instructions: List<BpfInstruction>,
        arch: Arch,
        syscall: Syscall,
        vararg args: Long,
    ): Int? {
        val nr = syscall.numberFor(arch)
        if (nr < 0) return null
        val fullArgs = LongArray(6) { idx -> args.getOrElse(idx) { 0L } }
        return BpfSimulator.simulate(instructions, nr, arch.audit, fullArgs)
    }

    @ParameterizedTest
    @MethodSource("arches")
    fun `enforces PR_SET_DUMPABLE denial, W^X mmap and mprotect, clone rules, and host signal protection`(arch: Arch) {
        val insns =
            SealedSpawnerSeccompComposer
                .compile(
                    arch = arch,
                    hostTarget = hostTarget,
                    allowTcpConnect = false,
                    allowDynamicSharedLibs = false,
                    allowChildFork = false,
                ).instructions

        // Wrong arch rejected
        val wrongArch = if (arch == Arch.AMD64) Arch.AARCH64 else Arch.AMD64
        assertEquals(NativeConstants.SECCOMP_RET_KILL_PROCESS, BpfSimulator.simulate(insns, Syscall.GETPID.numberFor(arch), wrongArch.audit))

        // prctl allows only safe options; PR_SET_DUMPABLE / PR_SET_MM / PR_SET_PTRACER blocked
        assertEquals(NativeConstants.SECCOMP_RET_ALLOW, simulate(insns, arch, Syscall.PRCTL, NativeConstants.PR_GET_DUMPABLE.toLong()))
        assertEquals(NativeConstants.SECCOMP_RET_ALLOW, simulate(insns, arch, Syscall.PRCTL, NativeConstants.PR_GET_NO_NEW_PRIVS.toLong()))
        assertEquals(NativeConstants.SECCOMP_RET_ALLOW, simulate(insns, arch, Syscall.PRCTL, NativeConstants.PR_SET_SECCOMP.toLong()))
        assertEquals(eperm(), simulate(insns, arch, Syscall.PRCTL, NativeConstants.PR_SET_DUMPABLE.toLong(), 1L))
        assertEquals(eperm(), simulate(insns, arch, Syscall.PRCTL, NativeConstants.PR_SET_PTRACER.toLong(), 0L))
        assertEquals(eperm(), simulate(insns, arch, Syscall.PRCTL, NativeConstants.PR_SET_MM.toLong(), 0L))

        // Static-only W^X blocks all PROT_EXEC mmap & mprotect (and non-zero argHi(2))
        assertEquals(NativeConstants.SECCOMP_RET_ALLOW, simulate(insns, arch, Syscall.MMAP, 0L, 4096L, PROT_READ or PROT_WRITE, MAP_PRIVATE or MAP_ANONYMOUS))
        assertEquals(eperm(), simulate(insns, arch, Syscall.MMAP, 0L, 4096L, PROT_READ or PROT_EXEC, MAP_PRIVATE))
        assertEquals(eperm(), simulate(insns, arch, Syscall.MPROTECT, 0L, 4096L, PROT_READ or PROT_EXEC))
        assertEquals(eperm(), simulate(insns, arch, Syscall.PKEY_MPROTECT, 0L, 4096L, PROT_EXEC))
        assertEquals(eperm(), simulate(insns, arch, Syscall.MMAP, 0L, 4096L, HIGH_WORD_SPOOF or PROT_READ, MAP_PRIVATE or MAP_ANONYMOUS))
        assertEquals(eperm(), simulate(insns, arch, Syscall.MPROTECT, 0L, 4096L, HIGH_WORD_SPOOF or PROT_READ))
        assertEquals(eperm(), simulate(insns, arch, Syscall.PKEY_MPROTECT, 0L, 4096L, HIGH_WORD_SPOOF or PROT_READ))
        // personality(READ_IMPLIES_EXEC) unconditionally denied
        assertEquals(eperm(), simulate(insns, arch, Syscall.PERSONALITY, 0x0400000L))

        // clone3 -> ENOSYS; clone permits CLONE_THREAD and CLONE_VM|CLONE_VFORK only when !allowChildFork
        assertEquals(enosys(), simulate(insns, arch, Syscall.CLONE3, 0L))
        assertEquals(NativeConstants.SECCOMP_RET_ALLOW, simulate(insns, arch, Syscall.CLONE, CLONE_THREAD))
        assertEquals(NativeConstants.SECCOMP_RET_ALLOW, simulate(insns, arch, Syscall.CLONE, CLONE_VM_VFORK_SIGCHLD))
        assertEquals(eperm(), simulate(insns, arch, Syscall.CLONE, SIGCHLD))
        assertEquals(eperm(), simulate(insns, arch, Syscall.CLONE, CLONE_NEWUSER))
        if (Syscall.FORK.numberFor(arch) >= 0) {
            assertEquals(eperm(), simulate(insns, arch, Syscall.FORK))
        }

        // execveat(AT_EMPTY_PATH) blocked; normal execveat allowed
        assertEquals(eperm(), simulate(insns, arch, Syscall.EXECVEAT, 3L, 0L, 0L, 0L, NativeConstants.AT_EMPTY_PATH.toLong()))
        assertEquals(NativeConstants.SECCOMP_RET_ALLOW, simulate(insns, arch, Syscall.EXECVEAT, -100L, 0L, 0L, 0L, 0L))

        // Host PID/PGID signaling blocked (including kill(0) process-group broadcast) while helper child PID signaling allowed
        assertEquals(eperm(), simulate(insns, arch, Syscall.KILL, hostTarget.tgid.toLong(), 9L))
        assertEquals(eperm(), simulate(insns, arch, Syscall.KILL, (-hostTarget.pgid).toLong(), 9L))
        assertEquals(eperm(), simulate(insns, arch, Syscall.KILL, 0L, 9L))
        assertEquals(eperm(), simulate(insns, arch, Syscall.KILL, -1L, 9L))
        assertEquals(NativeConstants.SECCOMP_RET_ALLOW, simulate(insns, arch, Syscall.KILL, 99999L, 9L))
        assertEquals(eperm(), simulate(insns, arch, Syscall.TGKILL, hostTarget.tgid.toLong(), 1L, 9L))

        // Extra hardening syscalls (metadata mutation + SysV/POSIX IPC) blocked
        for (extra in io.mazewall.platform.syscall.SyscallGroups.EXTRA_HARDENING_ALL) {
            val nr = extra.numberFor(arch)
            if (nr >= 0) {
                assertEquals(eperm(), BpfSimulator.simulate(insns, nr, arch.audit), "Expected EPERM for ${extra.linuxName} on ${arch.name}")
            }
        }

        // Sockets blocked when !allowTcpConnect except UNIX stream/seqpacket socketpair
        assertEquals(eperm(), simulate(insns, arch, Syscall.SOCKET, NativeConstants.AF_INET.toLong(), NativeConstants.SOCK_STREAM.toLong(), 0L))
        assertEquals(eperm(), simulate(insns, arch, Syscall.CONNECT, 4L, 0L, 16L))
        assertEquals(NativeConstants.SECCOMP_RET_ALLOW, simulate(insns, arch, Syscall.SOCKETPAIR, NativeConstants.AF_UNIX.toLong(), NativeConstants.SOCK_SEQPACKET.toLong(), 0L))
        assertEquals(NativeConstants.SECCOMP_RET_ALLOW, simulate(insns, arch, Syscall.SENDMSG, 3L, 0L, 0L))
    }

    @ParameterizedTest
    @MethodSource("arches")
    fun `dynamic-lib mode allows file-backed RX mmap while still blocking RWX and anonymous PROT_EXEC and allows TCP only when requested`(arch: Arch) {
        val insns =
            SealedSpawnerSeccompComposer
                .compile(
                    arch = arch,
                    hostTarget = hostTarget,
                    allowTcpConnect = true,
                    allowDynamicSharedLibs = true,
                    allowChildFork = true,
                ).instructions

        // File-backed RX mmap (ld-linux.so) allowed
        assertEquals(NativeConstants.SECCOMP_RET_ALLOW, simulate(insns, arch, Syscall.MMAP, 0L, 4096L, PROT_READ or PROT_EXEC, MAP_PRIVATE))
        // RWX, anonymous RX, and non-zero flags high word still blocked
        assertEquals(eperm(), simulate(insns, arch, Syscall.MMAP, 0L, 4096L, PROT_READ or PROT_WRITE or PROT_EXEC, MAP_PRIVATE))
        assertEquals(eperm(), simulate(insns, arch, Syscall.MMAP, 0L, 4096L, PROT_READ or PROT_EXEC, MAP_PRIVATE or MAP_ANONYMOUS))
        assertEquals(eperm(), simulate(insns, arch, Syscall.MMAP, 0L, 4096L, PROT_READ or PROT_EXEC, HIGH_WORD_SPOOF or MAP_PRIVATE))
        assertEquals(eperm(), simulate(insns, arch, Syscall.PERSONALITY, 0x0400000L))
        // TCP stream allowed, UDP/bind/listen blocked
        assertEquals(NativeConstants.SECCOMP_RET_ALLOW, simulate(insns, arch, Syscall.SOCKET, NativeConstants.AF_INET.toLong(), NativeConstants.SOCK_STREAM.toLong(), 0L))
        assertEquals(NativeConstants.SECCOMP_RET_ALLOW, simulate(insns, arch, Syscall.CONNECT, 4L, 0L, 16L))
        assertEquals(eperm(), simulate(insns, arch, Syscall.SOCKET, NativeConstants.AF_INET.toLong(), NativeConstants.SOCK_DGRAM.toLong(), 0L))
        assertEquals(eperm(), simulate(insns, arch, Syscall.BIND, 4L, 0L, 16L))
        assertEquals(NativeConstants.SECCOMP_RET_ALLOW, simulate(insns, arch, Syscall.CLONE, SIGCHLD))
    }

    @Test
    fun `rejects invalid protected targets`() {
        assertThrows<IllegalArgumentException> { ProtectedProcessTarget(0, 1) }
        assertThrows<IllegalArgumentException> { ProtectedProcessTarget(1, -1) }
    }

    @ParameterizedTest
    @MethodSource("arches")
    fun `blocks pidfd_send_signal unconditionally and filters pidfd_open against host and helper`(arch: Arch) {
        val helperTarget = ProtectedProcessTarget(4321, 4321)
        val insns =
            SealedSpawnerSeccompComposer
                .compile(
                    arch = arch,
                    hostTarget = hostTarget,
                    allowTcpConnect = false,
                    allowDynamicSharedLibs = false,
                    allowChildFork = false,
                    helperTarget = helperTarget,
                ).instructions

        // PIDFD_SEND_SIGNAL is unconditionally EPERM (even on dup'd hostPidfd)
        assertEquals(eperm(), simulate(insns, arch, Syscall.PIDFD_SEND_SIGNAL, 3L, 9L, 0L, 0L))
        // PIDFD_OPEN denies host, helper, 0, negative, and nonzero high 32-bit PIDs
        assertEquals(eperm(), simulate(insns, arch, Syscall.PIDFD_OPEN, hostTarget.tgid.toLong(), 0L))
        assertEquals(eperm(), simulate(insns, arch, Syscall.PIDFD_OPEN, helperTarget.tgid.toLong(), 0L))
        assertEquals(eperm(), simulate(insns, arch, Syscall.PIDFD_OPEN, 0L, 0L))
        assertEquals(eperm(), simulate(insns, arch, Syscall.PIDFD_OPEN, -1L, 0L))
        assertEquals(eperm(), simulate(insns, arch, Syscall.PIDFD_OPEN, (1L shl 32) or 99999L, 0L))
        // Legitimate child PID remains allowed
        assertEquals(NativeConstants.SECCOMP_RET_ALLOW, simulate(insns, arch, Syscall.PIDFD_OPEN, 99999L, 0L))
    }
}
