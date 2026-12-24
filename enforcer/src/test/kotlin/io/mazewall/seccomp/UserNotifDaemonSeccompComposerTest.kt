package io.mazewall.seccomp

import io.mazewall.ffi.NativeConstants
import io.mazewall.platform.seccomp.BpfInstruction
import io.mazewall.platform.seccomp.BpfSimulator
import io.mazewall.platform.syscall.Arch
import io.mazewall.platform.syscall.ExtraHardeningSyscallGroups
import io.mazewall.platform.syscall.Syscall
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.MethodSource
import java.util.stream.Stream

internal class UserNotifDaemonSeccompComposerTest {
    private val hostTarget = ProtectedProcessTarget(tgid = 2222, pgid = 3333)

    private companion object {
        const val CLONE_THREAD = 0x00010000L
        const val CLONE_NEWUSER = 0x10000000L
        const val SIGCHLD = 17L

        @JvmStatic
        fun archAndRoles(): Stream<Pair<Arch, UserNotifDaemonRole>> =
            Stream
                .of(Arch.AMD64, Arch.AARCH64)
                .flatMap { arch -> UserNotifDaemonRole.entries.stream().map { role -> arch to role } }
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
    @MethodSource("archAndRoles")
    fun `enforces role ceiling, 64-bit-safe ioctl allowlist, clone rules, and host signal protection`(case: Pair<Arch, UserNotifDaemonRole>) {
        val (arch, role) = case
        val insns = UserNotifDaemonSeccompComposer.compile(arch, role, hostTarget.tgid, hostTarget.pgid).instructions

        // Wrong arch killed
        val wrongArch = if (arch == Arch.AMD64) Arch.AARCH64 else Arch.AMD64
        assertEquals(NativeConstants.SECCOMP_RET_KILL_PROCESS, BpfSimulator.simulate(insns, Syscall.GETPID.numberFor(arch), wrongArch.audit))

        // Always-denied attack surface
        for (denied in listOf(
            Syscall.EXECVE,
            Syscall.EXECVEAT,
            Syscall.IO_URING_SETUP,
            Syscall.MEMFD_CREATE,
            Syscall.PTRACE,
            Syscall.PROCESS_VM_WRITEV,
            Syscall.SOCKET,
            Syscall.BIND,
            Syscall.LISTEN,
            Syscall.UNLINKAT,
            Syscall.RENAMEAT2,
        )) {
            assertEquals(eperm(), simulate(insns, arch, denied), "Expected EPERM for $denied in ${role.name} on ${arch.name}")
        }

        // Extra hardening syscalls denied
        for (extra in ExtraHardeningSyscallGroups.ALL) {
            val nr = extra.numberFor(arch)
            if (nr >= 0) {
                assertEquals(eperm(), BpfSimulator.simulate(insns, nr, arch.audit), "Expected EPERM for ${extra.kernelName} in ${role.name} on ${arch.name}")
            }
        }

        // Role-specific capabilities
        val expectedVmReadv = if (role.allowProcessVmReadv) NativeConstants.SECCOMP_RET_ALLOW else eperm()
        assertEquals(expectedVmReadv, simulate(insns, arch, Syscall.PROCESS_VM_READV))

        val expectedAccept4 = if (role.allowAccept) NativeConstants.SECCOMP_RET_ALLOW else eperm()
        assertEquals(expectedAccept4, simulate(insns, arch, Syscall.ACCEPT4))

        val expectedConnect = if (role.allowConnect) NativeConstants.SECCOMP_RET_ALLOW else eperm()
        assertEquals(expectedConnect, simulate(insns, arch, Syscall.CONNECT))

        val expectedTraceeAuthority = if (role.allowTraceeAuthority) NativeConstants.SECCOMP_RET_ALLOW else eperm()
        assertEquals(expectedTraceeAuthority, simulate(insns, arch, Syscall.PIDFD_OPEN))
        assertEquals(expectedTraceeAuthority, simulate(insns, arch, Syscall.PIDFD_GETFD))

        val expectedSendMsg = if (role.allowSendMsg) NativeConstants.SECCOMP_RET_ALLOW else eperm()
        assertEquals(expectedSendMsg, simulate(insns, arch, Syscall.SENDMSG))

        // 64-bit-safe ioctl allowlist (high 32 bits must be zero)
        assertEquals(NativeConstants.SECCOMP_RET_ALLOW, simulate(insns, arch, Syscall.IOCTL, 3L, NativeConstants.FIONREAD.toLong()))
        assertEquals(eperm(), simulate(insns, arch, Syscall.IOCTL, 3L, NativeConstants.FIONREAD.toLong() or (1L shl 32)))
        assertEquals(eperm(), simulate(insns, arch, Syscall.IOCTL, 3L, NativeConstants.FIOASYNC.toLong()))

        val expectedNotif = if (role.allowUserNotifIoctls) NativeConstants.SECCOMP_RET_ALLOW else eperm()
        assertEquals(expectedNotif, simulate(insns, arch, Syscall.IOCTL, 3L, NativeConstants.SECCOMP_IOCTL_NOTIF_RECV))
        assertEquals(expectedNotif, simulate(insns, arch, Syscall.IOCTL, 3L, NativeConstants.SECCOMP_IOCTL_NOTIF_SEND))
        assertEquals(expectedNotif, simulate(insns, arch, Syscall.IOCTL, 3L, NativeConstants.SECCOMP_IOCTL_NOTIF_ID_VALID))
        assertEquals(eperm(), simulate(insns, arch, Syscall.IOCTL, 3L, NativeConstants.SECCOMP_IOCTL_NOTIF_RECV or (1L shl 32)))

        val expectedAddFd = if (role.allowAddFd) NativeConstants.SECCOMP_RET_ALLOW else eperm()
        assertEquals(expectedAddFd, simulate(insns, arch, Syscall.IOCTL, 3L, NativeConstants.SECCOMP_IOCTL_NOTIF_ADDFD))

        // prctl allows PR_GET_DUMPABLE, blocks PR_SET_DUMPABLE
        assertEquals(NativeConstants.SECCOMP_RET_ALLOW, simulate(insns, arch, Syscall.PRCTL, NativeConstants.PR_GET_DUMPABLE.toLong()))
        assertEquals(eperm(), simulate(insns, arch, Syscall.PRCTL, NativeConstants.PR_SET_DUMPABLE.toLong(), 1L))

        // clone3 -> ENOSYS; clone permits only CLONE_THREAD without namespace flags
        assertEquals(enosys(), simulate(insns, arch, Syscall.CLONE3, 0L))
        assertEquals(NativeConstants.SECCOMP_RET_ALLOW, simulate(insns, arch, Syscall.CLONE, CLONE_THREAD))
        assertEquals(eperm(), simulate(insns, arch, Syscall.CLONE, SIGCHLD))
        assertEquals(eperm(), simulate(insns, arch, Syscall.CLONE, CLONE_NEWUSER))
        assertEquals(eperm(), simulate(insns, arch, Syscall.CLONE, CLONE_THREAD or (1L shl 32)))

        // Protected host signal rules
        assertEquals(eperm(), simulate(insns, arch, Syscall.KILL, hostTarget.tgid.toLong(), 9L))
        assertEquals(eperm(), simulate(insns, arch, Syscall.KILL, (-hostTarget.pgid).toLong(), 9L))
        assertEquals(eperm(), simulate(insns, arch, Syscall.KILL, 0L, 9L))
        assertEquals(eperm(), simulate(insns, arch, Syscall.KILL, -1L, 9L))
        assertEquals(eperm(), simulate(insns, arch, Syscall.TGKILL, hostTarget.tgid.toLong(), 1L, 9L))

        // Roles without Landlock enforce read-only open/openat via BPF (plus openat2 EPERM)
        // because Landlock's hook_ptrace_access_check blocks cross-domain /proc/<pid>/ns/* and process_vm_readv.
        if (role.enforceReadOnlyOpenInBpf) {
            assertEquals(NativeConstants.SECCOMP_RET_ALLOW, simulate(insns, arch, Syscall.OPENAT, -100L, 0L, 0L))
            assertEquals(
                NativeConstants.SECCOMP_RET_ALLOW,
                simulate(insns, arch, Syscall.OPENAT, -100L, 0L, NativeConstants.O_CLOEXEC.toLong()),
            )
            for (writeFlag in listOf(
                NativeConstants.O_WRONLY,
                NativeConstants.O_RDWR,
                NativeConstants.O_CREAT,
                NativeConstants.O_TRUNC,
                NativeConstants.O_APPEND,
            )) {
                assertEquals(
                    eperm(),
                    simulate(insns, arch, Syscall.OPENAT, -100L, 0L, writeFlag.toLong()),
                    "Expected EPERM for OPENAT flag $writeFlag on ${arch.name}",
                )
            }
            if (arch == Arch.AMD64) {
                assertEquals(NativeConstants.SECCOMP_RET_ALLOW, simulate(insns, arch, Syscall.OPEN, 0L, 0L))
                assertEquals(eperm(), simulate(insns, arch, Syscall.OPEN, 0L, NativeConstants.O_WRONLY.toLong()))
                assertEquals(eperm(), simulate(insns, arch, Syscall.OPEN, 0L, NativeConstants.O_CREAT.toLong()))
            }
            assertEquals(eperm(), simulate(insns, arch, Syscall.OPENAT2, -100L, 0L, 0L, 24L))
        }
    }
}
