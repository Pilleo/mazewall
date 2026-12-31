package dev.mazewall.seccomp

import dev.mazewall.ffi.NativeConstants
import dev.mazewall.platform.seccomp.BpfInstruction
import dev.mazewall.platform.seccomp.BpfSimulator
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.Syscall
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Test
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.MethodSource
import java.util.stream.Stream

internal class PortalWorkerSeccompComposerTest {
    private val selfPid = 7777

    private companion object {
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

    @Test
    fun `rejects non-positive selfPid`() {
        assertThrows(IllegalArgumentException::class.java) {
            PortalWorkerSeccompComposer.compile(Arch.AMD64, 0)
        }
        assertThrows(IllegalArgumentException::class.java) {
            PortalWorkerSeccompComposer.compile(Arch.AMD64, -1)
        }
    }

    @ParameterizedTest
    @MethodSource("arches")
    fun `enforces self-TGID-only signals and closes fcntl and ioctl async-signal bypasses`(arch: Arch) {
        val insns = PortalWorkerSeccompComposer.compile(arch, selfPid).instructions

        val wrongArch = if (arch == Arch.AMD64) Arch.AARCH64 else Arch.AMD64
        assertEquals(
            NativeConstants.SECCOMP_RET_KILL_PROCESS,
            BpfSimulator.simulate(insns, Syscall.GETPID.numberFor(arch), wrongArch.audit),
        )

        // self kill / tgkill allowed
        assertEquals(NativeConstants.SECCOMP_RET_ALLOW, simulate(insns, arch, Syscall.KILL, selfPid.toLong(), 9L))
        assertEquals(NativeConstants.SECCOMP_RET_ALLOW, simulate(insns, arch, Syscall.TGKILL, selfPid.toLong(), selfPid.toLong(), 15L))

        // foreign, group, broadcast, and 64-bit upper-word spoofed kills denied
        val spoofedHigh = (1L shl 32) or selfPid.toLong()
        assertEquals(eperm(), simulate(insns, arch, Syscall.KILL, 12345L, 9L))
        assertEquals(eperm(), simulate(insns, arch, Syscall.KILL, 0L, 9L))
        assertEquals(eperm(), simulate(insns, arch, Syscall.KILL, -1L, 9L))
        assertEquals(eperm(), simulate(insns, arch, Syscall.KILL, -7777L, 9L))
        assertEquals(eperm(), simulate(insns, arch, Syscall.KILL, spoofedHigh, 9L))
        assertEquals(eperm(), simulate(insns, arch, Syscall.TGKILL, 12345L, 12345L, 9L))
        assertEquals(eperm(), simulate(insns, arch, Syscall.TGKILL, spoofedHigh, selfPid.toLong(), 9L))
        assertEquals(eperm(), simulate(insns, arch, Syscall.TKILL, selfPid.toLong(), 9L))
        assertEquals(eperm(), simulate(insns, arch, Syscall.PIDFD_SEND_SIGNAL, 3L, 9L, 0L, 0L))
        assertEquals(eperm(), simulate(insns, arch, Syscall.RT_SIGQUEUEINFO, selfPid.toLong(), 9L, 0L))
        simulate(insns, arch, Syscall.RT_TGSIGQUEUEINFO, selfPid.toLong(), selfPid.toLong(), 9L)?.let {
            assertEquals(eperm(), it)
        }

        // fcntl: safe commands allowed, async signal ownership, file locking, and F_SETFL denied
        assertEquals(NativeConstants.SECCOMP_RET_ALLOW, simulate(insns, arch, Syscall.FCNTL, 3L, NativeConstants.F_GETFL.toLong(), 0L))
        assertEquals(NativeConstants.SECCOMP_RET_ALLOW, simulate(insns, arch, Syscall.FCNTL, 3L, NativeConstants.F_SETFD.toLong(), NativeConstants.FD_CLOEXEC.toLong()))
        for (deniedCmd in listOf(
            NativeConstants.F_SETOWN,
            NativeConstants.F_SETSIG,
            NativeConstants.F_SETOWN_EX,
            NativeConstants.F_SETLEASE,
            NativeConstants.F_NOTIFY,
            NativeConstants.F_SETLK,
            NativeConstants.F_SETLKW,
            NativeConstants.F_OFD_SETLK,
            NativeConstants.F_OFD_SETLKW,
            NativeConstants.F_SETFL,
        )) {
            assertEquals(eperm(), simulate(insns, arch, Syscall.FCNTL, 3L, deniedCmd.toLong(), selfPid.toLong()), "fcntl cmd=$deniedCmd must be denied")
            assertEquals(
                eperm(),
                simulate(insns, arch, Syscall.FCNTL, 3L, (1L shl 32) or deniedCmd.toLong(), selfPid.toLong()),
                "fcntl cmd=$deniedCmd with upper bits must be denied",
            )
        }
        assertEquals(eperm(), simulate(insns, arch, Syscall.FCNTL, 3L, NativeConstants.F_SETFL.toLong(), NativeConstants.O_NONBLOCK))
        assertEquals(
            eperm(),
            simulate(insns, arch, Syscall.FCNTL, 3L, NativeConstants.F_SETFL.toLong(), NativeConstants.O_ASYNC.toLong() or NativeConstants.O_NONBLOCK),
        )
        assertEquals(eperm(), simulate(insns, arch, Syscall.FLOCK, 3L, 2L))

        // ioctl: strict allowlist allows safe terminal/socket queries and blocks FIOSETOWN/SIOCSPGRP/FIOASYNC/unknown
        for (allowedReq in listOf(NativeConstants.TCGETS, NativeConstants.FIONREAD, NativeConstants.FIONBIO, NativeConstants.FIOCLEX)) {
            assertEquals(NativeConstants.SECCOMP_RET_ALLOW, simulate(insns, arch, Syscall.IOCTL, 3L, allowedReq.toLong(), 0L))
        }
        assertEquals(eperm(), simulate(insns, arch, Syscall.IOCTL, 3L, NativeConstants.FIOSETOWN.toLong(), 0L))
        assertEquals(eperm(), simulate(insns, arch, Syscall.IOCTL, 3L, NativeConstants.SIOCSPGRP.toLong(), 0L))
        assertEquals(eperm(), simulate(insns, arch, Syscall.IOCTL, 3L, NativeConstants.FIOASYNC.toLong(), 0L))
        assertEquals(eperm(), simulate(insns, arch, Syscall.IOCTL, 3L, (1L shl 32) or NativeConstants.FIONREAD.toLong(), 0L))
        assertEquals(eperm(), simulate(insns, arch, Syscall.IOCTL, 3L, 0x9999L, 0L))
    }

    @ParameterizedTest
    @MethodSource("arches")
    fun `allows thread clone, JVM floor, and self resources while blocking escape and FS mutation syscalls`(arch: Arch) {
        val insns = PortalWorkerSeccompComposer.compile(arch, selfPid).instructions

        // clone / clone3 / prctl
        assertEquals(enosys(), simulate(insns, arch, Syscall.CLONE3, 0L))
        assertEquals(NativeConstants.SECCOMP_RET_ALLOW, simulate(insns, arch, Syscall.CLONE, 0x00010000L)) // CLONE_THREAD
        assertEquals(eperm(), simulate(insns, arch, Syscall.CLONE, 0L))
        assertEquals(eperm(), simulate(insns, arch, Syscall.CLONE, 0x00010000L or 0x10000000L)) // CLONE_THREAD | CLONE_NEWUSER
        assertEquals(eperm(), simulate(insns, arch, Syscall.CLONE, (1L shl 32) or 0x00010000L))

        assertEquals(NativeConstants.SECCOMP_RET_ALLOW, simulate(insns, arch, Syscall.PRCTL, NativeConstants.PR_GET_SECCOMP.toLong()))
        assertEquals(NativeConstants.SECCOMP_RET_ALLOW, simulate(insns, arch, Syscall.PRCTL, NativeConstants.PR_SET_NAME.toLong()))
        assertEquals(eperm(), simulate(insns, arch, Syscall.PRCTL, NativeConstants.PR_SET_PDEATHSIG.toLong(), 9L))
        assertEquals(eperm(), simulate(insns, arch, Syscall.PRCTL, NativeConstants.PR_SET_PTRACER.toLong(), 1L))
        assertEquals(eperm(), simulate(insns, arch, Syscall.PRCTL, NativeConstants.PR_SET_DUMPABLE.toLong(), 1L))
        assertEquals(eperm(), simulate(insns, arch, Syscall.PRCTL, (1L shl 32) or NativeConstants.PR_GET_SECCOMP.toLong()))

        // resource & scheduler: self allowed, other PID denied
        assertEquals(NativeConstants.SECCOMP_RET_ALLOW, simulate(insns, arch, Syscall.PRLIMIT64, 0L, 7L, 0L, 0L))
        assertEquals(eperm(), simulate(insns, arch, Syscall.PRLIMIT64, 999L, 7L, 0L, 0L))
        assertEquals(NativeConstants.SECCOMP_RET_ALLOW, simulate(insns, arch, Syscall.SCHED_SETAFFINITY, 0L, 8L, 0L))
        assertEquals(eperm(), simulate(insns, arch, Syscall.SCHED_SETAFFINITY, 999L, 8L, 0L))
        assertEquals(NativeConstants.SECCOMP_RET_ALLOW, simulate(insns, arch, Syscall.SETPRIORITY, NativeConstants.PRIO_PROCESS.toLong(), 0L, 0L))
        assertEquals(eperm(), simulate(insns, arch, Syscall.SETPRIORITY, NativeConstants.PRIO_PROCESS.toLong(), 999L, 0L))

        // unconditional denylist coverage (exec, network, inspection, fs mutation)
        val expectedDenied =
            listOf(
                Syscall.EXECVE,
                Syscall.EXECVEAT,
                Syscall.MEMFD_CREATE,
                Syscall.SENDMSG,
                Syscall.SPLICE,
                Syscall.TEE,
                Syscall.VMSPLICE,
                Syscall.IO_URING_SETUP,
                Syscall.SOCKET,
                Syscall.SOCKETPAIR,
                Syscall.CONNECT,
                Syscall.BIND,
                Syscall.PTRACE,
                Syscall.PROCESS_VM_READV,
                Syscall.PIDFD_OPEN,
                Syscall.PIDFD_GETFD,
                Syscall.KEYCTL,
                Syscall.UNSHARE,
                Syscall.PERSONALITY,
                Syscall.TRUNCATE,
                Syscall.FTRUNCATE,
                Syscall.RENAMEAT2,
                Syscall.LINKAT,
                Syscall.UNLINKAT,
            )
        expectedDenied.forEach { syscall ->
            simulate(insns, arch, syscall)?.let { assertEquals(eperm(), it, "$syscall must be denied with EPERM") }
        }

        // JVM critical floor and socket read/write allowed
        val expectedAllowed =
            listOf(
                Syscall.FUTEX,
                Syscall.SCHED_YIELD,
                Syscall.RT_SIGACTION,
                Syscall.RT_SIGPROCMASK,
                Syscall.RT_SIGRETURN,
                Syscall.CLOSE,
                Syscall.GETTID,
                Syscall.MMAP,
                Syscall.MPROTECT,
                Syscall.READ,
                Syscall.WRITE,
            )
        expectedAllowed.forEach { syscall ->
            val args = if (syscall == Syscall.MMAP) longArrayOf(0, 4096, 7) else longArrayOf(0, 0, 0)
            simulate(insns, arch, syscall, *args)?.let { assertEquals(NativeConstants.SECCOMP_RET_ALLOW, it, "$syscall must be allowed") }
        }
    }

    @ParameterizedTest
    @MethodSource("arches")
    fun `blocks ABI v1-v5 metadata mutation and SysV and POSIX IPC syscalls`(arch: Arch) {
        val insns = PortalWorkerSeccompComposer.compile(arch, selfPid).instructions
        val extraNrs = PortalWorkerSeccompComposer.extraUnconditionalEpermNrs(arch)
        val expectedCount = if (arch == Arch.AMD64) 38 else 37
        assertEquals(expectedCount, extraNrs.size)
        for (nr in extraNrs) {
            assertEquals(
                eperm(),
                BpfSimulator.simulate(insns, nr, arch.audit),
                "Syscall nr=$nr on ${arch.name} must be denied with EPERM",
            )
        }
        for (critical in listOf(Syscall.FUTEX, Syscall.SCHED_YIELD, Syscall.RT_SIGACTION, Syscall.RT_SIGPROCMASK, Syscall.RT_SIGRETURN, Syscall.CLOSE, Syscall.GETTID, Syscall.READ, Syscall.WRITE)) {
            simulate(insns, arch, critical)?.let { assertEquals(NativeConstants.SECCOMP_RET_ALLOW, it, "$critical must remain allowed") }
        }
    }

    @ParameterizedTest
    @MethodSource("arches")
    fun `allowScratchFsWrites permits only Landlock-confined temp-file syscalls and keeps escape syscalls denied`(arch: Arch) {
        val defaultInsns = PortalWorkerSeccompComposer.compile(arch, selfPid, allowScratchFsWrites = false).instructions
        val scratchInsns = PortalWorkerSeccompComposer.compile(arch, selfPid, allowScratchFsWrites = true).instructions

        val allowedInScratch =
            listOf(
                Syscall.TRUNCATE,
                Syscall.FTRUNCATE,
                Syscall.RENAME,
                Syscall.RENAMEAT,
                Syscall.RENAMEAT2,
                Syscall.UNLINK,
                Syscall.UNLINKAT,
                Syscall.MKDIR,
                Syscall.MKDIRAT,
                Syscall.RMDIR,
                Syscall.CREAT,
                Syscall.UTIME,
                Syscall.UTIMES,
                Syscall.UTIMENSAT,
            )
        assertEquals(allowedInScratch.toSet(), PortalWorkerSeccompComposer.SCRATCH_ALLOWED_FS_SYSCALLS)
        for (syscall in allowedInScratch) {
            simulate(defaultInsns, arch, syscall)?.let { assertEquals(eperm(), it, "$syscall must stay denied when allowScratchFsWrites=false") }
            simulate(scratchInsns, arch, syscall)?.let { assertEquals(NativeConstants.SECCOMP_RET_ALLOW, it, "$syscall must be allowed when allowScratchFsWrites=true") }
        }

        val mustStayDenied =
            listOf(
                Syscall.LINK,
                Syscall.LINKAT,
                Syscall.SYMLINK,
                Syscall.SYMLINKAT,
                Syscall.CHMOD,
                Syscall.FCHMOD,
                Syscall.FCHMODAT,
                Syscall.CHOWN,
                Syscall.LCHOWN,
                Syscall.FCHOWN,
                Syscall.FCHOWNAT,
                Syscall.EXECVE,
                Syscall.EXECVEAT,
                Syscall.MOUNT,
                Syscall.UMOUNT2,
                Syscall.MOVE_MOUNT,
                Syscall.FLOCK,
                Syscall.SOCKET,
                Syscall.SOCKETPAIR,
                Syscall.CONNECT,
                Syscall.BIND,
                Syscall.LISTEN,
                Syscall.ACCEPT,
                Syscall.ACCEPT4,
                Syscall.SENDTO,
                Syscall.SENDMSG,
                Syscall.SENDMMSG,
                Syscall.RECVMMSG,
                Syscall.MEMFD_CREATE,
                Syscall.SPLICE,
                Syscall.TEE,
                Syscall.VMSPLICE,
            )
        for (syscall in mustStayDenied) {
            simulate(scratchInsns, arch, syscall)?.let { assertEquals(eperm(), it, "$syscall must stay denied when allowScratchFsWrites=true") }
        }
        for (cmd in listOf(
            NativeConstants.F_SETLK,
            NativeConstants.F_SETLKW,
            NativeConstants.F_OFD_SETLK,
            NativeConstants.F_OFD_SETLKW,
        )) {
            assertEquals(eperm(), simulate(scratchInsns, arch, Syscall.FCNTL, 3L, cmd.toLong(), 0L), "fcntl($cmd) must stay denied")
        }
        for (nr in PortalWorkerSeccompComposer.extraUnconditionalEpermNrs(arch)) {
            assertEquals(eperm(), BpfSimulator.simulate(scratchInsns, nr, arch.audit), "Extra hardening nr=$nr must stay denied")
        }
    }
}
