package io.mazewall

import io.mazewall.*
import io.mazewall.enforcer.api.*
import io.mazewall.platform.engine.*
import io.mazewall.platform.fd.*
import io.mazewall.platform.lifecycle.*
import io.mazewall.platform.process.*
import io.mazewall.platform.socket.*
import io.mazewall.platform.syscall.*
import io.mazewall.platform.syscall.Arch
import io.mazewall.platform.syscall.Syscall
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertDoesNotThrow
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.MethodSource
import kotlin.test.assertEquals

class SyscallTest {
    companion object {
        @JvmStatic
        fun architectures() = listOf(Arch.AMD64, Arch.AARCH64)
    }

    @ParameterizedTest(name = "Checking syscall mappings for {0}")
    @MethodSource("architectures")
    fun `numberFor maps to correct properties`(arch: Arch) {
        val expectedMappings = mutableMapOf<Syscall, Int>()
        expectedMappings.putAll(getProcessMappings(arch))
        expectedMappings.putAll(getNetworkMappings(arch))
        expectedMappings.putAll(getFsBasicMappings(arch))
        expectedMappings.putAll(getFsAttrMappings(arch))
        expectedMappings.putAll(getFsOpsMappings(arch))
        expectedMappings.putAll(getMemoryMappings(arch))
        expectedMappings.putAll(getOtherMappings(arch))
        expectedMappings.putAll(getSubprocessMappings(arch))

        for (syscall in Syscall.entries) {
            if (syscall in SyscallGroups.EXTRA_HARDENING_ALL) {
                assertEquals(arch[syscall], syscall.numberFor(arch), "Mismatch for $syscall on ${arch.name}")
                continue
            }
            val expected = expectedMappings[syscall] ?: throw IllegalStateException("Missing test mapping for $syscall")
            assertEquals(expected, syscall.numberFor(arch), "Mismatch for $syscall on ${arch.name}")
        }
    }

    private fun getProcessMappings(arch: Arch) =
        mapOf(
        Syscall.FORK to arch.fork,
        Syscall.VFORK to arch.vfork,
        Syscall.CLONE to arch.clone,
        Syscall.CLONE3 to arch.clone3,
        Syscall.EXECVE to arch.execve,
        Syscall.EXECVEAT to arch.execveat,
        Syscall.EXIT to arch.exit,
        Syscall.EXIT_GROUP to arch.exitGroup,
        Syscall.GETTID to arch.gettid,
        Syscall.GETPID to arch.getpid,
        Syscall.GETPPID to arch.getppid,
        Syscall.GETUID to arch.getuid,
        Syscall.GETEUID to arch.geteuid,
        Syscall.GETGID to arch.getgid,
        Syscall.GETEGID to arch.getegid,
        Syscall.PTRACE to arch.ptrace,
    )

    private fun getNetworkMappings(arch: Arch) =
        mapOf(
        Syscall.CONNECT to arch.connect,
        Syscall.BIND to arch.bind,
        Syscall.LISTEN to arch.listen,
        Syscall.ACCEPT to arch.accept,
        Syscall.ACCEPT4 to arch.accept4,
        Syscall.SENDTO to arch.sendto,
        Syscall.SENDMSG to arch.sendmsg,
        Syscall.RECVFROM to arch.recvfrom,
        Syscall.GETSOCKOPT to arch.getsockopt,
        Syscall.SETSOCKOPT to arch.setsockopt,
        Syscall.GETSOCKNAME to arch.getsockname,
        Syscall.GETPEERNAME to arch.getpeername,
        Syscall.SENDMMSG to arch.sendmmsg,
        Syscall.RECVMMSG to arch.recvmmsg,
        Syscall.SOCKET to arch.socket,
    )

    private fun getFsBasicMappings(arch: Arch) =
        mapOf(
        Syscall.OPEN to arch.open,
        Syscall.OPENAT to arch.openat,
        Syscall.OPENAT2 to arch.openat2,
        Syscall.READ to arch.read,
        Syscall.WRITE to arch.write,
        Syscall.CLOSE to arch.close,
        Syscall.FSTAT to arch.fstat,
        Syscall.LSEEK to arch.lseek,
        Syscall.PREAD64 to arch.pread64,
        Syscall.PWRITE64 to arch.pwrite64,
        Syscall.FCNTL to arch.fcntl,
        Syscall.FSYNC to arch.fsync,
        Syscall.FDATASYNC to arch.fdatasync,
    )

    private fun getFsAttrMappings(arch: Arch) =
        mapOf(
        Syscall.CREAT to arch.creat,
        Syscall.TRUNCATE to arch.truncate,
        Syscall.FTRUNCATE to arch.ftruncate,
        Syscall.GETCWD to arch.getcwd,
        Syscall.UMASK to arch.umask,
        Syscall.CHOWN to arch.chown,
        Syscall.LCHOWN to arch.lchown,
        Syscall.FCHOWN to arch.fchown,
        Syscall.FCHOWNAT to arch.fchownat,
        Syscall.UTIME to arch.utime,
        Syscall.UTIMES to arch.utimes,
        Syscall.UTIMENSAT to arch.utimensat,
        Syscall.MKDIR to arch.mkdir,
        Syscall.MKDIRAT to arch.mkdirat,
        Syscall.RMDIR to arch.rmdir,
    )

    private fun getFsOpsMappings(arch: Arch) =
        mapOf(
        Syscall.RENAME to arch.rename,
        Syscall.RENAMEAT to arch.renameat,
        Syscall.RENAMEAT2 to arch.renameat2,
        Syscall.LINK to arch.link,
        Syscall.LINKAT to arch.linkat,
        Syscall.UNLINK to arch.unlink,
        Syscall.UNLINKAT to arch.unlinkat,
        Syscall.SYMLINK to arch.symlink,
        Syscall.SYMLINKAT to arch.symlinkat,
        Syscall.READLINK to arch.readlink,
        Syscall.READLINKAT to arch.readlinkat,
        Syscall.CHMOD to arch.chmod,
        Syscall.FCHMOD to arch.fchmod,
        Syscall.FCHMODAT to arch.fchmodat,
        Syscall.FSTATAT to arch.fstatat,
        Syscall.STATX to arch.statx,
    )

    private fun getMemoryMappings(arch: Arch) =
        mapOf(
        Syscall.MMAP to arch.mmap,
        Syscall.MPROTECT to arch.mprotect,
        Syscall.PKEY_MPROTECT to arch.pkeyMprotect,
        Syscall.MADVISE to arch.madvise,
        Syscall.MUNMAP to arch.munmap,
        Syscall.BRK to arch.brk,
        Syscall.MEMFD_CREATE to arch.memfdCreate,
    )

    private fun getOtherMappings(arch: Arch) =
        mapOf(
        Syscall.IO_URING_SETUP to arch.ioUringSetup,
        Syscall.IO_URING_ENTER to arch.ioUringEnter,
        Syscall.BPF to arch.bpf,
        Syscall.PROCESS_VM_WRITEV to arch.processVmWritev,
        Syscall.PROCESS_VM_READV to arch.processVmReadv,
        Syscall.PIDFD_OPEN to arch.pidfdOpen,
        Syscall.PIDFD_GETFD to arch.pidfdGetFd,
        Syscall.USERFAULTFD to arch.userfaultfd,
        Syscall.UNSHARE to arch.unshare,
        Syscall.SETNS to arch.setns,
        Syscall.MOUNT to arch.mount,
        Syscall.UMOUNT2 to arch.umount2,
        Syscall.PIVOT_ROOT to arch.pivotRoot,
        Syscall.CHROOT to arch.chroot,
        Syscall.IOCTL to arch.ioctl,
        Syscall.PRCTL to arch.prctl,
        Syscall.ARCH_PRCTL to arch.archPrctl,
        Syscall.RT_SIGACTION to arch.rtSigaction,
        Syscall.RT_SIGPROCMASK to arch.rtSigprocmask,
        Syscall.RT_SIGRETURN to arch.rtSigreturn,
        Syscall.FUTEX to arch.futex,
        Syscall.SCHED_YIELD to arch.schedYield,
        Syscall.GETRANDOM to arch.getrandom,
        Syscall.CLOCK_GETTIME to arch.clockGettime,
        Syscall.PAUSE to arch.pause,
        Syscall.NANOSLEEP to arch.nanosleep,
        Syscall.INIT_MODULE to arch.initModule,
        Syscall.FINIT_MODULE to arch.finitModule,
    )

    private fun getSubprocessMappings(arch: Arch) =
        mapOf(
            Syscall.KILL to arch.kill,
            Syscall.TGKILL to arch.tgkill,
            Syscall.TKILL to arch.tkill,
            Syscall.PIDFD_SEND_SIGNAL to arch.pidfdSendSignal,
            Syscall.RT_SIGQUEUEINFO to arch.rtSigqueueinfo,
            Syscall.RT_TGSIGQUEUEINFO to arch.rtTgsigqueueinfo,
            Syscall.KCMP to arch.kcmp,
            Syscall.PROCESS_MADVISE to arch.processMadvise,
            Syscall.PROCESS_MRELEASE to arch.processMrelease,
            Syscall.MOVE_PAGES to arch.movePages,
            Syscall.MIGRATE_PAGES to arch.migratePages,
            Syscall.GET_MEMPOLICY to arch.getMempolicy,
            Syscall.SHMGET to arch.shmget,
            Syscall.SHMAT to arch.shmat,
            Syscall.SHMCTL to arch.shmctl,
            Syscall.PRLIMIT64 to arch.prlimit64,
            Syscall.SETPRIORITY to arch.setpriority,
            Syscall.IOPRIO_SET to arch.ioprioSet,
            Syscall.SCHED_SETSCHEDULER to arch.schedSetscheduler,
            Syscall.SCHED_SETPARAM to arch.schedSetparam,
            Syscall.SCHED_SETATTR to arch.schedSetattr,
            Syscall.SCHED_SETAFFINITY to arch.schedSetaffinity,
            Syscall.MEMFD_SECRET to arch.memfdSecret,
            Syscall.IO_URING_REGISTER to arch.ioUringRegister,
            Syscall.PERF_EVENT_OPEN to arch.perfEventOpen,
            Syscall.KEYCTL to arch.keyctl,
            Syscall.ADD_KEY to arch.addKey,
            Syscall.REQUEST_KEY to arch.requestKey,
            Syscall.MOVE_MOUNT to arch.moveMount,
            Syscall.FSOPEN to arch.fsopen,
            Syscall.OPEN_TREE to arch.openTree,
            Syscall.SOCKETPAIR to arch.socketpair,
            Syscall.SETSID to arch.setsid,
            Syscall.SETPGID to arch.setpgid,
        )

    @Test
    fun `numberFor works for all entries on current arch without throwing`() {
        val currentArch =
            try {
                Arch.current()
            } catch (e: UnsupportedOperationException) {
                println("Skipping test on unsupported arch: ${e.message}")
                return
            }

        for (syscall in Syscall.entries) {
            assertDoesNotThrow {
                syscall.numberFor(currentArch)
            }
        }
    }

    @ParameterizedTest(name = "Checking for duplicate syscall numbers on {0}")
    @MethodSource("architectures")
    fun `no syscall number duplicates on any architecture`(arch: Arch) {
        val numbersToSyscalls = mutableMapOf<Int, MutableList<Syscall>>()
        for (syscall in Syscall.entries) {
            val nr = syscall.numberFor(arch)
            if (nr != -1) {
                numbersToSyscalls.computeIfAbsent(nr) { mutableListOf() }.add(syscall)
            }
        }

        val duplicates = numbersToSyscalls.filter { it.value.size > 1 }
        assertEquals(
            emptyMap<Int, List<Syscall>>(),
            duplicates,
            "Duplicate syscall numbers found on ${arch.name}: $duplicates",
        )
    }

    @Test
    fun `rename family syscall numbers match Linux UAPI on AMD64 and AARCH64`() {
        assertEquals(-1, Arch.AARCH64.rename)
        assertEquals(-1, Syscall.RENAME.numberFor(Arch.AARCH64))
        assertEquals(38, Arch.AARCH64.renameat)
        assertEquals(38, Syscall.RENAMEAT.numberFor(Arch.AARCH64))
        assertEquals(276, Arch.AARCH64.renameat2)
        assertEquals(276, Syscall.RENAMEAT2.numberFor(Arch.AARCH64))

        assertEquals(82, Arch.AMD64.rename)
        assertEquals(82, Syscall.RENAME.numberFor(Arch.AMD64))
        assertEquals(264, Arch.AMD64.renameat)
        assertEquals(264, Syscall.RENAMEAT.numberFor(Arch.AMD64))
        assertEquals(316, Arch.AMD64.renameat2)
        assertEquals(316, Syscall.RENAMEAT2.numberFor(Arch.AMD64))
    }

    @Test
    fun `subprocess hardening syscall numbers match Linux UAPI on AMD64 and AARCH64`() {
        val expectedPairs =
            listOf(
                Triple(Syscall.KILL, 62, 129),
                Triple(Syscall.TGKILL, 234, 131),
                Triple(Syscall.TKILL, 200, 130),
                Triple(Syscall.PIDFD_SEND_SIGNAL, 424, 424),
                Triple(Syscall.RT_SIGQUEUEINFO, 129, 138),
                Triple(Syscall.RT_TGSIGQUEUEINFO, 297, 240),
                Triple(Syscall.KCMP, 312, 272),
                Triple(Syscall.PROCESS_MADVISE, 440, 440),
                Triple(Syscall.PROCESS_MRELEASE, 448, 448),
                Triple(Syscall.MOVE_PAGES, 279, 239),
                Triple(Syscall.MIGRATE_PAGES, 256, 238),
                Triple(Syscall.GET_MEMPOLICY, 239, 236),
                Triple(Syscall.SHMGET, 29, 194),
                Triple(Syscall.SHMAT, 30, 196),
                Triple(Syscall.SHMCTL, 31, 195),
                Triple(Syscall.PRLIMIT64, 302, 261),
                Triple(Syscall.SETPRIORITY, 141, 140),
                Triple(Syscall.IOPRIO_SET, 251, 30),
                Triple(Syscall.SCHED_SETSCHEDULER, 144, 119),
                Triple(Syscall.SCHED_SETPARAM, 142, 118),
                Triple(Syscall.SCHED_SETATTR, 314, 274),
                Triple(Syscall.SCHED_SETAFFINITY, 203, 122),
                Triple(Syscall.MEMFD_SECRET, 447, 447),
                Triple(Syscall.IO_URING_REGISTER, 427, 427),
                Triple(Syscall.PERF_EVENT_OPEN, 298, 241),
                Triple(Syscall.KEYCTL, 250, 219),
                Triple(Syscall.ADD_KEY, 248, 217),
                Triple(Syscall.REQUEST_KEY, 249, 218),
                Triple(Syscall.MOVE_MOUNT, 429, 429),
                Triple(Syscall.FSOPEN, 430, 430),
                Triple(Syscall.OPEN_TREE, 428, 428),
                Triple(Syscall.SOCKETPAIR, 53, 199),
                Triple(Syscall.SETSID, 112, 157),
                Triple(Syscall.SETPGID, 109, 154),
            )
        for ((syscall, amd64Nr, aarch64Nr) in expectedPairs) {
            assertEquals(amd64Nr, syscall.numberFor(Arch.AMD64), "AMD64 mismatch for $syscall")
            assertEquals(aarch64Nr, syscall.numberFor(Arch.AARCH64), "AARCH64 mismatch for $syscall")
        }
    }
}
