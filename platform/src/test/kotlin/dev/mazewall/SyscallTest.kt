package dev.mazewall

import dev.mazewall.*
import dev.mazewall.enforcer.api.*
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.lifecycle.*
import dev.mazewall.platform.process.*
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.syscall.*
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.Syscall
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
        expectedMappings.putAll(getTestProfilerMappings(arch))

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
        Syscall.FORK to arch[Syscall.FORK],
        Syscall.VFORK to arch[Syscall.VFORK],
        Syscall.CLONE to arch[Syscall.CLONE],
        Syscall.CLONE3 to arch[Syscall.CLONE3],
        Syscall.EXECVE to arch[Syscall.EXECVE],
        Syscall.EXECVEAT to arch[Syscall.EXECVEAT],
        Syscall.EXIT to arch[Syscall.EXIT],
        Syscall.EXIT_GROUP to arch[Syscall.EXIT_GROUP],
        Syscall.GETTID to arch[Syscall.GETTID],
        Syscall.GETPID to arch[Syscall.GETPID],
        Syscall.GETPPID to arch[Syscall.GETPPID],
        Syscall.GETUID to arch[Syscall.GETUID],
        Syscall.GETEUID to arch[Syscall.GETEUID],
        Syscall.GETGID to arch[Syscall.GETGID],
        Syscall.GETEGID to arch[Syscall.GETEGID],
        Syscall.PTRACE to arch[Syscall.PTRACE],
    )

    private fun getNetworkMappings(arch: Arch) =
        mapOf(
        Syscall.CONNECT to arch[Syscall.CONNECT],
        Syscall.BIND to arch[Syscall.BIND],
        Syscall.LISTEN to arch[Syscall.LISTEN],
        Syscall.ACCEPT to arch[Syscall.ACCEPT],
        Syscall.ACCEPT4 to arch[Syscall.ACCEPT4],
        Syscall.SENDTO to arch[Syscall.SENDTO],
        Syscall.SENDMSG to arch[Syscall.SENDMSG],
        Syscall.RECVFROM to arch[Syscall.RECVFROM],
        Syscall.GETSOCKOPT to arch[Syscall.GETSOCKOPT],
        Syscall.SETSOCKOPT to arch[Syscall.SETSOCKOPT],
        Syscall.GETSOCKNAME to arch[Syscall.GETSOCKNAME],
        Syscall.GETPEERNAME to arch[Syscall.GETPEERNAME],
        Syscall.SENDMMSG to arch[Syscall.SENDMMSG],
        Syscall.RECVMMSG to arch[Syscall.RECVMMSG],
        Syscall.SOCKET to arch[Syscall.SOCKET],
    )

    private fun getFsBasicMappings(arch: Arch) =
        mapOf(
        Syscall.OPEN to arch[Syscall.OPEN],
        Syscall.OPENAT to arch[Syscall.OPENAT],
        Syscall.OPENAT2 to arch[Syscall.OPENAT2],
        Syscall.ACCESS to arch[Syscall.ACCESS],
        Syscall.FACCESSAT to arch[Syscall.FACCESSAT],
        Syscall.FACCESSAT2 to arch[Syscall.FACCESSAT2],
        Syscall.READ to arch[Syscall.READ],
        Syscall.WRITE to arch[Syscall.WRITE],
        Syscall.CLOSE to arch[Syscall.CLOSE],
        Syscall.FSTAT to arch[Syscall.FSTAT],
        Syscall.LSEEK to arch[Syscall.LSEEK],
        Syscall.PREAD64 to arch[Syscall.PREAD64],
        Syscall.PWRITE64 to arch[Syscall.PWRITE64],
        Syscall.FCNTL to arch[Syscall.FCNTL],
        Syscall.FLOCK to if (arch == Arch.AMD64) 73 else 32,
        Syscall.FSYNC to arch[Syscall.FSYNC],
        Syscall.FDATASYNC to arch[Syscall.FDATASYNC],
    )

    private fun getFsAttrMappings(arch: Arch) =
        mapOf(
        Syscall.CREAT to arch[Syscall.CREAT],
        Syscall.TRUNCATE to arch[Syscall.TRUNCATE],
        Syscall.FTRUNCATE to arch[Syscall.FTRUNCATE],
        Syscall.GETCWD to arch[Syscall.GETCWD],
        Syscall.UMASK to arch[Syscall.UMASK],
        Syscall.CHOWN to arch[Syscall.CHOWN],
        Syscall.LCHOWN to arch[Syscall.LCHOWN],
        Syscall.FCHOWN to arch[Syscall.FCHOWN],
        Syscall.FCHOWNAT to arch[Syscall.FCHOWNAT],
        Syscall.UTIME to arch[Syscall.UTIME],
        Syscall.UTIMES to arch[Syscall.UTIMES],
        Syscall.UTIMENSAT to arch[Syscall.UTIMENSAT],
        Syscall.MKDIR to arch[Syscall.MKDIR],
        Syscall.MKDIRAT to arch[Syscall.MKDIRAT],
        Syscall.RMDIR to arch[Syscall.RMDIR],
    )

    private fun getFsOpsMappings(arch: Arch) =
        mapOf(
        Syscall.RENAME to arch[Syscall.RENAME],
        Syscall.RENAMEAT to arch[Syscall.RENAMEAT],
        Syscall.RENAMEAT2 to arch[Syscall.RENAMEAT2],
        Syscall.LINK to arch[Syscall.LINK],
        Syscall.LINKAT to arch[Syscall.LINKAT],
        Syscall.UNLINK to arch[Syscall.UNLINK],
        Syscall.UNLINKAT to arch[Syscall.UNLINKAT],
        Syscall.SYMLINK to arch[Syscall.SYMLINK],
        Syscall.SYMLINKAT to arch[Syscall.SYMLINKAT],
        Syscall.READLINK to arch[Syscall.READLINK],
        Syscall.READLINKAT to arch[Syscall.READLINKAT],
        Syscall.CHMOD to arch[Syscall.CHMOD],
        Syscall.FCHMOD to arch[Syscall.FCHMOD],
        Syscall.FCHMODAT to arch[Syscall.FCHMODAT],
        Syscall.FSTATAT to arch[Syscall.FSTATAT],
        Syscall.STATX to arch[Syscall.STATX],
    )

    private fun getMemoryMappings(arch: Arch) =
        mapOf(
        Syscall.MMAP to arch[Syscall.MMAP],
        Syscall.MPROTECT to arch[Syscall.MPROTECT],
        Syscall.PKEY_MPROTECT to arch[Syscall.PKEY_MPROTECT],
        Syscall.MADVISE to arch[Syscall.MADVISE],
        Syscall.MUNMAP to arch[Syscall.MUNMAP],
        Syscall.BRK to arch[Syscall.BRK],
        Syscall.MEMFD_CREATE to arch[Syscall.MEMFD_CREATE],
    )

    private fun getOtherMappings(arch: Arch) =
        mapOf(
        Syscall.IO_URING_SETUP to arch[Syscall.IO_URING_SETUP],
        Syscall.IO_URING_ENTER to arch[Syscall.IO_URING_ENTER],
        Syscall.BPF to arch[Syscall.BPF],
        Syscall.PROCESS_VM_WRITEV to arch[Syscall.PROCESS_VM_WRITEV],
        Syscall.PROCESS_VM_READV to arch[Syscall.PROCESS_VM_READV],
        Syscall.PIDFD_OPEN to arch[Syscall.PIDFD_OPEN],
        Syscall.PIDFD_GETFD to arch[Syscall.PIDFD_GETFD],
        Syscall.USERFAULTFD to arch[Syscall.USERFAULTFD],
        Syscall.UNSHARE to arch[Syscall.UNSHARE],
        Syscall.SETNS to arch[Syscall.SETNS],
        Syscall.MOUNT to arch[Syscall.MOUNT],
        Syscall.UMOUNT2 to arch[Syscall.UMOUNT2],
        Syscall.PIVOT_ROOT to arch[Syscall.PIVOT_ROOT],
        Syscall.CHROOT to arch[Syscall.CHROOT],
        Syscall.IOCTL to arch[Syscall.IOCTL],
        Syscall.PRCTL to arch[Syscall.PRCTL],
        Syscall.ARCH_PRCTL to arch[Syscall.ARCH_PRCTL],
        Syscall.RT_SIGACTION to arch[Syscall.RT_SIGACTION],
        Syscall.RT_SIGPROCMASK to arch[Syscall.RT_SIGPROCMASK],
        Syscall.RT_SIGRETURN to arch[Syscall.RT_SIGRETURN],
        Syscall.FUTEX to arch[Syscall.FUTEX],
        Syscall.SCHED_YIELD to arch[Syscall.SCHED_YIELD],
        Syscall.GETRANDOM to arch[Syscall.GETRANDOM],
        Syscall.CLOCK_GETTIME to arch[Syscall.CLOCK_GETTIME],
        Syscall.PAUSE to arch[Syscall.PAUSE],
        Syscall.NANOSLEEP to arch[Syscall.NANOSLEEP],
        Syscall.INIT_MODULE to arch[Syscall.INIT_MODULE],
        Syscall.FINIT_MODULE to arch[Syscall.FINIT_MODULE],
    )

    private fun getSubprocessMappings(arch: Arch) =
        mapOf(
            Syscall.KILL to arch[Syscall.KILL],
            Syscall.TGKILL to arch[Syscall.TGKILL],
            Syscall.TKILL to arch[Syscall.TKILL],
            Syscall.PIDFD_SEND_SIGNAL to arch[Syscall.PIDFD_SEND_SIGNAL],
            Syscall.RT_SIGQUEUEINFO to arch[Syscall.RT_SIGQUEUEINFO],
            Syscall.RT_TGSIGQUEUEINFO to arch[Syscall.RT_TGSIGQUEUEINFO],
            Syscall.KCMP to arch[Syscall.KCMP],
            Syscall.PROCESS_MADVISE to arch[Syscall.PROCESS_MADVISE],
            Syscall.PROCESS_MRELEASE to arch[Syscall.PROCESS_MRELEASE],
            Syscall.MOVE_PAGES to arch[Syscall.MOVE_PAGES],
            Syscall.MIGRATE_PAGES to arch[Syscall.MIGRATE_PAGES],
            Syscall.GET_MEMPOLICY to arch[Syscall.GET_MEMPOLICY],
            Syscall.SHMGET to arch[Syscall.SHMGET],
            Syscall.SHMAT to arch[Syscall.SHMAT],
            Syscall.SHMCTL to arch[Syscall.SHMCTL],
            Syscall.PRLIMIT64 to arch[Syscall.PRLIMIT64],
            Syscall.SETPRIORITY to arch[Syscall.SETPRIORITY],
            Syscall.IOPRIO_SET to arch[Syscall.IOPRIO_SET],
            Syscall.SCHED_SETSCHEDULER to arch[Syscall.SCHED_SETSCHEDULER],
            Syscall.SCHED_SETPARAM to arch[Syscall.SCHED_SETPARAM],
            Syscall.SCHED_SETATTR to arch[Syscall.SCHED_SETATTR],
            Syscall.SCHED_SETAFFINITY to arch[Syscall.SCHED_SETAFFINITY],
            Syscall.MEMFD_SECRET to arch[Syscall.MEMFD_SECRET],
            Syscall.IO_URING_REGISTER to arch[Syscall.IO_URING_REGISTER],
            Syscall.PERF_EVENT_OPEN to arch[Syscall.PERF_EVENT_OPEN],
            Syscall.KEYCTL to arch[Syscall.KEYCTL],
            Syscall.ADD_KEY to arch[Syscall.ADD_KEY],
            Syscall.REQUEST_KEY to arch[Syscall.REQUEST_KEY],
            Syscall.MOVE_MOUNT to arch[Syscall.MOVE_MOUNT],
            Syscall.FSOPEN to arch[Syscall.FSOPEN],
            Syscall.OPEN_TREE to arch[Syscall.OPEN_TREE],
            Syscall.SOCKETPAIR to arch[Syscall.SOCKETPAIR],
            Syscall.SETSID to arch[Syscall.SETSID],
            Syscall.SETPGID to arch[Syscall.SETPGID],
            Syscall.SPLICE to if (arch == Arch.AMD64) 275 else 76,
            Syscall.TEE to if (arch == Arch.AMD64) 276 else 77,
            Syscall.VMSPLICE to if (arch == Arch.AMD64) 278 else 75,
            Syscall.PERSONALITY to if (arch == Arch.AMD64) 135 else 92,
        )

    private fun getTestProfilerMappings(arch: Arch): Map<Syscall, Int> {
        val entries =
            listOf(
                Triple(Syscall.RECVMSG, 47, 212),
                Triple(Syscall.READV, 19, 65),
                Triple(Syscall.WRITEV, 20, 66),
                Triple(Syscall.PREADV, 295, 69),
                Triple(Syscall.PWRITEV, 296, 70),
                Triple(Syscall.PREADV2, 327, 286),
                Triple(Syscall.PWRITEV2, 328, 287),
                Triple(Syscall.FUTEX_WAITV, 449, 449),
                Triple(Syscall.CLOCK_NANOSLEEP, 230, 115),
                Triple(Syscall.POLL, 7, -1),
                Triple(Syscall.PPOLL, 271, 73),
                Triple(Syscall.SELECT, 23, -1),
                Triple(Syscall.PSELECT6, 270, 72),
                Triple(Syscall.EPOLL_WAIT, 232, -1),
                Triple(Syscall.EPOLL_PWAIT, 281, 22),
                Triple(Syscall.EPOLL_PWAIT2, 441, 441),
                Triple(Syscall.SENDFILE, 40, 71),
                Triple(Syscall.COPY_FILE_RANGE, 326, 285),
                Triple(Syscall.FALLOCATE, 285, 47),
                Triple(Syscall.GETDENTS64, 217, 61),
            )
        return entries.associate { (syscall, amd64, aarch64) ->
            syscall to if (arch == Arch.AMD64) amd64 else aarch64
        }
    }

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
        assertEquals(-1, Arch.AARCH64[Syscall.RENAME])
        assertEquals(-1, Syscall.RENAME.numberFor(Arch.AARCH64))
        assertEquals(38, Arch.AARCH64[Syscall.RENAMEAT])
        assertEquals(38, Syscall.RENAMEAT.numberFor(Arch.AARCH64))
        assertEquals(276, Arch.AARCH64[Syscall.RENAMEAT2])
        assertEquals(276, Syscall.RENAMEAT2.numberFor(Arch.AARCH64))

        assertEquals(82, Arch.AMD64[Syscall.RENAME])
        assertEquals(82, Syscall.RENAME.numberFor(Arch.AMD64))
        assertEquals(264, Arch.AMD64[Syscall.RENAMEAT])
        assertEquals(264, Syscall.RENAMEAT.numberFor(Arch.AMD64))
        assertEquals(316, Arch.AMD64[Syscall.RENAMEAT2])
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
                Triple(Syscall.PERSONALITY, 135, 92),
            )
        for ((syscall, amd64Nr, aarch64Nr) in expectedPairs) {
            assertEquals(amd64Nr, syscall.numberFor(Arch.AMD64), "AMD64 mismatch for $syscall")
            assertEquals(aarch64Nr, syscall.numberFor(Arch.AARCH64), "AARCH64 mismatch for $syscall")
        }
    }
}
