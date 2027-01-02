package dev.mazewall.platform.syscall

import java.util.Locale

/**
 * High-level Linux UAPI syscall identifiers with exact per-architecture syscall numbers.
 *
 * Syscalls unavailable on a given architecture (e.g. [OPEN] on `aarch64`) are represented as `-1`
 * and skipped during filter construction. Verified against host `<sys/syscall.h>` by
 * `CAbiLayoutOracleTest`.
 */
public enum class Syscall private constructor(
    private val amd64: Int,
    private val aarch64: Int,
    private val explicitLinuxName: String? = null,
) {
    FORK(57, -1),
    VFORK(58, -1),
    CLONE(56, 220),
    CLONE3(435, 435),
    EXECVE(59, 221),
    EXECVEAT(322, 281),
    CONNECT(42, 203),
    BIND(49, 200),
    LISTEN(50, 201),
    ACCEPT(43, 202),
    ACCEPT4(288, 242),
    SENDTO(44, 206),
    SENDMSG(46, 211),
    RECVFROM(45, 207),
    GETSOCKOPT(55, 209),
    SETSOCKOPT(54, 208),
    GETSOCKNAME(51, 204),
    GETPEERNAME(52, 205),
    SENDMMSG(307, 269),
    RECVMMSG(299, 243),
    OPEN(2, -1),
    OPENAT(257, 56),
    OPENAT2(437, 437),
    ACCESS(21, -1),
    FACCESSAT(269, 48),
    FACCESSAT2(439, 439),
    MMAP(9, 222),
    MPROTECT(10, 226),
    PKEY_MPROTECT(329, 288),
    MADVISE(28, 233),
    PTRACE(101, 117),
    SOCKET(41, 198),
    INIT_MODULE(175, 105),
    FINIT_MODULE(313, 273),
    MEMFD_CREATE(319, 279),
    IO_URING_SETUP(425, 425),
    IO_URING_ENTER(426, 426),
    BPF(321, 280),
    PROCESS_VM_WRITEV(311, 271),
    PROCESS_VM_READV(310, 270),
    PIDFD_OPEN(434, 434),
    PIDFD_GETFD(438, 438),
    USERFAULTFD(323, 282),
    UNSHARE(272, 97),
    SETNS(308, 268),
    MOUNT(165, 40),
    UMOUNT2(166, 39),
    PIVOT_ROOT(155, 41),
    CHROOT(161, 51),
    IOCTL(16, 29),
    PRCTL(157, 167),
    ARCH_PRCTL(158, -1),
    PERSONALITY(135, 92),
    READ(0, 63),
    WRITE(1, 64),
    CLOSE(3, 57),
    FSTAT(5, 80),
    LSEEK(8, 62),
    MUNMAP(11, 215),
    BRK(12, 214),
    RT_SIGACTION(13, 134),
    RT_SIGPROCMASK(14, 135),
    RT_SIGRETURN(15, 139),
    PREAD64(17, 67),
    PWRITE64(18, 68),
    FCNTL(72, 25),
    FLOCK(73, 32),
    FUTEX(202, 98),
    SCHED_YIELD(24, 124),
    GETRANDOM(318, 278),
    CLOCK_GETTIME(228, 113),
    EXIT(60, 93),
    EXIT_GROUP(231, 94),
    GETPID(39, 172),
    GETPPID(110, 173),
    GETUID(102, 174),
    GETEUID(107, 175),
    GETGID(104, 176),
    GETEGID(108, 177),
    GETTID(186, 178),
    GETCWD(79, 17),
    UMASK(95, 166),
    CHOWN(92, -1),
    LCHOWN(94, -1),
    FCHOWN(93, 55),
    FCHOWNAT(260, 54),
    UTIME(132, -1),
    UTIMES(235, -1),
    UTIMENSAT(280, 88),
    MKDIR(83, -1),
    MKDIRAT(258, 34),
    RMDIR(84, -1),
    RENAME(82, -1),
    RENAMEAT(264, 38),
    RENAMEAT2(316, 276),
    LINK(86, -1),
    LINKAT(265, 37),
    UNLINK(87, -1),
    UNLINKAT(263, 35),
    SYMLINK(88, -1),
    SYMLINKAT(266, 36),
    READLINK(89, -1),
    READLINKAT(267, 78),
    CHMOD(90, -1),
    FCHMOD(91, 52),
    FCHMODAT(268, 53),
    FSTATAT(262, 79, explicitLinuxName = "newfstatat"),
    STATX(332, 291),
    FSYNC(74, 82),
    FDATASYNC(75, 83),
    CREAT(85, -1),
    TRUNCATE(76, 45),
    FTRUNCATE(77, 46),
    PAUSE(34, -1),
    NANOSLEEP(35, 101),
    KILL(62, 129),
    TGKILL(234, 131),
    TKILL(200, 130),
    PIDFD_SEND_SIGNAL(424, 424),
    RT_SIGQUEUEINFO(129, 138),
    RT_TGSIGQUEUEINFO(297, 240),
    KCMP(312, 272),
    PROCESS_MADVISE(440, 440),
    PROCESS_MRELEASE(448, 448),
    MOVE_PAGES(279, 239),
    MIGRATE_PAGES(256, 238),
    GET_MEMPOLICY(239, 236),
    SHMGET(29, 194),
    SHMAT(30, 196),
    SHMCTL(31, 195),
    PRLIMIT64(302, 261),
    SETPRIORITY(141, 140),
    IOPRIO_SET(251, 30),
    SCHED_SETSCHEDULER(144, 119),
    SCHED_SETPARAM(142, 118),
    SCHED_SETATTR(314, 274),
    SCHED_SETAFFINITY(203, 122),
    MEMFD_SECRET(447, 447),
    IO_URING_REGISTER(427, 427),
    PERF_EVENT_OPEN(298, 241),
    KEYCTL(250, 219),
    ADD_KEY(248, 217),
    REQUEST_KEY(249, 218),
    MOVE_MOUNT(429, 429),
    FSOPEN(430, 430),
    OPEN_TREE(428, 428),
    SOCKETPAIR(53, 199),
    SETSID(112, 157),
    SETPGID(109, 154),

    // Unified Linux 5.x–7.x metadata mutation, SysV IPC, POSIX MQ & kernel-surface hardening syscalls
    FCHMODAT2(452, 452),
    MKNOD(133, -1),
    MKNODAT(259, 33),
    SETXATTR(188, 5),
    LSETXATTR(189, 6),
    FSETXATTR(190, 7),
    SETXATTRAT(463, 463),
    REMOVEXATTR(197, 14),
    LREMOVEXATTR(198, 15),
    FREMOVEXATTR(199, 16),
    REMOVEXATTRAT(466, 466),
    FILE_SETATTR(469, 469),
    SEMGET(64, 190),
    SEMOP(65, 193),
    SEMCTL(66, 191),
    SEMTIMEDOP(220, 192),
    MSGGET(68, 186),
    MSGSND(69, 189),
    MSGRCV(70, 188),
    MSGCTL(71, 187),
    MQ_OPEN(240, 180),
    MQ_UNLINK(241, 181),
    MQ_TIMEDSEND(242, 182),
    MQ_TIMEDRECEIVE(243, 183),
    MQ_NOTIFY(244, 184),
    MQ_GETSETATTR(245, 185),
    FSCONFIG(431, 431),
    FSMOUNT(432, 432),
    FSPICK(433, 433),
    MOUNT_SETATTR(442, 442),
    OPEN_TREE_ATTR(467, 467),
    OPEN_BY_HANDLE_AT(304, 265),
    LSM_SET_SELF_ATTR(460, 460),
    DELETE_MODULE(176, 106),
    KEXEC_LOAD(246, 104),
    KEXEC_FILE_LOAD(320, 294),
    QUOTACTL_FD(443, 443),
    FCHROOT(472, 472),
    SPLICE(275, 76),
    TEE(276, 77),
    VMSPLICE(278, 75),
    SENDFILE(40, 71),
    COPY_FILE_RANGE(326, 285),
    FALLOCATE(285, 47),
    GETDENTS64(217, 61),

    // Unified from ObservedTestSyscall (TestProfiler I/O & blocking-sync observation)
    RECVMSG(47, 212),
    READV(19, 65),
    WRITEV(20, 66),
    PREADV(295, 69),
    PWRITEV(296, 70),
    PREADV2(327, 286),
    PWRITEV2(328, 287),
    FUTEX_WAITV(449, 449),
    CLOCK_NANOSLEEP(230, 115),
    POLL(7, -1),
    PPOLL(271, 73),
    SELECT(23, -1),
    PSELECT6(270, 72),
    EPOLL_WAIT(232, -1),
    EPOLL_PWAIT(281, 22),
    EPOLL_PWAIT2(441, 441),
    ;

    /** Canonical Linux UAPI syscall name (lower-case, byte-for-byte). */
    public val linuxName: String
        get() = explicitLinuxName ?: name.lowercase(Locale.ROOT)

    /** Returns the syscall number for the given [arch], or -1 if not available. */
    public fun numberFor(arch: Arch): Int =
        when (arch) {
            Arch.AMD64 -> amd64
            Arch.AARCH64 -> aarch64
        }

    public companion object {
        private val byLinuxName: Map<String, Syscall> = entries.associateBy(Syscall::linuxName)
        private val amd64ByNumber: Map<Int, Syscall> =
            buildMap {
                for (syscall in Syscall.entries) {
                    if (syscall.amd64 >= 0) putIfAbsent(syscall.amd64, syscall)
                }
            }
        private val aarch64ByNumber: Map<Int, Syscall> =
            buildMap {
                for (syscall in Syscall.entries) {
                    if (syscall.aarch64 >= 0) putIfAbsent(syscall.aarch64, syscall)
                }
            }

        /** Reverse lookup from an architecture-specific syscall number, or null if unknown. */
        @dev.mazewall.platform.lifecycle.MazewallInternal
        public fun fromNumber(
            arch: Arch,
            nr: Int,
        ): Syscall? =
            if (nr < 0) {
                null
            } else {
                when (arch) {
                    Arch.AMD64 -> amd64ByNumber[nr]
                    Arch.AARCH64 -> aarch64ByNumber[nr]
                }
            }

        /** Null if [name] is not a [Syscall] enum constant (e.g. recvmsg). */
        @JvmStatic
        public fun tryParse(name: String): Syscall? = entries.find { it.name == name.uppercase(Locale.US) }

        /** Exact byte-for-byte lowercase Linux syscall lookup (SBOB 2.8.1). */
        @JvmStatic
        public fun fromLinuxName(name: String): Syscall? = byLinuxName[name]
    }
}
