package io.mazewall.platform.syscall

/**
 * Closed Linux architecture selector backed by the unified [Syscall] table.
 *
 * Replaces the historical 147-parameter `data class Arch` so adding syscalls never breaks ABI
 * and `when (arch)` expressions are compiler-checked exhaustive with zero `else` branches.
 */
public sealed class Arch private constructor(
    public val name: String,
    public val audit: Int,
    public val seccompSyscallNumber: Int,
) {
    /** Linux x86-64 (`AUDIT_ARCH_X86_64`). */
    public data object AMD64 : Arch("amd64", AUDIT_ARCH_X86_64, SECCOMP_NR_AMD64)

    /** Linux ARM64 (`AUDIT_ARCH_AARCH64`). */
    public data object AARCH64 : Arch("aarch64", AUDIT_ARCH_AARCH64, SECCOMP_NR_AARCH64)

    /** Returns the syscall number for [syscall] on this architecture, or `-1` if unavailable. */
    public operator fun get(syscall: Syscall): Int = syscall.numberFor(this)

    public val fork: Int get() = Syscall.FORK.numberFor(this)
    public val vfork: Int get() = Syscall.VFORK.numberFor(this)
    public val clone: Int get() = Syscall.CLONE.numberFor(this)
    public val clone3: Int get() = Syscall.CLONE3.numberFor(this)
    public val execve: Int get() = Syscall.EXECVE.numberFor(this)
    public val execveat: Int get() = Syscall.EXECVEAT.numberFor(this)
    public val connect: Int get() = Syscall.CONNECT.numberFor(this)
    public val bind: Int get() = Syscall.BIND.numberFor(this)
    public val listen: Int get() = Syscall.LISTEN.numberFor(this)
    public val accept: Int get() = Syscall.ACCEPT.numberFor(this)
    public val accept4: Int get() = Syscall.ACCEPT4.numberFor(this)
    public val sendto: Int get() = Syscall.SENDTO.numberFor(this)
    public val recvfrom: Int get() = Syscall.RECVFROM.numberFor(this)
    public val getsockopt: Int get() = Syscall.GETSOCKOPT.numberFor(this)
    public val setsockopt: Int get() = Syscall.SETSOCKOPT.numberFor(this)
    public val getsockname: Int get() = Syscall.GETSOCKNAME.numberFor(this)
    public val getpeername: Int get() = Syscall.GETPEERNAME.numberFor(this)
    public val sendmsg: Int get() = Syscall.SENDMSG.numberFor(this)
    public val sendmmsg: Int get() = Syscall.SENDMMSG.numberFor(this)
    public val recvmmsg: Int get() = Syscall.RECVMMSG.numberFor(this)
    public val openat: Int get() = Syscall.OPENAT.numberFor(this)
    public val openat2: Int get() = Syscall.OPENAT2.numberFor(this)
    public val open: Int get() = Syscall.OPEN.numberFor(this)
    public val mmap: Int get() = Syscall.MMAP.numberFor(this)
    public val mprotect: Int get() = Syscall.MPROTECT.numberFor(this)
    public val pkeyMprotect: Int get() = Syscall.PKEY_MPROTECT.numberFor(this)
    public val madvise: Int get() = Syscall.MADVISE.numberFor(this)
    public val ptrace: Int get() = Syscall.PTRACE.numberFor(this)
    public val socket: Int get() = Syscall.SOCKET.numberFor(this)
    public val initModule: Int get() = Syscall.INIT_MODULE.numberFor(this)
    public val finitModule: Int get() = Syscall.FINIT_MODULE.numberFor(this)
    public val memfdCreate: Int get() = Syscall.MEMFD_CREATE.numberFor(this)
    public val ioUringSetup: Int get() = Syscall.IO_URING_SETUP.numberFor(this)
    public val ioUringEnter: Int get() = Syscall.IO_URING_ENTER.numberFor(this)
    public val bpf: Int get() = Syscall.BPF.numberFor(this)
    public val perfEventOpen: Int get() = Syscall.PERF_EVENT_OPEN.numberFor(this)
    public val processVmWritev: Int get() = Syscall.PROCESS_VM_WRITEV.numberFor(this)
    public val processVmReadv: Int get() = Syscall.PROCESS_VM_READV.numberFor(this)
    public val userfaultfd: Int get() = Syscall.USERFAULTFD.numberFor(this)
    public val unshare: Int get() = Syscall.UNSHARE.numberFor(this)
    public val setns: Int get() = Syscall.SETNS.numberFor(this)
    public val mount: Int get() = Syscall.MOUNT.numberFor(this)
    public val umount2: Int get() = Syscall.UMOUNT2.numberFor(this)
    public val pivotRoot: Int get() = Syscall.PIVOT_ROOT.numberFor(this)
    public val chroot: Int get() = Syscall.CHROOT.numberFor(this)
    public val ioctl: Int get() = Syscall.IOCTL.numberFor(this)
    public val prctl: Int get() = Syscall.PRCTL.numberFor(this)
    public val archPrctl: Int get() = Syscall.ARCH_PRCTL.numberFor(this)
    public val gettid: Int get() = Syscall.GETTID.numberFor(this)
    public val getpid: Int get() = Syscall.GETPID.numberFor(this)
    public val getppid: Int get() = Syscall.GETPPID.numberFor(this)
    public val getuid: Int get() = Syscall.GETUID.numberFor(this)
    public val geteuid: Int get() = Syscall.GETEUID.numberFor(this)
    public val getgid: Int get() = Syscall.GETGID.numberFor(this)
    public val getegid: Int get() = Syscall.GETEGID.numberFor(this)
    public val getcwd: Int get() = Syscall.GETCWD.numberFor(this)
    public val umask: Int get() = Syscall.UMASK.numberFor(this)
    public val chown: Int get() = Syscall.CHOWN.numberFor(this)
    public val lchown: Int get() = Syscall.LCHOWN.numberFor(this)
    public val fchown: Int get() = Syscall.FCHOWN.numberFor(this)
    public val fchownat: Int get() = Syscall.FCHOWNAT.numberFor(this)
    public val utime: Int get() = Syscall.UTIME.numberFor(this)
    public val utimes: Int get() = Syscall.UTIMES.numberFor(this)
    public val utimensat: Int get() = Syscall.UTIMENSAT.numberFor(this)
    public val mkdir: Int get() = Syscall.MKDIR.numberFor(this)
    public val mkdirat: Int get() = Syscall.MKDIRAT.numberFor(this)
    public val rmdir: Int get() = Syscall.RMDIR.numberFor(this)
    public val rename: Int get() = Syscall.RENAME.numberFor(this)
    public val renameat: Int get() = Syscall.RENAMEAT.numberFor(this)
    public val renameat2: Int get() = Syscall.RENAMEAT2.numberFor(this)
    public val link: Int get() = Syscall.LINK.numberFor(this)
    public val linkat: Int get() = Syscall.LINKAT.numberFor(this)
    public val unlink: Int get() = Syscall.UNLINK.numberFor(this)
    public val unlinkat: Int get() = Syscall.UNLINKAT.numberFor(this)
    public val symlink: Int get() = Syscall.SYMLINK.numberFor(this)
    public val symlinkat: Int get() = Syscall.SYMLINKAT.numberFor(this)
    public val readlink: Int get() = Syscall.READLINK.numberFor(this)
    public val readlinkat: Int get() = Syscall.READLINKAT.numberFor(this)
    public val chmod: Int get() = Syscall.CHMOD.numberFor(this)
    public val fchmod: Int get() = Syscall.FCHMOD.numberFor(this)
    public val fchmodat: Int get() = Syscall.FCHMODAT.numberFor(this)
    public val fstatat: Int get() = Syscall.FSTATAT.numberFor(this)
    public val statx: Int get() = Syscall.STATX.numberFor(this)
    public val read: Int get() = Syscall.READ.numberFor(this)
    public val write: Int get() = Syscall.WRITE.numberFor(this)
    public val close: Int get() = Syscall.CLOSE.numberFor(this)
    public val fstat: Int get() = Syscall.FSTAT.numberFor(this)
    public val lseek: Int get() = Syscall.LSEEK.numberFor(this)
    public val munmap: Int get() = Syscall.MUNMAP.numberFor(this)
    public val brk: Int get() = Syscall.BRK.numberFor(this)
    public val rtSigaction: Int get() = Syscall.RT_SIGACTION.numberFor(this)
    public val rtSigprocmask: Int get() = Syscall.RT_SIGPROCMASK.numberFor(this)
    public val rtSigreturn: Int get() = Syscall.RT_SIGRETURN.numberFor(this)
    public val pread64: Int get() = Syscall.PREAD64.numberFor(this)
    public val pwrite64: Int get() = Syscall.PWRITE64.numberFor(this)
    public val fcntl: Int get() = Syscall.FCNTL.numberFor(this)
    public val futex: Int get() = Syscall.FUTEX.numberFor(this)
    public val schedYield: Int get() = Syscall.SCHED_YIELD.numberFor(this)
    public val getrandom: Int get() = Syscall.GETRANDOM.numberFor(this)
    public val clockGettime: Int get() = Syscall.CLOCK_GETTIME.numberFor(this)
    public val exit: Int get() = Syscall.EXIT.numberFor(this)
    public val exitGroup: Int get() = Syscall.EXIT_GROUP.numberFor(this)
    public val fsync: Int get() = Syscall.FSYNC.numberFor(this)
    public val fdatasync: Int get() = Syscall.FDATASYNC.numberFor(this)
    public val creat: Int get() = Syscall.CREAT.numberFor(this)
    public val truncate: Int get() = Syscall.TRUNCATE.numberFor(this)
    public val ftruncate: Int get() = Syscall.FTRUNCATE.numberFor(this)
    public val pause: Int get() = Syscall.PAUSE.numberFor(this)
    public val nanosleep: Int get() = Syscall.NANOSLEEP.numberFor(this)
    public val pidfdOpen: Int get() = Syscall.PIDFD_OPEN.numberFor(this)
    public val pidfdGetFd: Int get() = Syscall.PIDFD_GETFD.numberFor(this)
    public val kill: Int get() = Syscall.KILL.numberFor(this)
    public val tgkill: Int get() = Syscall.TGKILL.numberFor(this)
    public val tkill: Int get() = Syscall.TKILL.numberFor(this)
    public val pidfdSendSignal: Int get() = Syscall.PIDFD_SEND_SIGNAL.numberFor(this)
    public val rtSigqueueinfo: Int get() = Syscall.RT_SIGQUEUEINFO.numberFor(this)
    public val rtTgsigqueueinfo: Int get() = Syscall.RT_TGSIGQUEUEINFO.numberFor(this)
    public val kcmp: Int get() = Syscall.KCMP.numberFor(this)
    public val processMadvise: Int get() = Syscall.PROCESS_MADVISE.numberFor(this)
    public val processMrelease: Int get() = Syscall.PROCESS_MRELEASE.numberFor(this)
    public val movePages: Int get() = Syscall.MOVE_PAGES.numberFor(this)
    public val migratePages: Int get() = Syscall.MIGRATE_PAGES.numberFor(this)
    public val getMempolicy: Int get() = Syscall.GET_MEMPOLICY.numberFor(this)
    public val shmget: Int get() = Syscall.SHMGET.numberFor(this)
    public val shmat: Int get() = Syscall.SHMAT.numberFor(this)
    public val shmctl: Int get() = Syscall.SHMCTL.numberFor(this)
    public val prlimit64: Int get() = Syscall.PRLIMIT64.numberFor(this)
    public val setpriority: Int get() = Syscall.SETPRIORITY.numberFor(this)
    public val ioprioSet: Int get() = Syscall.IOPRIO_SET.numberFor(this)
    public val schedSetscheduler: Int get() = Syscall.SCHED_SETSCHEDULER.numberFor(this)
    public val schedSetparam: Int get() = Syscall.SCHED_SETPARAM.numberFor(this)
    public val schedSetattr: Int get() = Syscall.SCHED_SETATTR.numberFor(this)
    public val schedSetaffinity: Int get() = Syscall.SCHED_SETAFFINITY.numberFor(this)
    public val memfdSecret: Int get() = Syscall.MEMFD_SECRET.numberFor(this)
    public val ioUringRegister: Int get() = Syscall.IO_URING_REGISTER.numberFor(this)
    public val keyctl: Int get() = Syscall.KEYCTL.numberFor(this)
    public val addKey: Int get() = Syscall.ADD_KEY.numberFor(this)
    public val requestKey: Int get() = Syscall.REQUEST_KEY.numberFor(this)
    public val moveMount: Int get() = Syscall.MOVE_MOUNT.numberFor(this)
    public val fsopen: Int get() = Syscall.FSOPEN.numberFor(this)
    public val openTree: Int get() = Syscall.OPEN_TREE.numberFor(this)
    public val socketpair: Int get() = Syscall.SOCKETPAIR.numberFor(this)
    public val setsid: Int get() = Syscall.SETSID.numberFor(this)
    public val setpgid: Int get() = Syscall.SETPGID.numberFor(this)

    @io.mazewall.platform.lifecycle.MazewallInternal
    public fun isSimpleDescriptorCreatingSyscall(nr: Long): Boolean {
        if (nr !in 0L..Int.MAX_VALUE) return false
        return nr.toInt() in simpleDescriptorCreatingSyscalls
    }

    private val simpleDescriptorCreatingSyscalls: Set<Int> by lazy(LazyThreadSafetyMode.PUBLICATION) {
        buildSet {
            add(open)
            add(openat)
            add(openat2)
            add(creat)
            add(socket)
            add(memfdCreate)
            add(pidfdOpen)
            add(pidfdGetFd)
            add(accept)
            add(accept4)
            add(userfaultfd)
            add(ioUringSetup)
            add(perfEventOpen)
            add(memfdSecret)
            add(fsopen)
            add(openTree)
        }
    }

    public companion object {
        public const val AUDIT_ARCH_X86_64: Int = 0xC000003E.toInt()
        public const val AUDIT_ARCH_AARCH64: Int = 0xC00000B7.toInt()
        private const val SECCOMP_NR_AMD64: Int = 317
        private const val SECCOMP_NR_AARCH64: Int = 277

        /** All supported Linux architectures. */
        public val entries: List<Arch> by lazy(LazyThreadSafetyMode.PUBLICATION) { listOf(AMD64, AARCH64) }

        /** Java-friendly accessor for [AMD64]. */
        @JvmStatic
        public fun amd64(): Arch = AMD64

        /** Java-friendly accessor for [AARCH64]. */
        @JvmStatic
        public fun aarch64(): Arch = AARCH64

        @JvmStatic
        @JvmOverloads
        public fun current(osArch: String = System.getProperty("os.arch") ?: ""): Arch =
            when (osArch) {
                "amd64", "x86_64" -> AMD64
                "aarch64", "arm64" -> AARCH64
                else -> throw UnsupportedOperationException("Architecture not supported: $osArch")
            }

        @JvmStatic
        public fun fromAudit(audit: Int): Arch =
            when (audit) {
                AUDIT_ARCH_X86_64 -> AMD64
                AUDIT_ARCH_AARCH64 -> AARCH64
                else -> throw UnsupportedOperationException("Audit architecture not supported: $audit")
            }
    }
}
