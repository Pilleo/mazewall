package dev.mazewall.platform.syscall

import dev.mazewall.platform.lifecycle.MazewallInternal
import java.util.EnumSet

/**
 * Coarse factual classification of every [Syscall] entry.
 *
 * Adding a new constant to [Syscall] fails compilation in [SyscallTaxonomy.familyOf] until it is
 * classified explicitly (zero `else` branch).
 */
@MazewallInternal
public enum class SyscallFamily {
    COORDINATION,
    PROCESS_EXEC,
    PROCESS_FORK,
    NETWORK_CONTROL,
    NETWORK_DATA,
    FS_OPEN,
    FS_READ_METADATA,
    FS_MUTATE_PATH,
    FS_MUTATE_FD,
    MEMORY_EXEC,
    IO_URING,
    KERNEL_ABUSE,
    IPC_SIGNAL,
    OTHER,
}

/** Exhaustive syscall classifier over every [Syscall] constant. */
@MazewallInternal
public object SyscallTaxonomy {
    /** Returns the factual [SyscallFamily] for [syscall]. */
    public fun familyOf(syscall: Syscall): SyscallFamily =
        when (syscall) {
            Syscall.FORK, Syscall.VFORK, Syscall.CLONE, Syscall.CLONE3 -> SyscallFamily.PROCESS_FORK
            Syscall.EXECVE, Syscall.EXECVEAT -> SyscallFamily.PROCESS_EXEC
            Syscall.SOCKET, Syscall.SOCKETPAIR, Syscall.CONNECT, Syscall.BIND,
            Syscall.LISTEN, Syscall.ACCEPT, Syscall.ACCEPT4, Syscall.GETSOCKOPT,
            Syscall.SETSOCKOPT, Syscall.GETSOCKNAME, Syscall.GETPEERNAME,
            -> SyscallFamily.NETWORK_CONTROL
            Syscall.SENDTO, Syscall.SENDMSG, Syscall.RECVFROM, Syscall.RECVMSG, Syscall.SENDMMSG, Syscall.RECVMMSG -> SyscallFamily.NETWORK_DATA
            Syscall.OPEN, Syscall.OPENAT, Syscall.OPENAT2 -> SyscallFamily.FS_OPEN
            Syscall.FSTAT, Syscall.FSTATAT, Syscall.STATX, Syscall.ACCESS, Syscall.FACCESSAT, Syscall.FACCESSAT2,
            Syscall.READLINK, Syscall.READLINKAT, Syscall.GETCWD, Syscall.GETDENTS64,
            -> SyscallFamily.FS_READ_METADATA
            Syscall.CREAT, Syscall.TRUNCATE, Syscall.MKDIR, Syscall.MKDIRAT, Syscall.RMDIR,
            Syscall.RENAME, Syscall.RENAMEAT, Syscall.RENAMEAT2, Syscall.LINK, Syscall.LINKAT,
            Syscall.UNLINK, Syscall.UNLINKAT, Syscall.SYMLINK, Syscall.SYMLINKAT, Syscall.CHOWN,
            Syscall.LCHOWN, Syscall.FCHOWNAT, Syscall.CHMOD, Syscall.FCHMODAT, Syscall.UTIME,
            Syscall.UTIMES, Syscall.UTIMENSAT, Syscall.FCHMODAT2, Syscall.MKNOD, Syscall.MKNODAT,
            Syscall.SETXATTR, Syscall.LSETXATTR, Syscall.SETXATTRAT, Syscall.REMOVEXATTR,
            Syscall.LREMOVEXATTR, Syscall.REMOVEXATTRAT, Syscall.FILE_SETATTR,
            -> SyscallFamily.FS_MUTATE_PATH
            Syscall.FTRUNCATE, Syscall.FCHOWN, Syscall.FCHMOD, Syscall.FSYNC, Syscall.FDATASYNC,
            Syscall.FSETXATTR, Syscall.FREMOVEXATTR,
            -> SyscallFamily.FS_MUTATE_FD
            Syscall.MMAP, Syscall.MPROTECT, Syscall.PKEY_MPROTECT, Syscall.MUNMAP,
            Syscall.MADVISE, Syscall.BRK, Syscall.MEMFD_CREATE, Syscall.MEMFD_SECRET,
            -> SyscallFamily.MEMORY_EXEC
            Syscall.IO_URING_SETUP, Syscall.IO_URING_ENTER, Syscall.IO_URING_REGISTER -> SyscallFamily.IO_URING
            Syscall.PTRACE, Syscall.INIT_MODULE, Syscall.FINIT_MODULE, Syscall.BPF,
            Syscall.PROCESS_VM_WRITEV, Syscall.PROCESS_VM_READV, Syscall.PIDFD_OPEN, Syscall.PIDFD_GETFD,
            Syscall.USERFAULTFD, Syscall.UNSHARE, Syscall.SETNS, Syscall.MOUNT,
            Syscall.UMOUNT2, Syscall.PIVOT_ROOT, Syscall.CHROOT, Syscall.MOVE_MOUNT,
            Syscall.FSOPEN, Syscall.OPEN_TREE, Syscall.PERF_EVENT_OPEN, Syscall.KEYCTL,
            Syscall.ADD_KEY, Syscall.REQUEST_KEY, Syscall.KCMP, Syscall.PROCESS_MADVISE,
            Syscall.PROCESS_MRELEASE, Syscall.MOVE_PAGES, Syscall.MIGRATE_PAGES, Syscall.GET_MEMPOLICY,
            Syscall.FSCONFIG, Syscall.FSMOUNT, Syscall.FSPICK, Syscall.MOUNT_SETATTR,
            Syscall.OPEN_TREE_ATTR, Syscall.OPEN_BY_HANDLE_AT, Syscall.LSM_SET_SELF_ATTR,
            Syscall.DELETE_MODULE, Syscall.KEXEC_LOAD, Syscall.KEXEC_FILE_LOAD,
            Syscall.QUOTACTL_FD, Syscall.FCHROOT, Syscall.PERSONALITY,
            -> SyscallFamily.KERNEL_ABUSE
            Syscall.KILL, Syscall.TGKILL, Syscall.TKILL, Syscall.PIDFD_SEND_SIGNAL,
            Syscall.RT_SIGQUEUEINFO, Syscall.RT_TGSIGQUEUEINFO, Syscall.SHMGET, Syscall.SHMAT, Syscall.SHMCTL,
            Syscall.SEMGET, Syscall.SEMOP, Syscall.SEMCTL, Syscall.SEMTIMEDOP,
            Syscall.MSGGET, Syscall.MSGSND, Syscall.MSGRCV, Syscall.MSGCTL,
            Syscall.MQ_OPEN, Syscall.MQ_UNLINK, Syscall.MQ_TIMEDSEND, Syscall.MQ_TIMEDRECEIVE,
            Syscall.MQ_NOTIFY, Syscall.MQ_GETSETATTR,
            -> SyscallFamily.IPC_SIGNAL
            Syscall.FUTEX, Syscall.FUTEX_WAITV, Syscall.SCHED_YIELD, Syscall.RT_SIGACTION, Syscall.RT_SIGPROCMASK,
            Syscall.RT_SIGRETURN, Syscall.GETTID, Syscall.CLOSE, Syscall.ARCH_PRCTL,
            -> SyscallFamily.COORDINATION
            Syscall.IOCTL, Syscall.PRCTL, Syscall.READ, Syscall.WRITE, Syscall.READV, Syscall.WRITEV,
            Syscall.SPLICE, Syscall.TEE, Syscall.VMSPLICE, Syscall.SENDFILE, Syscall.COPY_FILE_RANGE,
            Syscall.FALLOCATE, Syscall.LSEEK,
            Syscall.PREAD64, Syscall.PWRITE64, Syscall.PREADV, Syscall.PWRITEV, Syscall.PREADV2, Syscall.PWRITEV2,
            Syscall.FCNTL, Syscall.FLOCK, Syscall.GETRANDOM, Syscall.CLOCK_GETTIME,
            Syscall.EXIT, Syscall.EXIT_GROUP, Syscall.GETPID, Syscall.GETPPID, Syscall.GETUID,
            Syscall.GETEUID, Syscall.GETGID, Syscall.GETEGID, Syscall.UMASK, Syscall.PAUSE,
            Syscall.NANOSLEEP, Syscall.CLOCK_NANOSLEEP,
            Syscall.POLL, Syscall.PPOLL, Syscall.SELECT, Syscall.PSELECT6,
            Syscall.EPOLL_WAIT, Syscall.EPOLL_PWAIT, Syscall.EPOLL_PWAIT2,
            Syscall.PRLIMIT64, Syscall.SETPRIORITY, Syscall.IOPRIO_SET,
            Syscall.SCHED_SETSCHEDULER, Syscall.SCHED_SETPARAM, Syscall.SCHED_SETATTR,
            Syscall.SCHED_SETAFFINITY, Syscall.SETSID, Syscall.SETPGID,
            -> SyscallFamily.OTHER
        }
}

/**
 * Precomputed factual [Syscall] sets derived from [SyscallTaxonomy].
 *
 * Policy decisions (such as whether `memfd_create` or `ftruncate` stay allowed for ZGC)
 * belong explicitly at call sites, not inside these factual groups.
 */
@MazewallInternal
public object SyscallGroups {
    public val IO_URING: Set<Syscall> =
        setOf(Syscall.IO_URING_SETUP, Syscall.IO_URING_ENTER, Syscall.IO_URING_REGISTER)

    public val FS_OPEN: Set<Syscall> =
        setOf(Syscall.OPEN, Syscall.OPENAT, Syscall.OPENAT2)

    public val FS_MUTATE_PATH: Set<Syscall> =
        EnumSet.copyOf(Syscall.entries.filter { SyscallTaxonomy.familyOf(it) == SyscallFamily.FS_MUTATE_PATH })

    public val FS_MUTATE_ALL: Set<Syscall> =
        EnumSet.copyOf(
            Syscall.entries.filter {
                val family = SyscallTaxonomy.familyOf(it)
                family == SyscallFamily.FS_MUTATE_PATH || family == SyscallFamily.FS_MUTATE_FD
            },
        )

    public val NETWORK_ALL: Set<Syscall> =
        setOf(
            Syscall.CONNECT,
            Syscall.SENDTO,
            Syscall.SENDMSG,
            Syscall.SENDMMSG,
            Syscall.RECVMMSG,
            Syscall.SOCKET,
            Syscall.BIND,
            Syscall.LISTEN,
            Syscall.ACCEPT,
            Syscall.ACCEPT4,
        )

    public val PROCESS_EXEC: Set<Syscall> =
        setOf(Syscall.EXECVE, Syscall.EXECVEAT)

    public val PROCESS_FORK: Set<Syscall> =
        setOf(Syscall.FORK, Syscall.VFORK, Syscall.CLONE, Syscall.CLONE3)

    /** Critical JVM coordination & memory-management syscalls unconditionally whitelisted in BPF. */
    public val JVM_CRITICAL: Set<Syscall> =
        setOf(
            Syscall.FUTEX,
            Syscall.SCHED_YIELD,
            Syscall.RT_SIGRETURN,
            Syscall.RT_SIGACTION,
            Syscall.MADVISE,
            Syscall.GETTID,
            Syscall.CLOSE,
            Syscall.RT_SIGPROCMASK,
            Syscall.MMAP,
            Syscall.MPROTECT,
            Syscall.PKEY_MPROTECT,
            Syscall.ARCH_PRCTL,
        )

    public val METADATA_MUTATION: List<Syscall> =
        listOf(
            Syscall.FCHMODAT2,
            Syscall.MKNOD,
            Syscall.MKNODAT,
            Syscall.SETXATTR,
            Syscall.LSETXATTR,
            Syscall.FSETXATTR,
            Syscall.SETXATTRAT,
            Syscall.REMOVEXATTR,
            Syscall.LREMOVEXATTR,
            Syscall.FREMOVEXATTR,
            Syscall.REMOVEXATTRAT,
            Syscall.FILE_SETATTR,
        )

    public val SYSV_IPC: List<Syscall> =
        listOf(
            Syscall.SEMGET,
            Syscall.SEMOP,
            Syscall.SEMCTL,
            Syscall.SEMTIMEDOP,
            Syscall.MSGGET,
            Syscall.MSGSND,
            Syscall.MSGRCV,
            Syscall.MSGCTL,
        )

    public val POSIX_MQ: List<Syscall> =
        listOf(
            Syscall.MQ_OPEN,
            Syscall.MQ_UNLINK,
            Syscall.MQ_TIMEDSEND,
            Syscall.MQ_TIMEDRECEIVE,
            Syscall.MQ_NOTIFY,
            Syscall.MQ_GETSETATTR,
        )

    public val KERNEL_SURFACE_AND_MOUNT: List<Syscall> =
        listOf(
            Syscall.FSCONFIG,
            Syscall.FSMOUNT,
            Syscall.FSPICK,
            Syscall.MOUNT_SETATTR,
            Syscall.OPEN_TREE_ATTR,
            Syscall.OPEN_BY_HANDLE_AT,
            Syscall.LSM_SET_SELF_ATTR,
            Syscall.DELETE_MODULE,
            Syscall.KEXEC_LOAD,
            Syscall.KEXEC_FILE_LOAD,
            Syscall.QUOTACTL_FD,
            Syscall.FCHROOT,
        )

    public val IPC_ALL: List<Syscall> = SYSV_IPC + POSIX_MQ

    public val EXTRA_HARDENING_ALL: List<Syscall> = METADATA_MUTATION + IPC_ALL + KERNEL_SURFACE_AND_MOUNT

    public fun numbersFor(
        arch: Arch,
        syscalls: Iterable<Syscall>,
    ): List<Int> = syscalls.map { it.numberFor(arch) }.filter { it >= 0 }
}
