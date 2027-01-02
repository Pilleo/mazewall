package dev.mazewall.ffi

import dev.mazewall.platform.lifecycle.MazewallInternal
import dev.mazewall.platform.syscall.Arch

/** Architecture-dependent Linux `fcntl.h` open(2) bitmasks. */
@MazewallInternal
public data class ArchOpenFlags(
    public val direct: Int,
    public val largefile: Int,
    public val directory: Int,
    public val nofollow: Int,
    public val tmpfile: Int,
)

/**
 * Centralized registry for all Linux kernel constants and system call numbers.
 */
@MazewallInternal
public object NativeConstants { // Poll events
    public const val POLLIN: Short = 1
    public const val POLLOUT: Short = 4
    public const val POLLERR: Short = 8
    public const val POLLHUP: Short = 16
    public const val POLLNVAL: Short = 32

    // Landlock
    public const val LANDLOCK_CREATE_RULESET_NR: Long = 444L
    public const val LANDLOCK_ADD_RULE_NR: Long = 445L
    public const val LANDLOCK_RESTRICT_SELF_NR: Long = 446L
    public const val LANDLOCK_RULE_PATH_BENEATH: Int = 1
    public const val LANDLOCK_RULE_NET_PORT: Int = 2
    public const val LANDLOCK_CREATE_RULESET_VERSION: Long = (1L shl 0)

    // prctl options
    public const val PR_SET_PDEATHSIG: Int = 1
    public const val PR_GET_DUMPABLE: Int = 3
    public const val PR_SET_DUMPABLE: Int = 4
    public const val PR_SET_NAME: Int = 15
    public const val PR_GET_NAME: Int = 16
    public const val PR_SET_MM: Int = 25
    public const val PR_GET_SECCOMP: Int = 21
    public const val PR_SET_SECCOMP: Int = 22
    public const val PR_SET_NO_NEW_PRIVS: Int = 38
    public const val PR_GET_NO_NEW_PRIVS: Int = 39
    public const val PR_CAP_AMBIENT: Int = 47
    public const val PR_SET_PTRACER: Int = 0x59616d61

    // Intel CET arch_prctl options
    public const val ARCH_SHSTK_ENABLE: Int = 0x5001
    public const val ARCH_SHSTK_DISABLE: Int = 0x5002
    public const val ARCH_SHSTK_LOCK: Int = 0x5003
    public const val ARCH_SHSTK_STATUS: Int = 0x5005
    public const val ARCH_SHSTK_SHSTK: Long = 0x1L

    // prctl sub-options
    public const val PR_CAP_AMBIENT_RAISE: Int = 2

    // Seccomp
    public const val SECCOMP_SET_MODE_FILTER: Int = 1
    public const val SECCOMP_MODE_FILTER: Int = 2
    public const val BPF_MAXINSNS: Int = 4096
    public const val SECCOMP_FILTER_FLAG_TSYNC: Int = 1
    public const val SECCOMP_FILTER_FLAG_LOG: Int = (1 shl 1)
    public const val SECCOMP_FILTER_FLAG_NEW_LISTENER: Long = (1L shl 3)
    public const val SECCOMP_USER_NOTIF_FLAG_CONTINUE: Long = (1L shl 0)

    // Seccomp IOCTLs
    public const val SECCOMP_IOCTL_NOTIF_RECV: Long = 0xc0502100L
    public const val SECCOMP_IOCTL_NOTIF_SEND: Long = 0xc0182101L
    public const val SECCOMP_IOCTL_NOTIF_ID_VALID: Long = 0x40082102L
    public const val SECCOMP_IOCTL_NOTIF_ADDFD: Long = 0x40182103L

    // Seccomp ADDFD Flags
    public const val SECCOMP_ADDFD_FLAG_SETFD: Long = 1L shl 0
    public const val SECCOMP_ADDFD_FLAG_SEND: Long = 1L shl 1

    // Seccomp Return Actions
    public const val SECCOMP_RET_KILL_PROCESS: Int = 0x80000000.toInt()
    public const val SECCOMP_RET_KILL_THREAD: Int = 0x00000000
    public const val SECCOMP_RET_TRAP: Int = 0x00030000
    public const val SECCOMP_RET_ERRNO: Int = 0x00050000
    public const val SECCOMP_RET_USER_NOTIF: Int = 0x7fc00000
    public const val SECCOMP_RET_TRACE: Int = 0x7ff00000
    public const val SECCOMP_RET_LOG: Int = 0x7ffc0000
    public const val SECCOMP_RET_ALLOW: Int = 0x7fff0000

    // Errors
    public const val EPERM: Int = 1
    public const val ESRCH: Int = 3
    public const val ENAMETOOLONG: Int = 36
    public const val EOVERFLOW: Int = 75
    public const val ENOENT: Int = 2
    public const val EACCES: Int = 13
    public const val EINTR: Int = 4
    public const val EIO: Int = 5
    public const val E2BIG: Int = 7
    public const val EBADF: Int = 9
    public const val EINVAL: Int = 22
    public const val ELOOP: Int = 40
    public const val ENOPKG: Int = 65
    public const val ENODATA: Int = 61
    public const val EOPNOTSUPP: Int = 95
    public const val ENOSYS: Int = 38
    public const val EFAULT: Int = 14
    public const val ETIMEDOUT: Int = 110
    public const val EAGAIN: Int = 11

    // File options (arch-independent)
    public const val O_PATH: Int = 0x00200000
    public const val MSG_CMSG_CLOEXEC: Int = 0x40000000
    public const val MSG_PEEK: Int = 0x02
    public const val MSG_DONTWAIT: Int = 0x40
    public const val MSG_CTRUNC: Int = 0x08
    public const val MSG_TRUNC: Int = 0x20
    public const val MSG_EOR: Int = 0x80
    public const val MSG_NOSIGNAL: Int = 0x4000
    public const val SCM_RIGHTS: Int = 1
    public const val O_CLOEXEC: Int = 0x00080000
    public const val O_RDONLY: Int = 0
    public const val O_WRONLY: Int = 1
    public const val O_RDWR: Int = 2
    public const val O_ACCMODE: Int = 3
    public const val O_CREAT: Int = 0x40
    public const val O_TRUNC: Int = 0x200
    public const val O_APPEND: Int = 0x400
    public const val DEFAULT_FILE_CREATE_MODE: Int = 438 // 0666 octal

    private const val O_TMPFILE_BASE: Int = 0x00400000

    private val AMD64_OPEN_FLAGS: ArchOpenFlags =
        ArchOpenFlags(
            direct = 0x00004000,
            largefile = 0x00008000,
            directory = 0x00010000,
            nofollow = 0x00020000,
            tmpfile = O_TMPFILE_BASE or 0x00010000,
        )

    private val AARCH64_OPEN_FLAGS: ArchOpenFlags =
        ArchOpenFlags(
            direct = 0x00010000,
            largefile = 0x00020000,
            directory = 0x00004000,
            nofollow = 0x00008000,
            tmpfile = O_TMPFILE_BASE or 0x00004000,
        )

    /** Returns exact Linux `fcntl.h` open(2) bitmasks for [arch] (x86_64 vs aarch64 diverge). */
    public fun openFlagsFor(arch: Arch): ArchOpenFlags =
        when (arch) {
            Arch.AARCH64 -> AARCH64_OPEN_FLAGS
            Arch.AMD64 -> AMD64_OPEN_FLAGS
        }

    // Host-arch open(2) flags; use openFlagsFor(arch) when inspecting cross-arch syscalls.
    public val O_DIRECT: Int by lazy { openFlagsFor(Arch.current()).direct }
    public val O_LARGEFILE: Int by lazy { openFlagsFor(Arch.current()).largefile }
    public val O_DIRECTORY: Int by lazy { openFlagsFor(Arch.current()).directory }
    public val O_NOFOLLOW: Int by lazy { openFlagsFor(Arch.current()).nofollow }
    public val O_TMPFILE: Int by lazy { openFlagsFor(Arch.current()).tmpfile }

    public const val S_IFMT: Int = 0xF000
    public const val S_IFDIR: Int = 0x4000
    public const val S_IFREG: Int = 0x8000
    public const val S_IFLNK: Int = 0xA000
    public const val S_IFSOCK: Int = 0xC000

    // statvfs(2)/fstatvfs(3) mount flags (sys/statvfs.h, arch-independent on Linux)
    public const val ST_RDONLY: Long = 1L
    public const val ST_NOSUID: Long = 2L
    public const val ST_NODEV: Long = 4L
    public const val ST_NOEXEC: Long = 8L

    // mmap(2) constants (linux/mman.h, arch-independent on amd64/aarch64)
    public const val PROT_READ: Int = 0x1
    public const val PROT_WRITE: Int = 0x2
    public const val MAP_SHARED: Int = 0x1
    public const val MAP_PRIVATE: Int = 0x2

    /** pidfd_open(2): acquire a pidfd for the exact thread rather than its thread-group leader. */
    public const val PIDFD_THREAD: Int = 0x80

    /** openat2(2) resolve flags. */
    public const val RESOLVE_NO_XDEV: Long = 0x01L
    public const val RESOLVE_NO_MAGICLINKS: Long = 0x02L
    public const val RESOLVE_NO_SYMLINKS: Long = 0x04L
    public const val RESOLVE_BENEATH: Long = 0x08L
    public const val RESOLVE_IN_ROOT: Long = 0x10L
    public const val EXDEV: Int = 18
    public const val AT_FDCWD: Int = -100
    public const val AT_EMPTY_PATH: Int = 0x1000
    public const val AT_SYMLINK_NOFOLLOW: Int = 0x100
    public const val F_DUPFD: Int = 0
    public const val F_DUPFD_CLOEXEC: Int = 1030

    // fcntl(2) commands
    public const val F_GETFD: Int = 1
    public const val F_SETFD: Int = 2
    public const val F_GETFL: Int = 3
    public const val F_SETFL: Int = 4
    public const val F_SETLK: Int = 6
    public const val F_SETLKW: Int = 7
    public const val F_SETOWN: Int = 8
    public const val F_SETSIG: Int = 10
    public const val F_SETOWN_EX: Int = 15
    public const val F_OFD_SETLK: Int = 37
    public const val F_OFD_SETLKW: Int = 38
    public const val F_SETLEASE: Int = 1024
    public const val F_NOTIFY: Int = 1026
    public const val F_ADD_SEALS: Int = 1033
    public const val F_GET_SEALS: Int = 1034
    public const val FD_CLOEXEC: Int = 1
    public const val O_NONBLOCK: Long = 0x800L
    public const val O_ASYNC: Int = 0x2000

    // memfd_create(2) flags and file seals (linux/memfd.h / fcntl.h, arch-independent)
    public const val MFD_CLOEXEC: Int = 0x0001
    public const val MFD_ALLOW_SEALING: Int = 0x0002
    public const val MFD_NOEXEC_SEAL: Int = 0x0008
    public const val F_SEAL_SEAL: Int = 0x0001
    public const val F_SEAL_SHRINK: Int = 0x0002
    public const val F_SEAL_GROW: Int = 0x0004
    public const val F_SEAL_WRITE: Int = 0x0008
    public const val F_SEAL_FUTURE_WRITE: Int = 0x0010
    public const val F_SEAL_EXEC: Int = 0x0020

    // ioctl(2) requests
    public const val TCGETS: Int = 0x5401
    public const val FIONREAD: Int = 0x541B
    public const val FIONBIO: Int = 0x5421
    public const val FIOCLEX: Int = 0x5451
    public const val FIOASYNC: Int = 0x5452
    public const val FIOSETOWN: Int = 0x8901
    public const val SIOCSPGRP: Int = 0x8902

    // Resource limits
    public const val RLIMIT_CORE: Int = 4
    public const val RLIMIT_NOFILE: Int = 7

    // ptrace(2) on x86_64 (fail closed on other arches)
    public const val SYS_PTRACE_X86_64: Long = 101L
    public const val SYS_WAIT4_X86_64: Long = 61L
    public const val WAIT_WALL: Long = 0x40000000L
    public const val PTRACE_GETREGS: Long = 12L
    public const val PTRACE_SETREGS: Long = 13L
    public const val PTRACE_ATTACH: Long = 16L
    public const val PTRACE_DETACH: Long = 17L

    // Socket options
    public const val SOL_SOCKET: Int = 1
    public const val SO_TYPE: Int = 3
    public const val SO_PROTOCOL: Int = 38
    public const val SO_DOMAIN: Int = 39
    public const val SO_COOKIE: Int = 57
    public const val TCP_INFO: Int = 11
    public const val TCP_LISTEN: Int = 10
    public const val AF_UNSPEC: Int = 0
    public const val AF_UNIX: Int = 1
    public const val AF_INET: Int = 2
    public const val AF_INET6: Int = 10
    public const val AF_NETLINK: Int = 16
    public const val SOCK_STREAM: Int = 1
    public const val SOCK_DGRAM: Int = 2
    public const val SOCK_RAW: Int = 3
    public const val SOCK_SEQPACKET: Int = 5
    public const val SOCK_NONBLOCK: Int = 0x800
    public const val SOCK_CLOEXEC: Int = 0x00080000
    public const val IPPROTO_TCP: Int = 6
    public const val IPPROTO_UDP: Int = 17
    public const val IPPROTO_SCTP: Int = 132

    // Scheduler / priority / clone flags
    public const val PRIO_PROCESS: Int = 0
    public const val CLONE_NEW_MASK: Int = 0x7E020000
    public const val CLONE_INTO_CGROUP: Long = 0x200000000L

    // POSIX signals
    public const val SIGKILL: Int = 9
    public const val SIGPIPE: Int = 13
    public const val SIGTERM: Int = 15

    // Additional errno constants
    public const val ECHILD: Int = 10
    public const val EEXIST: Int = 17
    public const val EPIPE: Int = 32
    public const val ECONNRESET: Int = 104
    public const val ENOTCONN: Int = 107
    public const val ESHUTDOWN: Int = 108
    public const val ECONNREFUSED: Int = 111
    public const val EALREADY: Int = 114
    public const val EINPROGRESS: Int = 115
    public const val ENOTSOCK: Int = 88
    public const val ENOPROTOOPT: Int = 92

    // Socket shutdown(2) modes
    public const val SHUT_RD: Int = 0
    public const val SHUT_WR: Int = 1
    public const val SHUT_RDWR: Int = 2

    // posix_spawn(3) attribute flags
    public const val POSIX_SPAWN_RESETIDS: Short = 0x01
    public const val POSIX_SPAWN_SETPGROUP: Short = 0x02
    public const val POSIX_SPAWN_SETSIGDEF: Short = 0x04
    public const val POSIX_SPAWN_SETSIGMASK: Short = 0x08
    public const val POSIX_SPAWN_USEVFORK: Short = 0x40
    public const val POSIX_SPAWN_SETSID: Short = 0x80

    // epoll(7) constants
    public const val EPOLL_CLOEXEC: Int = 0x80000
    public const val EPOLL_CTL_ADD: Int = 1
    public const val EPOLL_CTL_DEL: Int = 2
    public const val EPOLL_CTL_MOD: Int = 3
    public const val EPOLLIN: Int = 0x1
    public const val EPOLLOUT: Int = 0x4
    public const val EPOLLERR: Int = 0x8
    public const val EPOLLHUP: Int = 0x10
    public const val EPOLLRDHUP: Int = 0x2000
    public const val EPOLLONESHOT: Int = 1 shl 30

    // waitid(2) and siginfo_t constants
    public const val P_PID: Int = 1
    public const val P_PGID: Int = 2
    public const val P_PIDFD: Int = 3
    public const val WNOHANG: Int = 1
    public const val WEXITED: Int = 4
    public const val CLD_EXITED: Int = 1
    public const val CLD_KILLED: Int = 2
    public const val CLD_DUMPED: Int = 3

    // eventfd(2) and close_range(2) constants
    public const val EFD_NONBLOCK: Int = 0x800
    public const val EFD_CLOEXEC: Int = 0x80000
    public const val CLOSE_RANGE_UNSHARE: Int = 2
    public const val CLOSE_RANGE_CLOEXEC: Int = 4
    public const val SYS_CLOSE_RANGE: Long = 436L
}
