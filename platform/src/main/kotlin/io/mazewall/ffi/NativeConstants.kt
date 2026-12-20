package io.mazewall.ffi

/**
 * Centralized registry for all Linux kernel constants and system call numbers.
 */
internal object NativeConstants {
    // Poll events
    const val POLLIN: Short = 1
    const val POLLOUT: Short = 4
    const val POLLERR: Short = 8
    const val POLLHUP: Short = 16
    const val POLLNVAL: Short = 32

    // Landlock
    const val LANDLOCK_CREATE_RULESET_NR = 444L
    const val LANDLOCK_ADD_RULE_NR = 445L
    const val LANDLOCK_RESTRICT_SELF_NR = 446L
    const val LANDLOCK_RULE_PATH_BENEATH = 1
    const val LANDLOCK_RULE_NET_PORT = 2
    const val LANDLOCK_CREATE_RULESET_VERSION = (1L shl 0)

    // prctl options
    const val PR_SET_PDEATHSIG = 1
    const val PR_GET_DUMPABLE = 3
    const val PR_SET_DUMPABLE = 4
    const val PR_SET_NAME = 15
    const val PR_GET_NAME = 16
    const val PR_SET_MM = 25
    const val PR_GET_SECCOMP = 21
    const val PR_SET_SECCOMP = 22
    const val PR_SET_NO_NEW_PRIVS = 38
    const val PR_GET_NO_NEW_PRIVS = 39
    const val PR_CAP_AMBIENT = 47
    const val PR_SET_PTRACER = 0x59616d61

    // Intel CET arch_prctl options
    const val ARCH_SHSTK_ENABLE = 0x5001
    const val ARCH_SHSTK_DISABLE = 0x5002
    const val ARCH_SHSTK_LOCK = 0x5003
    const val ARCH_SHSTK_STATUS = 0x5005
    const val ARCH_SHSTK_SHSTK = 0x1L

    // prctl sub-options
    const val PR_CAP_AMBIENT_RAISE = 2

    // Seccomp
    const val SECCOMP_SET_MODE_FILTER = 1
    const val SECCOMP_MODE_FILTER = 2
    const val BPF_MAXINSNS = 4096
    const val SECCOMP_FILTER_FLAG_TSYNC = 1
    const val SECCOMP_FILTER_FLAG_NEW_LISTENER = (1L shl 3)
    const val SECCOMP_USER_NOTIF_FLAG_CONTINUE = (1L shl 0)

    // Seccomp IOCTLs
    const val SECCOMP_IOCTL_NOTIF_RECV = 0xc0502100L
    const val SECCOMP_IOCTL_NOTIF_SEND = 0xc0182101L
    const val SECCOMP_IOCTL_NOTIF_ID_VALID = 0x40082102L
    const val SECCOMP_IOCTL_NOTIF_ADDFD = 0x40182103L

    // Seccomp ADDFD Flags
    const val SECCOMP_ADDFD_FLAG_SETFD = 1L shl 0
    const val SECCOMP_ADDFD_FLAG_SEND = 1L shl 1

    // Seccomp Return Actions
    const val SECCOMP_RET_KILL_PROCESS = 0x80000000.toInt()
    const val SECCOMP_RET_KILL_THREAD = 0x00000000
    const val SECCOMP_RET_TRAP = 0x00030000
    const val SECCOMP_RET_ERRNO = 0x00050000
    const val SECCOMP_RET_USER_NOTIF = 0x7fc00000
    const val SECCOMP_RET_TRACE = 0x7ff00000
    const val SECCOMP_RET_LOG = 0x7ffc0000
    const val SECCOMP_RET_ALLOW = 0x7fff0000

    // Errors
    const val EPERM = 1
    const val ESRCH = 3
    const val ENAMETOOLONG = 36
    const val EOVERFLOW = 75
    const val ENOENT = 2
    const val EACCES = 13
    const val EINTR = 4
    const val EIO = 5
    const val E2BIG = 7
    const val EBADF = 9
    const val EINVAL = 22
    const val ELOOP = 40
    const val ENOPKG = 65
    const val ENODATA = 61
    const val EOPNOTSUPP = 95
    const val ENOSYS = 38
    const val EFAULT = 14
    const val ETIMEDOUT = 110
    const val EAGAIN = 11

    // File options
    const val O_PATH = 0x00200000
    const val MSG_CMSG_CLOEXEC = 0x40000000
    const val MSG_DONTWAIT = 0x40
    const val MSG_CTRUNC = 0x08
    const val MSG_TRUNC = 0x20
    const val MSG_EOR = 0x80
    const val MSG_NOSIGNAL = 0x4000
    const val SCM_RIGHTS = 1
    const val O_CLOEXEC = 0x00080000
    const val O_NOFOLLOW = 0x00020000
    const val O_RDONLY = 0
    const val O_WRONLY = 1
    const val O_CREAT = 0x40
    const val O_TRUNC = 0x200
    const val O_APPEND = 0x400
    const val DEFAULT_FILE_CREATE_MODE = 438 // 0666 octal
    const val O_DIRECTORY = 0x00010000

    const val S_IFMT = 0xF000
    const val S_IFSOCK = 0xC000

    /** pidfd_open(2): acquire a pidfd for the exact thread rather than its thread-group leader. */
    const val PIDFD_THREAD = 0x80

    /** openat2(2) RESOLVE_BENEATH: path must stay under dirfd. */
    const val RESOLVE_NO_SYMLINKS = 0x04L
    const val RESOLVE_BENEATH = 0x08L
    const val RESOLVE_IN_ROOT = 0x10L
    const val EXDEV = 18
    const val AT_FDCWD = -100
    const val AT_EMPTY_PATH = 0x1000
    const val AT_SYMLINK_NOFOLLOW = 0x100
    const val F_DUPFD = 0
    const val F_DUPFD_CLOEXEC = 1030

    // fcntl(2) commands
    const val F_GETFD = 1
    const val F_SETFD = 2
    const val F_GETFL = 3
    const val F_SETFL = 4
    const val F_SETOWN = 8
    const val F_SETSIG = 10
    const val F_SETOWN_EX = 15
    const val F_SETLEASE = 1024
    const val F_NOTIFY = 1026
    const val FD_CLOEXEC = 1
    const val O_NONBLOCK = 0x800L
    const val O_ASYNC = 0x2000

    // ioctl(2) requests
    const val TCGETS = 0x5401
    const val FIONREAD = 0x541B
    const val FIONBIO = 0x5421
    const val FIOCLEX = 0x5451
    const val FIOASYNC = 0x5452
    const val FIOSETOWN = 0x8901
    const val SIOCSPGRP = 0x8902

    // Resource limits
    const val RLIMIT_NOFILE = 7

    // ptrace(2) on x86_64 (fail closed on other arches)
    const val SYS_PTRACE_X86_64 = 101L
    const val SYS_WAIT4_X86_64 = 61L
    const val WAIT_WALL = 0x40000000L
    const val PTRACE_GETREGS = 12L
    const val PTRACE_SETREGS = 13L
    const val PTRACE_ATTACH = 16L
    const val PTRACE_DETACH = 17L
    const val USER_REGS_X86_64_SIZE = 216L
    const val USER_REGS_X86_64_R10 = 56L
    const val USER_REGS_X86_64_R8 = 72L
    const val USER_REGS_X86_64_RAX = 80L
    const val USER_REGS_X86_64_RDX = 96L
    const val USER_REGS_X86_64_RSI = 104L
    const val USER_REGS_X86_64_RDI = 112L
    const val USER_REGS_X86_64_ORIG_RAX = 120L

    // Socket options
    const val SOL_SOCKET = 1
    const val SO_TYPE = 3
    const val SO_PROTOCOL = 38
    const val SO_DOMAIN = 39
    const val SO_COOKIE = 57
    const val TCP_INFO = 11
    const val TCP_LISTEN = 10
    const val AF_UNSPEC = 0
    const val AF_UNIX = 1
    const val AF_INET = 2
    const val AF_INET6 = 10
    const val AF_NETLINK = 16
    const val SOCK_STREAM = 1
    const val SOCK_DGRAM = 2
    const val SOCK_RAW = 3
    const val SOCK_SEQPACKET = 5
    const val SOCK_NONBLOCK = 0x800
    const val SOCK_CLOEXEC = 0x00080000
    const val IPPROTO_TCP = 6
    const val IPPROTO_UDP = 17
    const val IPPROTO_SCTP = 132

    // Scheduler / priority / clone flags
    const val PRIO_PROCESS = 0
    const val CLONE_NEW_MASK = 0x7E020000

    // POSIX signals
    const val SIGKILL = 9
    const val SIGPIPE = 13
    const val SIGTERM = 15

    // Additional errno constants
    const val ECHILD = 10
    const val EEXIST = 17
    const val EPIPE = 32
    const val ECONNRESET = 104
    const val ENOTCONN = 107
    const val ESHUTDOWN = 108
    const val ECONNREFUSED = 111
    const val EALREADY = 114
    const val EINPROGRESS = 115
    const val ENOTSOCK = 88
    const val ENOPROTOOPT = 92

    // Socket shutdown(2) modes
    const val SHUT_RD = 0
    const val SHUT_WR = 1
    const val SHUT_RDWR = 2

    // posix_spawn(3) attribute flags
    const val POSIX_SPAWN_RESETIDS: Short = 0x01
    const val POSIX_SPAWN_SETPGROUP: Short = 0x02
    const val POSIX_SPAWN_SETSIGDEF: Short = 0x04
    const val POSIX_SPAWN_SETSIGMASK: Short = 0x08
    const val POSIX_SPAWN_USEVFORK: Short = 0x40
    const val POSIX_SPAWN_SETSID: Short = 0x80

    // epoll(7) constants
    const val EPOLL_CLOEXEC = 0x80000
    const val EPOLL_CTL_ADD = 1
    const val EPOLL_CTL_DEL = 2
    const val EPOLL_CTL_MOD = 3
    const val EPOLLIN = 0x1
    const val EPOLLOUT = 0x4
    const val EPOLLERR = 0x8
    const val EPOLLHUP = 0x10
    const val EPOLLRDHUP = 0x2000
    const val EPOLLONESHOT = 1 shl 30

    // waitid(2) and siginfo_t constants
    const val P_PID = 1
    const val P_PGID = 2
    const val P_PIDFD = 3
    const val WNOHANG = 1
    const val WEXITED = 4
    const val CLD_EXITED = 1
    const val CLD_KILLED = 2
    const val CLD_DUMPED = 3

    // eventfd(2) and close_range(2) constants
    const val EFD_NONBLOCK = 0x800
    const val EFD_CLOEXEC = 0x80000
    const val CLOSE_RANGE_UNSHARE = 2
    const val CLOSE_RANGE_CLOEXEC = 4
    const val SYS_CLOSE_RANGE = 436L
}
