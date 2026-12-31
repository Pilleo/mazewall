package dev.mazewall.ffi

import dev.mazewall.platform.lifecycle.MazewallInternal
import dev.mazewall.platform.syscall.Arch
import java.lang.foreign.Linker
import java.lang.foreign.MemoryLayout
import java.lang.foreign.StructLayout
import java.lang.foreign.ValueLayout

// @ref: docs/architecture/enforcer-bpf.md#ffm-struct-layouts — Linux UAPI struct_sock_filter and Landlock FFM layouts

/**
 * Centralized registry for all Foreign Function & Memory (FFM) API memory layouts.
 *
 * This registry eliminates hardcoded byte offsets in the codebase, significantly
 * improving safety for coding agents and developers. Always use the `byteOffset()`
 * method on these layouts to resolve member positions.
 */
@MazewallInternal
public object Layouts {
    private val NATIVE_SHORT = ValueLayout.JAVA_SHORT.withOrder(java.nio.ByteOrder.nativeOrder())
    private val NATIVE_INT = ValueLayout.JAVA_INT.withOrder(java.nio.ByteOrder.nativeOrder())
    private val NATIVE_LONG = ValueLayout.JAVA_LONG.withOrder(java.nio.ByteOrder.nativeOrder())

    /**
     * Layout for capturing errno after a native call.
     */
    public val ERRNO: StructLayout = Linker.Option.captureStateLayout()
    public val ERRNO_OFFSET: Long = ERRNO.byteOffset(MemoryLayout.PathElement.groupElement("errno"))

    /**
     * Corresponds to `struct sock_filter` in `<linux/filter.h>`.
     * Used for BPF filter instructions.
     */
    public val SOCK_FILTER: StructLayout = MemoryLayout.structLayout(
        NATIVE_SHORT.withName("code"),
        ValueLayout.JAVA_BYTE.withName("jt"),
        ValueLayout.JAVA_BYTE.withName("jf"),
        NATIVE_INT.withName("k"),
    )
    public val SOCK_FILTER_SIZE: Long = SOCK_FILTER.byteSize()
    public val SOCK_FILTER_CODE_OFFSET: Long = SOCK_FILTER.byteOffset(MemoryLayout.PathElement.groupElement("code"))
    public val SOCK_FILTER_JT_OFFSET: Long = SOCK_FILTER.byteOffset(MemoryLayout.PathElement.groupElement("jt"))
    public val SOCK_FILTER_JF_OFFSET: Long = SOCK_FILTER.byteOffset(MemoryLayout.PathElement.groupElement("jf"))
    public val SOCK_FILTER_K_OFFSET: Long = SOCK_FILTER.byteOffset(MemoryLayout.PathElement.groupElement("k"))

    /**
     * Corresponds to `struct sock_fprog` in `<linux/filter.h>`.
     * Used to pass the BPF program to the kernel.
     */
    public val SOCK_FPROG: StructLayout = MemoryLayout.structLayout(
        NATIVE_SHORT.withName("len"),
        MemoryLayout.paddingLayout(6), // Align pointer to 8 bytes
        ValueLayout.ADDRESS.withName("filter"),
    )
    public val SOCK_FPROG_LEN_OFFSET: Long = SOCK_FPROG.byteOffset(MemoryLayout.PathElement.groupElement("len"))
    public val SOCK_FPROG_FILTER_OFFSET: Long = SOCK_FPROG.byteOffset(MemoryLayout.PathElement.groupElement("filter"))

    /**
     * Corresponds to `struct seccomp_data` in `<linux/seccomp.h>`.
     * Contains the syscall number and arguments for BPF inspection.
     */
    public val SECCOMP_DATA: StructLayout = MemoryLayout.structLayout(
        NATIVE_INT.withName("nr"),
        NATIVE_INT.withName("arch"),
        NATIVE_LONG.withName("instruction_pointer"),
        MemoryLayout.sequenceLayout(6, NATIVE_LONG).withName("args"),
    )
    public val SECCOMP_DATA_NR_OFFSET: Long = SECCOMP_DATA.byteOffset(MemoryLayout.PathElement.groupElement("nr"))
    public val SECCOMP_DATA_ARCH_OFFSET: Long = SECCOMP_DATA.byteOffset(MemoryLayout.PathElement.groupElement("arch"))
    public val SECCOMP_DATA_ARGS_OFFSET: Long = SECCOMP_DATA.byteOffset(
        MemoryLayout.PathElement.groupElement("args"),
        MemoryLayout.PathElement.sequenceElement(0),
    )
    public val SECCOMP_ARGS2_OFFSET: Long = SECCOMP_DATA.byteOffset(
        MemoryLayout.PathElement.groupElement("args"),
        MemoryLayout.PathElement.sequenceElement(2),
    )

    /**
     * Corresponds to `struct seccomp_notif` in `<linux/seccomp.h>`.
     * Used by the Profiler to receive syscall notification events.
     */
    public val SECCOMP_NOTIF: StructLayout = MemoryLayout.structLayout(
        NATIVE_LONG.withName("id"),
        NATIVE_INT.withName("pid"),
        NATIVE_INT.withName("flags"),
        SECCOMP_DATA.withName("data"),
    )
    public val SECCOMP_NOTIF_ID_OFFSET: Long = SECCOMP_NOTIF.byteOffset(MemoryLayout.PathElement.groupElement("id"))
    public val SECCOMP_NOTIF_PID_OFFSET: Long = SECCOMP_NOTIF.byteOffset(MemoryLayout.PathElement.groupElement("pid"))
    public val SECCOMP_NOTIF_FLAGS_OFFSET: Long = SECCOMP_NOTIF.byteOffset(MemoryLayout.PathElement.groupElement("flags"))
    public val SECCOMP_NOTIF_DATA_OFFSET: Long = SECCOMP_NOTIF.byteOffset(MemoryLayout.PathElement.groupElement("data"))
    public val SECCOMP_NOTIF_NR_OFFSET: Long = SECCOMP_NOTIF_DATA_OFFSET + SECCOMP_DATA_NR_OFFSET
    public val SECCOMP_NOTIF_ARCH_OFFSET: Long = SECCOMP_NOTIF_DATA_OFFSET + SECCOMP_DATA_ARCH_OFFSET
    public val SECCOMP_NOTIF_ARGS_OFFSET: Long = SECCOMP_NOTIF_DATA_OFFSET + SECCOMP_DATA_ARGS_OFFSET

    /**
     * Corresponds to `struct seccomp_notif_resp` in `<linux/seccomp.h>`.
     * Used by the Profiler to ACK syscall notifications.
     */
    public val SECCOMP_NOTIF_RESP: StructLayout = MemoryLayout.structLayout(
        NATIVE_LONG.withName("id"),
        NATIVE_LONG.withName("val"),
        NATIVE_INT.withName("error"),
        NATIVE_INT.withName("flags"),
    )
    public val SECCOMP_NOTIF_RESP_ID_OFFSET: Long = SECCOMP_NOTIF_RESP.byteOffset(MemoryLayout.PathElement.groupElement("id"))
    public val SECCOMP_NOTIF_RESP_VAL_OFFSET: Long = SECCOMP_NOTIF_RESP.byteOffset(MemoryLayout.PathElement.groupElement("val"))
    public val SECCOMP_NOTIF_RESP_ERROR_OFFSET: Long = SECCOMP_NOTIF_RESP.byteOffset(MemoryLayout.PathElement.groupElement("error"))
    public val SECCOMP_NOTIF_RESP_FLAGS_OFFSET: Long = SECCOMP_NOTIF_RESP.byteOffset(MemoryLayout.PathElement.groupElement("flags"))

    /**
     * Corresponds to `struct seccomp_notif_addfd` in `<linux/seccomp.h>`.
     * Used to inject a file descriptor into a restricted process.
     */
    public val SECCOMP_NOTIF_ADDFD: StructLayout = MemoryLayout.structLayout(
        NATIVE_LONG.withName("id"),
        NATIVE_INT.withName("flags"),
        NATIVE_INT.withName("srcfd"),
        NATIVE_INT.withName("newfd"),
        NATIVE_INT.withName("newfd_flags"),
    )

    /**
     * Corresponds to `struct iovec` in `<sys/uio.h>`.
     */
    public val IOVEC: StructLayout = MemoryLayout.structLayout(
        ValueLayout.ADDRESS.withName("iov_base"),
        NATIVE_LONG.withName("iov_len"),
    )

    /**
     * Corresponds to `struct msghdr` in `<sys/socket.h>`.
     */
    public val MSGHDR: StructLayout = MemoryLayout.structLayout(
        ValueLayout.ADDRESS.withName("msg_name"),
        NATIVE_INT.withName("msg_namelen"),
        MemoryLayout.paddingLayout(4),
        ValueLayout.ADDRESS.withName("msg_iov"),
        NATIVE_LONG.withName("msg_iovlen"),
        ValueLayout.ADDRESS.withName("msg_control"),
        NATIVE_LONG.withName("msg_controllen"),
        NATIVE_INT.withName("msg_flags"),
        MemoryLayout.paddingLayout(4),
    )

    /**
     * Corresponds to `struct cmsghdr` in `<sys/socket.h>`.
     */
    public val CMSGHDR: StructLayout = MemoryLayout.structLayout(
        NATIVE_LONG.withName("cmsg_len"),
        NATIVE_INT.withName("cmsg_level"),
        NATIVE_INT.withName("cmsg_type"),
    )

    /**
     * Corresponds to `struct sockaddr_un` in `<sys/un.h>`.
     */
    public val SOCKADDR_UN: StructLayout = MemoryLayout.structLayout(
        NATIVE_SHORT.withName("sun_family"),
        MemoryLayout.sequenceLayout(108, ValueLayout.JAVA_BYTE).withName("sun_path"),
    )

    /**
     * Corresponds to `struct pollfd` in `<poll.h>`.
     */
    public val POLLFD: StructLayout = MemoryLayout.structLayout(
        NATIVE_INT.withName("fd"),
        NATIVE_SHORT.withName("events"),
        NATIVE_SHORT.withName("revents"),
    )
    public val POLLFD_FD_OFFSET: Long = POLLFD.byteOffset(MemoryLayout.PathElement.groupElement("fd"))
    public val POLLFD_EVENTS_OFFSET: Long = POLLFD.byteOffset(MemoryLayout.PathElement.groupElement("events"))
    public val POLLFD_REVENTS_OFFSET: Long = POLLFD.byteOffset(MemoryLayout.PathElement.groupElement("revents"))
    public val POLLFD_SIZE: Long = POLLFD.byteSize()
    public val SECCOMP_NOTIF_SIZE: Long = SECCOMP_NOTIF.byteSize()
    public val SECCOMP_NOTIF_RESP_SIZE: Long = SECCOMP_NOTIF_RESP.byteSize()

    /**
     * Corresponds to `struct landlock_ruleset_attr` in `<linux/landlock.h>`.
     */
    public val LANDLOCK_RULESET_ATTR: StructLayout = MemoryLayout.structLayout(
        NATIVE_LONG.withName("handled_access_fs"),
        NATIVE_LONG.withName("handled_access_net"),
        NATIVE_LONG.withName("scoped"),
    )
    public const val LANDLOCK_RULESET_ATTR_V1_SIZE: Long = 8L
    public const val LANDLOCK_RULESET_ATTR_V4_SIZE: Long = 16L
    public val LANDLOCK_RULESET_ATTR_SIZE: Long = LANDLOCK_RULESET_ATTR.byteSize()
    public val LANDLOCK_RULESET_ATTR_FS_OFFSET: Long =
        LANDLOCK_RULESET_ATTR.byteOffset(MemoryLayout.PathElement.groupElement("handled_access_fs"))
    public val LANDLOCK_RULESET_ATTR_NET_OFFSET: Long =
        LANDLOCK_RULESET_ATTR.byteOffset(MemoryLayout.PathElement.groupElement("handled_access_net"))
    public val LANDLOCK_RULESET_ATTR_SCOPED_OFFSET: Long =
        LANDLOCK_RULESET_ATTR.byteOffset(MemoryLayout.PathElement.groupElement("scoped"))

    /**
     * Corresponds to `struct landlock_path_beneath_attr` in `<linux/landlock.h>`.
     */
    public val LANDLOCK_PATH_BENEATH_ATTR: StructLayout = MemoryLayout.structLayout(
        NATIVE_LONG.withByteAlignment(1).withName("allowed_access"),
        NATIVE_INT.withByteAlignment(1).withName("parent_fd"),
    )
    public val LANDLOCK_PATH_BENEATH_ATTR_ACCESS_OFFSET: Long =
        LANDLOCK_PATH_BENEATH_ATTR.byteOffset(MemoryLayout.PathElement.groupElement("allowed_access"))
    public val LANDLOCK_PATH_BENEATH_ATTR_FD_OFFSET: Long =
        LANDLOCK_PATH_BENEATH_ATTR.byteOffset(MemoryLayout.PathElement.groupElement("parent_fd"))

    // Offsets for struct seccomp_notif_addfd
    public val SECCOMP_NOTIF_ADDFD_ID_OFFSET: Long = SECCOMP_NOTIF_ADDFD.byteOffset(MemoryLayout.PathElement.groupElement("id"))
    public val SECCOMP_NOTIF_ADDFD_FLAGS_OFFSET: Long = SECCOMP_NOTIF_ADDFD.byteOffset(MemoryLayout.PathElement.groupElement("flags"))
    public val SECCOMP_NOTIF_ADDFD_SRCFD_OFFSET: Long = SECCOMP_NOTIF_ADDFD.byteOffset(MemoryLayout.PathElement.groupElement("srcfd"))
    public val SECCOMP_NOTIF_ADDFD_NEWFD_OFFSET: Long = SECCOMP_NOTIF_ADDFD.byteOffset(MemoryLayout.PathElement.groupElement("newfd"))
    public val SECCOMP_NOTIF_ADDFD_NEWFD_FLAGS_OFFSET: Long = SECCOMP_NOTIF_ADDFD.byteOffset(MemoryLayout.PathElement.groupElement("newfd_flags"))

    // Offsets for struct iovec
    public val IOVEC_BASE_OFFSET: Long = IOVEC.byteOffset(MemoryLayout.PathElement.groupElement("iov_base"))
    public val IOVEC_LEN_OFFSET: Long = IOVEC.byteOffset(MemoryLayout.PathElement.groupElement("iov_len"))

    // Offsets for struct msghdr
    public val MSGHDR_NAME_OFFSET: Long = MSGHDR.byteOffset(MemoryLayout.PathElement.groupElement("msg_name"))
    public val MSGHDR_NAMELEN_OFFSET: Long = MSGHDR.byteOffset(MemoryLayout.PathElement.groupElement("msg_namelen"))
    public val MSGHDR_IOV_OFFSET: Long = MSGHDR.byteOffset(MemoryLayout.PathElement.groupElement("msg_iov"))
    public val MSGHDR_IOVLEN_OFFSET: Long = MSGHDR.byteOffset(MemoryLayout.PathElement.groupElement("msg_iovlen"))
    public val MSGHDR_CONTROL_OFFSET: Long = MSGHDR.byteOffset(MemoryLayout.PathElement.groupElement("msg_control"))
    public val MSGHDR_CONTROLLEN_OFFSET: Long = MSGHDR.byteOffset(MemoryLayout.PathElement.groupElement("msg_controllen"))
    public val MSGHDR_FLAGS_OFFSET: Long = MSGHDR.byteOffset(MemoryLayout.PathElement.groupElement("msg_flags"))

    // Offsets for struct cmsghdr
    public val CMSGHDR_LEN_OFFSET: Long = CMSGHDR.byteOffset(MemoryLayout.PathElement.groupElement("cmsg_len"))
    public val CMSGHDR_LEVEL_OFFSET: Long = CMSGHDR.byteOffset(MemoryLayout.PathElement.groupElement("cmsg_level"))
    public val CMSGHDR_TYPE_OFFSET: Long = CMSGHDR.byteOffset(MemoryLayout.PathElement.groupElement("cmsg_type"))

    // Offsets for struct sockaddr_un
    public val SOCKADDR_UN_FAMILY_OFFSET: Long = SOCKADDR_UN.byteOffset(MemoryLayout.PathElement.groupElement("sun_family"))
    public val SOCKADDR_UN_PATH_OFFSET: Long = SOCKADDR_UN.byteOffset(MemoryLayout.PathElement.groupElement("sun_path"))
    public const val SOCKADDR_UN_PATH_SIZE: Long = 108L

    // LP64 CMSG_ALIGN(sizeof(struct cmsghdr)); data starts after 8+4+4 header.
    public const val CMSGHDR_DATA_OFFSET: Long = 16L

    /**
     * Corresponds to `struct open_how` in `<linux/openat2.h>`.
     */
    public val OPEN_HOW: StructLayout = MemoryLayout.structLayout(
        NATIVE_LONG.withName("flags"),
        NATIVE_LONG.withName("mode"),
        NATIVE_LONG.withName("resolve"),
    )
    public val OPEN_HOW_FLAGS_OFFSET: Long = OPEN_HOW.byteOffset(MemoryLayout.PathElement.groupElement("flags"))
    public val OPEN_HOW_MODE_OFFSET: Long = OPEN_HOW.byteOffset(MemoryLayout.PathElement.groupElement("mode"))
    public val OPEN_HOW_RESOLVE_OFFSET: Long = OPEN_HOW.byteOffset(MemoryLayout.PathElement.groupElement("resolve"))
    public const val OPEN_HOW_SIZE: Long = 24L

    /**
     * Corresponds to `struct clone_args` in `<linux/sched.h>` (Linux 5.7+ cgroup field, 88 bytes).
     */
    public val CLONE_ARGS: StructLayout = MemoryLayout.structLayout(
        NATIVE_LONG.withName("flags"),
        NATIVE_LONG.withName("pidfd"),
        NATIVE_LONG.withName("child_tid"),
        NATIVE_LONG.withName("parent_tid"),
        NATIVE_LONG.withName("exit_signal"),
        NATIVE_LONG.withName("stack"),
        NATIVE_LONG.withName("stack_size"),
        NATIVE_LONG.withName("tls"),
        NATIVE_LONG.withName("set_tid"),
        NATIVE_LONG.withName("set_tid_size"),
        NATIVE_LONG.withName("cgroup"),
    )
    public val CLONE_ARGS_SIZE: Long = CLONE_ARGS.byteSize()
    public val CLONE_ARGS_FLAGS_OFFSET: Long = CLONE_ARGS.byteOffset(MemoryLayout.PathElement.groupElement("flags"))
    public val CLONE_ARGS_PIDFD_OFFSET: Long = CLONE_ARGS.byteOffset(MemoryLayout.PathElement.groupElement("pidfd"))
    public val CLONE_ARGS_CHILD_TID_OFFSET: Long = CLONE_ARGS.byteOffset(MemoryLayout.PathElement.groupElement("child_tid"))
    public val CLONE_ARGS_PARENT_TID_OFFSET: Long = CLONE_ARGS.byteOffset(MemoryLayout.PathElement.groupElement("parent_tid"))
    public val CLONE_ARGS_EXIT_SIGNAL_OFFSET: Long = CLONE_ARGS.byteOffset(MemoryLayout.PathElement.groupElement("exit_signal"))
    public val CLONE_ARGS_STACK_OFFSET: Long = CLONE_ARGS.byteOffset(MemoryLayout.PathElement.groupElement("stack"))
    public val CLONE_ARGS_STACK_SIZE_OFFSET: Long = CLONE_ARGS.byteOffset(MemoryLayout.PathElement.groupElement("stack_size"))
    public val CLONE_ARGS_TLS_OFFSET: Long = CLONE_ARGS.byteOffset(MemoryLayout.PathElement.groupElement("tls"))
    public val CLONE_ARGS_SET_TID_OFFSET: Long = CLONE_ARGS.byteOffset(MemoryLayout.PathElement.groupElement("set_tid"))
    public val CLONE_ARGS_SET_TID_SIZE_OFFSET: Long = CLONE_ARGS.byteOffset(MemoryLayout.PathElement.groupElement("set_tid_size"))
    public val CLONE_ARGS_CGROUP_OFFSET: Long = CLONE_ARGS.byteOffset(MemoryLayout.PathElement.groupElement("cgroup"))

    /**
     * Corresponds to `struct landlock_net_port_attr` in `<linux/landlock.h>`.
     */
    public val LANDLOCK_NET_PORT_ATTR: StructLayout = MemoryLayout.structLayout(
        NATIVE_LONG.withName("allowed_access"),
        NATIVE_LONG.withName("port"),
    )
    public val LANDLOCK_NET_PORT_ATTR_SIZE: Long = LANDLOCK_NET_PORT_ATTR.byteSize()
    public val LANDLOCK_NET_PORT_ATTR_ACCESS_OFFSET: Long =
        LANDLOCK_NET_PORT_ATTR.byteOffset(MemoryLayout.PathElement.groupElement("allowed_access"))
    public val LANDLOCK_NET_PORT_ATTR_PORT_OFFSET: Long =
        LANDLOCK_NET_PORT_ATTR.byteOffset(MemoryLayout.PathElement.groupElement("port"))

    /**
     * Corresponds to `siginfo_t` in `<signal.h>` (`_sifields._sigchld` prefix up to `si_status`).
     */
    public val SIGINFO_T: StructLayout = MemoryLayout.structLayout(
        NATIVE_INT.withName("si_signo"),
        NATIVE_INT.withName("si_errno"),
        NATIVE_INT.withName("si_code"),
        MemoryLayout.paddingLayout(4),
        NATIVE_INT.withName("si_pid"),
        NATIVE_INT.withName("si_uid"),
        NATIVE_INT.withName("si_status"),
        MemoryLayout.paddingLayout(4),
        MemoryLayout.sequenceLayout(12, NATIVE_LONG).withName("_pad"),
    )
    public val SIGINFO_T_SIZE: Long = SIGINFO_T.byteSize()
    public val SIGINFO_T_SI_SIGNO_OFFSET: Long = SIGINFO_T.byteOffset(MemoryLayout.PathElement.groupElement("si_signo"))
    public val SIGINFO_T_SI_ERRNO_OFFSET: Long = SIGINFO_T.byteOffset(MemoryLayout.PathElement.groupElement("si_errno"))
    public val SIGINFO_T_SI_CODE_OFFSET: Long = SIGINFO_T.byteOffset(MemoryLayout.PathElement.groupElement("si_code"))
    public val SIGINFO_T_SI_PID_OFFSET: Long = SIGINFO_T.byteOffset(MemoryLayout.PathElement.groupElement("si_pid"))
    public val SIGINFO_T_SI_UID_OFFSET: Long = SIGINFO_T.byteOffset(MemoryLayout.PathElement.groupElement("si_uid"))
    public val SIGINFO_T_SI_STATUS_OFFSET: Long = SIGINFO_T.byteOffset(MemoryLayout.PathElement.groupElement("si_status"))

    /**
     * Architecture-specific `struct epoll_event` (`__attribute__((packed))` on x86_64 vs. 8-byte aligned on aarch64).
     */
    public val EPOLL_EVENT_X86_64: StructLayout = MemoryLayout.structLayout(
        NATIVE_INT.withByteAlignment(1).withName("events"),
        NATIVE_LONG.withByteAlignment(1).withName("data"),
    )
    public val EPOLL_EVENT_AARCH64: StructLayout = MemoryLayout.structLayout(
        NATIVE_INT.withName("events"),
        MemoryLayout.paddingLayout(4),
        NATIVE_LONG.withName("data"),
    )

    public fun epollEventLayoutFor(arch: Arch): StructLayout =
        when (arch) {
            Arch.AMD64 -> EPOLL_EVENT_X86_64
            Arch.AARCH64 -> EPOLL_EVENT_AARCH64
        }

    public val EPOLL_EVENT: StructLayout by lazy { epollEventLayoutFor(Arch.current()) }
    public val EPOLL_EVENT_SIZE: Long by lazy { EPOLL_EVENT.byteSize() }
    public val EPOLL_EVENT_EVENTS_OFFSET: Long by lazy { EPOLL_EVENT.byteOffset(MemoryLayout.PathElement.groupElement("events")) }
    public val EPOLL_EVENT_DATA_OFFSET: Long by lazy { EPOLL_EVENT.byteOffset(MemoryLayout.PathElement.groupElement("data")) }

    /**
     * Fixed 216-byte prefix of Linux `<linux/tcp.h>` `struct tcp_info` through `tcpi_bytes_retrans`
     * (stable since Linux 4.18; kernel-version append-only tail is verified via `sizeof >= 216`).
     */
    public val TCP_INFO_PREFIX: StructLayout = MemoryLayout.structLayout(
        ValueLayout.JAVA_BYTE.withName("tcpi_state"),
        MemoryLayout.paddingLayout(143),
        NATIVE_INT.withName("tcpi_notsent_bytes"),
        MemoryLayout.paddingLayout(52),
        NATIVE_LONG.withName("tcpi_bytes_sent"),
        NATIVE_LONG.withName("tcpi_bytes_retrans"),
    )
    public const val TCP_INFO_PREFIX_SIZE: Long = 216L
    public const val TCP_INFO_ALLOC_SIZE: Long = 512L
    public val TCP_INFO_STATE_OFFSET: Long = TCP_INFO_PREFIX.byteOffset(MemoryLayout.PathElement.groupElement("tcpi_state"))
    public val TCP_INFO_NOTSENT_BYTES_OFFSET: Long = TCP_INFO_PREFIX.byteOffset(MemoryLayout.PathElement.groupElement("tcpi_notsent_bytes"))
    public val TCP_INFO_BYTES_SENT_OFFSET: Long = TCP_INFO_PREFIX.byteOffset(MemoryLayout.PathElement.groupElement("tcpi_bytes_sent"))
    public val TCP_INFO_BYTES_RETRANS_OFFSET: Long = TCP_INFO_PREFIX.byteOffset(MemoryLayout.PathElement.groupElement("tcpi_bytes_retrans"))

    /** Architecture-specific `struct stat` (`st_dev`, `st_ino`, `st_mode`, `st_uid`, `st_size` prefix). */
    public val STAT_X86_64: StructLayout = MemoryLayout.structLayout(
        NATIVE_LONG.withName("st_dev"),
        NATIVE_LONG.withName("st_ino"),
        NATIVE_LONG.withName("st_nlink"),
        NATIVE_INT.withName("st_mode"),
        NATIVE_INT.withName("st_uid"),
        MemoryLayout.paddingLayout(16),
        NATIVE_LONG.withName("st_size"),
        MemoryLayout.paddingLayout(88),
    )
    public val STAT_AARCH64: StructLayout = MemoryLayout.structLayout(
        NATIVE_LONG.withName("st_dev"),
        NATIVE_LONG.withName("st_ino"),
        NATIVE_INT.withName("st_mode"),
        MemoryLayout.paddingLayout(4),
        NATIVE_INT.withName("st_uid"),
        MemoryLayout.paddingLayout(20),
        NATIVE_LONG.withName("st_size"),
        MemoryLayout.paddingLayout(72),
    )

    public fun statLayoutFor(arch: Arch): StructLayout =
        when (arch) {
            Arch.AMD64 -> STAT_X86_64
            Arch.AARCH64 -> STAT_AARCH64
        }

    public val STAT: StructLayout by lazy { statLayoutFor(Arch.current()) }
    public val STAT_SIZE: Long by lazy { STAT.byteSize() }
    public val STAT_DEV_OFFSET: Long by lazy { STAT.byteOffset(MemoryLayout.PathElement.groupElement("st_dev")) }
    public val STAT_INO_OFFSET: Long by lazy { STAT.byteOffset(MemoryLayout.PathElement.groupElement("st_ino")) }
    public val STAT_MODE_OFFSET: Long by lazy { STAT.byteOffset(MemoryLayout.PathElement.groupElement("st_mode")) }
    public val STAT_UID_OFFSET: Long by lazy { STAT.byteOffset(MemoryLayout.PathElement.groupElement("st_uid")) }
    public val STAT_SIZE_OFFSET: Long by lazy { STAT.byteOffset(MemoryLayout.PathElement.groupElement("st_size")) }

    // Oversized opaque buffer bounds for libc structs (verified <= in layout_oracle.c).
    public const val POSIX_SPAWNATTR_SIZE: Long = 512L
    public const val POSIX_SPAWN_FILE_ACTIONS_SIZE: Long = 256L
    public const val SIGSET_SIZE: Long = 128L
    public const val OPAQUE_BUFFER_ALIGNMENT: Long = 8L

    /**
     * Corresponds to `struct timespec` in `<time.h>`.
     */
    public val TIMESPEC: StructLayout = MemoryLayout.structLayout(
        NATIVE_LONG.withName("tv_sec"),
        NATIVE_LONG.withName("tv_nsec"),
    )
    public val TIMESPEC_SIZE: Long = TIMESPEC.byteSize()
    public val TIMESPEC_SEC_OFFSET: Long = TIMESPEC.byteOffset(MemoryLayout.PathElement.groupElement("tv_sec"))
    public val TIMESPEC_NSEC_OFFSET: Long = TIMESPEC.byteOffset(MemoryLayout.PathElement.groupElement("tv_nsec"))

    /**
     * Corresponds to `struct ucred` in `<sys/socket.h>` (`SO_PEERCRED`).
     */
    public val UCRED: StructLayout = MemoryLayout.structLayout(
        NATIVE_INT.withName("pid"),
        NATIVE_INT.withName("uid"),
        NATIVE_INT.withName("gid"),
    )
    public val UCRED_SIZE: Long = UCRED.byteSize()
    public val UCRED_PID_OFFSET: Long = UCRED.byteOffset(MemoryLayout.PathElement.groupElement("pid"))
    public val UCRED_UID_OFFSET: Long = UCRED.byteOffset(MemoryLayout.PathElement.groupElement("uid"))
    public val UCRED_GID_OFFSET: Long = UCRED.byteOffset(MemoryLayout.PathElement.groupElement("gid"))

    /**
     * Corresponds to `struct statvfs` in `<sys/statvfs.h>` on 64-bit Linux (LP64: x86_64 and aarch64).
     */
    public val STATVFS: StructLayout = MemoryLayout.structLayout(
        NATIVE_LONG.withName("f_bsize"),
        NATIVE_LONG.withName("f_frsize"),
        NATIVE_LONG.withName("f_blocks"),
        NATIVE_LONG.withName("f_bfree"),
        NATIVE_LONG.withName("f_bavail"),
        NATIVE_LONG.withName("f_files"),
        NATIVE_LONG.withName("f_ffree"),
        NATIVE_LONG.withName("f_favail"),
        NATIVE_LONG.withName("f_fsid"),
        NATIVE_LONG.withName("f_flag"),
        NATIVE_LONG.withName("f_namemax"),
        NATIVE_INT.withName("f_type"),
        MemoryLayout.sequenceLayout(5, NATIVE_INT).withName("__f_spare"),
    )
    public val STATVFS_SIZE: Long = STATVFS.byteSize()
    public val STATVFS_FLAG_OFFSET: Long = STATVFS.byteOffset(MemoryLayout.PathElement.groupElement("f_flag"))
}
