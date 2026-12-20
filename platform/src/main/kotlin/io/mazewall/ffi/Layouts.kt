package io.mazewall.ffi

import io.mazewall.platform.syscall.Arch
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
internal object Layouts {
    private val NATIVE_SHORT = ValueLayout.JAVA_SHORT.withOrder(java.nio.ByteOrder.nativeOrder())
    private val NATIVE_INT = ValueLayout.JAVA_INT.withOrder(java.nio.ByteOrder.nativeOrder())
    private val NATIVE_LONG = ValueLayout.JAVA_LONG.withOrder(java.nio.ByteOrder.nativeOrder())

    /**
     * Layout for capturing errno after a native call.
     */
    val ERRNO: StructLayout = Linker.Option.captureStateLayout()
    val ERRNO_OFFSET: Long = ERRNO.byteOffset(MemoryLayout.PathElement.groupElement("errno"))

    /**
     * Corresponds to `struct sock_filter` in `<linux/filter.h>`.
     * Used for BPF filter instructions.
     */
    val SOCK_FILTER: StructLayout = MemoryLayout.structLayout(
        NATIVE_SHORT.withName("code"),
        ValueLayout.JAVA_BYTE.withName("jt"),
        ValueLayout.JAVA_BYTE.withName("jf"),
        NATIVE_INT.withName("k"),
    )
    val SOCK_FILTER_SIZE: Long = SOCK_FILTER.byteSize()
    val SOCK_FILTER_CODE_OFFSET: Long = SOCK_FILTER.byteOffset(MemoryLayout.PathElement.groupElement("code"))
    val SOCK_FILTER_JT_OFFSET: Long = SOCK_FILTER.byteOffset(MemoryLayout.PathElement.groupElement("jt"))
    val SOCK_FILTER_JF_OFFSET: Long = SOCK_FILTER.byteOffset(MemoryLayout.PathElement.groupElement("jf"))
    val SOCK_FILTER_K_OFFSET: Long = SOCK_FILTER.byteOffset(MemoryLayout.PathElement.groupElement("k"))

    /**
     * Corresponds to `struct sock_fprog` in `<linux/filter.h>`.
     * Used to pass the BPF program to the kernel.
     */
    val SOCK_FPROG: StructLayout = MemoryLayout.structLayout(
        NATIVE_SHORT.withName("len"),
        MemoryLayout.paddingLayout(6), // Align pointer to 8 bytes
        ValueLayout.ADDRESS.withName("filter"),
    )
    val SOCK_FPROG_LEN_OFFSET: Long = SOCK_FPROG.byteOffset(MemoryLayout.PathElement.groupElement("len"))
    val SOCK_FPROG_FILTER_OFFSET: Long = SOCK_FPROG.byteOffset(MemoryLayout.PathElement.groupElement("filter"))

    /**
     * Corresponds to `struct seccomp_data` in `<linux/seccomp.h>`.
     * Contains the syscall number and arguments for BPF inspection.
     */
    val SECCOMP_DATA: StructLayout = MemoryLayout.structLayout(
        NATIVE_INT.withName("nr"),
        NATIVE_INT.withName("arch"),
        NATIVE_LONG.withName("instruction_pointer"),
        MemoryLayout.sequenceLayout(6, NATIVE_LONG).withName("args"),
    )
    val SECCOMP_DATA_NR_OFFSET: Long = SECCOMP_DATA.byteOffset(MemoryLayout.PathElement.groupElement("nr"))
    val SECCOMP_DATA_ARCH_OFFSET: Long = SECCOMP_DATA.byteOffset(MemoryLayout.PathElement.groupElement("arch"))
    val SECCOMP_DATA_ARGS_OFFSET: Long = SECCOMP_DATA.byteOffset(
        MemoryLayout.PathElement.groupElement("args"),
        MemoryLayout.PathElement.sequenceElement(0),
    )
    val SECCOMP_ARGS2_OFFSET: Long = SECCOMP_DATA.byteOffset(
        MemoryLayout.PathElement.groupElement("args"),
        MemoryLayout.PathElement.sequenceElement(2),
    )

    /**
     * Corresponds to `struct seccomp_notif` in `<linux/seccomp.h>`.
     * Used by the Profiler to receive syscall notification events.
     */
    val SECCOMP_NOTIF: StructLayout = MemoryLayout.structLayout(
        NATIVE_LONG.withName("id"),
        NATIVE_INT.withName("pid"),
        NATIVE_INT.withName("flags"),
        SECCOMP_DATA.withName("data"),
    )
    val SECCOMP_NOTIF_ID_OFFSET: Long = SECCOMP_NOTIF.byteOffset(MemoryLayout.PathElement.groupElement("id"))
    val SECCOMP_NOTIF_PID_OFFSET: Long = SECCOMP_NOTIF.byteOffset(MemoryLayout.PathElement.groupElement("pid"))
    val SECCOMP_NOTIF_FLAGS_OFFSET: Long = SECCOMP_NOTIF.byteOffset(MemoryLayout.PathElement.groupElement("flags"))
    val SECCOMP_NOTIF_DATA_OFFSET: Long = SECCOMP_NOTIF.byteOffset(MemoryLayout.PathElement.groupElement("data"))
    val SECCOMP_NOTIF_NR_OFFSET: Long = SECCOMP_NOTIF_DATA_OFFSET + SECCOMP_DATA_NR_OFFSET
    val SECCOMP_NOTIF_ARCH_OFFSET: Long = SECCOMP_NOTIF_DATA_OFFSET + SECCOMP_DATA_ARCH_OFFSET
    val SECCOMP_NOTIF_ARGS_OFFSET: Long = SECCOMP_NOTIF_DATA_OFFSET + SECCOMP_DATA_ARGS_OFFSET

    /**
     * Corresponds to `struct seccomp_notif_resp` in `<linux/seccomp.h>`.
     * Used by the Profiler to ACK syscall notifications.
     */
    val SECCOMP_NOTIF_RESP: StructLayout = MemoryLayout.structLayout(
        NATIVE_LONG.withName("id"),
        NATIVE_LONG.withName("val"),
        NATIVE_INT.withName("error"),
        NATIVE_INT.withName("flags"),
    )
    val SECCOMP_NOTIF_RESP_ID_OFFSET: Long = SECCOMP_NOTIF_RESP.byteOffset(MemoryLayout.PathElement.groupElement("id"))
    val SECCOMP_NOTIF_RESP_VAL_OFFSET: Long = SECCOMP_NOTIF_RESP.byteOffset(MemoryLayout.PathElement.groupElement("val"))
    val SECCOMP_NOTIF_RESP_ERROR_OFFSET: Long = SECCOMP_NOTIF_RESP.byteOffset(MemoryLayout.PathElement.groupElement("error"))
    val SECCOMP_NOTIF_RESP_FLAGS_OFFSET: Long = SECCOMP_NOTIF_RESP.byteOffset(MemoryLayout.PathElement.groupElement("flags"))

    /**
     * Corresponds to `struct seccomp_notif_addfd` in `<linux/seccomp.h>`.
     * Used to inject a file descriptor into a restricted process.
     */
    val SECCOMP_NOTIF_ADDFD: StructLayout = MemoryLayout.structLayout(
        NATIVE_LONG.withName("id"),
        NATIVE_INT.withName("flags"),
        NATIVE_INT.withName("srcfd"),
        NATIVE_INT.withName("newfd"),
        NATIVE_INT.withName("newfd_flags"),
    )

    /**
     * Corresponds to `struct iovec` in `<sys/uio.h>`.
     */
    val IOVEC: StructLayout = MemoryLayout.structLayout(
        ValueLayout.ADDRESS.withName("iov_base"),
        NATIVE_LONG.withName("iov_len"),
    )

    /**
     * Corresponds to `struct msghdr` in `<sys/socket.h>`.
     */
    val MSGHDR: StructLayout = MemoryLayout.structLayout(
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
    val CMSGHDR: StructLayout = MemoryLayout.structLayout(
        NATIVE_LONG.withName("cmsg_len"),
        NATIVE_INT.withName("cmsg_level"),
        NATIVE_INT.withName("cmsg_type"),
    )

    /**
     * Corresponds to `struct sockaddr_un` in `<sys/un.h>`.
     */
    val SOCKADDR_UN: StructLayout = MemoryLayout.structLayout(
        NATIVE_SHORT.withName("sun_family"),
        MemoryLayout.sequenceLayout(108, ValueLayout.JAVA_BYTE).withName("sun_path"),
    )

    /**
     * Corresponds to `struct pollfd` in `<poll.h>`.
     */
    val POLLFD: StructLayout = MemoryLayout.structLayout(
        NATIVE_INT.withName("fd"),
        NATIVE_SHORT.withName("events"),
        NATIVE_SHORT.withName("revents"),
    )
    val POLLFD_FD_OFFSET: Long = POLLFD.byteOffset(MemoryLayout.PathElement.groupElement("fd"))
    val POLLFD_EVENTS_OFFSET: Long = POLLFD.byteOffset(MemoryLayout.PathElement.groupElement("events"))
    val POLLFD_REVENTS_OFFSET: Long = POLLFD.byteOffset(MemoryLayout.PathElement.groupElement("revents"))
    val POLLFD_SIZE: Long = POLLFD.byteSize()
    val SECCOMP_NOTIF_SIZE: Long = SECCOMP_NOTIF.byteSize()
    val SECCOMP_NOTIF_RESP_SIZE: Long = SECCOMP_NOTIF_RESP.byteSize()

    /**
     * Corresponds to `struct landlock_ruleset_attr` in `<linux/landlock.h>`.
     */
    val LANDLOCK_RULESET_ATTR: StructLayout = MemoryLayout.structLayout(
        NATIVE_LONG.withName("handled_access_fs"),
        NATIVE_LONG.withName("handled_access_net"),
        NATIVE_LONG.withName("scoped"),
    )
    const val LANDLOCK_RULESET_ATTR_V1_SIZE: Long = 8L
    const val LANDLOCK_RULESET_ATTR_V4_SIZE: Long = 16L
    val LANDLOCK_RULESET_ATTR_SIZE: Long = LANDLOCK_RULESET_ATTR.byteSize()
    val LANDLOCK_RULESET_ATTR_FS_OFFSET: Long =
        LANDLOCK_RULESET_ATTR.byteOffset(MemoryLayout.PathElement.groupElement("handled_access_fs"))
    val LANDLOCK_RULESET_ATTR_NET_OFFSET: Long =
        LANDLOCK_RULESET_ATTR.byteOffset(MemoryLayout.PathElement.groupElement("handled_access_net"))
    val LANDLOCK_RULESET_ATTR_SCOPED_OFFSET: Long =
        LANDLOCK_RULESET_ATTR.byteOffset(MemoryLayout.PathElement.groupElement("scoped"))

    /**
     * Corresponds to `struct landlock_path_beneath_attr` in `<linux/landlock.h>`.
     */
    val LANDLOCK_PATH_BENEATH_ATTR: StructLayout = MemoryLayout.structLayout(
        NATIVE_LONG.withByteAlignment(1).withName("allowed_access"),
        NATIVE_INT.withByteAlignment(1).withName("parent_fd"),
    )
    val LANDLOCK_PATH_BENEATH_ATTR_ACCESS_OFFSET: Long =
        LANDLOCK_PATH_BENEATH_ATTR.byteOffset(MemoryLayout.PathElement.groupElement("allowed_access"))
    val LANDLOCK_PATH_BENEATH_ATTR_FD_OFFSET: Long =
        LANDLOCK_PATH_BENEATH_ATTR.byteOffset(MemoryLayout.PathElement.groupElement("parent_fd"))

    // Offsets for struct seccomp_notif_addfd
    val SECCOMP_NOTIF_ADDFD_ID_OFFSET: Long = SECCOMP_NOTIF_ADDFD.byteOffset(MemoryLayout.PathElement.groupElement("id"))
    val SECCOMP_NOTIF_ADDFD_FLAGS_OFFSET: Long = SECCOMP_NOTIF_ADDFD.byteOffset(MemoryLayout.PathElement.groupElement("flags"))
    val SECCOMP_NOTIF_ADDFD_SRCFD_OFFSET: Long = SECCOMP_NOTIF_ADDFD.byteOffset(MemoryLayout.PathElement.groupElement("srcfd"))
    val SECCOMP_NOTIF_ADDFD_NEWFD_OFFSET: Long = SECCOMP_NOTIF_ADDFD.byteOffset(MemoryLayout.PathElement.groupElement("newfd"))
    val SECCOMP_NOTIF_ADDFD_NEWFD_FLAGS_OFFSET: Long = SECCOMP_NOTIF_ADDFD.byteOffset(MemoryLayout.PathElement.groupElement("newfd_flags"))

    // Offsets for struct iovec
    val IOVEC_BASE_OFFSET: Long = IOVEC.byteOffset(MemoryLayout.PathElement.groupElement("iov_base"))
    val IOVEC_LEN_OFFSET: Long = IOVEC.byteOffset(MemoryLayout.PathElement.groupElement("iov_len"))

    // Offsets for struct msghdr
    val MSGHDR_NAME_OFFSET: Long = MSGHDR.byteOffset(MemoryLayout.PathElement.groupElement("msg_name"))
    val MSGHDR_NAMELEN_OFFSET: Long = MSGHDR.byteOffset(MemoryLayout.PathElement.groupElement("msg_namelen"))
    val MSGHDR_IOV_OFFSET: Long = MSGHDR.byteOffset(MemoryLayout.PathElement.groupElement("msg_iov"))
    val MSGHDR_IOVLEN_OFFSET: Long = MSGHDR.byteOffset(MemoryLayout.PathElement.groupElement("msg_iovlen"))
    val MSGHDR_CONTROL_OFFSET: Long = MSGHDR.byteOffset(MemoryLayout.PathElement.groupElement("msg_control"))
    val MSGHDR_CONTROLLEN_OFFSET: Long = MSGHDR.byteOffset(MemoryLayout.PathElement.groupElement("msg_controllen"))
    val MSGHDR_FLAGS_OFFSET: Long = MSGHDR.byteOffset(MemoryLayout.PathElement.groupElement("msg_flags"))

    // Offsets for struct cmsghdr
    val CMSGHDR_LEN_OFFSET: Long = CMSGHDR.byteOffset(MemoryLayout.PathElement.groupElement("cmsg_len"))
    val CMSGHDR_LEVEL_OFFSET: Long = CMSGHDR.byteOffset(MemoryLayout.PathElement.groupElement("cmsg_level"))
    val CMSGHDR_TYPE_OFFSET: Long = CMSGHDR.byteOffset(MemoryLayout.PathElement.groupElement("cmsg_type"))

    // Offsets for struct sockaddr_un
    val SOCKADDR_UN_FAMILY_OFFSET: Long = SOCKADDR_UN.byteOffset(MemoryLayout.PathElement.groupElement("sun_family"))
    val SOCKADDR_UN_PATH_OFFSET: Long = SOCKADDR_UN.byteOffset(MemoryLayout.PathElement.groupElement("sun_path"))
    const val SOCKADDR_UN_PATH_SIZE: Long = 108L

    // LP64 CMSG_ALIGN(sizeof(struct cmsghdr)); data starts after 8+4+4 header.
    const val CMSGHDR_DATA_OFFSET: Long = 16L

    const val SUPERVISOR_RESPONSE_ID_OFFSET: Long = 0L
    const val SUPERVISOR_RESPONSE_DECISION_OFFSET: Long = 8L
    const val SUPERVISOR_RESPONSE_ERROR_OFFSET: Long = 12L
    const val SUPERVISOR_RESPONSE_PATH_LEN_OFFSET: Long = 16L
    const val SUPERVISOR_RESPONSE_PATH_OFFSET: Long = 20L
    const val SUPERVISOR_RESPONSE_PATH_CAP: Long = 4096L
    const val SUPERVISOR_RESPONSE_SIZE: Long = SUPERVISOR_RESPONSE_PATH_OFFSET + SUPERVISOR_RESPONSE_PATH_CAP

    /**
     * Corresponds to `struct open_how` in `<linux/openat2.h>`.
     */
    val OPEN_HOW: StructLayout = MemoryLayout.structLayout(
        NATIVE_LONG.withName("flags"),
        NATIVE_LONG.withName("mode"),
        NATIVE_LONG.withName("resolve"),
    )
    val OPEN_HOW_FLAGS_OFFSET: Long = OPEN_HOW.byteOffset(MemoryLayout.PathElement.groupElement("flags"))
    val OPEN_HOW_MODE_OFFSET: Long = OPEN_HOW.byteOffset(MemoryLayout.PathElement.groupElement("mode"))
    val OPEN_HOW_RESOLVE_OFFSET: Long = OPEN_HOW.byteOffset(MemoryLayout.PathElement.groupElement("resolve"))
    const val OPEN_HOW_SIZE: Long = 24L

    /**
     * Corresponds to `struct landlock_net_port_attr` in `<linux/landlock.h>`.
     */
    val LANDLOCK_NET_PORT_ATTR: StructLayout = MemoryLayout.structLayout(
        NATIVE_LONG.withName("allowed_access"),
        NATIVE_LONG.withName("port"),
    )
    val LANDLOCK_NET_PORT_ATTR_SIZE: Long = LANDLOCK_NET_PORT_ATTR.byteSize()
    val LANDLOCK_NET_PORT_ATTR_ACCESS_OFFSET: Long =
        LANDLOCK_NET_PORT_ATTR.byteOffset(MemoryLayout.PathElement.groupElement("allowed_access"))
    val LANDLOCK_NET_PORT_ATTR_PORT_OFFSET: Long =
        LANDLOCK_NET_PORT_ATTR.byteOffset(MemoryLayout.PathElement.groupElement("port"))

    /**
     * Corresponds to `siginfo_t` in `<signal.h>` (`_sifields._sigchld` prefix up to `si_status`).
     */
    val SIGINFO_T: StructLayout = MemoryLayout.structLayout(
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
    val SIGINFO_T_SIZE: Long = SIGINFO_T.byteSize()
    val SIGINFO_T_SI_SIGNO_OFFSET: Long = SIGINFO_T.byteOffset(MemoryLayout.PathElement.groupElement("si_signo"))
    val SIGINFO_T_SI_ERRNO_OFFSET: Long = SIGINFO_T.byteOffset(MemoryLayout.PathElement.groupElement("si_errno"))
    val SIGINFO_T_SI_CODE_OFFSET: Long = SIGINFO_T.byteOffset(MemoryLayout.PathElement.groupElement("si_code"))
    val SIGINFO_T_SI_PID_OFFSET: Long = SIGINFO_T.byteOffset(MemoryLayout.PathElement.groupElement("si_pid"))
    val SIGINFO_T_SI_UID_OFFSET: Long = SIGINFO_T.byteOffset(MemoryLayout.PathElement.groupElement("si_uid"))
    val SIGINFO_T_SI_STATUS_OFFSET: Long = SIGINFO_T.byteOffset(MemoryLayout.PathElement.groupElement("si_status"))

    /**
     * Architecture-specific `struct epoll_event` (`__attribute__((packed))` on x86_64 vs. 8-byte aligned on aarch64).
     */
    val EPOLL_EVENT_X86_64: StructLayout = MemoryLayout.structLayout(
        NATIVE_INT.withByteAlignment(1).withName("events"),
        NATIVE_LONG.withByteAlignment(1).withName("data"),
    )
    val EPOLL_EVENT_AARCH64: StructLayout = MemoryLayout.structLayout(
        NATIVE_INT.withName("events"),
        MemoryLayout.paddingLayout(4),
        NATIVE_LONG.withName("data"),
    )

    fun epollEventLayoutFor(arch: Arch): StructLayout =
        when (arch) {
            Arch.AMD64 -> EPOLL_EVENT_X86_64
            Arch.AARCH64 -> EPOLL_EVENT_AARCH64
            else -> throw UnsupportedOperationException("epoll_event layout is unavailable for ${arch.name}")
        }

    val EPOLL_EVENT: StructLayout by lazy { epollEventLayoutFor(Arch.current()) }
    val EPOLL_EVENT_SIZE: Long by lazy { EPOLL_EVENT.byteSize() }
    val EPOLL_EVENT_EVENTS_OFFSET: Long by lazy { EPOLL_EVENT.byteOffset(MemoryLayout.PathElement.groupElement("events")) }
    val EPOLL_EVENT_DATA_OFFSET: Long by lazy { EPOLL_EVENT.byteOffset(MemoryLayout.PathElement.groupElement("data")) }

    /**
     * Fixed 216-byte prefix of Linux `<linux/tcp.h>` `struct tcp_info` through `tcpi_bytes_retrans`
     * (stable since Linux 4.18; kernel-version append-only tail is verified via `sizeof >= 216`).
     */
    val TCP_INFO_PREFIX: StructLayout = MemoryLayout.structLayout(
        ValueLayout.JAVA_BYTE.withName("tcpi_state"),
        MemoryLayout.paddingLayout(143),
        NATIVE_INT.withName("tcpi_notsent_bytes"),
        MemoryLayout.paddingLayout(52),
        NATIVE_LONG.withName("tcpi_bytes_sent"),
        NATIVE_LONG.withName("tcpi_bytes_retrans"),
    )
    const val TCP_INFO_PREFIX_SIZE: Long = 216L
    const val TCP_INFO_ALLOC_SIZE: Long = 512L
    val TCP_INFO_STATE_OFFSET: Long = TCP_INFO_PREFIX.byteOffset(MemoryLayout.PathElement.groupElement("tcpi_state"))
    val TCP_INFO_NOTSENT_BYTES_OFFSET: Long = TCP_INFO_PREFIX.byteOffset(MemoryLayout.PathElement.groupElement("tcpi_notsent_bytes"))
    val TCP_INFO_BYTES_SENT_OFFSET: Long = TCP_INFO_PREFIX.byteOffset(MemoryLayout.PathElement.groupElement("tcpi_bytes_sent"))
    val TCP_INFO_BYTES_RETRANS_OFFSET: Long = TCP_INFO_PREFIX.byteOffset(MemoryLayout.PathElement.groupElement("tcpi_bytes_retrans"))

    /** Architecture-specific `struct stat` (`st_dev`, `st_ino`, `st_mode` prefix). */
    val STAT_X86_64: StructLayout = MemoryLayout.structLayout(
        NATIVE_LONG.withName("st_dev"),
        NATIVE_LONG.withName("st_ino"),
        NATIVE_LONG.withName("st_nlink"),
        NATIVE_INT.withName("st_mode"),
        MemoryLayout.paddingLayout(116),
    )
    val STAT_AARCH64: StructLayout = MemoryLayout.structLayout(
        NATIVE_LONG.withName("st_dev"),
        NATIVE_LONG.withName("st_ino"),
        NATIVE_INT.withName("st_mode"),
        MemoryLayout.paddingLayout(108),
    )

    fun statLayoutFor(arch: Arch): StructLayout =
        when (arch) {
            Arch.AMD64 -> STAT_X86_64
            Arch.AARCH64 -> STAT_AARCH64
            else -> throw UnsupportedOperationException("stat layout is unavailable for ${arch.name}")
        }

    val STAT: StructLayout by lazy { statLayoutFor(Arch.current()) }
    val STAT_SIZE: Long by lazy { STAT.byteSize() }
    val STAT_DEV_OFFSET: Long by lazy { STAT.byteOffset(MemoryLayout.PathElement.groupElement("st_dev")) }
    val STAT_INO_OFFSET: Long by lazy { STAT.byteOffset(MemoryLayout.PathElement.groupElement("st_ino")) }
    val STAT_MODE_OFFSET: Long by lazy { STAT.byteOffset(MemoryLayout.PathElement.groupElement("st_mode")) }

    // Oversized opaque buffer bounds for libc structs (verified <= in layout_oracle.c).
    const val POSIX_SPAWNATTR_SIZE: Long = 512L
    const val POSIX_SPAWN_FILE_ACTIONS_SIZE: Long = 256L
    const val SIGSET_SIZE: Long = 128L
    const val OPAQUE_BUFFER_ALIGNMENT: Long = 8L
}
