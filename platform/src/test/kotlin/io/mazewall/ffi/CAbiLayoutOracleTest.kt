package io.mazewall.ffi

import io.mazewall.*
import io.mazewall.enforcer.api.*
import io.mazewall.platform.engine.*
import io.mazewall.platform.fd.*
import io.mazewall.platform.lifecycle.*
import io.mazewall.platform.process.*
import io.mazewall.platform.socket.*
import io.mazewall.platform.syscall.*
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import kotlin.io.path.Path
import kotlin.io.path.exists

/** Compares the FFM layouts with the C headers installed on the test host. */
class CAbiLayoutOracleTest {
    @Test
    fun `manual layouts match the host C ABI`() {
        val oracle = Path("build", "abi-oracle", "layout-oracle")
        assertTrue(oracle.exists(), "C ABI oracle was not built; run :platform:compileCAbiOracle")
        val process = ProcessBuilder(oracle.toAbsolutePath().toString()).start()
        val actual = process.inputStream.bufferedReader().readLines().associate { line ->
            val (key, value) = line.split("=", limit = 2)
            key to value.toLong()
        }
        assertEquals(0, process.waitFor(), "C ABI oracle failed")

        expectedLayouts().forEach { (key, expected) ->
            assertEquals(expected, actual[key], "C ABI mismatch for $key")
        }
        assertLandlockRulesetPrefix(actual)
        assertSubprocessOracleContracts(actual)
        assertStage5ProfilerOracleConstants(actual)
        assertScopedTcpInfoAndStatPrefix(actual)
    }

    private fun assertScopedTcpInfoAndStatPrefix(actual: Map<String, Long>) {
        val tcpInfoSize = actual.getValue("size.tcp_info")
        assertTrue(
            tcpInfoSize >= Layouts.TCP_INFO_PREFIX_SIZE,
            "host tcp_info ($tcpInfoSize) is smaller than prefix (${Layouts.TCP_INFO_PREFIX_SIZE})",
        )
        assertEquals(Layouts.TCP_INFO_STATE_OFFSET, actual.getValue("offset.tcp_info.tcpi_state"))
        assertEquals(Layouts.TCP_INFO_NOTSENT_BYTES_OFFSET, actual.getValue("offset.tcp_info.tcpi_notsent_bytes"))
        assertEquals(Layouts.TCP_INFO_BYTES_SENT_OFFSET, actual.getValue("offset.tcp_info.tcpi_bytes_sent"))
        assertEquals(Layouts.TCP_INFO_BYTES_RETRANS_OFFSET, actual.getValue("offset.tcp_info.tcpi_bytes_retrans"))
        assertEquals(NativeConstants.IPPROTO_TCP.toLong(), actual.getValue("const.IPPROTO_TCP"))
        assertEquals(NativeConstants.TCP_INFO.toLong(), actual.getValue("const.TCP_INFO"))
        assertEquals(NativeConstants.SO_COOKIE.toLong(), actual.getValue("const.SO_COOKIE"))
        assertEquals(NativeConstants.ENOTSOCK.toLong(), actual.getValue("const.ENOTSOCK"))
        assertEquals(NativeConstants.ENOPROTOOPT.toLong(), actual.getValue("const.ENOPROTOOPT"))
        assertEquals(NativeConstants.S_IFMT.toLong(), actual.getValue("const.S_IFMT"))
        assertEquals(NativeConstants.S_IFSOCK.toLong(), actual.getValue("const.S_IFSOCK"))
        assertEquals(Layouts.STAT_SIZE, actual.getValue("size.stat"))
        assertEquals(Layouts.STAT_DEV_OFFSET, actual.getValue("offset.stat.st_dev"))
        assertEquals(Layouts.STAT_INO_OFFSET, actual.getValue("offset.stat.st_ino"))
        assertEquals(Layouts.STAT_MODE_OFFSET, actual.getValue("offset.stat.st_mode"))
    }

    private fun assertStage5ProfilerOracleConstants(actual: Map<String, Long>) {
        assertEquals(NativeConstants.SOL_SOCKET.toLong(), actual.getValue("const.SOL_SOCKET"))
        assertEquals(NativeConstants.SO_TYPE.toLong(), actual.getValue("const.SO_TYPE"))
        assertEquals(NativeConstants.SO_PROTOCOL.toLong(), actual.getValue("const.SO_PROTOCOL"))
        assertEquals(NativeConstants.SO_DOMAIN.toLong(), actual.getValue("const.SO_DOMAIN"))
        assertEquals(NativeConstants.AF_UNSPEC.toLong(), actual.getValue("const.AF_UNSPEC"))
        assertEquals(NativeConstants.AF_UNIX.toLong(), actual.getValue("const.AF_UNIX"))
        assertEquals(NativeConstants.AF_NETLINK.toLong(), actual.getValue("const.AF_NETLINK"))
        assertEquals(NativeConstants.SOCK_STREAM.toLong(), actual.getValue("const.SOCK_STREAM"))
        assertEquals(NativeConstants.SOCK_SEQPACKET.toLong(), actual.getValue("const.SOCK_SEQPACKET"))
        assertEquals(NativeConstants.SOCK_NONBLOCK.toLong(), actual.getValue("const.SOCK_NONBLOCK"))
        assertEquals(NativeConstants.SOCK_CLOEXEC.toLong(), actual.getValue("const.SOCK_CLOEXEC"))
        assertEquals(NativeConstants.SHUT_RD.toLong(), actual.getValue("const.SHUT_RD"))
        assertEquals(NativeConstants.SHUT_WR.toLong(), actual.getValue("const.SHUT_WR"))
        assertEquals(NativeConstants.SHUT_RDWR.toLong(), actual.getValue("const.SHUT_RDWR"))
        assertEquals(NativeConstants.ECONNRESET.toLong(), actual.getValue("const.ECONNRESET"))
        assertEquals(NativeConstants.ENOTCONN.toLong(), actual.getValue("const.ENOTCONN"))
        assertEquals(NativeConstants.ESHUTDOWN.toLong(), actual.getValue("const.ESHUTDOWN"))
        assertEquals(NativeConstants.ECONNREFUSED.toLong(), actual.getValue("const.ECONNREFUSED"))
        assertEquals(NativeConstants.EALREADY.toLong(), actual.getValue("const.EALREADY"))
        assertEquals(NativeConstants.EINPROGRESS.toLong(), actual.getValue("const.EINPROGRESS"))
        assertEquals(NativeConstants.IPPROTO_UDP.toLong(), actual.getValue("const.IPPROTO_UDP"))
        assertEquals(NativeConstants.IPPROTO_SCTP.toLong(), actual.getValue("const.IPPROTO_SCTP"))
        assertEquals(NativeConstants.F_SETOWN.toLong(), actual.getValue("const.F_SETOWN"))
        assertEquals(NativeConstants.F_SETSIG.toLong(), actual.getValue("const.F_SETSIG"))
        assertEquals(NativeConstants.F_SETOWN_EX.toLong(), actual.getValue("const.F_SETOWN_EX"))
        assertEquals(NativeConstants.F_SETLEASE.toLong(), actual.getValue("const.F_SETLEASE"))
        assertEquals(NativeConstants.F_NOTIFY.toLong(), actual.getValue("const.F_NOTIFY"))
        assertEquals(NativeConstants.O_ASYNC.toLong(), actual.getValue("const.O_ASYNC"))
        assertEquals(NativeConstants.RLIMIT_NOFILE.toLong(), actual.getValue("const.RLIMIT_NOFILE"))
        assertEquals(NativeConstants.TCGETS.toLong(), actual.getValue("const.TCGETS"))
        assertEquals(NativeConstants.FIONREAD.toLong(), actual.getValue("const.FIONREAD"))
        assertEquals(NativeConstants.FIONBIO.toLong(), actual.getValue("const.FIONBIO"))
        assertEquals(NativeConstants.FIOCLEX.toLong(), actual.getValue("const.FIOCLEX"))
        assertEquals(NativeConstants.FIOASYNC.toLong(), actual.getValue("const.FIOASYNC"))
        assertEquals(NativeConstants.FIOSETOWN.toLong(), actual.getValue("const.FIOSETOWN"))
        assertEquals(NativeConstants.SIOCSPGRP.toLong(), actual.getValue("const.SIOCSPGRP"))
        assertEquals(NativeConstants.SECCOMP_IOCTL_NOTIF_ID_VALID, actual.getValue("const.SECCOMP_IOCTL_NOTIF_ID_VALID"))
        actual["const.PIDFD_THREAD"]?.let { pidfdThread ->
            assertEquals(NativeConstants.PIDFD_THREAD.toLong(), pidfdThread)
        }
    }

    private fun assertSubprocessOracleContracts(actual: Map<String, Long>) {
        actual["size.landlock_net_port_attr"]?.let { size ->
            assertEquals(Layouts.LANDLOCK_NET_PORT_ATTR_SIZE, size, "landlock_net_port_attr size mismatch")
            assertEquals(Layouts.LANDLOCK_NET_PORT_ATTR_ACCESS_OFFSET, actual.getValue("offset.landlock_net_port_attr.allowed_access"))
            assertEquals(Layouts.LANDLOCK_NET_PORT_ATTR_PORT_OFFSET, actual.getValue("offset.landlock_net_port_attr.port"))
        }

        val spawnAttrSize = actual.getValue("size.posix_spawnattr_t")
        assertTrue(spawnAttrSize <= Layouts.POSIX_SPAWNATTR_SIZE, "posix_spawnattr_t ($spawnAttrSize) exceeds buffer")
        assertTrue(actual.getValue("align.posix_spawnattr_t") <= Layouts.OPAQUE_BUFFER_ALIGNMENT)

        val fileActionsSize = actual.getValue("size.posix_spawn_file_actions_t")
        assertTrue(fileActionsSize <= Layouts.POSIX_SPAWN_FILE_ACTIONS_SIZE, "posix_spawn_file_actions_t ($fileActionsSize) exceeds buffer")
        assertTrue(actual.getValue("align.posix_spawn_file_actions_t") <= Layouts.OPAQUE_BUFFER_ALIGNMENT)

        val sigsetSize = actual.getValue("size.sigset_t")
        assertTrue(sigsetSize <= Layouts.SIGSET_SIZE, "sigset_t ($sigsetSize) exceeds buffer")
        assertTrue(actual.getValue("align.sigset_t") <= Layouts.OPAQUE_BUFFER_ALIGNMENT)
    }

    private fun assertLandlockRulesetPrefix(actual: Map<String, Long>) {
        val actualSize = actual.getValue("size.landlock_ruleset_attr")
        assertTrue(
            actualSize >= Layouts.LANDLOCK_RULESET_ATTR_V1_SIZE,
            "host Landlock ruleset_attr ($actualSize) is smaller than ABI v1 layout (${Layouts.LANDLOCK_RULESET_ATTR_V1_SIZE})",
        )
        assertEquals(
            Layouts.LANDLOCK_RULESET_ATTR_FS_OFFSET,
            actual.getValue("offset.landlock_ruleset_attr.handled_access_fs"),
            "C ABI mismatch for landlock_ruleset_attr.handled_access_fs",
        )
        actual["offset.landlock_ruleset_attr.handled_access_net"]?.let { offset ->
            assertTrue(
                actualSize >= Layouts.LANDLOCK_RULESET_ATTR_V4_SIZE,
                "host Landlock ruleset_attr ($actualSize) is smaller than ABI v4 layout (${Layouts.LANDLOCK_RULESET_ATTR_V4_SIZE})",
            )
            assertEquals(
                Layouts.LANDLOCK_RULESET_ATTR_NET_OFFSET,
                offset,
                "C ABI mismatch for landlock_ruleset_attr.handled_access_net",
            )
        }
        actual["offset.landlock_ruleset_attr.scoped"]?.let { offset ->
            assertTrue(
                actualSize >= Layouts.LANDLOCK_RULESET_ATTR_SIZE,
                "host Landlock ruleset_attr ($actualSize) is smaller than ABI v6 layout (${Layouts.LANDLOCK_RULESET_ATTR_SIZE})",
            )
            assertEquals(
                Layouts.LANDLOCK_RULESET_ATTR_SCOPED_OFFSET,
                offset,
                "C ABI mismatch for landlock_ruleset_attr.scoped",
            )
        }
    }

    private fun expectedLayouts(): Map<String, Long> =
        mapOf(
        "flag.O_PATH" to NativeConstants.O_PATH.toLong(),
        "size.sock_filter" to Layouts.SOCK_FILTER_SIZE,
        "offset.sock_filter.code" to Layouts.SOCK_FILTER_CODE_OFFSET,
        "offset.sock_filter.jt" to Layouts.SOCK_FILTER_JT_OFFSET,
        "offset.sock_filter.jf" to Layouts.SOCK_FILTER_JF_OFFSET,
        "offset.sock_filter.k" to Layouts.SOCK_FILTER_K_OFFSET,
        "size.sock_fprog" to Layouts.SOCK_FPROG.byteSize(),
        "offset.sock_fprog.len" to Layouts.SOCK_FPROG_LEN_OFFSET,
        "offset.sock_fprog.filter" to Layouts.SOCK_FPROG_FILTER_OFFSET,
        "size.seccomp_data" to Layouts.SECCOMP_DATA.byteSize(),
        "offset.seccomp_data.nr" to Layouts.SECCOMP_DATA_NR_OFFSET,
        "offset.seccomp_data.arch" to Layouts.SECCOMP_DATA_ARCH_OFFSET,
        "offset.seccomp_data.args" to Layouts.SECCOMP_DATA_ARGS_OFFSET,
        "size.seccomp_notif" to Layouts.SECCOMP_NOTIF_SIZE,
        "offset.seccomp_notif.id" to Layouts.SECCOMP_NOTIF_ID_OFFSET,
        "offset.seccomp_notif.pid" to Layouts.SECCOMP_NOTIF_PID_OFFSET,
        "offset.seccomp_notif.flags" to Layouts.SECCOMP_NOTIF_FLAGS_OFFSET,
        "offset.seccomp_notif.data" to Layouts.SECCOMP_NOTIF_DATA_OFFSET,
        "size.seccomp_notif_resp" to Layouts.SECCOMP_NOTIF_RESP_SIZE,
        "offset.seccomp_notif_resp.id" to Layouts.SECCOMP_NOTIF_RESP_ID_OFFSET,
        "offset.seccomp_notif_resp.val" to Layouts.SECCOMP_NOTIF_RESP_VAL_OFFSET,
        "offset.seccomp_notif_resp.error" to Layouts.SECCOMP_NOTIF_RESP_ERROR_OFFSET,
        "offset.seccomp_notif_resp.flags" to Layouts.SECCOMP_NOTIF_RESP_FLAGS_OFFSET,
        "size.seccomp_notif_addfd" to Layouts.SECCOMP_NOTIF_ADDFD.byteSize(),
        "offset.seccomp_notif_addfd.id" to Layouts.SECCOMP_NOTIF_ADDFD_ID_OFFSET,
        "offset.seccomp_notif_addfd.flags" to Layouts.SECCOMP_NOTIF_ADDFD_FLAGS_OFFSET,
        "offset.seccomp_notif_addfd.srcfd" to Layouts.SECCOMP_NOTIF_ADDFD_SRCFD_OFFSET,
        "offset.seccomp_notif_addfd.newfd" to Layouts.SECCOMP_NOTIF_ADDFD_NEWFD_OFFSET,
        "offset.seccomp_notif_addfd.newfd_flags" to Layouts.SECCOMP_NOTIF_ADDFD_NEWFD_FLAGS_OFFSET,
        "size.iovec" to Layouts.IOVEC.byteSize(),
        "offset.iovec.iov_base" to Layouts.IOVEC_BASE_OFFSET,
        "offset.iovec.iov_len" to Layouts.IOVEC_LEN_OFFSET,
        "size.msghdr" to Layouts.MSGHDR.byteSize(),
        "offset.msghdr.msg_name" to Layouts.MSGHDR_NAME_OFFSET,
        "offset.msghdr.msg_namelen" to Layouts.MSGHDR_NAMELEN_OFFSET,
        "offset.msghdr.msg_iov" to Layouts.MSGHDR_IOV_OFFSET,
        "offset.msghdr.msg_iovlen" to Layouts.MSGHDR_IOVLEN_OFFSET,
        "offset.msghdr.msg_control" to Layouts.MSGHDR_CONTROL_OFFSET,
        "offset.msghdr.msg_controllen" to Layouts.MSGHDR_CONTROLLEN_OFFSET,
        "offset.msghdr.msg_flags" to Layouts.MSGHDR_FLAGS_OFFSET,
        "size.cmsghdr" to Layouts.CMSGHDR.byteSize(),
        "offset.cmsghdr.cmsg_len" to Layouts.CMSGHDR_LEN_OFFSET,
        "offset.cmsghdr.cmsg_level" to Layouts.CMSGHDR_LEVEL_OFFSET,
        "offset.cmsghdr.cmsg_type" to Layouts.CMSGHDR_TYPE_OFFSET,
        "size.sockaddr_un" to Layouts.SOCKADDR_UN.byteSize(),
        "offset.sockaddr_un.sun_family" to Layouts.SOCKADDR_UN_FAMILY_OFFSET,
        "offset.sockaddr_un.sun_path" to Layouts.SOCKADDR_UN_PATH_OFFSET,
        "size.pollfd" to Layouts.POLLFD_SIZE,
        "offset.pollfd.fd" to Layouts.POLLFD_FD_OFFSET,
        "offset.pollfd.events" to Layouts.POLLFD_EVENTS_OFFSET,
        "offset.pollfd.revents" to Layouts.POLLFD_REVENTS_OFFSET,
        "size.landlock_path_beneath_attr" to Layouts.LANDLOCK_PATH_BENEATH_ATTR.byteSize(),
        "offset.landlock_path_beneath_attr.allowed_access" to Layouts.LANDLOCK_PATH_BENEATH_ATTR_ACCESS_OFFSET,
        "offset.landlock_path_beneath_attr.parent_fd" to Layouts.LANDLOCK_PATH_BENEATH_ATTR_FD_OFFSET,
        "size.open_how" to Layouts.OPEN_HOW_SIZE,
        "offset.open_how.flags" to Layouts.OPEN_HOW_FLAGS_OFFSET,
        "offset.open_how.mode" to Layouts.OPEN_HOW_MODE_OFFSET,
        "offset.open_how.resolve" to Layouts.OPEN_HOW_RESOLVE_OFFSET,
        "size.siginfo_t" to Layouts.SIGINFO_T_SIZE,
        "align.siginfo_t" to Layouts.SIGINFO_T.byteAlignment(),
        "offset.siginfo_t.si_signo" to Layouts.SIGINFO_T_SI_SIGNO_OFFSET,
        "offset.siginfo_t.si_errno" to Layouts.SIGINFO_T_SI_ERRNO_OFFSET,
        "offset.siginfo_t.si_code" to Layouts.SIGINFO_T_SI_CODE_OFFSET,
        "offset.siginfo_t.si_pid" to Layouts.SIGINFO_T_SI_PID_OFFSET,
        "offset.siginfo_t.si_uid" to Layouts.SIGINFO_T_SI_UID_OFFSET,
        "offset.siginfo_t.si_status" to Layouts.SIGINFO_T_SI_STATUS_OFFSET,
        "size.epoll_event" to Layouts.EPOLL_EVENT_SIZE,
        "align.epoll_event" to Layouts.EPOLL_EVENT.byteAlignment(),
        "offset.epoll_event.events" to Layouts.EPOLL_EVENT_EVENTS_OFFSET,
        "offset.epoll_event.data" to Layouts.EPOLL_EVENT_DATA_OFFSET,
        "const.POSIX_SPAWN_RESETIDS" to NativeConstants.POSIX_SPAWN_RESETIDS.toLong(),
        "const.POSIX_SPAWN_SETPGROUP" to NativeConstants.POSIX_SPAWN_SETPGROUP.toLong(),
        "const.POSIX_SPAWN_SETSIGDEF" to NativeConstants.POSIX_SPAWN_SETSIGDEF.toLong(),
        "const.POSIX_SPAWN_SETSIGMASK" to NativeConstants.POSIX_SPAWN_SETSIGMASK.toLong(),
        "const.POSIX_SPAWN_USEVFORK" to NativeConstants.POSIX_SPAWN_USEVFORK.toLong(),
        "const.POSIX_SPAWN_SETSID" to NativeConstants.POSIX_SPAWN_SETSID.toLong(),
        "const.EPOLL_CLOEXEC" to NativeConstants.EPOLL_CLOEXEC.toLong(),
        "const.EPOLL_CTL_ADD" to NativeConstants.EPOLL_CTL_ADD.toLong(),
        "const.EPOLL_CTL_DEL" to NativeConstants.EPOLL_CTL_DEL.toLong(),
        "const.EPOLL_CTL_MOD" to NativeConstants.EPOLL_CTL_MOD.toLong(),
        "const.EPOLLIN" to NativeConstants.EPOLLIN.toLong(),
        "const.EPOLLOUT" to NativeConstants.EPOLLOUT.toLong(),
        "const.EPOLLERR" to NativeConstants.EPOLLERR.toLong(),
        "const.EPOLLHUP" to NativeConstants.EPOLLHUP.toLong(),
        "const.EPOLLRDHUP" to NativeConstants.EPOLLRDHUP.toLong(),
        "const.EPOLLONESHOT" to NativeConstants.EPOLLONESHOT.toLong(),
        "const.P_PID" to NativeConstants.P_PID.toLong(),
        "const.P_PGID" to NativeConstants.P_PGID.toLong(),
        "const.P_PIDFD" to NativeConstants.P_PIDFD.toLong(),
        "const.WEXITED" to NativeConstants.WEXITED.toLong(),
        "const.WNOHANG" to NativeConstants.WNOHANG.toLong(),
        "const.CLD_EXITED" to NativeConstants.CLD_EXITED.toLong(),
        "const.CLD_KILLED" to NativeConstants.CLD_KILLED.toLong(),
        "const.CLD_DUMPED" to NativeConstants.CLD_DUMPED.toLong(),
        "const.SIGPIPE" to NativeConstants.SIGPIPE.toLong(),
        "const.EPIPE" to NativeConstants.EPIPE.toLong(),
        "const.ECHILD" to NativeConstants.ECHILD.toLong(),
        "const.EEXIST" to NativeConstants.EEXIST.toLong(),
        "const.EFD_NONBLOCK" to NativeConstants.EFD_NONBLOCK.toLong(),
        "const.EFD_CLOEXEC" to NativeConstants.EFD_CLOEXEC.toLong(),
        "const.PR_GET_DUMPABLE" to NativeConstants.PR_GET_DUMPABLE.toLong(),
        "const.PR_SET_DUMPABLE" to NativeConstants.PR_SET_DUMPABLE.toLong(),
        "const.MSG_PEEK" to NativeConstants.MSG_PEEK.toLong(),
        "const.MSG_DONTWAIT" to NativeConstants.MSG_DONTWAIT.toLong(),
        "const.MSG_EOR" to NativeConstants.MSG_EOR.toLong(),
        "const.MSG_NOSIGNAL" to NativeConstants.MSG_NOSIGNAL.toLong(),
        "const.SCM_RIGHTS" to NativeConstants.SCM_RIGHTS.toLong(),
        "const.RESOLVE_NO_SYMLINKS" to NativeConstants.RESOLVE_NO_SYMLINKS,
    )
}
