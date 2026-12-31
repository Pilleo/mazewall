package dev.mazewall.enforcer.api

import org.jetbrains.annotations.ApiStatus
import java.nio.file.Path

/** Network policy enforced on a [MazewallProcess] subprocess. */
@ApiStatus.Experimental
@MazewallExperimental
public sealed interface ProcessNetworkPolicy {
    /**
     * Blocks `AF_INET`/`AF_INET6` and all new `socket()` creations (`EPERM`), allowing only internal
     * `socketpair(AF_UNIX, SOCK_STREAM|SOCK_SEQPACKET)` IPC. Default.
     */
    @ApiStatus.Experimental
    @MazewallExperimental
    public data object DenyAll : ProcessNetworkPolicy

    /**
     * Blocks all new socket creation (`socket()`), connections (`connect()`), binds (`bind()`),
     * listeners (`listen()`/`accept()`), and control-message FD passing (`sendmsg()`/`sendmmsg()`)
     * across all Landlock ABIs while providing the child one already-connected blocking `AF_UNIX`
     * `SOCK_STREAM` descriptor inherited at FD [CHILD_FD] (`3`, with `FD_CLOEXEC` cleared).
     *
     * Intended for cooperative children or multiplexers: no environment variable is injected
     * automatically, and a single pre-connected stream cannot reconnect once closed by the peer.
     */
    @ApiStatus.Experimental
    @MazewallExperimental
    public sealed interface PreConnectedProxy : ProcessNetworkPolicy {
        /**
         * Host-mediated bidirectional `socketpair(AF_UNIX, SOCK_STREAM)` exposed on
         * [SandboxedProcess.proxyChannel] in the host JVM and inherited at FD [CHILD_FD] (`3`).
         */
        @ApiStatus.Experimental
        @MazewallExperimental
        public data object SocketPair : PreConnectedProxy

        /**
         * Pre-connected stream client to an external Unix domain socket at [socketPath].
         *
         * The host JVM opens [socketPath] with `O_PATH | O_NOFOLLOW` and connects via `/proc/self/fd`
         * before `posix_spawn`; therefore `SO_PEERCRED` observed by the external daemon reflects the
         * host JVM PID/credentials rather than the spawned child, and `SandboxedProcess.proxyChannel`
         * is `null`.
         */
        @ApiStatus.Experimental
        @MazewallExperimental
        public data class UnixSocket(
            public val socketPath: Path,
        ) : PreConnectedProxy {
            init {
                val raw = socketPath.toString()
                require(raw.indexOf('\u0000') < 0) { "socketPath must not contain NUL bytes" }
                require(socketPath.isAbsolute) { "socketPath must be an absolute path: $socketPath" }
            }
        }

        /** Well-known descriptor slot inherited by the sandboxed child under [PreConnectedProxy]. */
        @ApiStatus.Experimental
        @MazewallExperimental
        public companion object {
            /** Inherited child file descriptor index (`3`). */
            public const val CHILD_FD: Int = 3
        }
    }

    /**
     * Allows outbound IPv4/IPv6 TCP connections strictly to [ports] (Landlock ABI v4+ required).
     * Blocks UDP (including standard UDP DNS), raw sockets, SCTP/MPTCP, and TCP bind().
     * Does not prevent SSRF to localhost/IMDS on allowed ports; use an explicit HTTP proxy for L7 filtering.
     */
    @ApiStatus.Experimental
    @MazewallExperimental
    public data class AllowTcpConnect(
        public val ports: Set<Int>,
    ) : ProcessNetworkPolicy {
        init {
            require(ports.isNotEmpty()) { "ports must not be empty; use DenyAll instead" }
            require(ports.all { it in MIN_PORT..MAX_PORT }) { "all ports must be in $MIN_PORT..$MAX_PORT" }
        }

        private companion object {
            const val MIN_PORT = 1
            const val MAX_PORT = 65535
        }
    }

    /**
     * Permits AF_INET, AF_INET6, AF_UNIX, and AF_NETLINK (including AF_NETLINK SOCK_RAW for getifaddrs/ip);
     * still blocks AF_PACKET, AF_VSOCK, and AF_INET/AF_INET6 SOCK_RAW.
     */
    @ApiStatus.Experimental
    @MazewallExperimental
    public data object Unrestricted : ProcessNetworkPolicy

    /** Java-friendly factory methods for [ProcessNetworkPolicy]. */
    @ApiStatus.Experimental
    @MazewallExperimental
    public companion object {
        @JvmStatic
        public fun denyAll(): ProcessNetworkPolicy = DenyAll

        @JvmStatic
        public fun preConnectedSocketPair(): PreConnectedProxy.SocketPair = PreConnectedProxy.SocketPair

        @JvmStatic
        public fun preConnectedUnixSocket(socketPath: Path): PreConnectedProxy.UnixSocket = PreConnectedProxy.UnixSocket(socketPath)

        @JvmStatic
        public fun allowTcpConnect(ports: Set<Int>): ProcessNetworkPolicy = AllowTcpConnect(ports.toSet())

        @JvmStatic
        public fun unrestricted(): ProcessNetworkPolicy = Unrestricted
    }
}

/** `/proc` visibility policy enforced on a [MazewallProcess] subprocess. */
@ApiStatus.Experimental
@MazewallExperimental
public enum class ProcAccess {
    /** Denies all /proc access. Default. */
    NONE,

    /** Grants READ_FILE strictly on /proc/cpuinfo and /proc/meminfo (zero parent PID exposure). */
    BASIC_SYSINFO,
}

/** Kernel feature degradation behavior for [MazewallProcess] when optional ABIs or libc helpers are absent. */
@ApiStatus.Experimental
@MazewallExperimental
public enum class ProcessDegradedPolicy {
    /** Fail closed with UnsupportedPlatformException / UnsupportedKernelFeatureException. Default. */
    STRICT,

    /**
     * On Linux 5.13+, enforce maximum supported kernel controls and log structured warnings.
     * Still fails closed on non-Linux OSes and ignores global IO_MAZEWALL_FALLBACK.
     */
    BEST_EFFORT_LINUX,
}
