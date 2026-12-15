package io.mazewall.enforcer.api

import org.jetbrains.annotations.ApiStatus

/** Network policy enforced on a [MazewallProcess] subprocess. */
@ApiStatus.Experimental
@MazewallExperimental
public sealed interface ProcessNetworkPolicy {
    /** Blocks AF_INET/AF_INET6 and non-UNIX socket families. Default. */
    @ApiStatus.Experimental
    @MazewallExperimental
    public data object DenyAll : ProcessNetworkPolicy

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
