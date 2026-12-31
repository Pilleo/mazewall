package dev.mazewall.enforcer.api

private const val MIN_TCP_PORT = 0
private const val MAX_TCP_PORT = 65_535

/**
 * Landlock ABI 4+ TCP port restriction policy. [Unrestricted] leaves `handled_access_net`
 * bit unset (unless the corresponding syscall is blocked), whereas [AllowPorts] enables
 * Landlock TCP port filtering so an empty port set denies all TCP operations.
 */
public sealed interface TcpPortPolicy {
    public data object Unrestricted : TcpPortPolicy

    public class AllowPorts(
        ports: Set<Int>,
    ) : TcpPortPolicy {
        public val ports: Set<Int> =
            java.util.Set.copyOf(ports).also { copied ->
                copied.forEach { port ->
                    require(port in MIN_TCP_PORT..MAX_TCP_PORT) { "TCP port out of range (0..65535): $port" }
                }
            }

        override fun equals(other: Any?): Boolean = other is AllowPorts && ports == other.ports

        override fun hashCode(): Int = ports.hashCode()

        override fun toString(): String = "AllowPorts(ports=${ports.sorted()})"
    }

    public companion object {
        @JvmField
        public val DENY_ALL: TcpPortPolicy = AllowPorts(emptySet())

        @JvmStatic
        public fun allow(vararg ports: Int): TcpPortPolicy = AllowPorts(ports.toSet())
    }
}

internal fun TcpPortPolicy.intersect(other: TcpPortPolicy): TcpPortPolicy =
    when (this) {
        TcpPortPolicy.Unrestricted -> other
        is TcpPortPolicy.AllowPorts ->
            when (other) {
                TcpPortPolicy.Unrestricted -> this
                is TcpPortPolicy.AllowPorts -> TcpPortPolicy.AllowPorts(ports.intersect(other.ports))
            }
    }

internal fun TcpPortPolicy.isSubsetOf(parent: TcpPortPolicy): Boolean =
    when (parent) {
        TcpPortPolicy.Unrestricted -> true
        is TcpPortPolicy.AllowPorts -> this is TcpPortPolicy.AllowPorts && parent.ports.containsAll(ports)
    }
