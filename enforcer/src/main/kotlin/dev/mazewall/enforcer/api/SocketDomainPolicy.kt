package dev.mazewall.enforcer.api

/**
 * Socket address-family restriction policy for `socket(domain, ...)` creation.
 * [Unrestricted] leaves default address-family handling in force, whereas [AllowDomains]
 * restricts socket creation strictly to the specified Linux `AF_*` domain numbers
 * (an empty set blocks all socket domains).
 */
public sealed interface SocketDomainPolicy {
    public data object Unrestricted : SocketDomainPolicy

    public class AllowDomains(
        domains: Set<Int>,
    ) : SocketDomainPolicy {
        public val domains: Set<Int> =
            java.util.Set.copyOf(domains).also { copied ->
                copied.forEach { domain ->
                    require(domain >= 0) { "Socket domain must be non-negative: $domain" }
                }
            }

        override fun equals(other: Any?): Boolean = other is AllowDomains && domains == other.domains

        override fun hashCode(): Int = domains.hashCode()

        override fun toString(): String = "AllowDomains(domains=${domains.sorted()})"
    }

    public companion object {
        @JvmField
        public val DENY_ALL: SocketDomainPolicy = AllowDomains(emptySet())

        @JvmStatic
        public fun allow(vararg domains: Int): SocketDomainPolicy = AllowDomains(domains.toSet())

        @JvmStatic
        public fun allow(domains: Set<Int>): SocketDomainPolicy = AllowDomains(domains)
    }
}
