package dev.mazewall.testing.api

import dev.mazewall.enforcer.api.MazewallExperimental
import dev.mazewall.testing.internal.scoped.hostsMatch
import dev.mazewall.testing.internal.testing.StackTraceFormatter
import org.jetbrains.annotations.ApiStatus
import java.util.Objects
import java.util.function.Predicate

/**
 * Immutable Layer 1 (`TCP_INFO` byte conservation) OS-boundary snapshot captured between
 * [ScopedProfiler.begin] and [ScopeHandle.end].
 *
 * **Cooperative sensor boundary (not an ACE boundary):** `ScopedBillOfBehavior` verifies cooperative
 * TCP egress in tests and is not an adversarial containment boundary (use `:enforcer` Seccomp-BPF/Landlock
 * for enforcement). Layer 1 (`TCP_INFO` plus optional `jdk.SocketWrite` JFR attribution) does **not**
 * observe UDP (`DatagramSocket`/`DatagramChannel` — OpenJDK 25 has no `jdk.DatagramChannelWrite` JFR
 * event), non-TCP sockets (`AF_UNIX`, raw, netlink), filesystem I/O, `execve`, ephemeral intra-scope
 * `connect -> write -> close` over raw FFM/JNI or `AsynchronousSocketChannel`, or async/buffered writes
 * that flush after [ScopeHandle.end].
 */
@MazewallExperimental
@ApiStatus.Experimental
public class ScopedBillOfBehavior internal constructor(
    public val scopeName: String,
    effects: List<SbobEffect>,
    public val jfrRingWrapped: Boolean = false,
) {
    public val effects: List<SbobEffect> = java.util.List.copyOf(effects)

    /** Asserts zero outbound TCP transfers, zero vanished pre-existing sockets, and zero `io_uring` FDs. */
    public fun assertNoTcp(): ScopedBillOfBehavior {
        if (effects.isNotEmpty()) {
            throw SbobAssertionError(formatFailure("Expected no TCP activity", "none", effects))
        }
        return this
    }

    /** Asserts every recorded effect satisfies [predicate]. */
    public fun assertOnly(predicate: Predicate<SbobEffect>): ScopedBillOfBehavior {
        val violations = effects.filterNot(predicate::test)
        if (violations.isNotEmpty()) {
            throw SbobAssertionError(formatFailure("Observed disallowed OS-boundary effects", "predicate", violations))
        }
        return this
    }

    /** Asserts no recorded effect satisfies [predicate]. */
    public fun assertNone(predicate: Predicate<SbobEffect>): ScopedBillOfBehavior {
        val violations = effects.filter(predicate::test)
        if (violations.isNotEmpty()) {
            throw SbobAssertionError(formatFailure("Observed forbidden OS-boundary effects", "none matching predicate", violations))
        }
        return this
    }

    /**
     * Asserts that all observed effects are TCP traffic strictly targeting numeric IP or loopback `[host]:[port]`.
     * Loopback names (`localhost`, `127.0.0.1`, `127.0.1.1`, `::1`, `::ffff:127.0.0.1`) are treated as equivalent.
     * Any [SbobEffect.VanishedSocket] or [SbobEffect.IoUringActivity] also fails.
     */
    public fun assertOnlyTcpTo(
        host: String,
        port: Int,
    ): ScopedBillOfBehavior {
        require(port in 1..MAX_TCP_PORT) { "port must be in 1..$MAX_TCP_PORT: $port" }
        val violations = effects.filterNot { isAllowedTcpTo(it, host, port) }
        if (violations.isNotEmpty()) {
            throw SbobAssertionError(formatFailure("Expected only TCP to $host:$port", "TCP -> $host:$port", violations))
        }
        return this
    }

    /**
     * Opt-in Law 2 check counting distinct [SocketIdentity] instances targeting [port] across
     * active [SbobEffect.TcpTransfer] (`bytesDelta > 0`) and [SbobEffect.VanishedSocket] entries.
     * Catches `REQUIRES_NEW` or virtual-thread second-connection pool deadlocks.
     */
    @JvmOverloads
    public fun assertMaxActiveSockets(
        port: Int,
        max: Int = 1,
    ): ScopedBillOfBehavior {
        require(port in 1..MAX_TCP_PORT) { "port must be in 1..$MAX_TCP_PORT: $port" }
        require(max >= 0) { "max must be non-negative: $max" }
        val summary = countActiveSocketsOnPort(port)
        if (summary.count > max) {
            throw SbobAssertionError(
                formatFailure(
                    "Expected at most $max distinct active TCP socket(s) to port $port, observed ${summary.count}",
                    "<= $max sockets on :$port",
                    summary.matching,
                ),
            )
        }
        return this
    }

    private fun countActiveSocketsOnPort(port: Int): ActiveSocketSummary {
        val matching = effects.filter { isActiveSocketEffect(it, port) }
        val activeKeys = matching.mapNotNull(::socketKeyOrNull).filterNot(::isEphemeralKey).toSet()
        val ephemeralCount = matching.count { isEphemeralEffect(it) }
        return ActiveSocketSummary(activeKeys.size + ephemeralCount, matching)
    }

    private fun isActiveSocketEffect(
        effect: SbobEffect,
        port: Int,
    ): Boolean =
        when (effect) {
            is SbobEffect.TcpTransfer -> effect.remotePort == port && effect.bytesDelta > 0L
            is SbobEffect.VanishedSocket -> effect.remotePort == port
            is SbobEffect.IoUringActivity -> false
        }

    private fun socketKeyOrNull(effect: SbobEffect): SocketIdentity? =
        when (effect) {
            is SbobEffect.TcpTransfer -> effect.socketKey
            is SbobEffect.VanishedSocket -> effect.socketKey
            is SbobEffect.IoUringActivity -> null
        }

    private fun isEphemeralKey(key: SocketIdentity): Boolean = key.soCookie == 0L && key.inode == 0L

    private fun isEphemeralEffect(effect: SbobEffect): Boolean = effect is SbobEffect.TcpTransfer && isEphemeralKey(effect.socketKey)

    private class ActiveSocketSummary(
        val count: Int,
        val matching: List<SbobEffect>,
    )

    override fun equals(other: Any?): Boolean =
        this === other ||
            (
                other is ScopedBillOfBehavior &&
                    scopeName == other.scopeName &&
                    effects == other.effects &&
                    jfrRingWrapped == other.jfrRingWrapped
                )

    override fun hashCode(): Int = Objects.hash(scopeName, effects, jfrRingWrapped)

    override fun toString(): String = "ScopedBillOfBehavior(scopeName=$scopeName, effects=$effects, jfrRingWrapped=$jfrRingWrapped)"

    private fun isAllowedTcpTo(
        effect: SbobEffect,
        allowedHost: String,
        allowedPort: Int,
    ): Boolean =
        when (effect) {
            is SbobEffect.TcpTransfer -> effect.remotePort == allowedPort && hostsMatch(effect.remoteHost, allowedHost)
            is SbobEffect.VanishedSocket,
            is SbobEffect.IoUringActivity,
            -> false
        }

    private fun formatFailure(
        headline: String,
        allowed: String,
        violations: List<SbobEffect>,
    ): String =
        buildString {
            append("ScopedBillOfBehavior('")
                .append(scopeName)
                .append("'): ")
            append(headline).append('\n')
            append("ALLOWED: ").append(allowed).append('\n')
            if (jfrRingWrapped) {
                append("WARNING: JFR ring buffer wrapped or lost data during scope; vanished-socket attribution fell back to FAIL_CLOSED.\n")
            }
            append("ILLEGAL (").append(violations.size).append("):\n")
            for (v in violations) {
                append("  - ").append(formatEffect(v)).append('\n')
            }
        }

    private fun formatEffect(effect: SbobEffect): String =
        when (effect) {
            is SbobEffect.TcpTransfer -> {
                val cookieHex = java.lang.Long.toUnsignedString(effect.socketKey.soCookie, HEX_RADIX)
                val base =
                    "TcpTransfer(${effect.remoteHost}:${effect.remotePort}, +${effect.bytesDelta}B, " +
                        "cookie=0x$cookieHex, ino=${effect.socketKey.inode})"
                when (val attr = effect.attribution) {
                    is CallAttribution.JfrStackTrace -> {
                        val formattedFrames = StackTraceFormatter.formatJfrFrames(attr.frames, indent = "      ")
                        if (formattedFrames.isEmpty()) {
                            "$base [thread=${attr.threadName}]"
                        } else {
                            "$base [thread=${attr.threadName}]\n" + formattedFrames.joinToString("\n")
                        }
                    }
                    CallAttribution.NativeOrUnmatched -> "$base [NativeOrUnmatched]"
                }
            }
            is SbobEffect.VanishedSocket -> {
                val cookieHex = java.lang.Long.toUnsignedString(effect.socketKey.soCookie, HEX_RADIX)
                "VanishedSocket(${effect.remoteHost}:${effect.remotePort}, cookie=0x$cookieHex, ino=${effect.socketKey.inode})"
            }
            is SbobEffect.IoUringActivity -> "IoUringActivity(fd=${effect.fd}, kind=${effect.kind})"
        }

    private companion object {
        private const val HEX_RADIX = 16
        private const val MAX_TCP_PORT = 65535
    }
}
