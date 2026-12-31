package dev.mazewall.testing.api

import dev.mazewall.enforcer.api.MazewallExperimental
import dev.mazewall.profiler.api.NetworkEndpoint
import org.jetbrains.annotations.ApiStatus
import java.util.Objects

/** Policy when a pre-existing non-harness TCP socket closes mid-scope before [ScopeHandle.end]. */
@MazewallExperimental
@ApiStatus.Experimental
public enum class VanishedSocketPolicy {
    /** Fail closed by emitting [SbobEffect.VanishedSocket] for any vanished pre-existing socket. */
    FAIL_CLOSED,

    /**
     * Opt-in: consult the in-memory `jdk.SocketWrite` JFR ring (dumped to a temporary file in
     * `java.io.tmpdir` only when a vanished socket is observed); fails closed if the ring wrapped,
     * data loss occurred, or the dump failed. Requires JDK module `jdk.jfr`.
     */
    JFR_DISAMBIGUATED,
}

/** Closed set of `io_uring` activity kinds observable by Layer 1 `/proc/self/fd` inspection. */
@MazewallExperimental
@ApiStatus.Experimental
public enum class IoUringActivityKind {
    /** An `anon_inode:[io_uring]` descriptor existed at scope entry or exit (may bypass `TCP_INFO`). */
    PRE_EXISTING_FD,
}

/** Immutable configuration for [ScopedProfiler]. */
@MazewallExperimental
@ApiStatus.Experimental
public class ScopeOptions private constructor(
    public val vanishedSocketPolicy: VanishedSocketPolicy,
    excludedEndpoints: Set<NetworkEndpoint>,
    public val excludeInJvmListeningSockets: Boolean,
    public val detectEphemeralViaJfr: Boolean,
) {
    /** Defensive immutable copy of endpoints excluded from Layer 1 reporting. */
    public val excludedEndpoints: Set<NetworkEndpoint> = java.util.Set.copyOf(excludedEndpoints)

    override fun equals(other: Any?): Boolean =
        this === other ||
            (
                other is ScopeOptions &&
                    vanishedSocketPolicy == other.vanishedSocketPolicy &&
                    excludedEndpoints == other.excludedEndpoints &&
                    excludeInJvmListeningSockets == other.excludeInJvmListeningSockets &&
                    detectEphemeralViaJfr == other.detectEphemeralViaJfr
                )

    override fun hashCode(): Int = Objects.hash(vanishedSocketPolicy, excludedEndpoints, excludeInJvmListeningSockets, detectEphemeralViaJfr)

    override fun toString(): String =
        "ScopeOptions(" +
            "vanishedSocketPolicy=$vanishedSocketPolicy, " +
            "excludedEndpoints=$excludedEndpoints, " +
            "excludeInJvmListeningSockets=$excludeInJvmListeningSockets, " +
            "detectEphemeralViaJfr=$detectEphemeralViaJfr)"

    @MazewallExperimental
    @ApiStatus.Experimental
    public class Builder internal constructor() {
        private var vanishedSocketPolicy: VanishedSocketPolicy = VanishedSocketPolicy.FAIL_CLOSED
        private val excludedEndpoints: MutableSet<NetworkEndpoint> = LinkedHashSet()
        private var excludeInJvmListeningSockets: Boolean = true
        private var detectEphemeralViaJfr: Boolean = false

        public fun vanishedSocketPolicy(policy: VanishedSocketPolicy): Builder = apply { this.vanishedSocketPolicy = policy }

        public fun excludedEndpoints(endpoints: Set<NetworkEndpoint>): Builder =
            apply {
                this.excludedEndpoints.clear()
                this.excludedEndpoints.addAll(endpoints)
            }

        public fun excludeEndpoint(endpoint: NetworkEndpoint): Builder = apply { this.excludedEndpoints.add(endpoint) }

        /**
         * Excludes loopback sockets accepted by an in-JVM listener only when both endpoints belong
         * to distinct sockets owned by the current JVM in the same snapshot.
         */
        public fun excludeInJvmListeningSockets(exclude: Boolean): Builder = apply { this.excludeInJvmListeningSockets = exclude }

        /**
         * Opt-in detection of short-lived intra-scope `connect -> write -> close` TCP sockets via JFR.
         *
         * When enabled, `end()` writes and deletes a temporary `.jfr` file in `java.io.tmpdir` even on
         * zero-delta scopes, requires JDK module `jdk.jfr`, observes only `jdk.SocketWrite` (OpenJDK 25
         * emits no UDP `DatagramChannel` or `AsynchronousSocketChannel` write events, and raw native FFM/JNI
         * writes are invisible to JFR), and may observe server-side responses when an in-JVM listening
         * server handles a short-lived connection entirely inside one scope.
         */
        public fun detectEphemeralViaJfr(enabled: Boolean): Builder = apply { this.detectEphemeralViaJfr = enabled }

        public fun build(): ScopeOptions =
            ScopeOptions(
                vanishedSocketPolicy = vanishedSocketPolicy,
                excludedEndpoints = excludedEndpoints,
                excludeInJvmListeningSockets = excludeInJvmListeningSockets,
                detectEphemeralViaJfr = detectEphemeralViaJfr,
            )
    }

    public companion object {
        private val DEFAULT: ScopeOptions = Builder().build()

        @JvmStatic
        public fun builder(): Builder = Builder()

        @JvmStatic
        public fun defaults(): ScopeOptions = DEFAULT
    }
}

/** Kernel socket identity pair preventing FD-number recycling collisions across scope boundaries. */
@MazewallExperimental
@ApiStatus.Experimental
public class SocketIdentity internal constructor(
    public val soCookie: Long,
    public val inode: Long,
) {
    override fun equals(other: Any?): Boolean = this === other || (other is SocketIdentity && soCookie == other.soCookie && inode == other.inode)

    override fun hashCode(): Int = Objects.hash(soCookie, inode)

    override fun toString(): String = "SocketIdentity(soCookie=$soCookie, inode=$inode)"
}

/** Diagnostic-only attribution for observed TCP egress (never suppresses writes by thread name). */
@MazewallExperimental
@ApiStatus.Experimental
public sealed interface CallAttribution {
    @MazewallExperimental
    @ApiStatus.Experimental
    public class JfrStackTrace internal constructor(
        public val threadName: String,
        frames: List<String>,
    ) : CallAttribution {
        public val frames: List<String> = java.util.List.copyOf(frames)

        override fun equals(other: Any?): Boolean = this === other || (other is JfrStackTrace && threadName == other.threadName && frames == other.frames)

        override fun hashCode(): Int = Objects.hash(threadName, frames)

        override fun toString(): String = "JfrStackTrace(threadName=$threadName, frames=$frames)"
    }

    @MazewallExperimental
    @ApiStatus.Experimental
    public data object NativeOrUnmatched : CallAttribution
}

/** Runtime Layer 1 OS-boundary effect observed inside a [ScopedBillOfBehavior] window. */
@MazewallExperimental
@ApiStatus.Experimental
public sealed interface SbobEffect {
    @MazewallExperimental
    @ApiStatus.Experimental
    public class TcpTransfer internal constructor(
        public val remoteHost: String,
        public val remotePort: Int,
        public val bytesDelta: Long,
        public val socketKey: SocketIdentity,
        public val attribution: CallAttribution,
    ) : SbobEffect {
        override fun equals(other: Any?): Boolean =
            this === other ||
                (
                    other is TcpTransfer &&
                        remoteHost == other.remoteHost &&
                        remotePort == other.remotePort &&
                        bytesDelta == other.bytesDelta &&
                        socketKey == other.socketKey &&
                        attribution == other.attribution
                    )

        override fun hashCode(): Int = Objects.hash(remoteHost, remotePort, bytesDelta, socketKey, attribution)

        override fun toString(): String = "TcpTransfer(remoteHost=$remoteHost, remotePort=$remotePort, bytesDelta=$bytesDelta, socketKey=$socketKey, attribution=$attribution)"
    }

    @MazewallExperimental
    @ApiStatus.Experimental
    public class VanishedSocket internal constructor(
        public val remoteHost: String,
        public val remotePort: Int,
        public val socketKey: SocketIdentity,
    ) : SbobEffect {
        override fun equals(other: Any?): Boolean =
            this === other ||
                (
                    other is VanishedSocket &&
                        remoteHost == other.remoteHost &&
                        remotePort == other.remotePort &&
                        socketKey == other.socketKey
                    )

        override fun hashCode(): Int = Objects.hash(remoteHost, remotePort, socketKey)

        override fun toString(): String = "VanishedSocket(remoteHost=$remoteHost, remotePort=$remotePort, socketKey=$socketKey)"
    }

    @MazewallExperimental
    @ApiStatus.Experimental
    public class IoUringActivity internal constructor(
        public val fd: Int,
        public val kind: IoUringActivityKind,
    ) : SbobEffect {
        override fun equals(other: Any?): Boolean = this === other || (other is IoUringActivity && fd == other.fd && kind == other.kind)

        override fun hashCode(): Int = Objects.hash(fd, kind)

        override fun toString(): String = "IoUringActivity(fd=$fd, kind=$kind)"
    }
}

/** Return value paired with its captured [ScopedBillOfBehavior]. */
@MazewallExperimental
@ApiStatus.Experimental
public class ScopedCaptureResult<T> internal constructor(
    public val value: T,
    public val behavior: ScopedBillOfBehavior,
) {
    public operator fun component1(): T = value

    public operator fun component2(): ScopedBillOfBehavior = behavior

    override fun equals(other: Any?): Boolean = this === other || (other is ScopedCaptureResult<*> && value == other.value && behavior == other.behavior)

    override fun hashCode(): Int = Objects.hash(value, behavior)

    override fun toString(): String = "ScopedCaptureResult(value=${Objects.toString(value)}, behavior=$behavior)"
}

/** Active handle returned by [ScopedProfiler.begin]. Closing via try-with-resources calls [abort] idempotently. */
@MazewallExperimental
@ApiStatus.Experimental
public interface ScopeHandle : AutoCloseable {
    public fun end(): ScopedBillOfBehavior

    public fun abort()

    override fun close() {
        abort()
    }
}

/** Thrown when a [ScopedBillOfBehavior] assertion detects disallowed OS-boundary effects. */
@MazewallExperimental
@ApiStatus.Experimental
public class SbobAssertionError(
    message: String,
) : ProfilerAssertionError(message)
