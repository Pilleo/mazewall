package io.mazewall.profiler.api

import io.mazewall.enforcer.api.MazewallExperimental
import org.jetbrains.annotations.ApiStatus
import java.time.Duration
import kotlin.time.toJavaDuration

// @ref: docs/architecture/proposal-testing-profiler.md

internal data class IoBoundaryRules(
    val forbidExternalNetwork: Boolean,
    val forbidDnsLookups: Boolean,
    val forbidDiskIo: Boolean,
    val ignoreClasspathJars: Boolean,
    val forbidConcurrentFdSharing: Boolean,
    val forbidOrphanedAsyncIo: Boolean,
    val forbidFdLeaks: Boolean,
    val allowIoUring: Boolean = false,
    val allowFileBackedMmap: Boolean = false,
)

internal data class IoBoundaryBudgets(
    val maxDbRoundtrips: Int?,
    val maxDbBytesTransferred: Long?,
    val maxActiveDbSockets: Int? = null,
)

/** Immutable configuration for [TestProfiler.assertIoBoundary]. */
@MazewallExperimental
@ApiStatus.Experimental
public class IoBoundarySpec private constructor(
    public val scopeName: String,
    dbPorts: Set<Int>,
    dbUnixPrefixes: Set<String>,
    public val orphanWindow: Duration,
    public val onUnsupportedPlatform: OnUnsupportedPlatform,
    private val rules: IoBoundaryRules,
    private val budgets: IoBoundaryBudgets,
    public val captureStackTraces: Boolean,
) {
    /** Defensive immutable copy of configured database TCP ports. */
    public val dbPorts: Set<Int> = java.util.Set.copyOf(dbPorts)

    /** Defensive immutable copy of configured database Unix socket path prefixes. */
    public val dbUnixPrefixes: Set<String> = java.util.Set.copyOf(dbUnixPrefixes)

    public val forbidExternalNetwork: Boolean get() = rules.forbidExternalNetwork
    public val forbidDnsLookups: Boolean get() = rules.forbidDnsLookups
    public val forbidDiskIo: Boolean get() = rules.forbidDiskIo
    public val ignoreClasspathJars: Boolean get() = rules.ignoreClasspathJars
    public val forbidConcurrentFdSharing: Boolean get() = rules.forbidConcurrentFdSharing
    public val forbidOrphanedAsyncIo: Boolean get() = rules.forbidOrphanedAsyncIo
    public val forbidFdLeaks: Boolean get() = rules.forbidFdLeaks
    public val allowIoUring: Boolean get() = rules.allowIoUring
    public val allowFileBackedMmap: Boolean get() = rules.allowFileBackedMmap
    public val maxDbRoundtrips: Int? get() = budgets.maxDbRoundtrips
    public val maxDbBytesTransferred: Long? get() = budgets.maxDbBytesTransferred
    public val maxActiveDbSockets: Int? get() = budgets.maxActiveDbSockets

    @MazewallExperimental
    @ApiStatus.Experimental
    public class Builder internal constructor() {
        private var scopeName: String = "io-boundary"
        private val dbPorts: MutableSet<Int> = LinkedHashSet()
        private val dbUnixPrefixes: MutableSet<String> = LinkedHashSet()
        private var orphanWindow: Duration = Duration.ofMillis(DEFAULT_ORPHAN_WINDOW_MS)
        private var onUnsupportedPlatform: OnUnsupportedPlatform = OnUnsupportedPlatform.SKIP_NON_LINUX_FAIL_LINUX
        private var forbidExternalNetwork: Boolean = false
        private var forbidDnsLookups: Boolean = false
        private var forbidDiskIo: Boolean = false
        private var ignoreClasspathJars: Boolean = true
        private var forbidConcurrentFdSharing: Boolean = false
        private var forbidOrphanedAsyncIo: Boolean = false
        private var forbidFdLeaks: Boolean = false
        private var allowIoUring: Boolean = false
        private var allowFileBackedMmap: Boolean = false
        private var maxDbRoundtrips: Int? = null
        private var maxDbBytesTransferred: Long? = null
        private var maxActiveDbSockets: Int? = null
        private var captureStackTraces: Boolean = true

        public fun scopeName(name: String): Builder =
            apply {
                require(name.isNotBlank()) { "scopeName must not be blank" }
                this.scopeName = name
            }

        public fun dbPorts(ports: Collection<Int>): Builder =
            apply {
                this.dbPorts.clear()
                this.dbPorts.addAll(ports)
            }

        public fun dbPorts(vararg ports: Int): Builder =
            apply {
                this.dbPorts.clear()
                ports.forEach { this.dbPorts.add(it) }
            }

        public fun dbUnixPrefixes(prefixes: Collection<String>): Builder =
            apply {
                this.dbUnixPrefixes.clear()
                this.dbUnixPrefixes.addAll(prefixes)
            }

        public fun orphanWindow(duration: Duration): Builder =
            apply {
                require(!duration.isNegative) { "orphanWindow must be non-negative" }
                this.orphanWindow = duration
            }

        @JvmSynthetic
        public fun orphanWindow(duration: kotlin.time.Duration): Builder = orphanWindow(duration.toJavaDuration())

        public fun onUnsupportedPlatform(policy: OnUnsupportedPlatform): Builder = apply { this.onUnsupportedPlatform = policy }

        @JvmOverloads
        public fun forbidExternalNetwork(enabled: Boolean = true): Builder = apply { this.forbidExternalNetwork = enabled }

        @JvmOverloads
        public fun forbidDnsLookups(enabled: Boolean = true): Builder = apply { this.forbidDnsLookups = enabled }

        @JvmOverloads
        public fun forbidDiskIo(
            enabled: Boolean = true,
            ignoreClasspathJars: Boolean = this.ignoreClasspathJars,
        ): Builder =
            apply {
                this.forbidDiskIo = enabled
                this.ignoreClasspathJars = ignoreClasspathJars
            }

        @JvmOverloads
        public fun ignoreClasspathJars(enabled: Boolean = true): Builder = apply { this.ignoreClasspathJars = enabled }

        @JvmOverloads
        public fun forbidConcurrentFdSharing(enabled: Boolean = true): Builder = apply { this.forbidConcurrentFdSharing = enabled }

        @JvmOverloads
        public fun forbidOrphanedAsyncIo(enabled: Boolean = true): Builder = apply { this.forbidOrphanedAsyncIo = enabled }

        @JvmOverloads
        public fun forbidFdLeaks(enabled: Boolean = true): Builder = apply { this.forbidFdLeaks = enabled }

        /** Allows `io_uring` submissions inside this scope; defaults to `false` (fail-closed blind-spot detection). */
        @JvmOverloads
        public fun allowIoUring(enabled: Boolean = true): Builder = apply { this.allowIoUring = enabled }

        /** Allows non-exempt file-backed `mmap(2)` mappings inside this scope; defaults to `false` (fail-closed). */
        @JvmOverloads
        public fun allowFileBackedMmap(enabled: Boolean = true): Builder = apply { this.allowFileBackedMmap = enabled }

        public fun maxDbRoundtrips(limit: Int): Builder =
            apply {
                require(limit >= 0) { "maxDbRoundtrips must be non-negative" }
                this.maxDbRoundtrips = limit
            }

        public fun maxDbBytesTransferred(limitBytes: Long): Builder =
            apply {
                require(limitBytes >= 0L) { "maxDbBytesTransferred must be non-negative" }
                this.maxDbBytesTransferred = limitBytes
            }

        /**
         * Caps distinct committed `DB_SOCKET` identities touched within this scope (same distinct-touched
         * semantics as Layer 1 `ScopedProfiler`). Throws [IllegalArgumentException] if [limit] is negative.
         */
        public fun maxActiveDbSockets(limit: Int): Builder =
            apply {
                require(limit >= 0) { "maxActiveDbSockets must be non-negative" }
                this.maxActiveDbSockets = limit
            }

        @JvmOverloads
        public fun captureStackTraces(enabled: Boolean = true): Builder = apply { this.captureStackTraces = enabled }

        public fun build(): IoBoundarySpec =
            IoBoundarySpec(
                scopeName = scopeName,
                dbPorts = dbPorts,
                dbUnixPrefixes = dbUnixPrefixes,
                orphanWindow = orphanWindow,
                onUnsupportedPlatform = onUnsupportedPlatform,
                rules =
                    IoBoundaryRules(
                        forbidExternalNetwork = forbidExternalNetwork,
                        forbidDnsLookups = forbidDnsLookups,
                        forbidDiskIo = forbidDiskIo,
                        ignoreClasspathJars = ignoreClasspathJars,
                        forbidConcurrentFdSharing = forbidConcurrentFdSharing,
                        forbidOrphanedAsyncIo = forbidOrphanedAsyncIo,
                        forbidFdLeaks = forbidFdLeaks,
                        allowIoUring = allowIoUring,
                        allowFileBackedMmap = allowFileBackedMmap,
                    ),
                budgets = IoBoundaryBudgets(maxDbRoundtrips, maxDbBytesTransferred, maxActiveDbSockets),
                captureStackTraces = captureStackTraces,
            )
    }

    public companion object {
        private const val DEFAULT_ORPHAN_WINDOW_MS = 50L

        @JvmStatic
        public fun builder(): Builder = Builder()
    }
}
