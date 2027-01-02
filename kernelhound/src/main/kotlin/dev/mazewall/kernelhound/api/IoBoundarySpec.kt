package dev.mazewall.kernelhound.api

import dev.mazewall.kernelhound.internal.testing.InternalSnapshotGuard
import java.io.IOException
import java.nio.file.Path
import java.time.Duration
import java.util.Objects

// @ref: docs/architecture/proposal-testing-profiler.md

internal data class IoBoundaryBudgets(
    val maxDbRoundtrips: Int?,
    val maxDbBytesTransferred: Long?,
    val maxActiveDbSockets: Int? = null,
)

internal data class IoBoundaryRuntimeFlags(
    val forbidConcurrentFdSharing: Boolean = false,
    val forbidOrphanedAsyncIo: Boolean = false,
    val forbidFdLeaks: Boolean = false,
    val allowIoUring: Boolean = false,
    val forbidNativeLibraryLoads: Boolean = false,
    val captureStackTraces: Boolean = true,
)

/** Immutable configuration for [KernelHound.assertIoBoundary] and [KernelHound.observeIoBoundary]. */
public class IoBoundarySpec private constructor(
    public val scopeName: String,
    public val diskPolicy: DiskPolicy,
    public val networkPolicy: NetworkPolicy,
    public val descendantPolicy: DescendantPolicy,
    public val threadLeakPolicy: ThreadLeakPolicy,
    public val orphanWindow: Duration,
    public val onUnsupportedPlatform: OnUnsupportedPlatform,
    private val flags: IoBoundaryRuntimeFlags,
    private val budgets: IoBoundaryBudgets,
) {
    public val forbidConcurrentFdSharing: Boolean get() = flags.forbidConcurrentFdSharing
    public val forbidOrphanedAsyncIo: Boolean get() = flags.forbidOrphanedAsyncIo
    public val forbidFdLeaks: Boolean get() = flags.forbidFdLeaks
    public val allowIoUring: Boolean get() = flags.allowIoUring
    public val forbidNativeLibraryLoads: Boolean get() = flags.forbidNativeLibraryLoads
    public val captureStackTraces: Boolean get() = flags.captureStackTraces
    public val maxDbRoundtrips: Int? get() = budgets.maxDbRoundtrips
    public val maxDbBytesTransferred: Long? get() = budgets.maxDbBytesTransferred
    public val maxActiveDbSockets: Int? get() = budgets.maxActiveDbSockets

    override fun equals(other: Any?): Boolean =
        this === other ||
            (
                other is IoBoundarySpec &&
                    scopeName == other.scopeName &&
                    diskPolicy == other.diskPolicy &&
                    networkPolicy == other.networkPolicy &&
                    descendantPolicy == other.descendantPolicy &&
                    threadLeakPolicy == other.threadLeakPolicy &&
                    orphanWindow == other.orphanWindow &&
                    onUnsupportedPlatform == other.onUnsupportedPlatform &&
                    flags == other.flags &&
                    budgets == other.budgets
            )

    override fun hashCode(): Int =
        Objects.hash(
            scopeName,
            diskPolicy,
            networkPolicy,
            descendantPolicy,
            threadLeakPolicy,
            orphanWindow,
            onUnsupportedPlatform,
            flags,
            budgets,
        )

    override fun toString(): String =
        "IoBoundarySpec(scopeName=$scopeName, diskPolicy=$diskPolicy, networkPolicy=$networkPolicy, " +
            "descendantPolicy=$descendantPolicy, threadLeakPolicy=$threadLeakPolicy, " +
            "orphanWindow=$orphanWindow, onUnsupportedPlatform=$onUnsupportedPlatform, " +
            "flags=$flags, budgets=$budgets)"

    public class Builder internal constructor() {
        private var scopeName: String = "io-boundary"
        private var diskPolicy: DiskPolicy = DiskPolicy.Unrestricted()
        private var networkPolicy: NetworkPolicy = NetworkPolicy.Unrestricted()
        private var descendantPolicy: DescendantPolicy = DescendantPolicy.Ignore
        private var threadLeakPolicy: ThreadLeakPolicy = ThreadLeakPolicy.Ignore
        private var orphanWindow: Duration = Duration.ofMillis(DEFAULT_ORPHAN_WINDOW_MS)
        private var onUnsupportedPlatform: OnUnsupportedPlatform = OnUnsupportedPlatform.SKIP_NON_LINUX_FAIL_LINUX
        private var forbidConcurrentFdSharing: Boolean = false
        private var forbidOrphanedAsyncIo: Boolean = false
        private var forbidFdLeaks: Boolean = false
        private var allowIoUring: Boolean = false
        private var forbidNativeLibraryLoads: Boolean = false
        private var maxDbRoundtrips: Int? = null
        private var maxDbBytesTransferred: Long? = null
        private var maxActiveDbSockets: Int? = null
        private var captureStackTraces: Boolean = true

        public fun scopeName(name: String): Builder =
            apply {
                require(name.isNotBlank()) { "scopeName must not be blank" }
                this.scopeName = name
            }

        public fun diskPolicy(policy: DiskPolicy): Builder = apply { this.diskPolicy = policy }

        public fun networkPolicy(policy: NetworkPolicy): Builder = apply { this.networkPolicy = policy }

        public fun descendantPolicy(policy: DescendantPolicy): Builder = apply { this.descendantPolicy = policy }

        public fun threadLeakPolicy(policy: ThreadLeakPolicy): Builder = apply { this.threadLeakPolicy = policy }

        public fun orphanWindow(duration: Duration): Builder =
            apply {
                require(!duration.isNegative) { "orphanWindow must be non-negative" }
                this.orphanWindow = duration
            }

        public fun onUnsupportedPlatform(policy: OnUnsupportedPlatform): Builder = apply { this.onUnsupportedPlatform = policy }

        @JvmOverloads
        public fun forbidConcurrentFdSharing(enabled: Boolean = true): Builder = apply { this.forbidConcurrentFdSharing = enabled }

        @JvmOverloads
        public fun forbidOrphanedAsyncIo(enabled: Boolean = true): Builder = apply { this.forbidOrphanedAsyncIo = enabled }

        @JvmOverloads
        public fun forbidFdLeaks(enabled: Boolean = true): Builder = apply { this.forbidFdLeaks = enabled }

        /**
         * Allows `io_uring` submissions inside this scope; defaults to `false` (fail-closed blind-spot detection).
         * When `enabled` is `true`, `anon_inode:[io_uring]` ring-buffer `mmap(2)` mappings are also exempted
         * from `UNOBSERVABLE_FILE_BACKED_MMAP` and `FORBID_DISK_WRITE`.
         */
        @JvmOverloads
        public fun allowIoUring(enabled: Boolean = true): Builder = apply { this.allowIoUring = enabled }

        /**
         * Forbids `open`/`openat`/`openat2` targeting `*.so` or `*.so.<digits>[.<digits>...]` outside
         * `${java.home}/`, and forbids file-backed `PROT_EXEC` `mmap(2)` mappings outside `${java.home}/`.
         */
        @JvmOverloads
        public fun forbidNativeLibraryLoads(enabled: Boolean = true): Builder = apply { this.forbidNativeLibraryLoads = enabled }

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
                diskPolicy = diskPolicy,
                networkPolicy = networkPolicy,
                descendantPolicy = descendantPolicy,
                threadLeakPolicy = threadLeakPolicy,
                orphanWindow = orphanWindow,
                onUnsupportedPlatform = onUnsupportedPlatform,
                flags =
                    IoBoundaryRuntimeFlags(
                        forbidConcurrentFdSharing = forbidConcurrentFdSharing,
                        forbidOrphanedAsyncIo = forbidOrphanedAsyncIo,
                        forbidFdLeaks = forbidFdLeaks,
                        allowIoUring = allowIoUring,
                        forbidNativeLibraryLoads = forbidNativeLibraryLoads,
                        captureStackTraces = captureStackTraces,
                    ),
                budgets = IoBoundaryBudgets(maxDbRoundtrips, maxDbBytesTransferred, maxActiveDbSockets),
            )
    }

    public companion object {
        private const val DEFAULT_ORPHAN_WINDOW_MS = 50L
        private val REPEATED_SLASHES = Regex("/+")

        internal fun expandNormalizedAndRealPaths(
            paths: Collection<Path>,
            label: String,
        ): List<String> {
            val out = LinkedHashSet<String>(paths.size * 2)
            for (path in paths) {
                val normalized = path.toAbsolutePath().normalize().toString()
                out.add(normalizeAllowedPathPrefix(normalized, label))
                val real =
                    InternalSnapshotGuard.guarded {
                        try {
                            path.toRealPath().toString()
                        } catch (_: IOException) {
                            null
                        }
                    }
                if (real != null) {
                    out.add(normalizeAllowedPathPrefix(real, label))
                }
            }
            return out.toList()
        }

        internal fun normalizeAllowedPathPrefix(
            raw: String,
            label: String,
        ): String {
            require(raw.isNotBlank()) { "$label entry must not be blank" }
            require('\u0000' !in raw) { "$label entry must not contain NUL bytes" }
            require(raw.startsWith('/')) { "$label entry must start with '/': '$raw'" }
            val segments = raw.split('/')
            require(segments.none { it == "." || it == ".." }) {
                "$label entry must not contain '.' or '..' segments: '$raw'"
            }
            val collapsed = raw.trimEnd('/').let { if ("//" in it) REPEATED_SLASHES.replace(it, "/") else it }
            require(collapsed.isNotEmpty() && collapsed != "/") {
                "$label entry must not be bare root '/': '$raw'"
            }
            return collapsed
        }

        @JvmStatic
        public fun builder(): Builder = Builder()

        /**
         * Returns a pre-configured [Builder] for pure in-memory computation: forbids network,
         * DNS, disk I/O (ignoring classpath JAR reads), process exec, native library loads,
         * Unix/datagram/bind/accept sockets, FD leaks, and thread leaks.
         */
        @JvmStatic
        public fun pureComputation(): Builder =
            Builder()
                .diskPolicy(DiskPolicy.Forbidden(ignoreClasspathJars = true))
                .networkPolicy(NetworkPolicy.denyAll())
                .descendantPolicy(DescendantPolicy.ForbidExec)
                .threadLeakPolicy(ThreadLeakPolicy.forbidPlatform())
                .forbidNativeLibraryLoads()
                .forbidFdLeaks()

        /**
         * Returns a pre-configured [Builder] starting from [pureComputation] plus read/write
         * access strictly under [scratchDir] and [Builder.forbidOrphanedAsyncIo].
         */
        @JvmStatic
        public fun confinedScratch(scratchDir: Path): Builder =
            pureComputation()
                .diskPolicy(DiskPolicy.forbiddenWithScratch(scratchDir))
                .forbidOrphanedAsyncIo()

        /**
         * Returns a pre-configured [Builder] for verifying network/DB client lifecycles: allows
         * only [allowedPorts], forbids external network, DNS, process exec, orphaned async I/O,
         * FD leaks, and thread leaks.
         */
        @JvmStatic
        public fun clientLifecycle(vararg allowedPorts: Int): Builder = clientLifecycle(allowedPorts.toList())

        /** Collection counterpart to [clientLifecycle]. */
        @JvmStatic
        public fun clientLifecycle(allowedPorts: Collection<Int>): Builder =
            Builder()
                .networkPolicy(
                    NetworkPolicy
                        .builder()
                        .trackedPorts(allowedPorts)
                        .forbidExternalTcp()
                        .forbidDns()
                        .build(),
                ).descendantPolicy(DescendantPolicy.ForbidExec)
                .threadLeakPolicy(ThreadLeakPolicy.forbidPlatform())
                .forbidOrphanedAsyncIo()
                .forbidFdLeaks()
    }
}
