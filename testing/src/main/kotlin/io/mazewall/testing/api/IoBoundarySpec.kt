package io.mazewall.testing.api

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

internal data class IoBoundaryEffectRules(
    val forbidDiskWritesOnly: Boolean = false,
    val forbidProcessExec: Boolean = false,
    val forbidLeakedExecFds: Boolean = false,
    val forbidUnixDomainSockets: Boolean = false,
    val forbidBindListen: Boolean = false,
    val forbidAccept: Boolean = false,
    val forbidDatagramSockets: Boolean = false,
    val forbidNativeLibraryLoads: Boolean = false,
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
    allowedReadOnlyPathPrefixes: Set<String>,
    private val effectRules: IoBoundaryEffectRules,
) {
    /** Defensive immutable copy of configured database TCP ports. */
    public val dbPorts: Set<Int> = java.util.Set.copyOf(dbPorts)

    /** Defensive immutable copy of configured database Unix socket path prefixes. */
    public val dbUnixPrefixes: Set<String> = java.util.Set.copyOf(dbUnixPrefixes)

    /** Defensive immutable copy of normalized absolute read-only path prefixes exempted from disk/mmap checks. */
    public val allowedReadOnlyPathPrefixes: Set<String> = java.util.Set.copyOf(allowedReadOnlyPathPrefixes)

    public val forbidExternalNetwork: Boolean get() = rules.forbidExternalNetwork
    public val forbidDnsLookups: Boolean get() = rules.forbidDnsLookups
    public val forbidDiskIo: Boolean get() = rules.forbidDiskIo
    public val ignoreClasspathJars: Boolean get() = rules.ignoreClasspathJars
    public val forbidConcurrentFdSharing: Boolean get() = rules.forbidConcurrentFdSharing
    public val forbidOrphanedAsyncIo: Boolean get() = rules.forbidOrphanedAsyncIo
    public val forbidFdLeaks: Boolean get() = rules.forbidFdLeaks
    public val allowIoUring: Boolean get() = rules.allowIoUring
    public val allowFileBackedMmap: Boolean get() = rules.allowFileBackedMmap
    public val forbidDiskWritesOnly: Boolean get() = effectRules.forbidDiskWritesOnly
    public val forbidProcessExec: Boolean get() = effectRules.forbidProcessExec
    public val forbidLeakedExecFds: Boolean get() = effectRules.forbidLeakedExecFds
    public val forbidUnixDomainSockets: Boolean get() = effectRules.forbidUnixDomainSockets
    public val forbidBindListen: Boolean get() = effectRules.forbidBindListen
    public val forbidAccept: Boolean get() = effectRules.forbidAccept
    public val forbidDatagramSockets: Boolean get() = effectRules.forbidDatagramSockets
    public val forbidNativeLibraryLoads: Boolean get() = effectRules.forbidNativeLibraryLoads
    public val maxDbRoundtrips: Int? get() = budgets.maxDbRoundtrips
    public val maxDbBytesTransferred: Long? get() = budgets.maxDbBytesTransferred
    public val maxActiveDbSockets: Int? get() = budgets.maxActiveDbSockets

    @MazewallExperimental
    @ApiStatus.Experimental
    public class Builder internal constructor() {
        private var scopeName: String = "io-boundary"
        private val dbPorts: MutableSet<Int> = LinkedHashSet()
        private val dbUnixPrefixes: MutableSet<String> = LinkedHashSet()
        private val allowedReadOnlyPathPrefixes: MutableSet<String> = LinkedHashSet()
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
        private var forbidDiskWritesOnly: Boolean = false
        private var forbidProcessExec: Boolean = false
        private var forbidLeakedExecFds: Boolean = false
        private var forbidUnixDomainSockets: Boolean = false
        private var forbidBindListen: Boolean = false
        private var forbidAccept: Boolean = false
        private var forbidDatagramSockets: Boolean = false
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

        /**
         * Configures absolute directory or file prefixes exempted strictly from read-only disk I/O
         * and non-`MAP_SHARED|PROT_WRITE` file-backed `mmap(2)` checks.
         *
         * Rejects blank entries, NUL bytes, relative paths, `"."` / `".."` segments, and bare root `"/"`
         * with [IllegalArgumentException]. Trailing slashes are normalized.
         *
         * Path-based syscalls match against the raw path operand prior to kernel symlink resolution;
         * subsequent FD syscalls inspect `/proc/self/fd/<fd>` after resolution.
         */
        public fun allowReadOnlyPathPrefixes(prefixes: Collection<String>): Builder =
            apply {
                val normalized = prefixes.map(::normalizeAllowedReadOnlyPathPrefix)
                this.allowedReadOnlyPathPrefixes.clear()
                this.allowedReadOnlyPathPrefixes.addAll(normalized)
            }

        /** Vararg counterpart to [allowReadOnlyPathPrefixes]. */
        public fun allowReadOnlyPathPrefixes(vararg prefixes: String): Builder = allowReadOnlyPathPrefixes(prefixes.toList())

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

        /**
         * Allows read-only filesystem operations while forbidding disk writes, metadata mutations,
         * hard/symbolic links, and non-anonymous `MAP_SHARED | PROT_WRITE` mappings (including under
         * [allowReadOnlyPathPrefixes] and classpath JARs). Does not weaken [allowFileBackedMmap].
         */
        @JvmOverloads
        public fun forbidDiskWritesOnly(enabled: Boolean = true): Builder = apply { this.forbidDiskWritesOnly = enabled }

        /**
         * Forbids `execve(2)` and `execveat(2)` process execution (including descendant child execs).
         *
         * External child-process `execve`/`execveat` events under the shared seccomp filter are
         * attributed process-wide to any active scope enforcing this rule.
         */
        @JvmOverloads
        public fun forbidProcessExec(enabled: Boolean = true): Builder = apply { this.forbidProcessExec = enabled }

        /**
         * At `execve(2)` / `execveat(2)`, scans `/proc/self/fd` via `fcntl(F_GETFD)` (affiliated threads)
         * or `/proc/<tid>/fd` + `/proc/<tid>/fdinfo/<fd>` octal `flags:` (descendant child processes)
         * for descriptors `> 2` lacking `FD_CLOEXEC`/`O_CLOEXEC`, failing closed on unreadable or
         * malformed entries.
         *
         * External child-process `execve`/`execveat` events under the shared seccomp filter are
         * attributed process-wide to any active scope enforcing this rule. Note that JDK
         * `ProcessBuilder` uses `jspawnhelper`, which intentionally inherits OpenJDK's bootstrap IPC
         * pipe FDs across the first `execve(jspawnhelper)` before closing all FDs `> 2` prior to
         * executing the target binary.
         */
        @JvmOverloads
        public fun forbidLeakedExecFds(enabled: Boolean = true): Builder = apply { this.forbidLeakedExecFds = enabled }

        /**
         * Forbids `AF_UNIX` `connect`/`bind`/`sendto`/`sendmsg`/`sendmmsg` and `socketpair(AF_UNIX, ...)`
         * outside internal supervisor bypass. Client ops matching explicit [dbUnixPrefixes] remain allowed.
         */
        @JvmOverloads
        public fun forbidUnixDomainSockets(enabled: Boolean = true): Builder = apply { this.forbidUnixDomainSockets = enabled }

        /** Forbids `bind(2)` and `listen(2)` on `AF_INET` / `AF_INET6` sockets (failing closed on unknown domain). */
        @JvmOverloads
        public fun forbidBindListen(enabled: Boolean = true): Builder = apply { this.forbidBindListen = enabled }

        /** Forbids `accept(2)` and `accept4(2)`. */
        @JvmOverloads
        public fun forbidAccept(enabled: Boolean = true): Builder = apply { this.forbidAccept = enabled }

        /**
         * Forbids non-`SOCK_STREAM` `AF_INET` / `AF_INET6` `connect`/`sendto`/`sendmsg`/`sendmmsg`
         * (failing closed on unknown domain or `SO_TYPE`).
         */
        @JvmOverloads
        public fun forbidDatagramSockets(enabled: Boolean = true): Builder = apply { this.forbidDatagramSockets = enabled }

        /**
         * Forbids `open`/`openat`/`openat2` targeting `*.so` or `*.so.<digits>[.<digits>...]` outside
         * `${java.home}/`. Matches raw path operands before kernel symlink resolution and fails closed
         * on unreadable paths, relative paths, and `..` traversal segments.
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
                allowedReadOnlyPathPrefixes = allowedReadOnlyPathPrefixes,
                effectRules =
                    IoBoundaryEffectRules(
                        forbidDiskWritesOnly = forbidDiskWritesOnly,
                        forbidProcessExec = forbidProcessExec,
                        forbidLeakedExecFds = forbidLeakedExecFds,
                        forbidUnixDomainSockets = forbidUnixDomainSockets,
                        forbidBindListen = forbidBindListen,
                        forbidAccept = forbidAccept,
                        forbidDatagramSockets = forbidDatagramSockets,
                        forbidNativeLibraryLoads = forbidNativeLibraryLoads,
                    ),
            )
    }

    public companion object {
        private const val DEFAULT_ORPHAN_WINDOW_MS = 50L
        private val REPEATED_SLASHES = Regex("/+")

        internal fun normalizeAllowedReadOnlyPathPrefix(raw: String): String {
            require(raw.isNotBlank()) { "allowReadOnlyPathPrefixes entry must not be blank" }
            require('\u0000' !in raw) { "allowReadOnlyPathPrefixes entry must not contain NUL bytes" }
            require(raw.startsWith('/')) { "allowReadOnlyPathPrefixes entry must start with '/': '$raw'" }
            val segments = raw.split('/')
            require(segments.none { it == "." || it == ".." }) {
                "allowReadOnlyPathPrefixes entry must not contain '.' or '..' segments: '$raw'"
            }
            val collapsed = raw.trimEnd('/').let { if ("//" in it) REPEATED_SLASHES.replace(it, "/") else it }
            require(collapsed.isNotEmpty() && collapsed != "/") {
                "allowReadOnlyPathPrefixes entry must not be bare root '/': '$raw'"
            }
            return collapsed
        }

        @JvmStatic
        public fun builder(): Builder = Builder()
    }
}
