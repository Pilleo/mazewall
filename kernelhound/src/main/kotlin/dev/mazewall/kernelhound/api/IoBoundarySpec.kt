package dev.mazewall.kernelhound.api

import dev.mazewall.kernelhound.internal.testing.GrantedDescriptorSupport
import dev.mazewall.kernelhound.internal.testing.InternalSnapshotGuard
import java.io.IOException
import java.nio.file.Path
import java.time.Duration
import java.util.Objects
import java.util.regex.Pattern

// @ref: docs/architecture/proposal-testing-profiler.md

/** Immutable Linux `(st_dev, st_ino)` identity for a capability-granted read-only regular file descriptor. */
public data class GrantedDescriptorIdentity(
    public val device: Long,
    public val inode: Long,
)

internal data class IoBoundaryPathAllowlist(
    val readOnlyPrefixes: Set<String> = emptySet(),
    val readWritePrefixes: Set<String> = emptySet(),
    val grantedDescriptors: Set<GrantedDescriptorIdentity> = emptySet(),
)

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
    val inspectDescendantProcesses: Boolean = false,
    val ignoreDescendantSystemRuntimeReads: Boolean = true,
    val forbidOrphanedSubprocesses: Boolean = false,
    val forbidThreadLeaks: Boolean = false,
    val forbidNonDaemonThreadLeaksOnly: Boolean = false,
    val ignoredLeakedThreadNamePattern: Pattern? = null,
    val forbidNativeThreadLeaks: Boolean = false,
    val ignoreJdkRuntimeMetadataReads: Boolean = false,
) {
    override fun equals(other: Any?): Boolean = this === other || (other is IoBoundaryRules && matchesCoreRules(other) && matchesLifecycleRules(other))

    private fun matchesCoreRules(other: IoBoundaryRules): Boolean =
        forbidExternalNetwork == other.forbidExternalNetwork &&
            forbidDnsLookups == other.forbidDnsLookups &&
            forbidDiskIo == other.forbidDiskIo &&
            ignoreClasspathJars == other.ignoreClasspathJars &&
            forbidConcurrentFdSharing == other.forbidConcurrentFdSharing &&
            forbidOrphanedAsyncIo == other.forbidOrphanedAsyncIo &&
            forbidFdLeaks == other.forbidFdLeaks &&
            allowIoUring == other.allowIoUring

    private fun matchesLifecycleRules(other: IoBoundaryRules): Boolean =
        allowFileBackedMmap == other.allowFileBackedMmap &&
            inspectDescendantProcesses == other.inspectDescendantProcesses &&
            ignoreDescendantSystemRuntimeReads == other.ignoreDescendantSystemRuntimeReads &&
            forbidOrphanedSubprocesses == other.forbidOrphanedSubprocesses &&
            forbidThreadLeaks == other.forbidThreadLeaks &&
            forbidNonDaemonThreadLeaksOnly == other.forbidNonDaemonThreadLeaksOnly &&
            ignoredLeakedThreadNamePattern?.pattern() == other.ignoredLeakedThreadNamePattern?.pattern() &&
            ignoredLeakedThreadNamePattern?.flags() == other.ignoredLeakedThreadNamePattern?.flags() &&
            forbidNativeThreadLeaks == other.forbidNativeThreadLeaks &&
            ignoreJdkRuntimeMetadataReads == other.ignoreJdkRuntimeMetadataReads

    override fun hashCode(): Int =
        Objects.hash(
            forbidExternalNetwork,
            forbidDnsLookups,
            forbidDiskIo,
            ignoreClasspathJars,
            forbidConcurrentFdSharing,
            forbidOrphanedAsyncIo,
            forbidFdLeaks,
            allowIoUring,
            allowFileBackedMmap,
            inspectDescendantProcesses,
            ignoreDescendantSystemRuntimeReads,
            forbidOrphanedSubprocesses,
            forbidThreadLeaks,
            forbidNonDaemonThreadLeaksOnly,
            ignoredLeakedThreadNamePattern?.pattern(),
            ignoredLeakedThreadNamePattern?.flags(),
            forbidNativeThreadLeaks,
            ignoreJdkRuntimeMetadataReads,
        )
}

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

/** Immutable configuration for [KernelHound.assertIoBoundary] and [KernelHound.observeIoBoundary]. */
public class IoBoundarySpec private constructor(
    public val scopeName: String,
    dbPorts: Set<Int>,
    dbUnixPrefixes: Set<String>,
    public val orphanWindow: Duration,
    public val onUnsupportedPlatform: OnUnsupportedPlatform,
    private val rules: IoBoundaryRules,
    private val budgets: IoBoundaryBudgets,
    public val captureStackTraces: Boolean,
    pathAllowlist: IoBoundaryPathAllowlist,
    private val effectRules: IoBoundaryEffectRules,
) {
    init {
        require(!rules.forbidOrphanedSubprocesses || rules.inspectDescendantProcesses) {
            "forbidOrphanedSubprocesses requires inspectDescendantProcesses to be enabled"
        }
        require(!(rules.forbidDiskIo && effectRules.forbidDiskWritesOnly)) {
            "forbidDiskIo and forbidDiskWritesOnly are mutually exclusive; forbidDiskIo(true) already forbids disk writes"
        }
    }

    override fun equals(other: Any?): Boolean =
        this === other ||
            (
                other is IoBoundarySpec &&
                    scopeName == other.scopeName &&
                    dbPorts == other.dbPorts &&
                    dbUnixPrefixes == other.dbUnixPrefixes &&
                    orphanWindow == other.orphanWindow &&
                    onUnsupportedPlatform == other.onUnsupportedPlatform &&
                    rules == other.rules &&
                    budgets == other.budgets &&
                    captureStackTraces == other.captureStackTraces &&
                    allowedReadOnlyPathPrefixes == other.allowedReadOnlyPathPrefixes &&
                    allowedReadWritePathPrefixes == other.allowedReadWritePathPrefixes &&
                    allowedGrantedDescriptors == other.allowedGrantedDescriptors &&
                    effectRules == other.effectRules
            )

    override fun hashCode(): Int =
        Objects.hash(
            scopeName,
            dbPorts,
            dbUnixPrefixes,
            orphanWindow,
            onUnsupportedPlatform,
            rules,
            budgets,
            captureStackTraces,
            allowedReadOnlyPathPrefixes,
            allowedReadWritePathPrefixes,
            allowedGrantedDescriptors,
            effectRules,
        )

    override fun toString(): String =
        "IoBoundarySpec(scopeName=$scopeName, dbPorts=$dbPorts, dbUnixPrefixes=$dbUnixPrefixes, " +
            "orphanWindow=$orphanWindow, onUnsupportedPlatform=$onUnsupportedPlatform, rules=$rules, " +
            "budgets=$budgets, captureStackTraces=$captureStackTraces, " +
            "allowedReadOnlyPathPrefixes=$allowedReadOnlyPathPrefixes, " +
            "allowedReadWritePathPrefixes=$allowedReadWritePathPrefixes, " +
            "allowedGrantedDescriptors=$allowedGrantedDescriptors, effectRules=$effectRules)"

    /** Defensive immutable copy of configured database TCP ports. */
    public val dbPorts: Set<Int> = java.util.Set.copyOf(dbPorts)

    /** Defensive immutable copy of configured database Unix socket path prefixes. */
    public val dbUnixPrefixes: Set<String> = java.util.Set.copyOf(dbUnixPrefixes)

    /** Defensive immutable copy of normalized absolute read-only path prefixes exempted from disk/mmap checks. */
    public val allowedReadOnlyPathPrefixes: Set<String> = java.util.Set.copyOf(pathAllowlist.readOnlyPrefixes)

    /** Defensive immutable copy of normalized absolute read/write scratch path prefixes exempted from disk/write/mmap checks. */
    public val allowedReadWritePathPrefixes: Set<String> = java.util.Set.copyOf(pathAllowlist.readWritePrefixes)

    /** Defensive immutable copy of Linux `(st_dev, st_ino)` identities exempted for read-only descriptor operations. */
    public val allowedGrantedDescriptors: Set<GrantedDescriptorIdentity> = java.util.Set.copyOf(pathAllowlist.grantedDescriptors)

    public val forbidExternalNetwork: Boolean get() = rules.forbidExternalNetwork
    public val forbidDnsLookups: Boolean get() = rules.forbidDnsLookups
    public val forbidDiskIo: Boolean get() = rules.forbidDiskIo
    public val ignoreClasspathJars: Boolean get() = rules.ignoreClasspathJars
    public val forbidConcurrentFdSharing: Boolean get() = rules.forbidConcurrentFdSharing
    public val forbidOrphanedAsyncIo: Boolean get() = rules.forbidOrphanedAsyncIo
    public val forbidFdLeaks: Boolean get() = rules.forbidFdLeaks
    public val forbidThreadLeaks: Boolean get() = rules.forbidThreadLeaks
    public val forbidNonDaemonThreadLeaksOnly: Boolean get() = rules.forbidNonDaemonThreadLeaksOnly
    public val ignoredLeakedThreadNamePattern: Pattern? get() = rules.ignoredLeakedThreadNamePattern
    public val forbidNativeThreadLeaks: Boolean get() = rules.forbidNativeThreadLeaks
    public val ignoreJdkRuntimeMetadataReads: Boolean get() = rules.ignoreJdkRuntimeMetadataReads
    public val allowIoUring: Boolean get() = rules.allowIoUring
    public val allowFileBackedMmap: Boolean get() = rules.allowFileBackedMmap
    public val inspectDescendantProcesses: Boolean get() = rules.inspectDescendantProcesses
    public val ignoreDescendantSystemRuntimeReads: Boolean get() = rules.ignoreDescendantSystemRuntimeReads
    public val forbidOrphanedSubprocesses: Boolean get() = rules.forbidOrphanedSubprocesses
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

    public class Builder internal constructor() {
        private var scopeName: String = "io-boundary"
        private val dbPorts: MutableSet<Int> = LinkedHashSet()
        private val dbUnixPrefixes: MutableSet<String> = LinkedHashSet()
        private val allowedReadOnlyPathPrefixes: MutableSet<String> = LinkedHashSet()
        private val allowedReadWritePathPrefixes: MutableSet<String> = LinkedHashSet()
        private val allowedGrantedDescriptors: MutableSet<GrantedDescriptorIdentity> = LinkedHashSet()
        private var orphanWindow: Duration = Duration.ofMillis(DEFAULT_ORPHAN_WINDOW_MS)
        private var onUnsupportedPlatform: OnUnsupportedPlatform = OnUnsupportedPlatform.SKIP_NON_LINUX_FAIL_LINUX
        private var forbidExternalNetwork: Boolean = false
        private var forbidDnsLookups: Boolean = false
        private var forbidDiskIo: Boolean = false
        private var ignoreClasspathJars: Boolean = true
        private var forbidConcurrentFdSharing: Boolean = false
        private var forbidOrphanedAsyncIo: Boolean = false
        private var forbidFdLeaks: Boolean = false
        private var forbidThreadLeaks: Boolean = false
        private var forbidNonDaemonThreadLeaksOnly: Boolean = false
        private var ignoredLeakedThreadNamePattern: Pattern? = null
        private var forbidNativeThreadLeaks: Boolean = false
        private var ignoreJdkRuntimeMetadataReads: Boolean = false
        private var allowIoUring: Boolean = false
        private var allowFileBackedMmap: Boolean = false
        private var inspectDescendantProcesses: Boolean = false
        private var ignoreDescendantSystemRuntimeReads: Boolean = true
        private var forbidOrphanedSubprocesses: Boolean = false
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
         * On read-only path syscalls (including `open*`, `newfstatat`, and `statx`),
         * `AllowedWritePathGuard` walks existing parent directory symlinks at and below the matched
         * allowed prefix and, when the syscall dereferences the leaf (honoring `O_NOFOLLOW` and
         * `AT_SYMLINK_NOFOLLOW`, with trailing `/` or `/.` forcing follow), leaf/chained/dangling
         * symlinks under `InternalSnapshotGuard` so symlink escapes outside the union of
         * [allowReadOnlyPathPrefixes] and [allowReadWritePathPrefixes] fail closed (bounded to 16
         * hops; unreadable/looping chains fail closed). Concurrent symlink swaps occurring after
         * `seccomp_unotify` inspection remain an inherent kernel TOCTOU boundary.
         */
        public fun allowReadOnlyPathPrefixes(prefixes: Collection<String>): Builder =
            apply {
                val normalized = prefixes.map { normalizeAllowedPathPrefix(it, "allowReadOnlyPathPrefixes") }
                this.allowedReadOnlyPathPrefixes.clear()
                this.allowedReadOnlyPathPrefixes.addAll(normalized)
            }

        /** Vararg counterpart to [allowReadOnlyPathPrefixes]. */
        public fun allowReadOnlyPathPrefixes(vararg prefixes: String): Builder = allowReadOnlyPathPrefixes(prefixes.toList())

        /**
         * Convenience [Path] overload replacing [allowReadOnlyPathPrefixes] with each path's
         * normalized absolute path and (when resolvable) `toRealPath()`.
         */
        public fun allowReadOnlyPaths(paths: Collection<Path>): Builder = allowReadOnlyPathPrefixes(expandNormalizedAndRealPaths(paths, "allowReadOnlyPaths"))

        /** Vararg counterpart to [allowReadOnlyPaths]. */
        public fun allowReadOnlyPaths(vararg paths: Path): Builder = allowReadOnlyPaths(paths.toList())

        /**
         * Configures absolute directory or file prefixes exempted from both read and write disk I/O
         * checks (`forbidDiskIo`, `forbidDiskWritesOnly`) as well as file-backed `mmap(2)` checks
         * (including `MAP_SHARED | PROT_WRITE`, even when [allowFileBackedMmap] is `false`).
         *
         * Rejects blank entries, NUL bytes, relative paths, `"."` / `".."` segments, and bare root `"/"`
         * with [IllegalArgumentException]. Trailing slashes are normalized. Dual-path syscalls
         * (`rename*`, `link*`, `symlink*`) require both path operands to remain within allowed
         * prefixes; `..`-free relative `symlink*` targets are resolved lexically against an
         * absolute `..`-free `linkpath` parent directory while `..`, absolute outside targets,
         * relative `linkpath`, and null/empty targets fail closed. On write-intent path syscalls
         * (including 0-byte `openat(..., O_CREAT|O_WRONLY)`, `O_TRUNC`, `truncate`, `chmod`,
         * `chown`, and parent directory segments of `unlink*`/`rename*`/`mkdir*`/`symlink*`),
         * `AllowedWritePathGuard` walks existing parent directory symlinks at and below the matched
         * allowed prefix (ancestors above the prefix are not probed) and, when the syscall
         * dereferences the leaf (honoring `O_NOFOLLOW`, `AT_SYMLINK_NOFOLLOW`, and `linkat`
         * `AT_SYMLINK_FOLLOW`, with trailing `/` or `/.` forcing follow), leaf/chained/dangling symlinks
         * under `InternalSnapshotGuard` so pre-existing symlink escapes fail closed (bounded to 16
         * hops; unreadable/looping chains fail closed). Concurrent symlink swaps occurring after
         * `seccomp_unotify` inspection remain an inherent kernel TOCTOU boundary.
         */
        public fun allowReadWritePathPrefixes(prefixes: Collection<String>): Builder =
            apply {
                val normalized = prefixes.map { normalizeAllowedPathPrefix(it, "allowReadWritePathPrefixes") }
                this.allowedReadWritePathPrefixes.clear()
                this.allowedReadWritePathPrefixes.addAll(normalized)
            }

        /** Vararg counterpart to [allowReadWritePathPrefixes]. */
        public fun allowReadWritePathPrefixes(vararg prefixes: String): Builder = allowReadWritePathPrefixes(prefixes.toList())

        /**
         * Convenience [Path] overload replacing [allowReadWritePathPrefixes] with each path's
         * normalized absolute path and (when resolvable) `toRealPath()`.
         */
        public fun allowReadWritePaths(paths: Collection<Path>): Builder = allowReadWritePathPrefixes(expandNormalizedAndRealPaths(paths, "allowReadWritePaths"))

        /** Vararg counterpart to [allowReadWritePaths]. */
        public fun allowReadWritePaths(vararg paths: Path): Builder = allowReadWritePaths(paths.toList())

        /**
         * Configures Linux `(st_dev, st_ino)` identities exempted strictly for read-only descriptor
         * operations (including non-`PROT_WRITE` `mmap(2)`, `AT_EMPTY_PATH` stats, and read-only
         * `/proc/self/fd/<N>` reopens). Zero `(0, 0)` identities never match at evaluation time.
         *
         * Replaces any identities previously configured via [allowGrantedDescriptorIdentities] or
         * [allowGrantedRegularFiles].
         */
        public fun allowGrantedDescriptorIdentities(identities: Collection<GrantedDescriptorIdentity>): Builder =
            apply {
                this.allowedGrantedDescriptors.clear()
                this.allowedGrantedDescriptors.addAll(identities)
            }

        /**
         * Stats each regular non-symlink file via `O_PATH | O_NOFOLLOW` + `fstat` under the
         * internal snapshot guard and configures the resulting `(st_dev, st_ino)` identities,
         * replacing any previously configured identities from [allowGrantedDescriptorIdentities]
         * or [allowGrantedRegularFiles]. Fails closed with [IllegalArgumentException] on missing
         * files, directories, or symlinks.
         */
        public fun allowGrantedRegularFiles(paths: Collection<Path>): Builder =
            apply {
                val identities = paths.map(GrantedDescriptorSupport::probeRegularFilePathIdentity)
                this.allowedGrantedDescriptors.clear()
                this.allowedGrantedDescriptors.addAll(identities)
            }

        /** Vararg counterpart to [allowGrantedRegularFiles]. */
        public fun allowGrantedRegularFiles(vararg paths: Path): Builder = allowGrantedRegularFiles(paths.toList())

        public fun orphanWindow(duration: Duration): Builder =
            apply {
                require(!duration.isNegative) { "orphanWindow must be non-negative" }
                this.orphanWindow = duration
            }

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

        /**
         * Enables `seccomp_unotify` inspection of descendant child and grandchild processes spawned
         * during this scope. When [ignoreSystemRuntimeReads] is `true` (default), read-only accesses
         * to standard Linux dynamic-linker/runtime directories remain exempt.
         */
        @JvmOverloads
        public fun inspectDescendantProcesses(
            enabled: Boolean = true,
            ignoreSystemRuntimeReads: Boolean = true,
        ): Builder =
            apply {
                this.inspectDescendantProcesses = enabled
                this.ignoreDescendantSystemRuntimeReads = ignoreSystemRuntimeReads
            }

        /**
         * Fails scope close with [ViolationRule.ORPHANED_SUBPROCESS] if any affiliated child or
         * grandchild process remains alive (non-zombie, matching `starttime` ticks). Requires
         * [inspectDescendantProcesses] to be enabled explicitly before [build].
         */
        @JvmOverloads
        public fun forbidOrphanedSubprocesses(enabled: Boolean = true): Builder =
            apply {
                this.forbidOrphanedSubprocesses = enabled
            }

        @JvmOverloads
        public fun forbidFdLeaks(enabled: Boolean = true): Builder = apply { this.forbidFdLeaks = enabled }

        /**
         * Fails scope close with [ViolationRule.THREAD_LEAK_DETECTED] if any newly created platform
         * thread remains alive after the scope (and orphan window, if enabled) closes.
         *
         * Uses `Thread.getAllStackTraces()` under `InternalSnapshotGuard` while excluding built-in
         * JVM housekeeping and KernelHound threads (never excluding user `Timer-*` threads).
         * Parked/unmounted virtual threads are not enumerated by `Thread.getAllStackTraces()`.
         */
        @JvmOverloads
        public fun forbidThreadLeaks(
            enabled: Boolean = true,
            nonDaemonOnly: Boolean = false,
            excludeNamePattern: Pattern? = null,
        ): Builder =
            apply {
                this.forbidThreadLeaks = enabled
                this.forbidNonDaemonThreadLeaksOnly = nonDaemonOnly
                this.ignoredLeakedThreadNamePattern = excludeNamePattern
            }

        /**
         * Fails scope close with [ViolationRule.NATIVE_THREAD_LEAK_DETECTED] (process-global) if
         * any newly spawned Linux OS thread in `/proc/self/task` (keyed by `(tid, starttime)`)
         * remains alive after the scope (and orphan window, if enabled) closes.
         *
         * Runs strictly outside active `IoBoundary`/`SyscallFault` tracking under
         * `InternalSnapshotGuard`, excludes built-in Mazewall/JDK 15-byte `comm` entries, and
         * deduplicates threads already reported by [forbidThreadLeaks]. Off Linux, follows
         * [onUnsupportedPlatform] (`SKIP_NON_LINUX_FAIL_LINUX` default).
         */
        @JvmOverloads
        public fun forbidNativeThreadLeaks(enabled: Boolean = true): Builder =
            apply {
                this.forbidNativeThreadLeaks = enabled
            }

        /**
         * Opt-in narrow exemption (default `false`) ignoring read-only cold-JVM runtime metadata
         * lookups under `${java.home}/conf/`, selected `${java.home}/lib/` data files,
         * `/etc/java-*`, `/proc/self/{cgroup,mountinfo}`, `/proc/cgroups`, and enumerated
         * `/sys/fs/cgroup` metric files. Never exempts writes, `/etc/hosts`, `/etc/resolv.conf`,
         * `/etc/passwd`, or `..` traversals.
         */
        @JvmOverloads
        public fun ignoreJdkRuntimeMetadataReads(enabled: Boolean = true): Builder = apply { this.ignoreJdkRuntimeMetadataReads = enabled }

        /**
         * Allows `io_uring` submissions inside this scope; defaults to `false` (fail-closed blind-spot detection).
         * When `enabled` is `true`, `anon_inode:[io_uring]` ring-buffer `mmap(2)` mappings are also exempted
         * from `UNOBSERVABLE_FILE_BACKED_MMAP` and `FORBID_DISK_WRITE`.
         */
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
         * attributed process-wide to any active scope enforcing this rule. On JDK `ProcessBuilder`
         * (`POSIX_SPAWN`), child `execve(2)` calls targeting the exact resolved
         * `${java.home}/lib/jspawnhelper` binary (normalized or realpath; never `execveat(2)`,
         * relative paths, or `..` traversal) are exempted from the Hop-1 FD scan because
         * `jspawnhelper` closes all FDs `> 2` before executing the target binary. The subsequent
         * Hop-2 `execve(target)`, host in-place execs, direct native `execve`/`posix_spawn`,
         * descendant-to-grandchild execs, and [forbidProcessExec] remain strictly enforced.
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
         * Forbids non-`SOCK_STREAM` `AF_INET` / `AF_INET6` `socket(2)`, `bind(2)`, `connect(2)`,
         * `sendto(2)`, `sendmsg(2)`, and `sendmmsg(2)` calls (failing closed on unknown domain,
         * unknown `SO_TYPE`, or unknown `socket(2)` type flag bits).
         */
        @JvmOverloads
        public fun forbidDatagramSockets(enabled: Boolean = true): Builder = apply { this.forbidDatagramSockets = enabled }

        /**
         * Forbids `open`/`openat`/`openat2` targeting `*.so` or `*.so.<digits>[.<digits>...]` outside
         * `${java.home}/`, and forbids file-backed `PROT_EXEC` `mmap(2)` mappings (including non-`.so`
         * extracted libraries such as `jna*.tmp`, `/tmp/ffi*`, and deleted/unlinked or `/memfd:*`
         * mappings) outside `${java.home}/`. Matches raw path operands on `open*` before kernel symlink
         * resolution and resolved descriptor paths on `mmap(2)`, failing closed on unreadable paths,
         * relative paths, deleted/unlinked mappings (`" (deleted)"`), and unsafe `..` traversal segments;
         * `..` segments are permitted only when every `..` step, the resolved parent directory, and any
         * existing leaf target (including symlinks via `NOFOLLOW_LINKS`) stay strictly under `${java.home}/`.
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
                        inspectDescendantProcesses = inspectDescendantProcesses,
                        ignoreDescendantSystemRuntimeReads = ignoreDescendantSystemRuntimeReads,
                        forbidOrphanedSubprocesses = forbidOrphanedSubprocesses,
                        forbidThreadLeaks = forbidThreadLeaks,
                        forbidNonDaemonThreadLeaksOnly = forbidNonDaemonThreadLeaksOnly,
                        ignoredLeakedThreadNamePattern = ignoredLeakedThreadNamePattern,
                        forbidNativeThreadLeaks = forbidNativeThreadLeaks,
                        ignoreJdkRuntimeMetadataReads = ignoreJdkRuntimeMetadataReads,
                    ),
                budgets = IoBoundaryBudgets(maxDbRoundtrips, maxDbBytesTransferred, maxActiveDbSockets),
                captureStackTraces = captureStackTraces,
                pathAllowlist =
                    IoBoundaryPathAllowlist(
                        readOnlyPrefixes = allowedReadOnlyPathPrefixes,
                        readWritePrefixes = allowedReadWritePathPrefixes,
                        grantedDescriptors = allowedGrantedDescriptors,
                    ),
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
                .forbidExternalNetwork()
                .forbidDnsLookups()
                .forbidDiskIo(ignoreClasspathJars = true)
                .forbidProcessExec()
                .forbidNativeLibraryLoads()
                .forbidUnixDomainSockets()
                .forbidBindListen()
                .forbidAccept()
                .forbidDatagramSockets()
                .forbidFdLeaks()
                .forbidThreadLeaks()

        /**
         * Returns a pre-configured [Builder] starting from [pureComputation] plus read/write
         * access strictly under [scratchDir] and [Builder.forbidOrphanedAsyncIo].
         */
        @JvmStatic
        public fun confinedScratch(scratchDir: Path): Builder =
            pureComputation()
                .allowReadWritePaths(scratchDir)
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
                .dbPorts(allowedPorts)
                .forbidExternalNetwork()
                .forbidDnsLookups()
                .forbidProcessExec()
                .forbidOrphanedAsyncIo()
                .forbidFdLeaks()
                .forbidThreadLeaks()
    }
}
