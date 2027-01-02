package dev.mazewall.kernelhound.api

import dev.mazewall.kernelhound.internal.testing.GrantedDescriptorSupport
import java.nio.file.Path
import java.util.Objects
import java.util.regex.Pattern

// @ref: docs/architecture/proposal-testing-profiler.md

/** Closed disk-access policy for [IoBoundarySpec]. */
public sealed interface DiskPolicy {
    /** Allows non-exempt file-backed `mmap(2)` mappings when `true`; defaults to `false` (fail-closed). */
    public val allowFileBackedMmap: Boolean

    /** Permits all disk reads and writes. */
    public data class Unrestricted
        @JvmOverloads
        constructor(
        override val allowFileBackedMmap: Boolean = false,
    ) : DiskPolicy

    /**
     * Permits read-only filesystem operations while forbidding disk writes, metadata mutations,
     * hard/symbolic links, and non-anonymous `MAP_SHARED | PROT_WRITE` mappings outside
     * [allowedWritePathPrefixes].
     */
    public class ReadOnly
        @JvmOverloads
        constructor(
        allowedWritePathPrefixes: Set<String> = emptySet(),
        override val allowFileBackedMmap: Boolean = false,
    ) : DiskPolicy {
        /** Defensive immutable copy of normalized absolute read/write path prefixes. */
        public val allowedWritePathPrefixes: Set<String> =
            java.util.Set.copyOf(
                allowedWritePathPrefixes.map {
                    IoBoundarySpec.normalizeAllowedPathPrefix(it, "allowedWritePathPrefixes")
                },
            )

        override fun equals(other: Any?): Boolean =
            this === other ||
                (
                    other is ReadOnly &&
                        allowedWritePathPrefixes == other.allowedWritePathPrefixes &&
                        allowFileBackedMmap == other.allowFileBackedMmap
                )

        override fun hashCode(): Int = Objects.hash(allowedWritePathPrefixes, allowFileBackedMmap)

        override fun toString(): String =
            "DiskPolicy.ReadOnly(allowedWritePathPrefixes=$allowedWritePathPrefixes, " +
                "allowFileBackedMmap=$allowFileBackedMmap)"
    }

    /**
     * Forbids ambient disk reads and writes except under [allowedReadOnlyPathPrefixes],
     * [allowedReadWritePathPrefixes], [allowedGrantedDescriptors], and opt-in JDK/classpath exemptions.
     */
    public class Forbidden
        @JvmOverloads
        constructor(
        allowedReadOnlyPathPrefixes: Set<String> = emptySet(),
        allowedReadWritePathPrefixes: Set<String> = emptySet(),
        allowedGrantedDescriptors: Set<RegularFileIdentity> = emptySet(),
        public val ignoreClasspathJars: Boolean = true,
        public val ignoreJdkRuntimeMetadataReads: Boolean = false,
        override val allowFileBackedMmap: Boolean = false,
    ) : DiskPolicy {
        /** Defensive immutable copy of normalized absolute read-only path prefixes. */
        public val allowedReadOnlyPathPrefixes: Set<String> =
            java.util.Set.copyOf(
                allowedReadOnlyPathPrefixes.map {
                    IoBoundarySpec.normalizeAllowedPathPrefix(it, "allowedReadOnlyPathPrefixes")
                },
            )

        /** Defensive immutable copy of normalized absolute read/write path prefixes. */
        public val allowedReadWritePathPrefixes: Set<String> =
            java.util.Set.copyOf(
                allowedReadWritePathPrefixes.map {
                    IoBoundarySpec.normalizeAllowedPathPrefix(it, "allowedReadWritePathPrefixes")
                },
            )

        /** Defensive immutable copy of Linux `(st_dev, st_ino)` identities exempted for read-only descriptor operations. */
        public val allowedGrantedDescriptors: Set<RegularFileIdentity> = java.util.Set.copyOf(allowedGrantedDescriptors)

        override fun equals(other: Any?): Boolean =
            this === other ||
                (
                    other is Forbidden &&
                        allowedReadOnlyPathPrefixes == other.allowedReadOnlyPathPrefixes &&
                        allowedReadWritePathPrefixes == other.allowedReadWritePathPrefixes &&
                        allowedGrantedDescriptors == other.allowedGrantedDescriptors &&
                        ignoreClasspathJars == other.ignoreClasspathJars &&
                        ignoreJdkRuntimeMetadataReads == other.ignoreJdkRuntimeMetadataReads &&
                        allowFileBackedMmap == other.allowFileBackedMmap
                )

        override fun hashCode(): Int =
            Objects.hash(
                allowedReadOnlyPathPrefixes,
                allowedReadWritePathPrefixes,
                allowedGrantedDescriptors,
                ignoreClasspathJars,
                ignoreJdkRuntimeMetadataReads,
                allowFileBackedMmap,
            )

        override fun toString(): String =
            "DiskPolicy.Forbidden(allowedReadOnlyPathPrefixes=$allowedReadOnlyPathPrefixes, " +
                "allowedReadWritePathPrefixes=$allowedReadWritePathPrefixes, " +
                "allowedGrantedDescriptors=$allowedGrantedDescriptors, " +
                "ignoreClasspathJars=$ignoreClasspathJars, " +
                "ignoreJdkRuntimeMetadataReads=$ignoreJdkRuntimeMetadataReads, " +
                "allowFileBackedMmap=$allowFileBackedMmap)"
    }

    public companion object {
        @JvmStatic
        @JvmOverloads
        public fun unrestricted(allowFileBackedMmap: Boolean = false): Unrestricted = Unrestricted(allowFileBackedMmap)

        @JvmStatic
        @JvmOverloads
        public fun readOnly(
            allowedWritePathPrefixes: Set<String> = emptySet(),
            allowFileBackedMmap: Boolean = false,
        ): ReadOnly = ReadOnly(allowedWritePathPrefixes, allowFileBackedMmap)

        @JvmStatic
        @JvmOverloads
        public fun forbidden(
            allowedReadOnlyPathPrefixes: Set<String> = emptySet(),
            allowedReadWritePathPrefixes: Set<String> = emptySet(),
            allowedGrantedDescriptors: Set<RegularFileIdentity> = emptySet(),
            ignoreClasspathJars: Boolean = true,
            ignoreJdkRuntimeMetadataReads: Boolean = false,
            allowFileBackedMmap: Boolean = false,
        ): Forbidden =
            Forbidden(
                allowedReadOnlyPathPrefixes = allowedReadOnlyPathPrefixes,
                allowedReadWritePathPrefixes = allowedReadWritePathPrefixes,
                allowedGrantedDescriptors = allowedGrantedDescriptors,
                ignoreClasspathJars = ignoreClasspathJars,
                ignoreJdkRuntimeMetadataReads = ignoreJdkRuntimeMetadataReads,
                allowFileBackedMmap = allowFileBackedMmap,
            )

        @JvmStatic
        public fun forbiddenWithScratch(scratchDir: Path): Forbidden =
            Forbidden(
                allowedReadWritePathPrefixes =
                    IoBoundarySpec
                        .expandNormalizedAndRealPaths(listOf(scratchDir), "allowedReadWritePathPrefixes")
                        .toSet(),
            )

        internal fun grantedRegularFileIdentities(paths: Collection<Path>): Set<RegularFileIdentity> = paths.map(GrantedDescriptorSupport::probeRegularFilePathIdentity).toSet()
    }
}

/** Closed network-access policy for [IoBoundarySpec]. */
public sealed interface NetworkPolicy {
    /** Defensive immutable copy of tracked TCP ports (e.g. database endpoints). */
    public val trackedPorts: Set<Int>

    /** Defensive immutable copy of tracked Unix domain socket path prefixes. */
    public val trackedUnixPrefixes: Set<String>

    /** Permits all network operations while still tracking [trackedPorts] and [trackedUnixPrefixes]. */
    public class Unrestricted
        @JvmOverloads
        constructor(
        trackedPorts: Set<Int> = emptySet(),
        trackedUnixPrefixes: Set<String> = emptySet(),
    ) : NetworkPolicy {
        override val trackedPorts: Set<Int> = java.util.Set.copyOf(trackedPorts)
        override val trackedUnixPrefixes: Set<String> = java.util.Set.copyOf(trackedUnixPrefixes)

        override fun equals(other: Any?): Boolean =
            this === other ||
                (
                    other is Unrestricted &&
                        trackedPorts == other.trackedPorts &&
                        trackedUnixPrefixes == other.trackedUnixPrefixes
                )

        override fun hashCode(): Int = Objects.hash(trackedPorts, trackedUnixPrefixes)

        override fun toString(): String = "NetworkPolicy.Unrestricted(trackedPorts=$trackedPorts, trackedUnixPrefixes=$trackedUnixPrefixes)"
    }

    /** Restricts selected network operations while tracking [trackedPorts] and [trackedUnixPrefixes]. */
    public class Restricted
        @JvmOverloads
        constructor(
        trackedPorts: Set<Int> = emptySet(),
        trackedUnixPrefixes: Set<String> = emptySet(),
        public val forbidExternalTcp: Boolean = false,
        public val forbidDns: Boolean = false,
        public val forbidDatagrams: Boolean = false,
        public val forbidUnixSockets: Boolean = false,
        public val forbidBindListen: Boolean = false,
        public val forbidAccept: Boolean = false,
    ) : NetworkPolicy {
        override val trackedPorts: Set<Int> = java.util.Set.copyOf(trackedPorts)
        override val trackedUnixPrefixes: Set<String> = java.util.Set.copyOf(trackedUnixPrefixes)

        override fun equals(other: Any?): Boolean =
            this === other ||
                (
                    other is Restricted &&
                        trackedPorts == other.trackedPorts &&
                        trackedUnixPrefixes == other.trackedUnixPrefixes &&
                        forbidExternalTcp == other.forbidExternalTcp &&
                        forbidDns == other.forbidDns &&
                        forbidDatagrams == other.forbidDatagrams &&
                        forbidUnixSockets == other.forbidUnixSockets &&
                        forbidBindListen == other.forbidBindListen &&
                        forbidAccept == other.forbidAccept
                )

        override fun hashCode(): Int =
            Objects.hash(
                trackedPorts,
                trackedUnixPrefixes,
                forbidExternalTcp,
                forbidDns,
                forbidDatagrams,
                forbidUnixSockets,
                forbidBindListen,
                forbidAccept,
            )

        override fun toString(): String =
            "NetworkPolicy.Restricted(trackedPorts=$trackedPorts, trackedUnixPrefixes=$trackedUnixPrefixes, " +
                "forbidExternalTcp=$forbidExternalTcp, forbidDns=$forbidDns, " +
                "forbidDatagrams=$forbidDatagrams, forbidUnixSockets=$forbidUnixSockets, " +
                "forbidBindListen=$forbidBindListen, forbidAccept=$forbidAccept)"
    }

    /** Fluent Java/Kotlin builder for [NetworkPolicy.Restricted]. */
    public class Builder internal constructor() {
        private val trackedPorts: MutableSet<Int> = LinkedHashSet()
        private val trackedUnixPrefixes: MutableSet<String> = LinkedHashSet()
        private var forbidExternalTcp: Boolean = false
        private var forbidDns: Boolean = false
        private var forbidDatagrams: Boolean = false
        private var forbidUnixSockets: Boolean = false
        private var forbidBindListen: Boolean = false
        private var forbidAccept: Boolean = false

        public fun trackedPorts(ports: Collection<Int>): Builder =
            apply {
                this.trackedPorts.clear()
                this.trackedPorts.addAll(ports)
            }

        public fun trackedPorts(vararg ports: Int): Builder =
            apply {
                this.trackedPorts.clear()
                ports.forEach(this.trackedPorts::add)
            }

        public fun trackedUnixPrefixes(prefixes: Collection<String>): Builder =
            apply {
                this.trackedUnixPrefixes.clear()
                this.trackedUnixPrefixes.addAll(prefixes)
            }

        @JvmOverloads
        public fun forbidExternalTcp(enabled: Boolean = true): Builder = apply { this.forbidExternalTcp = enabled }

        @JvmOverloads
        public fun forbidDns(enabled: Boolean = true): Builder = apply { this.forbidDns = enabled }

        @JvmOverloads
        public fun forbidDatagrams(enabled: Boolean = true): Builder = apply { this.forbidDatagrams = enabled }

        @JvmOverloads
        public fun forbidUnixSockets(enabled: Boolean = true): Builder = apply { this.forbidUnixSockets = enabled }

        @JvmOverloads
        public fun forbidBindListen(enabled: Boolean = true): Builder = apply { this.forbidBindListen = enabled }

        @JvmOverloads
        public fun forbidAccept(enabled: Boolean = true): Builder = apply { this.forbidAccept = enabled }

        public fun build(): Restricted =
            Restricted(
                trackedPorts = trackedPorts,
                trackedUnixPrefixes = trackedUnixPrefixes,
                forbidExternalTcp = forbidExternalTcp,
                forbidDns = forbidDns,
                forbidDatagrams = forbidDatagrams,
                forbidUnixSockets = forbidUnixSockets,
                forbidBindListen = forbidBindListen,
                forbidAccept = forbidAccept,
            )
    }

    public companion object {
        @JvmStatic
        @JvmOverloads
        public fun unrestricted(
            trackedPorts: Set<Int> = emptySet(),
            trackedUnixPrefixes: Set<String> = emptySet(),
        ): Unrestricted = Unrestricted(trackedPorts, trackedUnixPrefixes)

        @JvmStatic
        public fun denyAll(): Restricted =
            Restricted(
                forbidExternalTcp = true,
                forbidDns = true,
                forbidDatagrams = true,
                forbidUnixSockets = true,
                forbidBindListen = true,
                forbidAccept = true,
            )

        @JvmStatic
        public fun allowOnlyPorts(vararg ports: Int): Restricted = allowOnlyPorts(ports.toSet())

        @JvmStatic
        public fun allowOnlyPorts(ports: Collection<Int>): Restricted =
            Restricted(
                trackedPorts = ports.toSet(),
                forbidExternalTcp = true,
                forbidDns = true,
                forbidDatagrams = true,
                forbidUnixSockets = true,
                forbidBindListen = true,
                forbidAccept = true,
            )

        @JvmStatic
        public fun builder(): Builder = Builder()
    }
}

/** Closed descendant-process and `execve`/`execveat` policy for [IoBoundarySpec]. */
public sealed interface DescendantPolicy {
    /** Does not trap `execve`/`execveat` or inspect descendant processes. */
    public data object Ignore : DescendantPolicy

    /** Forbids `execve(2)` and `execveat(2)` process execution (including descendant child execs). */
    public data object ForbidExec : DescendantPolicy

    /**
     * Enables `seccomp_unotify` inspection of descendant child and grandchild processes spawned
     * during this scope.
     */
    public data class InspectDescendants
        @JvmOverloads
        constructor(
        public val forbidOrphanedSubprocesses: Boolean = false,
        public val forbidLeakedExecFds: Boolean = false,
        public val ignoreSystemRuntimeReads: Boolean = true,
    ) : DescendantPolicy

    public companion object {
        @JvmStatic
        public fun ignore(): Ignore = Ignore

        @JvmStatic
        public fun forbidExec(): ForbidExec = ForbidExec

        @JvmStatic
        @JvmOverloads
        public fun inspect(
            forbidOrphanedSubprocesses: Boolean = false,
            forbidLeakedExecFds: Boolean = false,
            ignoreSystemRuntimeReads: Boolean = true,
        ): InspectDescendants =
            InspectDescendants(
                forbidOrphanedSubprocesses = forbidOrphanedSubprocesses,
                forbidLeakedExecFds = forbidLeakedExecFds,
                ignoreSystemRuntimeReads = ignoreSystemRuntimeReads,
            )
    }
}

/** Closed platform/native thread-leak detection policy for [IoBoundarySpec]. */
public sealed interface ThreadLeakPolicy {
    /** Does not check for leaked platform or native OS threads on scope close. */
    public data object Ignore : ThreadLeakPolicy

    /**
     * Fails scope close when newly created platform and/or native OS threads remain alive after
     * the scope (and orphan window, if enabled) closes.
     */
    public class Forbid
        @JvmOverloads
        constructor(
        public val platformThreads: Boolean = true,
        public val nonDaemonOnly: Boolean = false,
        public val ignoredNamePattern: Pattern? = null,
        public val nativeOsThreads: Boolean = false,
    ) : ThreadLeakPolicy {
        init {
            require(platformThreads || nativeOsThreads) {
                "ThreadLeakPolicy.Forbid requires at least one of platformThreads or nativeOsThreads"
            }
            require(platformThreads || (!nonDaemonOnly && ignoredNamePattern == null)) {
                "nonDaemonOnly and ignoredNamePattern require platformThreads=true"
            }
        }

        override fun equals(other: Any?): Boolean =
            this === other ||
                (
                    other is Forbid &&
                        platformThreads == other.platformThreads &&
                        nonDaemonOnly == other.nonDaemonOnly &&
                        ignoredNamePattern?.pattern() == other.ignoredNamePattern?.pattern() &&
                        ignoredNamePattern?.flags() == other.ignoredNamePattern?.flags() &&
                        nativeOsThreads == other.nativeOsThreads
                )

        override fun hashCode(): Int =
            Objects.hash(
                platformThreads,
                nonDaemonOnly,
                ignoredNamePattern?.pattern(),
                ignoredNamePattern?.flags(),
                nativeOsThreads,
            )

        override fun toString(): String =
            "ThreadLeakPolicy.Forbid(platformThreads=$platformThreads, nonDaemonOnly=$nonDaemonOnly, " +
                "ignoredNamePattern=${ignoredNamePattern?.pattern() ?: "none"}, nativeOsThreads=$nativeOsThreads)"
    }

    public companion object {
        @JvmStatic
        public fun ignore(): Ignore = Ignore

        @JvmStatic
        public fun forbidAll(): Forbid = Forbid(platformThreads = true, nativeOsThreads = true)

        @JvmStatic
        @JvmOverloads
        public fun forbidPlatform(
            nonDaemonOnly: Boolean = false,
            ignoredNamePattern: Pattern? = null,
        ): Forbid =
            Forbid(
                platformThreads = true,
                nonDaemonOnly = nonDaemonOnly,
                ignoredNamePattern = ignoredNamePattern,
                nativeOsThreads = false,
            )

        @JvmStatic
        public fun forbidNative(): Forbid = Forbid(platformThreads = false, nativeOsThreads = true)
    }
}
