package dev.mazewall.kernelhound.internal.testing

import dev.mazewall.kernelhound.api.DescendantPolicy
import dev.mazewall.kernelhound.api.DiskPolicy
import dev.mazewall.kernelhound.api.IoBoundarySpec
import dev.mazewall.kernelhound.api.NetworkPolicy
import dev.mazewall.kernelhound.api.RegularFileIdentity
import dev.mazewall.kernelhound.api.ThreadLeakPolicy
import java.util.regex.Pattern

// @ref: docs/architecture/proposal-testing-profiler.md

// Exhaustive internal projections over the 4 closed Policy ADTs on IoBoundarySpec (ADR-006: no else ->).

internal val IoBoundarySpec.dbPorts: Set<Int>
    get() = networkPolicy.trackedPorts

internal val IoBoundarySpec.dbUnixPrefixes: Set<String>
    get() = networkPolicy.trackedUnixPrefixes

internal val IoBoundarySpec.forbidExternalNetwork: Boolean
    get() =
        when (val p = networkPolicy) {
            is NetworkPolicy.Unrestricted -> false
            is NetworkPolicy.Restricted -> p.forbidExternalTcp
        }

internal val IoBoundarySpec.forbidDnsLookups: Boolean
    get() =
        when (val p = networkPolicy) {
            is NetworkPolicy.Unrestricted -> false
            is NetworkPolicy.Restricted -> p.forbidDns
        }

internal val IoBoundarySpec.forbidDatagramSockets: Boolean
    get() =
        when (val p = networkPolicy) {
            is NetworkPolicy.Unrestricted -> false
            is NetworkPolicy.Restricted -> p.forbidDatagrams
        }

internal val IoBoundarySpec.forbidUnixDomainSockets: Boolean
    get() =
        when (val p = networkPolicy) {
            is NetworkPolicy.Unrestricted -> false
            is NetworkPolicy.Restricted -> p.forbidUnixSockets
        }

internal val IoBoundarySpec.forbidBindListen: Boolean
    get() =
        when (val p = networkPolicy) {
            is NetworkPolicy.Unrestricted -> false
            is NetworkPolicy.Restricted -> p.forbidBindListen
        }

internal val IoBoundarySpec.forbidAccept: Boolean
    get() =
        when (val p = networkPolicy) {
            is NetworkPolicy.Unrestricted -> false
            is NetworkPolicy.Restricted -> p.forbidAccept
        }

internal val IoBoundarySpec.allowFileBackedMmap: Boolean
    get() = diskPolicy.allowFileBackedMmap

internal val IoBoundarySpec.forbidDiskIo: Boolean
    get() =
        when (diskPolicy) {
            is DiskPolicy.Unrestricted -> false
            is DiskPolicy.ReadOnly -> false
            is DiskPolicy.Forbidden -> true
        }

internal val IoBoundarySpec.forbidDiskWritesOnly: Boolean
    get() =
        when (diskPolicy) {
            is DiskPolicy.Unrestricted -> false
            is DiskPolicy.ReadOnly -> true
            is DiskPolicy.Forbidden -> false
        }

internal val IoBoundarySpec.allowedReadOnlyPathPrefixes: Set<String>
    get() =
        when (val p = diskPolicy) {
            is DiskPolicy.Unrestricted -> emptySet()
            is DiskPolicy.ReadOnly -> emptySet()
            is DiskPolicy.Forbidden -> p.allowedReadOnlyPathPrefixes
        }

internal val IoBoundarySpec.allowedReadWritePathPrefixes: Set<String>
    get() =
        when (val p = diskPolicy) {
            is DiskPolicy.Unrestricted -> emptySet()
            is DiskPolicy.ReadOnly -> p.allowedWritePathPrefixes
            is DiskPolicy.Forbidden -> p.allowedReadWritePathPrefixes
        }

internal val IoBoundarySpec.allowedGrantedDescriptors: Set<RegularFileIdentity>
    get() =
        when (val p = diskPolicy) {
            is DiskPolicy.Unrestricted -> emptySet()
            is DiskPolicy.ReadOnly -> emptySet()
            is DiskPolicy.Forbidden -> p.allowedGrantedDescriptors
        }

internal val IoBoundarySpec.ignoreClasspathJars: Boolean
    get() =
        when (val p = diskPolicy) {
            is DiskPolicy.Unrestricted -> true
            is DiskPolicy.ReadOnly -> true
            is DiskPolicy.Forbidden -> p.ignoreClasspathJars
        }

internal val IoBoundarySpec.ignoreJdkRuntimeMetadataReads: Boolean
    get() =
        when (val p = diskPolicy) {
            is DiskPolicy.Unrestricted -> false
            is DiskPolicy.ReadOnly -> false
            is DiskPolicy.Forbidden -> p.ignoreJdkRuntimeMetadataReads
        }

internal val IoBoundarySpec.forbidProcessExec: Boolean
    get() =
        when (descendantPolicy) {
            DescendantPolicy.Ignore -> false
            DescendantPolicy.ForbidExec -> true
            is DescendantPolicy.InspectDescendants -> false
        }

internal val IoBoundarySpec.inspectDescendantProcesses: Boolean
    get() =
        when (descendantPolicy) {
            DescendantPolicy.Ignore -> false
            DescendantPolicy.ForbidExec -> false
            is DescendantPolicy.InspectDescendants -> true
        }

internal val IoBoundarySpec.forbidOrphanedSubprocesses: Boolean
    get() =
        when (val p = descendantPolicy) {
            DescendantPolicy.Ignore -> false
            DescendantPolicy.ForbidExec -> false
            is DescendantPolicy.InspectDescendants -> p.forbidOrphanedSubprocesses
        }

internal val IoBoundarySpec.forbidLeakedExecFds: Boolean
    get() =
        when (val p = descendantPolicy) {
            DescendantPolicy.Ignore -> false
            DescendantPolicy.ForbidExec -> false
            is DescendantPolicy.InspectDescendants -> p.forbidLeakedExecFds
        }

internal val IoBoundarySpec.ignoreDescendantSystemRuntimeReads: Boolean
    get() =
        when (val p = descendantPolicy) {
            DescendantPolicy.Ignore -> true
            DescendantPolicy.ForbidExec -> true
            is DescendantPolicy.InspectDescendants -> p.ignoreSystemRuntimeReads
        }

internal val IoBoundarySpec.forbidThreadLeaks: Boolean
    get() =
        when (val p = threadLeakPolicy) {
            ThreadLeakPolicy.Ignore -> false
            is ThreadLeakPolicy.Forbid -> p.platformThreads
        }

internal val IoBoundarySpec.forbidNonDaemonThreadLeaksOnly: Boolean
    get() =
        when (val p = threadLeakPolicy) {
            ThreadLeakPolicy.Ignore -> false
            is ThreadLeakPolicy.Forbid -> p.nonDaemonOnly
        }

internal val IoBoundarySpec.ignoredLeakedThreadNamePattern: Pattern?
    get() =
        when (val p = threadLeakPolicy) {
            ThreadLeakPolicy.Ignore -> null
            is ThreadLeakPolicy.Forbid -> p.ignoredNamePattern
        }

internal val IoBoundarySpec.forbidNativeThreadLeaks: Boolean
    get() =
        when (val p = threadLeakPolicy) {
            ThreadLeakPolicy.Ignore -> false
            is ThreadLeakPolicy.Forbid -> p.nativeOsThreads
        }
