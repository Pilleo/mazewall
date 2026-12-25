package io.mazewall.sbob.core.internal

import io.mazewall.sbob.core.MethodSignature
import io.mazewall.sbob.core.ReflectiveLookupWrapper
import io.mazewall.sbob.schema.JvmEffect
import io.mazewall.sbob.schema.SbobWaivers

// @ref: docs/architecture/proposal-sbob-static-generator.md

/** Optional framework-contributed hooks passed into RTA graph analysis and local slicing. */
internal data class FrameworkAnalyzerHooks(
    val isolatedBuildToolClassPrefixes: Set<String> = emptySet(),
    val exemptReflectiveBootstrapOwners: Set<String> = emptySet(),
    val reflectiveLookupWrappers: List<ReflectiveLookupWrapper> = emptyList(),
) {
    companion object {
        val EMPTY = FrameworkAnalyzerHooks()
    }
}

/** Types instantiated and classes whose methods are enqueued at the start of every pass. */
internal data class RtaPassSeeds(
    val instantiated: Set<String>,
    val rootClasses: Set<String>,
    val seedUnconditionalReflection: Boolean = true,
) {
    companion object {
        val NONE = RtaPassSeeds(emptySet(), emptySet(), seedUnconditionalReflection = false)
    }
}

internal data class RtaPassContext(
    val hierarchy: HierarchyIndex,
    val jdkIndex: JdkRuntimeIndex,
    val reachability: ReachabilityMetadataParser.ParsedMetadata,
    val syntheticEdges: Map<MethodSignature, List<String>>,
    val waivers: SbobWaivers,
    val seeds: RtaPassSeeds,
    val appClasses: Set<String>,
    val librarySummaries: LibraryCapabilityResolver.ResolvedLibrarySummaries = LibraryCapabilityResolver.ResolvedLibrarySummaries.EMPTY,
    val isolatedBuildToolClassPrefixes: Set<String> = emptySet(),
    val exemptReflectiveBootstrapOwners: Set<String> = emptySet(),
    val reflectiveLookupWrappers: List<ReflectiveLookupWrapper> = emptyList(),
)

internal data class RtaPassOutput(
    val reachableClasses: Set<String>,
    val visitedMethods: Set<MethodSignature>,
    val instantiatedTypes: Set<String>,
    val callEdges: Map<MethodSignature, Set<MethodSignature>>,
    val proxyTuples: Set<List<String>>,
    val lambdaHosts: Set<String>,
    val effects: Set<JvmEffect>,
    val methodEffects: Map<MethodSignature, Set<JvmEffect>>,
    val escapeFindings: List<RtaCallGraphEngine.EscapeFinding>,
    val witnessParents: Map<MethodSignature, MethodSignature?>,
    val nativeMethods: Set<MethodSignature>,
    val rawSinkSites: List<RawSinkSite> = emptyList(),
    val appToLibraryEdges: List<AppLibraryBoundaryEdge> = emptyList(),
)
