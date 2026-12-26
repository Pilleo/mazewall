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
    val disableBuiltinSuppressions: Boolean = false,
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

internal fun seedVirtualRoot(
    root: MethodSignature,
    hierarchy: HierarchyIndex,
    recordGraphDetails: Boolean,
    callEdges: MutableMap<MethodSignature, MutableSet<MethodSignature>>,
    enqueue: (MethodSignature, MethodSignature?) -> Unit,
    dispatch: (String, MethodSignature, MethodSignature?) -> Unit,
) {
    val resolved = hierarchy.resolveMethodHierarchy(root.owner, root.name, root.descriptor)
    val flags = hierarchy.findMethod(resolved ?: root)?.flags()?.flagsMask() ?: 0
    enqueue(resolved ?: root, null)
    if (resolved != null && resolved != root && recordGraphDetails) {
        callEdges.computeIfAbsent(root) { LinkedHashSet() }.add(resolved)
    }
    val isVirtualCandidate =
        root.name != "<init>" &&
            root.name != "<clinit>" &&
            (flags and (java.lang.classfile.ClassFile.ACC_STATIC or java.lang.classfile.ClassFile.ACC_PRIVATE)) == 0
    if (isVirtualCandidate) {
        dispatch(root.owner, root, null)
    }
}

internal object RtaPassHelpers {
    fun shouldSkipPhase0Body(
        steadyStateNativeOnly: Boolean,
        isNative: Boolean,
        sig: MethodSignature,
        skipClasses: Set<String>,
        clinitSkipClasses: Set<String>,
    ): Boolean = steadyStateNativeOnly && !isNative && (sig.owner in skipClasses || (sig.name == "<clinit>" && sig.owner in clinitSkipClasses))

    fun shouldInspectClassLinks(
        internalName: String,
        steadyStateNativeOnly: Boolean,
        disableBuiltinSuppressions: Boolean,
        isolatedBuildToolClassPrefixes: Set<String>,
    ): Boolean =
        !steadyStateNativeOnly &&
            (disableBuiltinSuppressions || !BytecodeLookupHelpers.isIsolatedTcbOrBuildTool(internalName, isolatedBuildToolClassPrefixes))

    fun applyBuiltinEffects(
        internalName: String,
        steadyStateNativeOnly: Boolean,
        readOnlySummaries: Boolean,
        disableBuiltinSuppressions: Boolean,
        librarySummaries: LibraryCapabilityResolver.ResolvedLibrarySummaries,
        effects: MutableSet<JvmEffect>,
    ) {
        if (disableBuiltinSuppressions) return
        JniLibraryCatalog.findBuiltinForClass(internalName)?.let { builtin ->
            val raw = if (steadyStateNativeOnly) builtin.steadyStateEffects else builtin.phase0Effects
            effects.addAll(librarySummaries.cap(internalName, raw, steadyStateNativeOnly, readOnlySummaries))
        }
    }
}
