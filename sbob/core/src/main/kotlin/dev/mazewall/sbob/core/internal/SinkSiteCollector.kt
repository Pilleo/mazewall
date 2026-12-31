package dev.mazewall.sbob.core.internal

import dev.mazewall.sbob.core.MethodSignature
import dev.mazewall.sbob.core.SinkOriginKind
import dev.mazewall.sbob.core.StaticHoleArgument
import dev.mazewall.sbob.schema.JvmEffect

// @ref: docs/architecture/proposal-sbob-static-generator.md

/** Raw sink callsite recorded during RTA bytecode scanning before tier assembly. */
internal data class RawSinkSite(
    val caller: MethodSignature,
    val callee: MethodSignature,
    val bytecodeIndex: Int,
    val lineNumber: Int?,
    val occurrenceOrdinal: Int,
    val originKind: SinkOriginKind,
    val rawEffects: Set<JvmEffect>,
    val effectiveEffects: Set<JvmEffect>,
    val cappedEffects: Set<JvmEffect>,
    val argumentHint: StaticHoleArgument = StaticHoleArgument.Unresolved,
)

/** Application-to-library call edge used to construct Tier 2 (`LIBRARY_BOUNDARY`) sites. */
internal data class AppLibraryBoundaryEdge(
    val appCaller: MethodSignature,
    val libraryCallee: MethodSignature,
    val bytecodeIndex: Int,
    val lineNumber: Int?,
    val occurrenceOrdinal: Int,
)

/** Result of an O(V) local subgraph slice from a single attribution root. */
internal data class LocalSliceOutcome(
    val effects: Set<JvmEffect>,
    val witnessParents: Map<MethodSignature, MethodSignature?>,
    val rawSinkSites: List<RawSinkSite>,
    val visitedMethods: Set<MethodSignature> = emptySet(),
    val callEdges: Map<MethodSignature, Set<MethodSignature>> = emptyMap(),
    val methodEffects: Map<MethodSignature, Set<JvmEffect>> = emptyMap(),
    val nativeMethods: Set<MethodSignature> = emptySet(),
    val escapeFindings: List<RtaCallGraphEngine.EscapeFinding> = emptyList(),
)

/** Per-method BCI, source line, and call-occurrence cursor during `java.lang.classfile` traversal. */
internal class MethodLocationCursor {
    var bytecodeIndex: Int = 0
    var lineNumber: Int? = null
    private val occurrenceByCallee = HashMap<MethodSignature, Int>()

    fun nextOccurrence(callee: MethodSignature): Int {
        val current = occurrenceByCallee[callee] ?: 0
        occurrenceByCallee[callee] = current + 1
        return current
    }
}
