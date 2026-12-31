package dev.mazewall.sbob.core

import dev.mazewall.sbob.schema.JvmEffect

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Runtime-agnostic call-graph abstraction shared between Stage 3 RTA (`:sbob:core`)
 * and GraalVM Path B `Feature.afterAnalysis` (`:sbob:graalvm-feature`).
 */
public interface CallGraphView {
    public val reachableClasses: Set<String>
    public val phaseAMethods: Set<MethodSignature>
    public val phaseBMethods: Set<MethodSignature>
    public val callEdges: Map<MethodSignature, Set<MethodSignature>>
    public val instantiatedTypes: Set<String>
    public val dynamicProxyTuples: Set<List<String>>
    public val lambdaHostClasses: Set<String>
    public val phase0PreInitClasses: Set<String>

    /** Direct OS-facing [JvmEffect]s triggered by calling [method]. */
    public fun methodEffects(method: MethodSignature): Set<JvmEffect>

    /** Shortest deterministic BFS call-chain witness from an AOT root to [targetMethod]. */
    public fun witnessPath(targetMethod: MethodSignature): List<String>
}
