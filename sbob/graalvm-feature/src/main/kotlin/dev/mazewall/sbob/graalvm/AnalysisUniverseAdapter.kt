package dev.mazewall.sbob.graalvm

import com.oracle.graal.pointsto.meta.AnalysisMethod
import com.oracle.graal.pointsto.meta.AnalysisType
import com.oracle.graal.pointsto.meta.AnalysisUniverse
import dev.mazewall.sbob.core.MethodSignature
import dev.mazewall.sbob.schema.SbobWaivers
import java.lang.classfile.ClassFile
import java.util.IdentityHashMap

// @ref: docs/architecture/proposal-sbob-graalvm-native.md

/**
 * Adapts GraalVM SubstrateVM `AnalysisUniverse` structures into [PointsToUniverseData]
 * and provides deterministic BFS reachability / witness-path helpers.
 */
internal object AnalysisUniverseAdapter {
    private val primitiveDescriptors: Set<String> = setOf("B", "C", "D", "F", "I", "J", "S", "Z", "V")

    internal fun convert(universe: AnalysisUniverse): PointsToUniverseData {
        val instantiated = sortedSetOf<String>()
        val reachableClasses = sortedSetOf<String>()
        for (type in universe.types) {
            val internal = toInternalTypeName(type)
            if (type.isReachable && isObjectClassType(internal)) {
                reachableClasses.add(internal)
            }
            if (type.isInstantiated && isObjectClassType(internal)) {
                instantiated.add(internal)
            }
        }
        val activeMethods = universe.methods.filter { it.isImplementationInvoked || it.isReachable }
        val sigByMethod = IdentityHashMap<AnalysisMethod, MethodSignature>(activeMethods.size)
        val nativeBySig = linkedMapOf<MethodSignature, Boolean>()
        for (method in activeMethods) {
            val sig = toMethodSignature(method)
            sigByMethod[method] = sig
            val methodIsNative = (method.modifiers and ClassFile.ACC_NATIVE) != 0
            nativeBySig[sig] = (nativeBySig[sig] ?: false) || methodIsNative
        }
        val callersByCallee = collectCallersByCallee(activeMethods, sigByMethod)
        val nodes =
            nativeBySig.entries.map { (sig, isNative) ->
                PointsToMethodNode(
                    signature = sig,
                    callers = callersByCallee[sig].orEmpty(),
                    isNative = isNative,
                    isReachable = true,
                )
            }
        return PointsToUniverseData(
            instantiatedTypes = instantiated,
            reachableClasses = reachableClasses,
            invokedMethods = nodes,
        )
    }

    internal fun computeReachableFrom(
        seeds: Set<MethodSignature>,
        edges: Map<MethodSignature, Set<MethodSignature>>,
    ): Set<MethodSignature> {
        val seen = sortedSetOf<MethodSignature>()
        val queue = ArrayDeque<MethodSignature>()
        for (seed in seeds) {
            if (seen.add(seed)) {
                queue.addLast(seed)
            }
        }
        while (queue.isNotEmpty()) {
            val cur = queue.removeFirst()
            for (next in edges[cur].orEmpty()) {
                if (seen.add(next)) {
                    queue.addLast(next)
                }
            }
        }
        return seen
    }

    internal fun computeWitnessParents(
        roots: Set<MethodSignature>,
        edges: Map<MethodSignature, Set<MethodSignature>>,
    ): Map<MethodSignature, MethodSignature?> {
        val parents = LinkedHashMap<MethodSignature, MethodSignature?>()
        val queue = ArrayDeque<MethodSignature>()
        for (r in roots.sorted()) {
            parents[r] = null
            queue.addLast(r)
        }
        while (queue.isNotEmpty()) {
            val cur = queue.removeFirst()
            for (callee in edges[cur].orEmpty()) {
                if (callee !in parents) {
                    parents[callee] = cur
                    queue.addLast(callee)
                }
            }
        }
        return parents
    }

    internal fun collectPhase0PreInitClasses(
        reachable: Set<String>,
        matchedJniWaivers: Set<SbobWaivers.WaiverEntry>,
    ): Set<String> {
        val preInit = sortedSetOf<String>()
        if (reachable.any { it.startsWith("io/netty/channel/epoll/") }) {
            preInit.add("io/netty/channel/epoll/Epoll")
        }
        if (reachable.any { it.startsWith("io/netty/channel/uring/") }) {
            preInit.add("io/netty/channel/uring/IoUring")
        }
        if ("io/netty/util/NetUtil" in reachable) {
            preInit.add("io/netty/util/NetUtil")
        }
        for (waiver in matchedJniWaivers) {
            waiver.phase0PreInitClass?.let(preInit::add)
        }
        return preInit
    }

    private fun isObjectClassType(internalName: String): Boolean = !internalName.startsWith('[') && internalName !in primitiveDescriptors

    private fun collectCallersByCallee(
        activeMethods: List<AnalysisMethod>,
        sigByMethod: IdentityHashMap<AnalysisMethod, MethodSignature>,
    ): Map<MethodSignature, Set<MethodSignature>> {
        val callersByCallee = linkedMapOf<MethodSignature, MutableSet<MethodSignature>>()
        for (caller in activeMethods) {
            val callerSig = sigByMethod[caller]
            if (callerSig != null) {
                recordMethodInvokes(caller, callerSig, sigByMethod, callersByCallee)
            }
        }
        return callersByCallee
    }

    private fun recordMethodInvokes(
        caller: AnalysisMethod,
        callerSig: MethodSignature,
        sigByMethod: IdentityHashMap<AnalysisMethod, MethodSignature>,
        callersByCallee: MutableMap<MethodSignature, MutableSet<MethodSignature>>,
    ) {
        val invokes = caller.invokes ?: return
        for (invoke in invokes) {
            for (callee in invoke.allCallees.orEmpty()) {
                val calleeSig = sigByMethod[callee] ?: toMethodSignature(callee)
                callersByCallee.computeIfAbsent(calleeSig) { linkedSetOf() }.add(callerSig)
            }
        }
    }

    private fun toMethodSignature(method: AnalysisMethod): MethodSignature {
        val owner = toInternalTypeName(method.declaringClass)
        val sig = method.signature
        val params =
            buildString {
                append('(')
                val count = sig.getParameterCount(false)
                for (i in 0 until count) {
                    append(toDescriptor(sig.getParameterType(i).name))
                }
                append(')')
                append(toDescriptor(sig.returnType.name))
            }
        return MethodSignature(owner, method.name, params)
    }

    private fun toInternalTypeName(type: AnalysisType): String {
        val raw = type.name
        val clean =
            if (raw.startsWith('L') && raw.endsWith(';')) {
                raw.substring(1, raw.length - 1)
            } else {
                raw
            }
        return clean.replace('.', '/')
    }

    private fun toDescriptor(rawName: String): String =
        when {
            rawName in primitiveDescriptors -> rawName
            rawName.startsWith('[') -> rawName.replace('.', '/')
            rawName.startsWith('L') && rawName.endsWith(';') -> rawName.replace('.', '/')
            else -> "L${rawName.replace('.', '/')};"
        }
}
