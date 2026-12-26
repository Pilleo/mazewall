package io.mazewall.sbob.core.internal

import io.mazewall.sbob.core.ClasspathUniverse
import io.mazewall.sbob.core.MethodSignature
import io.mazewall.sbob.core.SnapshotUniverse
import java.lang.classfile.Attributes
import java.lang.classfile.CodeElement
import java.lang.classfile.Instruction
import java.lang.classfile.Label
import java.lang.classfile.TypeKind
import java.lang.classfile.instruction.ArrayLoadInstruction
import java.lang.classfile.instruction.ArrayStoreInstruction
import java.lang.classfile.instruction.BranchInstruction
import java.lang.classfile.instruction.ConstantInstruction
import java.lang.classfile.instruction.ConvertInstruction
import java.lang.classfile.instruction.ExceptionCatch
import java.lang.classfile.instruction.FieldInstruction
import java.lang.classfile.instruction.IncrementInstruction
import java.lang.classfile.instruction.InvokeDynamicInstruction
import java.lang.classfile.instruction.InvokeInstruction
import java.lang.classfile.instruction.LabelTarget
import java.lang.classfile.instruction.LineNumber
import java.lang.classfile.instruction.LoadInstruction
import java.lang.classfile.instruction.LookupSwitchInstruction
import java.lang.classfile.instruction.MonitorInstruction
import java.lang.classfile.instruction.NewMultiArrayInstruction
import java.lang.classfile.instruction.NewObjectInstruction
import java.lang.classfile.instruction.NewPrimitiveArrayInstruction
import java.lang.classfile.instruction.NewReferenceArrayInstruction
import java.lang.classfile.instruction.OperatorInstruction
import java.lang.classfile.instruction.ReturnInstruction
import java.lang.classfile.instruction.StackInstruction
import java.lang.classfile.instruction.StoreInstruction
import java.lang.classfile.instruction.TableSwitchInstruction
import java.lang.classfile.instruction.ThrowInstruction
import java.lang.classfile.instruction.TypeCheckInstruction
import java.lang.constant.DirectMethodHandleDesc
import java.lang.constant.DirectMethodHandleDesc.Kind
import java.lang.constant.DynamicConstantDesc
import java.lang.constant.MethodTypeDesc

// @ref: docs/architecture/proposal-sbob-scope-suitability.md

internal sealed interface ThreadLocalKey {
    data class StaticField(
        val owner: String,
        val name: String,
    ) : ThreadLocalKey {
        override fun toString(): String = "${owner.substringAfterLast('/')}.$name"
    }

    data class InstanceField(
        val owner: String,
        val name: String,
    ) : ThreadLocalKey {
        override fun toString(): String = "${owner.substringAfterLast('/')}.$name"
    }

    data class Subclass(
        val internalName: String,
    ) : ThreadLocalKey {
        override fun toString(): String = internalName.substringAfterLast('/')
    }

    data class InstanceOwner(
        val owner: String,
    ) : ThreadLocalKey {
        override fun toString(): String = "${owner.substringAfterLast('/')}.<threadLocal>"
    }

    data class ScopedValueOwner(
        val owner: String,
    ) : ThreadLocalKey {
        override fun toString(): String = "${owner.substringAfterLast('/')}.<scopedValue>"
    }
}

internal data class MethodCallWitness(
    val caller: MethodSignature,
    val lineNumber: Int?,
    val callee: MethodSignature,
)

internal data class ThreadLocalReadWitness(
    val key: ThreadLocalKey,
    val caller: MethodSignature,
    val lineNumber: Int?,
)

internal data class LiveHandleFieldWitness(
    val caller: MethodSignature,
    val lineNumber: Int?,
    val fieldOwner: String,
    val fieldName: String,
    val internalType: String,
    val matchedHandle: String,
)

internal data class ScannedMethodSignals(
    val threadLocalReads: Set<ThreadLocalReadWitness>,
    val threadLocalWrites: Set<ThreadLocalKey>,
    val asyncCalls: List<MethodCallWitness>,
    val poolCalls: List<MethodCallWitness>,
    val hasFfiDowncall: Boolean,
    val selfInitializingThreadLocals: Set<ThreadLocalKey> = emptySet(),
    val liveHandleFieldReads: List<LiveHandleFieldWitness> = emptyList(),
) {
    companion object {
        val EMPTY: ScannedMethodSignals =
            ScannedMethodSignals(emptySet(), emptySet(), emptyList(), emptyList(), hasFfiDowncall = false)
    }
}

private sealed interface ScopeStackSlot {
    data object Other : ScopeStackSlot

    data class ThreadLocalRef(
        val key: ThreadLocalKey,
        val selfInitializing: Boolean = false,
    ) : ScopeStackSlot

    data class ScopedValueRef(
        val key: ThreadLocalKey,
    ) : ScopeStackSlot

    data object WithInitialResult : ScopeStackSlot
}

private object ScopeStackOps {
    private const val TRIPLE_SLOT = 3
    private const val QUAD_SLOT = 4

    fun applyStackOp(
        el: StackInstruction,
        stack: ArrayDeque<ScopeStackSlot>,
    ) {
        when (el.opcode().name) {
            "DUP" -> stack.lastOrNull()?.let(stack::addLast)
            "DUP_X1" -> permuteStack(stack, 2) { listOf(it[1], it[0], it[1]) }
            "DUP_X2" -> permuteStack(stack, TRIPLE_SLOT) { listOf(it[2], it[0], it[1], it[2]) }
            "DUP2" -> permuteStack(stack, 2) { listOf(it[0], it[1], it[0], it[1]) }
            "DUP2_X1" -> permuteStack(stack, TRIPLE_SLOT) { listOf(it[1], it[2], it[0], it[1], it[2]) }
            "DUP2_X2" -> permuteStack(stack, QUAD_SLOT) { listOf(it[2], it[TRIPLE_SLOT], it[0], it[1], it[2], it[TRIPLE_SLOT]) }
            "SWAP" -> permuteStack(stack, 2) { listOf(it[1], it[0]) }
            "POP" -> stack.removeLastOrNull()
            "POP2" -> repeat(2) { stack.removeLastOrNull() }
            else -> Unit
        }
    }

    private fun permuteStack(
        stack: ArrayDeque<ScopeStackSlot>,
        count: Int,
        transform: (List<ScopeStackSlot>) -> List<ScopeStackSlot>,
    ) {
        if (stack.size < count) {
            stack.clear()
            return
        }
        val popped = ArrayList<ScopeStackSlot>(count)
        repeat(count) { popped.add(stack.removeLast()) }
        popped.reverse()
        transform(popped).forEach(stack::addLast)
    }

    fun applyOperator(
        el: OperatorInstruction,
        stack: ArrayDeque<ScopeStackSlot>,
    ) {
        val size = el.typeKind().slotSize()
        val (pops, pushes) =
            when (el.opcode().name) {
                "ARRAYLENGTH" -> 1 to 1
                "INEG", "LNEG", "FNEG", "DNEG" -> size to size
                "LCMP", "FCMPL", "FCMPG", "DCMPL", "DCMPG" -> (size * 2) to 1
                "LSHL", "LSHR", "LUSHR" -> TRIPLE_SLOT to 2
                else -> (size * 2) to size
            }
        repeat(pops) { stack.removeLastOrNull() }
        repeat(pushes) { stack.addLast(ScopeStackSlot.Other) }
    }

    fun applyValueElement(
        el: CodeElement,
        stack: ArrayDeque<ScopeStackSlot>,
    ) {
        when (el) {
            is LoadInstruction -> repeat(el.typeKind().slotSize()) { stack.addLast(ScopeStackSlot.Other) }
            is StoreInstruction -> repeat(el.typeKind().slotSize()) { stack.removeLastOrNull() }
            is ConvertInstruction -> {
                repeat(el.fromType().slotSize()) { stack.removeLastOrNull() }
                repeat(el.toType().slotSize()) { stack.addLast(ScopeStackSlot.Other) }
            }
            is OperatorInstruction -> applyOperator(el, stack)
            is ArrayLoadInstruction -> {
                repeat(2) { stack.removeLastOrNull() }
                repeat(el.typeKind().slotSize()) { stack.addLast(ScopeStackSlot.Other) }
            }
            is ArrayStoreInstruction -> repeat(el.typeKind().slotSize() + 2) { stack.removeLastOrNull() }
            is NewPrimitiveArrayInstruction, is NewReferenceArrayInstruction -> {
                stack.removeLastOrNull()
                stack.addLast(ScopeStackSlot.Other)
            }
            is NewMultiArrayInstruction -> {
                repeat(el.dimensions()) { stack.removeLastOrNull() }
                stack.addLast(ScopeStackSlot.Other)
            }
            is MonitorInstruction -> stack.removeLastOrNull()
            is TypeCheckInstruction ->
                if (el.opcode().name == "INSTANCEOF") {
                    stack.removeLastOrNull()
                    stack.addLast(ScopeStackSlot.Other)
                }
            is StackInstruction -> applyStackOp(el, stack)
            else -> Unit
        }
    }

    fun applyDescriptorDelta(
        type: MethodTypeDesc,
        hasReceiver: Boolean,
        stack: ArrayDeque<ScopeStackSlot>,
    ): Pair<ScopeStackSlot?, ScopeStackSlot?> {
        val params = type.parameterList()
        var firstArg: ScopeStackSlot? = null
        for (idx in params.indices.reversed()) {
            var popped: ScopeStackSlot? = null
            repeat(TypeKind.from(params[idx]).slotSize()) { popped = stack.removeLastOrNull() }
            if (idx == 0) firstArg = popped
        }
        return (if (hasReceiver) stack.removeLastOrNull() else null) to firstArg
    }
}

internal class ScopeAppIndex(
    private val hierarchy: HierarchyIndex,
    val appClasses: Set<String>,
    val passACallEdges: Map<MethodSignature, Set<MethodSignature>>,
    val libraryEntriesByJar: Map<String, Set<MethodSignature>>,
    val appThreadLocalWriters: Set<ThreadLocalKey>,
    private val loopCallSitesByTarget: Map<MethodSignature, List<MethodCallWitness>>,
    val selfInitializingThreadLocals: Set<ThreadLocalKey> = emptySet(),
) {
    private val methodSignalsCache = HashMap<MethodSignature, ScannedMethodSignals>()

    fun scanMethod(sig: MethodSignature): ScannedMethodSignals = methodSignalsCache.getOrPut(sig) { scanMethodSignals(sig, hierarchy) }

    fun loopCallSitesFor(target: MethodSignature): List<MethodCallWitness> = loopCallSitesByTarget[target].orEmpty()

    fun sourceFileOf(internalClassName: String): String? =
        hierarchy
            .modelOf(internalClassName)
            ?.findAttribute(Attributes.sourceFile())
            ?.map { it.sourceFile().stringValue() }
            ?.orElse(null)

    companion object {
        private const val MAX_CONST_DESC_DEPTH = 8
        private val refGetterRegex = Regex("""^\(\)L[^;]+;$""")
        private val refSetterRegex = Regex("""^\(L[^;]+;\)V$""")
        private val baseThreadLocalClasses = setOf("java/lang/ThreadLocal", "java/lang/InheritableThreadLocal")
        private val systemStdStreams = setOf("in", "out", "err")
        private val scopedValueReadMethods = setOf("get", "orElse", "orElseThrow", "isBound")
        private val asyncChannelClasses =
            setOf(
                "java/nio/channels/AsynchronousFileChannel",
                "java/nio/channels/AsynchronousSocketChannel",
                "java/nio/channels/AsynchronousServerSocketChannel",
            )
        private val asyncChannelBenignMethods = setOf("close", "isOpen")
        private val threadBuilderClasses =
            setOf(
                "java/lang/Thread\$Builder",
                "java/lang/Thread\$Builder\$OfPlatform",
                "java/lang/Thread\$Builder\$OfVirtual",
            )
        private val asyncExactPairs =
            setOf(
                "java/lang/Thread#start",
                "java/lang/Thread#startVirtualThread",
                "java/util/concurrent/Executor#execute",
                "java/util/concurrent/ExecutorService#submit",
                "java/util/concurrent/ExecutorService#invokeAll",
                "java/util/concurrent/ExecutorService#invokeAny",
                "java/util/concurrent/ForkJoinPool#execute",
                "java/util/concurrent/ForkJoinPool#submit",
                "java/util/concurrent/ForkJoinPool#invoke",
                "java/util/concurrent/ForkJoinPool#externalPush",
                "java/util/concurrent/ForkJoinTask#fork",
                "java/util/concurrent/ForkJoinTask#invokeAll",
                "java/util/concurrent/StructuredTaskScope#fork",
                "java/util/concurrent/SubmissionPublisher#submit",
                "java/util/concurrent/SubmissionPublisher#offer",
                "java/util/concurrent/CompletableFuture#runAsync",
                "java/util/concurrent/CompletableFuture#supplyAsync",
                "java/util/concurrent/CompletableFuture#orTimeout",
                "java/util/concurrent/CompletableFuture#completeOnTimeout",
                "java/util/concurrent/CompletableFuture#delayedExecutor",
                "java/util/Collection#parallelStream",
                "java/util/stream/BaseStream#parallel",
                "java/util/stream/StreamSupport#stream",
                "java/util/stream/StreamSupport#intStream",
                "java/util/stream/StreamSupport#longStream",
                "java/util/stream/StreamSupport#doubleStream",
                "java/util/Arrays#parallelSort",
                "java/util/Arrays#parallelPrefix",
                "java/util/Arrays#parallelSetAll",
            )
        private val poolCheckoutPairs =
            setOf(
                "javax/sql/DataSource#getConnection",
                "javax/sql/DataSource#createConnectionBuilder",
                "javax/sql/ConnectionPoolDataSource#getPooledConnection",
                "javax/sql/ConnectionPoolDataSource#createPooledConnectionBuilder",
                "javax/sql/XADataSource#getXAConnection",
                "javax/sql/XADataSource#createXAConnectionBuilder",
                "java/sql/ConnectionBuilder#build",
                "javax/sql/PooledConnectionBuilder#build",
                "javax/sql/XAConnectionBuilder#build",
                "java/net/http/HttpClient#send",
                "java/net/http/HttpClient#sendAsync",
                "java/net/http/HttpClient#newWebSocketBuilder",
            )

        fun build(
            universe: ClasspathUniverse,
            outcome: RtaCallGraphEngine.AnalysisOutcome,
        ): ScopeAppIndex {
            val hierarchy = outcome.classHierarchy
            val passAMethods = outcome.callGraph.phaseAMethods
            val passACallEdges = outcome.callGraph.callEdges
            val cache = HashMap<MethodSignature, ScannedMethodSignals>()
            val writers = HashSet<ThreadLocalKey>()
            val selfInit = HashSet<ThreadLocalKey>()
            val loopSitesByTarget = LinkedHashMap<MethodSignature, MutableList<MethodCallWitness>>()

            for (method in passAMethods) {
                val signals = scanMethodSignals(method, hierarchy)
                cache[method] = signals
                writers.addAll(signals.threadLocalWrites)
                selfInit.addAll(signals.selfInitializingThreadLocals)
                if (method.owner in universe.appClassNames) {
                    indexLoopCallSites(method, hierarchy, passACallEdges, loopSitesByTarget)
                }
            }
            val libEntries = buildLibraryEntries(universe, outcome)
            val index =
                ScopeAppIndex(
                    hierarchy = hierarchy,
                    appClasses = universe.appClassNames,
                    passACallEdges = passACallEdges,
                    libraryEntriesByJar = libEntries,
                    appThreadLocalWriters = writers,
                    loopCallSitesByTarget = loopSitesByTarget.mapValues { it.value.sortedWith(witnessComparator) },
                    selfInitializingThreadLocals = selfInit,
                )
            index.methodSignalsCache.putAll(cache)
            return index
        }

        private val witnessComparator: Comparator<MethodCallWitness> =
            compareBy<MethodCallWitness> { it.caller.toString() }
                .thenBy { it.lineNumber ?: Int.MAX_VALUE }
                .thenBy { it.callee.toString() }

        private fun buildLibraryEntries(
            universe: ClasspathUniverse,
            outcome: RtaCallGraphEngine.AnalysisOutcome,
        ): Map<String, Set<MethodSignature>> {
            val snapshot = universe as? SnapshotUniverse ?: return emptyMap()
            val classToJar = snapshot.classToLibraryJar
            if (classToJar.isEmpty()) {
                return emptyMap()
            }
            val entries = LinkedHashMap<String, MutableSet<MethodSignature>>()
            for ((caller, callees) in outcome.callGraph.callEdges) {
                val callerJar = classToJar[caller.owner]
                for (callee in callees) {
                    val calleeJar = classToJar[callee.owner] ?: continue
                    if (callerJar != calleeJar) {
                        entries.computeIfAbsent(calleeJar) { sortedSetOf() }.add(callee)
                    }
                }
            }
            for (edge in outcome.appToLibraryEdges) {
                val calleeJar = classToJar[edge.libraryCallee.owner] ?: continue
                entries.computeIfAbsent(calleeJar) { sortedSetOf() }.add(edge.libraryCallee)
            }
            return entries
        }

        private fun indexLoopCallSites(
            caller: MethodSignature,
            hierarchy: HierarchyIndex,
            callEdges: Map<MethodSignature, Set<MethodSignature>>,
            out: MutableMap<MethodSignature, MutableList<MethodCallWitness>>,
        ) {
            val code = hierarchy.findMethod(caller)?.code()?.orElse(null) ?: return
            val elements = code.elementList()
            val labelBci = HashMap<Label, Int>()
            var bci = 0
            elements.forEach { el ->
                if (el is LabelTarget) labelBci[el.label()] = bci
                if (el is Instruction) bci += el.sizeInBytes()
            }
            val loopSpans = collectBackwardLoopSpans(elements, labelBci)
            if (loopSpans.isEmpty()) return
            var line: Int? = null
            bci = 0
            elements.forEach { el ->
                if (el is LineNumber) line = el.line()
                if (el is InvokeInstruction && loopSpans.any { bci in it }) {
                    recordLoopInvoke(el, caller, line, hierarchy, callEdges, out)
                }
                if (el is Instruction) bci += el.sizeInBytes()
            }
        }

        private fun recordLoopInvoke(
            el: InvokeInstruction,
            caller: MethodSignature,
            line: Int?,
            hierarchy: HierarchyIndex,
            callEdges: Map<MethodSignature, Set<MethodSignature>>,
            out: MutableMap<MethodSignature, MutableList<MethodCallWitness>>,
        ) {
            val declared = MethodSignature(el.owner().asInternalName(), el.name().stringValue(), el.typeSymbol().descriptorString())
            val witness = MethodCallWitness(caller, line, declared)
            out.computeIfAbsent(declared) { mutableListOf() }.add(witness)
            callEdges[declared]
                .orEmpty()
                .filter {
                    it.name == declared.name &&
                        it.descriptor == declared.descriptor &&
                        declared.owner in hierarchy.supertypesPlusSelf(it.owner)
                }.forEach { resolved -> out.computeIfAbsent(resolved) { mutableListOf() }.add(witness) }
        }

        private fun collectBackwardLoopSpans(
            elements: List<CodeElement>,
            labelBci: Map<Label, Int>,
        ): List<IntRange> {
            val spans = mutableListOf<IntRange>()
            var bci = 0
            val addIfBack: (Int?) -> Unit = { target -> if (target != null && target < bci) spans.add(target..bci) }
            for (el in elements) {
                when (el) {
                    is BranchInstruction -> addIfBack(labelBci[el.target()])
                    is TableSwitchInstruction -> {
                        addIfBack(labelBci[el.defaultTarget()])
                        el.cases().forEach { addIfBack(labelBci[it.target()]) }
                    }
                    is LookupSwitchInstruction -> {
                        addIfBack(labelBci[el.defaultTarget()])
                        el.cases().forEach { addIfBack(labelBci[it.target()]) }
                    }
                    else -> Unit
                }
                if (el is Instruction) bci += el.sizeInBytes()
            }
            return spans
        }

        private class ScanState(
            val sig: MethodSignature,
            val hierarchy: HierarchyIndex,
            val elements: List<CodeElement>,
            val jumpTargets: Set<Label>,
            val writes: MutableSet<ThreadLocalKey>,
            val selfInit: MutableSet<ThreadLocalKey>,
        ) {
            val reads = LinkedHashSet<ThreadLocalReadWitness>()
            val asyncCalls = mutableListOf<MethodCallWitness>()
            val poolCalls = mutableListOf<MethodCallWitness>()
            val liveHandleFields = mutableListOf<LiveHandleFieldWitness>()
            val stack = ArrayDeque<ScopeStackSlot>()
            val skipHandoffs: Boolean = sig.owner.startsWith("io/mazewall/sbob/")
            var hasFfi: Boolean = false
            var line: Int? = null
            var elementIndex: Int = 0
        }

        private fun scanMethodSignals(
            sig: MethodSignature,
            hierarchy: HierarchyIndex,
        ): ScannedMethodSignals {
            val model = hierarchy.findMethod(sig) ?: return ScannedMethodSignals.EMPTY
            val writes = LinkedHashSet<ThreadLocalKey>()
            val selfInit = LinkedHashSet<ThreadLocalKey>()
            if (sig.name == "initialValue" &&
                sig.descriptor == "()Ljava/lang/Object;" &&
                sig.owner !in baseThreadLocalClasses &&
                "java/lang/ThreadLocal" in hierarchy.supertypesPlusSelf(sig.owner)
            ) {
                selfInit.add(ThreadLocalKey.Subclass(sig.owner))
            }
            val code =
                model.code().orElse(null)
                    ?: return ScannedMethodSignals(emptySet(), writes, emptyList(), emptyList(), false, selfInit)
            val elements = code.elementList()
            val state = ScanState(sig, hierarchy, elements, BytecodeLookupShared.collectJumpTargets(elements), writes, selfInit)
            for (idx in elements.indices) {
                state.elementIndex = idx
                inspectElement(elements[idx], state)
            }
            return ScannedMethodSignals(
                state.reads,
                state.writes,
                state.asyncCalls,
                state.poolCalls,
                state.hasFfi,
                state.selfInit,
                state.liveHandleFields,
            )
        }

        private fun inspectElement(
            el: CodeElement,
            state: ScanState,
        ) {
            when (el) {
                is LineNumber -> state.line = el.line()
                is LabelTarget -> if (el.label() in state.jumpTargets) state.stack.clear()
                is BranchInstruction, is TableSwitchInstruction, is LookupSwitchInstruction, is ReturnInstruction, is ThrowInstruction ->
                    state.stack.clear()
                is NewObjectInstruction -> {
                    val internal = el.className().asInternalName()
                    val isCustomTl =
                        internal !in baseThreadLocalClasses && "java/lang/ThreadLocal" in state.hierarchy.supertypesPlusSelf(internal)
                    val slot =
                        if (isCustomTl) {
                            ScopeStackSlot.ThreadLocalRef(
                                ThreadLocalKey.Subclass(internal),
                                hasInitialValueOverride(internal, state.hierarchy),
                            )
                        } else {
                            ScopeStackSlot.Other
                        }
                    state.stack.addLast(slot)
                }
                is ConstantInstruction -> {
                    inspectConstDesc(el.constantValue(), state, HashSet(), 0)
                    repeat(el.typeKind().slotSize()) { state.stack.addLast(ScopeStackSlot.Other) }
                }
                is FieldInstruction -> handleField(el, state)
                is InvokeDynamicInstruction -> {
                    inspectConstDesc(el.bootstrapMethod(), state, HashSet(), 0)
                    el.bootstrapArgs().forEach { inspectConstDesc(it, state, HashSet(), 0) }
                    el.typeSymbol().parameterList().forEach { p -> repeat(TypeKind.from(p).slotSize()) { state.stack.removeLastOrNull() } }
                    repeat(TypeKind.from(el.typeSymbol().returnType()).slotSize()) { state.stack.addLast(ScopeStackSlot.Other) }
                }
                is InvokeInstruction -> handleInvoke(el, state)
                else -> ScopeStackOps.applyValueElement(el, state.stack)
            }
        }

        private fun inspectConstDesc(
            value: Any?,
            state: ScanState,
            visited: MutableSet<Any>,
            depth: Int,
        ) {
            if (value == null || depth > MAX_CONST_DESC_DEPTH || !visited.add(value)) return
            if (value is DynamicConstantDesc<*>) {
                inspectConstDesc(value.bootstrapMethod(), state, visited, depth + 1)
                value.bootstrapArgsList().forEach { inspectConstDesc(it, state, visited, depth + 1) }
            } else if (value is DirectMethodHandleDesc && value.owner().descriptorString().let { it.startsWith('L') && it.endsWith(';') }) {
                val owner = BytecodeLookupShared.descriptorToInternal(value.owner().descriptorString())
                when (value.kind()) {
                    Kind.GETTER, Kind.STATIC_GETTER -> recordLiveHandleField(owner, value.methodName(), value.lookupDescriptor(), state)
                    Kind.SETTER, Kind.STATIC_SETTER -> Unit
                    else -> {
                        val target = MethodSignature(owner, value.methodName(), value.lookupDescriptor())
                        if (target.owner == "java/lang/ScopedValue") {
                            recordScopedValueCall(target.name, receiver = null, firstArg = null, state = state)
                        } else {
                            recordThreadLocalCall(target, receiver = null, state = state)
                        }
                        recordCallTargets(target, state)
                    }
                }
            }
        }

        private fun handleInvoke(
            el: InvokeInstruction,
            state: ScanState,
        ) {
            val callee = MethodSignature(el.owner().asInternalName(), el.name().stringValue(), el.typeSymbol().descriptorString())
            val isStatic = el.opcode().name == "INVOKESTATIC"
            val (receiverSlot, firstArgSlot) = ScopeStackOps.applyDescriptorDelta(el.typeSymbol(), !isStatic, state.stack)
            if (callee.owner == "java/lang/ScopedValue") {
                recordScopedValueCall(callee.name, receiverSlot, firstArgSlot, state)
            } else {
                recordThreadLocalCall(callee, receiverSlot, state)
            }
            if (callee.owner == "java/lang/ThreadLocal" && callee.name == "withInitial") {
                state.stack.addLast(ScopeStackSlot.WithInitialResult)
            } else {
                repeat(TypeKind.from(el.typeSymbol().returnType()).slotSize()) { state.stack.addLast(ScopeStackSlot.Other) }
            }
            val prev = BytecodeLookupShared.prevRealInstruction(state.elements, state.elementIndex, state.jumpTargets)
            val isBoolLastParam =
                el
                    .typeSymbol()
                    .parameterList()
                    .lastOrNull()
                    ?.descriptorString() == "Z"
            val sequentialStream =
                callee.owner == "java/util/stream/StreamSupport" &&
                    isBoolLastParam &&
                    (prev as? ConstantInstruction)?.constantValue()?.equals(0) == true
            recordCallTargets(callee, state, sequentialStream)
        }

        private fun recordScopedValueCall(
            methodName: String,
            receiver: ScopeStackSlot?,
            firstArg: ScopeStackSlot?,
            state: ScanState,
        ) {
            val fallback = ThreadLocalKey.ScopedValueOwner(state.sig.owner)
            when (methodName) {
                in scopedValueReadMethods -> {
                    val key = (receiver as? ScopeStackSlot.ScopedValueRef)?.key ?: fallback
                    state.reads.add(ThreadLocalReadWitness(key, state.sig, state.line))
                }
                "where" ->
                    state.writes.add((firstArg as? ScopeStackSlot.ScopedValueRef)?.key ?: fallback)
            }
        }

        private fun recordCallTargets(
            callee: MethodSignature,
            state: ScanState,
            sequentialStream: Boolean = false,
        ) {
            val supers = state.hierarchy.supertypesPlusSelf(callee.owner)
            if (!state.skipHandoffs) {
                if (!sequentialStream && isAsyncHandoff(callee, supers)) {
                    state.asyncCalls.add(MethodCallWitness(state.sig, state.line, callee))
                }
                if (supers.any { sup -> "$sup#${callee.name}" in poolCheckoutPairs }) {
                    state.poolCalls.add(MethodCallWitness(state.sig, state.line, callee))
                }
            }
            if ((callee.name == "downcallHandle" || callee.name == "upcallStub") && "java/lang/foreign/Linker" in supers) {
                state.hasFfi = true
            }
        }

        private fun hasInitialValueOverride(
            internalName: String,
            hierarchy: HierarchyIndex,
        ): Boolean =
            hierarchy.supertypesPlusSelf(internalName).any { cls ->
                cls !in baseThreadLocalClasses &&
                    hierarchy.findMethod(MethodSignature(cls, "initialValue", "()Ljava/lang/Object;")) != null
            }

        private fun handleField(
            el: FieldInstruction,
            state: ScanState,
        ) {
            val fieldOwner = el.owner().asInternalName()
            val fieldName = el.name().stringValue()
            val desc = el.typeSymbol().descriptorString()
            val slotSize = TypeKind.fromDescriptor(desc).slotSize()
            val op = el.opcode().name
            val key =
                if (op.endsWith("STATIC")) {
                    ThreadLocalKey.StaticField(fieldOwner, fieldName)
                } else {
                    ThreadLocalKey.InstanceField(fieldOwner, fieldName)
                }
            if (op.startsWith("GET")) {
                handleFieldGet(op, desc, slotSize, key, state)
                recordLiveHandleField(fieldOwner, fieldName, desc, state)
            } else {
                var value: ScopeStackSlot? = null
                repeat(slotSize) { value = state.stack.removeLastOrNull() }
                if (op == "PUTFIELD") state.stack.removeLastOrNull()
                val tlInternal = desc.takeIf { it.startsWith('L') }?.let { it.substring(1, it.length - 1) }
                val isSelfInit =
                    value is ScopeStackSlot.WithInitialResult ||
                        (value as? ScopeStackSlot.ThreadLocalRef)?.selfInitializing == true
                if (isSelfInit && tlInternal != null && "java/lang/ThreadLocal" in state.hierarchy.supertypesPlusSelf(tlInternal)) {
                    state.selfInit.add(key)
                }
            }
        }

        private fun handleFieldGet(
            op: String,
            desc: String,
            slotSize: Int,
            key: ThreadLocalKey,
            state: ScanState,
        ) {
            if (op == "GETFIELD") state.stack.removeLastOrNull()
            val refInternal = desc.takeIf { it.startsWith('L') }?.let { it.substring(1, it.length - 1) }
            when {
                refInternal == "java/lang/ScopedValue" -> state.stack.addLast(ScopeStackSlot.ScopedValueRef(key))
                refInternal != null && "java/lang/ThreadLocal" in state.hierarchy.supertypesPlusSelf(refInternal) -> {
                    val selfInit = refInternal !in baseThreadLocalClasses && hasInitialValueOverride(refInternal, state.hierarchy)
                    if (selfInit) state.selfInit.add(key)
                    state.stack.addLast(ScopeStackSlot.ThreadLocalRef(key, selfInit))
                }
                else -> repeat(slotSize) { state.stack.addLast(ScopeStackSlot.Other) }
            }
        }

        private fun recordLiveHandleField(
            fieldOwner: String,
            fieldName: String,
            desc: String,
            state: ScanState,
        ) {
            if (state.skipHandoffs || (fieldOwner == "java/lang/System" && fieldName in systemStdStreams)) return
            val (internalType, matchedHandle) = ScopeSignatureInspector.matchLiveHandleType(desc, state.hierarchy) ?: return
            state.liveHandleFields.add(LiveHandleFieldWitness(state.sig, state.line, fieldOwner, fieldName, internalType, matchedHandle))
        }

        private fun recordThreadLocalCall(
            callee: MethodSignature,
            receiver: ScopeStackSlot?,
            state: ScanState,
        ) {
            val skipWithInitial =
                (callee.owner == "java/lang/ThreadLocal" && callee.name == "withInitial") ||
                    (receiver is ScopeStackSlot.WithInitialResult && callee.name != "set")
            if (skipWithInitial || "java/lang/ThreadLocal" !in state.hierarchy.supertypesPlusSelf(callee.owner)) return
            val fallbackKey =
                if (callee.owner !in baseThreadLocalClasses) {
                    ThreadLocalKey.Subclass(callee.owner)
                } else {
                    ThreadLocalKey.InstanceOwner(state.sig.owner)
                }
            val key = (receiver as? ScopeStackSlot.ThreadLocalRef)?.key ?: fallbackKey
            when (callee.name) {
                "get" ->
                    if (refGetterRegex.matches(callee.descriptor)) state.reads.add(ThreadLocalReadWitness(key, state.sig, state.line))
                "set" ->
                    if (refSetterRegex.matches(callee.descriptor)) state.writes.add(key)
            }
        }

        private fun isAsyncHandoff(
            callee: MethodSignature,
            supers: Set<String>,
        ): Boolean {
            val name = callee.name
            val isScheduled =
                name.startsWith("schedule") &&
                    ("java/util/Timer" in supers || "java/util/concurrent/ScheduledExecutorService" in supers)
            val isAsyncStage =
                name.endsWith("Async") &&
                    ("java/util/concurrent/CompletableFuture" in supers || "java/util/concurrent/CompletionStage" in supers)
            return supers.any { sup -> "$sup#$name" in asyncExactPairs } ||
                (name == "start" && supers.any { it in threadBuilderClasses }) ||
                isScheduled ||
                isAsyncStage ||
                (name !in asyncChannelBenignMethods && supers.any { it in asyncChannelClasses })
        }
    }
}
