package io.mazewall.sbob.core.internal

import io.mazewall.sbob.core.ClasspathUniverse
import io.mazewall.sbob.core.MethodSignature
import io.mazewall.sbob.core.SnapshotUniverse
import java.lang.classfile.Attributes
import java.lang.classfile.CodeElement
import java.lang.classfile.Instruction
import java.lang.classfile.Label
import java.lang.classfile.instruction.BranchInstruction
import java.lang.classfile.instruction.ConstantInstruction
import java.lang.classfile.instruction.ExceptionCatch
import java.lang.classfile.instruction.FieldInstruction
import java.lang.classfile.instruction.InvokeDynamicInstruction
import java.lang.classfile.instruction.InvokeInstruction
import java.lang.classfile.instruction.LabelTarget
import java.lang.classfile.instruction.LineNumber
import java.lang.classfile.instruction.LoadInstruction
import java.lang.classfile.instruction.LookupSwitchInstruction
import java.lang.classfile.instruction.NewObjectInstruction
import java.lang.classfile.instruction.StackInstruction
import java.lang.classfile.instruction.TableSwitchInstruction
import java.lang.classfile.instruction.TypeCheckInstruction
import java.lang.constant.MethodTypeDesc

// @ref: docs/architecture/proposal-sbob-scope-suitability.md

internal sealed interface ThreadLocalKey {
    data class StaticField(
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

internal data class ScannedMethodSignals(
    val threadLocalReads: Set<ThreadLocalReadWitness>,
    val threadLocalWrites: Set<ThreadLocalKey>,
    val asyncCalls: List<MethodCallWitness>,
    val poolCalls: List<MethodCallWitness>,
    val hasFfiDowncall: Boolean,
    val selfInitializingThreadLocals: Set<ThreadLocalKey> = emptySet(),
) {
    companion object {
        val EMPTY: ScannedMethodSignals =
            ScannedMethodSignals(emptySet(), emptySet(), emptyList(), emptyList(), hasFfiDowncall = false)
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
        private val baseThreadLocalClasses = setOf("java/lang/ThreadLocal", "java/lang/InheritableThreadLocal")
        private val asyncExecutorMethods = setOf("submit", "invokeAll", "invokeAny")
        private val forkJoinPoolMethods = setOf("execute", "submit", "invoke", "externalPush")
        private val threadBuilderClasses =
            setOf(
                "java/lang/Thread\$Builder",
                "java/lang/Thread\$Builder\$OfPlatform",
                "java/lang/Thread\$Builder\$OfVirtual",
            )
        private val poolCheckoutPairs =
            setOf(
                "javax/sql/DataSource#getConnection",
                "javax/sql/ConnectionPoolDataSource#getPooledConnection",
                "javax/sql/XADataSource#getXAConnection",
                "java/net/http/HttpClient#send",
                "java/net/http/HttpClient#sendAsync",
            )

        private sealed interface StackSlot {
            data object Other : StackSlot

            data class ThreadLocalRef(
                val key: ThreadLocalKey,
                val selfInitializing: Boolean = false,
            ) : StackSlot

            data object WithInitialResult : StackSlot
        }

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
            for (el in elements) {
                when (el) {
                    is LabelTarget -> labelBci[el.label()] = bci
                    is Instruction -> bci += el.sizeInBytes()
                    else -> Unit
                }
            }
            val loopSpans = collectBackwardLoopSpans(elements, labelBci)
            if (loopSpans.isEmpty()) {
                return
            }
            var line: Int? = null
            bci = 0
            for (el in elements) {
                when (el) {
                    is LineNumber -> line = el.line()
                    is InvokeInstruction -> {
                        if (loopSpans.any { bci in it }) {
                            val declared =
                                MethodSignature(
                                    el.owner().asInternalName(),
                                    el.name().stringValue(),
                                    el.typeSymbol().descriptorString(),
                                )
                            val witness = MethodCallWitness(caller, line, declared)
                            out.computeIfAbsent(declared) { mutableListOf() }.add(witness)
                            for (resolved in callEdges[declared].orEmpty()) {
                                out.computeIfAbsent(resolved) { mutableListOf() }.add(witness)
                            }
                        }
                        bci += el.sizeInBytes()
                    }
                    is Instruction -> bci += el.sizeInBytes()
                    else -> Unit
                }
            }
        }

        private fun collectBackwardLoopSpans(
            elements: List<CodeElement>,
            labelBci: Map<Label, Int>,
        ): List<IntRange> {
            val spans = mutableListOf<IntRange>()
            var bci = 0
            for (el in elements) {
                when (el) {
                    is BranchInstruction -> recordIfBackward(labelBci[el.target()], bci, spans)
                    is TableSwitchInstruction -> {
                        recordIfBackward(labelBci[el.defaultTarget()], bci, spans)
                        el.cases().forEach { recordIfBackward(labelBci[it.target()], bci, spans) }
                    }
                    is LookupSwitchInstruction -> {
                        recordIfBackward(labelBci[el.defaultTarget()], bci, spans)
                        el.cases().forEach { recordIfBackward(labelBci[it.target()], bci, spans) }
                    }
                    else -> Unit
                }
                if (el is Instruction) {
                    bci += el.sizeInBytes()
                }
            }
            return spans
        }

        private fun recordIfBackward(
            targetBci: Int?,
            branchBci: Int,
            spans: MutableList<IntRange>,
        ) {
            if (targetBci != null && targetBci < branchBci) {
                spans.add(targetBci..branchBci)
            }
        }

        private class ScanState(
            val sig: MethodSignature,
            val hierarchy: HierarchyIndex,
            val writes: MutableSet<ThreadLocalKey>,
            val selfInit: MutableSet<ThreadLocalKey>,
        ) {
            val reads = LinkedHashSet<ThreadLocalReadWitness>()
            val asyncCalls = mutableListOf<MethodCallWitness>()
            val poolCalls = mutableListOf<MethodCallWitness>()
            val stack = ArrayDeque<StackSlot>()
            val skipHandoffs: Boolean = sig.owner.startsWith("io/mazewall/sbob/")
            var hasFfi: Boolean = false
            var line: Int? = null

            fun toResult(): ScannedMethodSignals = ScannedMethodSignals(reads, writes, asyncCalls, poolCalls, hasFfi, selfInit)
        }

        private fun scanMethodSignals(
            sig: MethodSignature,
            hierarchy: HierarchyIndex,
        ): ScannedMethodSignals {
            val model = hierarchy.findMethod(sig) ?: return ScannedMethodSignals.EMPTY
            val writes = LinkedHashSet<ThreadLocalKey>()
            val selfInit = LinkedHashSet<ThreadLocalKey>()
            if (isCustomThreadLocalInitialValue(sig, hierarchy)) {
                val key = ThreadLocalKey.Subclass(sig.owner)
                writes.add(key)
                selfInit.add(key)
            }
            val code = model.code().orElse(null) ?: return ScannedMethodSignals(emptySet(), writes, emptyList(), emptyList(), false, selfInit)
            val state = ScanState(sig, hierarchy, writes, selfInit)
            for (el in code.elementList()) {
                inspectElement(el, state)
            }
            return state.toResult()
        }

        private fun inspectElement(
            el: CodeElement,
            state: ScanState,
        ) {
            when (el) {
                is LineNumber -> state.line = el.line()
                is LabelTarget, is ExceptionCatch, is BranchInstruction, is TableSwitchInstruction, is LookupSwitchInstruction -> state.stack.clear()
                is NewObjectInstruction -> state.stack.addLast(newSlotForClass(el.className().asInternalName(), state.hierarchy))
                is LoadInstruction, is ConstantInstruction -> state.stack.addLast(StackSlot.Other)
                is TypeCheckInstruction ->
                    if (el.opcode().name == "INSTANCEOF") {
                        state.stack.removeLastOrNull()
                        state.stack.addLast(StackSlot.Other)
                    }
                is StackInstruction -> applyStackOp(el, state.stack)
                is FieldInstruction -> handleField(el, state.stack, state.writes, state.selfInit, state.hierarchy)
                is InvokeDynamicInstruction -> applyDescriptorStackDelta(el.typeSymbol(), hasReceiver = false, stack = state.stack)
                is InvokeInstruction -> handleInvoke(el, state)
                else -> Unit
            }
        }

        private fun handleInvoke(
            el: InvokeInstruction,
            state: ScanState,
        ) {
            val callee =
                MethodSignature(
                    el.owner().asInternalName(),
                    el.name().stringValue(),
                    el.typeSymbol().descriptorString(),
                )
            val isStatic = el.opcode().name == "INVOKESTATIC"
            val receiverSlot = peekAndPopInvoke(el.typeSymbol().parameterCount(), isStatic, state.stack)
            recordThreadLocalCall(state.sig, callee, receiverSlot, state.line, state.reads, state.writes, state.hierarchy)
            pushInvokeReturn(el, callee, state.stack)
            if (!state.skipHandoffs) {
                recordHandoffOrPool(callee, state)
            }
            if (callee.owner == "java/lang/foreign/Linker" && callee.name == "downcallHandle") {
                state.hasFfi = true
            }
        }

        private fun pushInvokeReturn(
            el: InvokeInstruction,
            callee: MethodSignature,
            stack: ArrayDeque<StackSlot>,
        ) {
            if (isWithInitialCall(callee)) {
                stack.addLast(StackSlot.WithInitialResult)
            } else if (el.typeSymbol().returnType().descriptorString() != "V") {
                stack.addLast(StackSlot.Other)
            }
        }

        private fun recordHandoffOrPool(
            callee: MethodSignature,
            state: ScanState,
        ) {
            if (isAsyncHandoff(callee, state.hierarchy)) {
                state.asyncCalls.add(MethodCallWitness(state.sig, state.line, callee))
            }
            if (isPoolCheckout(callee, state.hierarchy)) {
                state.poolCalls.add(MethodCallWitness(state.sig, state.line, callee))
            }
        }

        private fun isCustomThreadLocalInitialValue(
            sig: MethodSignature,
            hierarchy: HierarchyIndex,
        ): Boolean =
            sig.name == "initialValue" &&
                sig.descriptor == "()Ljava/lang/Object;" &&
                sig.owner !in baseThreadLocalClasses &&
                "java/lang/ThreadLocal" in hierarchy.supertypesPlusSelf(sig.owner)

        private fun hasInitialValueOverride(
            internalName: String,
            hierarchy: HierarchyIndex,
        ): Boolean =
            hierarchy.supertypesPlusSelf(internalName).any { cls ->
                cls !in baseThreadLocalClasses &&
                    hierarchy.findMethod(MethodSignature(cls, "initialValue", "()Ljava/lang/Object;")) != null
            }

        private fun newSlotForClass(
            internalName: String,
            hierarchy: HierarchyIndex,
        ): StackSlot =
            if (internalName !in baseThreadLocalClasses && "java/lang/ThreadLocal" in hierarchy.supertypesPlusSelf(internalName)) {
                StackSlot.ThreadLocalRef(
                    key = ThreadLocalKey.Subclass(internalName),
                    selfInitializing = hasInitialValueOverride(internalName, hierarchy),
                )
            } else {
                StackSlot.Other
            }

        private fun isSelfInitializingSlot(slot: StackSlot?): Boolean = slot is StackSlot.WithInitialResult || (slot is StackSlot.ThreadLocalRef && slot.selfInitializing)

        private fun applyStackOp(
            el: StackInstruction,
            stack: ArrayDeque<StackSlot>,
        ) {
            when (el.opcode().name) {
                "DUP" -> stack.lastOrNull()?.let { stack.addLast(it) }
                "POP" -> stack.removeLastOrNull()
                "POP2" -> {
                    stack.removeLastOrNull()
                    stack.removeLastOrNull()
                }
                else -> Unit
            }
        }

        private fun handleField(
            el: FieldInstruction,
            stack: ArrayDeque<StackSlot>,
            writes: MutableSet<ThreadLocalKey>,
            selfInit: MutableSet<ThreadLocalKey>,
            hierarchy: HierarchyIndex,
        ) {
            val fieldOwner = el.owner().asInternalName()
            val fieldName = el.name().stringValue()
            val desc = el.typeSymbol().descriptorString()
            val isTlField = isThreadLocalDescriptor(desc, hierarchy)
            when (el.opcode().name) {
                "GETSTATIC" ->
                    stack.addLast(
                        if (isTlField) StackSlot.ThreadLocalRef(ThreadLocalKey.StaticField(fieldOwner, fieldName)) else StackSlot.Other,
                    )
                "GETFIELD" -> {
                    stack.removeLastOrNull()
                    stack.addLast(
                        if (isTlField) StackSlot.ThreadLocalRef(resolveInstanceFieldKey(desc, fieldOwner, hierarchy)) else StackSlot.Other,
                    )
                }
                "PUTSTATIC" -> {
                    val value = stack.removeLastOrNull()
                    if (isTlField && isSelfInitializingSlot(value)) {
                        val key = ThreadLocalKey.StaticField(fieldOwner, fieldName)
                        writes.add(key)
                        selfInit.add(key)
                    }
                }
                "PUTFIELD" -> {
                    val value = stack.removeLastOrNull()
                    stack.removeLastOrNull()
                    if (isTlField && isSelfInitializingSlot(value)) {
                        val key = resolveInstanceFieldKey(desc, fieldOwner, hierarchy)
                        writes.add(key)
                        selfInit.add(key)
                    }
                }
            }
        }

        private fun resolveInstanceFieldKey(
            desc: String,
            owner: String,
            hierarchy: HierarchyIndex,
        ): ThreadLocalKey {
            val internal = if (desc.startsWith('L') && desc.endsWith(';')) desc.substring(1, desc.length - 1) else null
            return if (internal != null && internal !in baseThreadLocalClasses && "java/lang/ThreadLocal" in hierarchy.supertypesPlusSelf(internal)) {
                ThreadLocalKey.Subclass(internal)
            } else {
                ThreadLocalKey.InstanceOwner(owner)
            }
        }

        private fun isThreadLocalDescriptor(
            desc: String,
            hierarchy: HierarchyIndex,
        ): Boolean {
            if (!desc.startsWith('L') || !desc.endsWith(';')) return false
            val internal = desc.substring(1, desc.length - 1)
            return "java/lang/ThreadLocal" in hierarchy.supertypesPlusSelf(internal)
        }

        private fun applyDescriptorStackDelta(
            type: MethodTypeDesc,
            hasReceiver: Boolean,
            stack: ArrayDeque<StackSlot>,
        ) {
            repeat(type.parameterCount() + if (hasReceiver) 1 else 0) {
                stack.removeLastOrNull()
            }
            if (type.returnType().descriptorString() != "V") {
                stack.addLast(StackSlot.Other)
            }
        }

        private fun peekAndPopInvoke(
            paramCount: Int,
            isStatic: Boolean,
            stack: ArrayDeque<StackSlot>,
        ): StackSlot? {
            repeat(paramCount) { stack.removeLastOrNull() }
            return if (isStatic) null else stack.removeLastOrNull()
        }

        private fun recordThreadLocalCall(
            caller: MethodSignature,
            callee: MethodSignature,
            receiver: StackSlot?,
            line: Int?,
            reads: MutableSet<ThreadLocalReadWitness>,
            writes: MutableSet<ThreadLocalKey>,
            hierarchy: HierarchyIndex,
        ) {
            if (isWithInitialCall(callee) || receiver is StackSlot.WithInitialResult) {
                return
            }
            if ("java/lang/ThreadLocal" !in hierarchy.supertypesPlusSelf(callee.owner)) {
                return
            }
            val key =
                (receiver as? StackSlot.ThreadLocalRef)?.key
                    ?: if (callee.owner !in baseThreadLocalClasses) {
                        ThreadLocalKey.Subclass(callee.owner)
                    } else {
                        ThreadLocalKey.InstanceOwner(caller.owner)
                    }
            when {
                callee.name == "get" && callee.descriptor == "()Ljava/lang/Object;" ->
                    reads.add(ThreadLocalReadWitness(key, caller, line))
                callee.name == "set" && callee.descriptor == "(Ljava/lang/Object;)V" ->
                    writes.add(key)
            }
        }

        private fun isWithInitialCall(callee: MethodSignature): Boolean = callee.owner == "java/lang/ThreadLocal" && callee.name == "withInitial"

        private fun isAsyncHandoff(
            callee: MethodSignature,
            hierarchy: HierarchyIndex,
        ): Boolean =
            isThreadStartCall(callee) ||
                isExecutorOrForkJoinAsync(callee, hierarchy.supertypesPlusSelf(callee.owner))

        private fun isThreadStartCall(callee: MethodSignature): Boolean =
            (callee.owner == "java/lang/Thread" && (callee.name == "start" || callee.name == "startVirtualThread")) ||
                (callee.owner in threadBuilderClasses && callee.name == "start")

        private fun isExecutorOrForkJoinAsync(
            callee: MethodSignature,
            supers: Set<String>,
        ): Boolean =
            ("java/util/concurrent/Executor" in supers && callee.name == "execute") ||
                ("java/util/concurrent/ExecutorService" in supers && callee.name in asyncExecutorMethods) ||
                ("java/util/concurrent/ScheduledExecutorService" in supers && callee.name.startsWith("schedule")) ||
                ("java/util/concurrent/ForkJoinPool" in supers && callee.name in forkJoinPoolMethods) ||
                ("java/util/concurrent/ForkJoinTask" in supers && callee.name == "fork") ||
                isCompletableFutureAsync(callee, supers)

        private fun isCompletableFutureAsync(
            callee: MethodSignature,
            supers: Set<String>,
        ): Boolean =
            ("java/util/concurrent/CompletableFuture" in supers || "java/util/concurrent/CompletionStage" in supers) &&
                (callee.name == "runAsync" || callee.name == "supplyAsync" || callee.name.endsWith("Async"))

        private fun isPoolCheckout(
            callee: MethodSignature,
            hierarchy: HierarchyIndex,
        ): Boolean {
            val supers = hierarchy.supertypesPlusSelf(callee.owner)
            return supers.any { sup -> "$sup#${callee.name}" in poolCheckoutPairs }
        }
    }
}
