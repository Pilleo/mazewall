package dev.mazewall.sbob.core.internal

import dev.mazewall.sbob.core.MethodSignature
import java.lang.classfile.CodeElement
import java.lang.classfile.Label
import java.lang.classfile.Opcode
import java.lang.classfile.PseudoInstruction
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
import java.lang.constant.ClassDesc

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Extracts statically determinable interface tuples from reachable `java/lang/reflect/Proxy`
 * call sites (`newProxyInstance` and `getProxyClass`) via intra-procedural JVMS stack simulation
 * plus `<clinit>` static `Class<?>[]` constant propagation, failing closed on dynamic inputs.
 */
internal object StaticProxyTupleExtractor {
    private const val MAX_ARRAY_LEN = 16
    private const val MAX_TUPLES_PER_SITE = 16
    private const val PROXY_OWNER = "java/lang/reflect/Proxy"
    private const val CLASS_INTERNAL = "java/lang/Class"
    private const val CLASS_ARRAY_DESC = "[Ljava/lang/Class;"

    private val unaryOpcodes = setOf(Opcode.INEG, Opcode.LNEG, Opcode.FNEG, Opcode.DNEG, Opcode.ARRAYLENGTH)
    private val oneArgBranches = setOf(
        Opcode.IFEQ,
        Opcode.IFNE,
        Opcode.IFLT,
        Opcode.IFGE,
        Opcode.IFGT,
        Opcode.IFLE,
        Opcode.IFNULL,
        Opcode.IFNONNULL,
    )
    private val nonWideComparisonOpcodes = setOf(Opcode.LCMP, Opcode.FCMPL, Opcode.FCMPG, Opcode.DCMPL, Opcode.DCMPG)

    private sealed interface AbsVal {
        data object Unknown : AbsVal

        data object WideUnknown : AbsVal

        data class IntConst(
            val value: Int,
        ) : AbsVal

        data class ClassSet(
            val names: Set<String>,
        ) : AbsVal

        data class ClassArray(
            val slots: MutableList<Set<String>?>,
        ) : AbsVal
    }

    private class AnalysisState(
        val hierarchy: HierarchyIndex,
        val staticCache: MutableMap<String, Map<String, List<Set<String>>>> = HashMap(),
        val activeClinits: MutableSet<String> = HashSet(),
    )

    private class SimEnv(
        private val reassignedSlots: Set<Int>,
    ) {
        private val stack = ArrayList<AbsVal>()
        private val locals = HashMap<Int, AbsVal>()

        fun push(value: AbsVal) {
            stack.add(value)
        }

        @IgnorableReturnValue
        fun pop(): AbsVal = if (stack.isEmpty()) AbsVal.Unknown else stack.removeAt(stack.lastIndex)

        fun popCount(n: Int) {
            repeat(n) { pop() }
        }

        fun clearStack() {
            stack.clear()
        }

        fun peekFromTop(offsetFromTop: Int): AbsVal? {
            val idx = stack.lastIndex - offsetFromTop
            return if (idx in stack.indices) stack[idx] else null
        }

        fun loadLocal(
            slot: Int,
            typeKind: TypeKind,
        ) {
            val v = locals[slot]
            val result =
                when {
                    v == null && (typeKind == TypeKind.LONG || typeKind == TypeKind.DOUBLE) -> AbsVal.WideUnknown
                    v == null -> AbsVal.Unknown
                    slot in reassignedSlots && isTrackableLocal(v) -> AbsVal.Unknown
                    else -> v
                }
            push(result)
        }

        fun storeLocal(slot: Int) {
            val value = pop()
            locals[slot] = if (slot in reassignedSlots && isTrackableLocal(value)) AbsVal.Unknown else value
        }

        private fun isTrackableLocal(v: AbsVal): Boolean = v is AbsVal.IntConst || v is AbsVal.ClassSet || v is AbsVal.ClassArray

        fun handleStackOp(opcode: Opcode) {
            when {
                opcode == Opcode.POP -> pop()
                opcode == Opcode.POP2 -> popTwoWord()
                opcode == Opcode.DUP -> push(stack.lastOrNull() ?: AbsVal.Unknown)
                opcode == Opcode.DUP_X1 -> dupX1()
                opcode == Opcode.DUP_X2 -> dupX2()
                opcode == Opcode.DUP2 -> dupTwoWord()
                opcode == Opcode.SWAP -> swapTop()
                opcode == Opcode.DUP2_X1 -> dup2X1()
                opcode == Opcode.DUP2_X2 -> dup2X2()
            }
        }

        private fun dup2X1() {
            val v1 = pop()
            if (v1 is AbsVal.WideUnknown) {
                val v2 = pop()
                push(v1)
                push(v2)
                push(v1)
            } else {
                val v2 = pop()
                val v3 = pop()
                push(v2)
                push(v1)
                push(v3)
                push(v2)
                push(v1)
            }
        }

        private fun dup2X2() {
            val v1 = pop()
            val v2 = pop()
            when {
                v1 is AbsVal.WideUnknown && v2 is AbsVal.WideUnknown -> {
                    push(v1)
                    push(v2)
                    push(v1)
                }
                v1 is AbsVal.WideUnknown -> {
                    val v3 = pop()
                    push(v1)
                    push(v3)
                    push(v2)
                    push(v1)
                }
                else -> dup2X2NarrowTop(v1, v2)
            }
        }

        private fun dup2X2NarrowTop(
            v1: AbsVal,
            v2: AbsVal,
        ) {
            val v3 = pop()
            if (v3 is AbsVal.WideUnknown) {
                push(v2)
                push(v1)
                push(v3)
                push(v2)
                push(v1)
            } else {
                val v4 = pop()
                push(v2)
                push(v1)
                push(v4)
                push(v3)
                push(v2)
                push(v1)
            }
        }

        private fun popTwoWord() {
            val top = pop()
            if (top !is AbsVal.WideUnknown) {
                pop()
            }
        }

        private fun dupX1() {
            val a = pop()
            val b = pop()
            push(a)
            push(b)
            push(a)
        }

        private fun dupX2() {
            val a = pop()
            val b = pop()
            if (b is AbsVal.WideUnknown) {
                push(a)
                push(b)
                push(a)
            } else {
                val c = pop()
                push(a)
                push(c)
                push(b)
                push(a)
            }
        }

        private fun dupTwoWord() {
            val a = pop()
            if (a is AbsVal.WideUnknown) {
                push(a)
                push(a)
            } else {
                val b = pop()
                push(b)
                push(a)
                push(b)
                push(a)
            }
        }

        private fun swapTop() {
            val a = pop()
            val b = pop()
            push(a)
            push(b)
        }
    }

    fun collectIfProxyCall(
        callee: MethodSignature,
        elements: List<CodeElement>,
        callIndex: Int,
        hierarchy: HierarchyIndex,
        out: MutableSet<List<String>>,
    ) {
        if (callee.owner != PROXY_OWNER) {
            return
        }
        val argOffset =
            when (callee.name) {
                "newProxyInstance" -> 1
                "getProxyClass" -> 0
                else -> return
            }
        val arg = simulateUntilCall(elements, callIndex, argOffset, AnalysisState(hierarchy))
        val array = arg as? AbsVal.ClassArray ?: return
        emitCartesianTuples(array.slots, out)
    }

    private const val MAX_CLINIT_DEPTH = 16

    private class ClinitContext(
        val owner: String,
        val finalStaticFields: Set<String>,
        val recordedStatics: MutableMap<String, List<Set<String>>> = HashMap(),
        val poisonedStatics: MutableSet<String> = HashSet(),
    )

    private fun simulateUntilCall(
        elements: List<CodeElement>,
        callIndex: Int,
        argOffsetFromTop: Int,
        state: AnalysisState,
    ): AbsVal? {
        val env = SimEnv(collectReassignedSlots(elements))
        val catchLabels = collectCatchLabels(elements)
        for (idx in 0..callIndex) {
            val el = elements[idx]
            if (idx == callIndex) {
                return env.peekFromTop(argOffsetFromTop)
            }
            stepElement(el, env, state, catchLabels, clinitCtx = null)
        }
        return null
    }

    private fun resolveClassInitStatics(
        owner: String,
        state: AnalysisState,
    ): Map<String, List<Set<String>>> {
        state.staticCache[owner]?.let { return it }
        if (state.activeClinits.size >= MAX_CLINIT_DEPTH || !state.activeClinits.add(owner)) {
            return emptyMap()
        }
        val recorded = HashMap<String, List<Set<String>>>()
        try {
            val clinitSig = state.hierarchy.resolveMethodHierarchy(owner, "<clinit>", "()V")
            val ownerModel = state.hierarchy.modelOf(owner)
            val model = clinitSig?.takeIf { it.owner == owner }?.let { state.hierarchy.findMethod(it) }
            val code = model?.code()?.orElse(null)
            if (ownerModel != null && code != null) {
                val finalStatics =
                    ownerModel
                        .fields()
                        .filter {
                            val mask = it.flags().flagsMask()
                            (mask and (java.lang.classfile.ClassFile.ACC_STATIC or java.lang.classfile.ClassFile.ACC_FINAL)) ==
                                (java.lang.classfile.ClassFile.ACC_STATIC or java.lang.classfile.ClassFile.ACC_FINAL)
                        }.mapTo(HashSet()) { it.fieldName().stringValue() }
                val clinitCtx = ClinitContext(owner, finalStatics, recorded)
                val elements = code.elementList()
                val env = SimEnv(collectReassignedSlots(elements))
                val catchLabels = collectCatchLabels(elements)
                for (el in elements) {
                    stepElement(el, env, state, catchLabels, clinitCtx = clinitCtx)
                }
            }
        } finally {
            state.activeClinits.remove(owner)
        }
        state.staticCache[owner] = recorded
        return recorded
    }

    private fun collectReassignedSlots(elements: List<CodeElement>): Set<Int> {
        val counts = HashMap<Int, Int>()
        val incremented = HashSet<Int>()
        for (el in elements) {
            if (el is StoreInstruction) {
                counts[el.slot()] = (counts[el.slot()] ?: 0) + 1
            } else if (el is IncrementInstruction) {
                incremented.add(el.slot())
            }
        }
        return (counts.filterValues { it > 1 }.keys + incremented).toSet()
    }

    private fun collectCatchLabels(elements: List<CodeElement>): Set<Label> = elements.filterIsInstance<ExceptionCatch>().mapTo(HashSet()) { it.handler() }

    private fun stepElement(
        el: CodeElement,
        env: SimEnv,
        state: AnalysisState,
        catchLabels: Set<Label>,
        clinitCtx: ClinitContext?,
    ) {
        when (el) {
            is LabelTarget -> if (el.label() in catchLabels) {
                env.clearStack()
                env.push(AbsVal.Unknown)
            }
            is PseudoInstruction -> Unit
            is ConstantInstruction -> stepConstant(el, env)
            is LoadInstruction -> env.loadLocal(el.slot(), el.typeKind())
            is StoreInstruction -> env.storeLocal(el.slot())
            is StackInstruction -> env.handleStackOp(el.opcode())
            is ArrayLoadInstruction -> stepArrayLoad(el, env)
            is ArrayStoreInstruction -> stepArrayStore(el, env)
            is FieldInstruction -> stepField(el, env, state, clinitCtx)
            else -> stepControlOrMisc(el, env)
        }
    }

    private fun stepConstant(
        el: ConstantInstruction,
        env: SimEnv,
    ) {
        val v: Any? = el.constantValue()
        val pushed =
            when {
                v is Int -> AbsVal.IntConst(v)
                v is ClassDesc && !v.isPrimitive -> AbsVal.ClassSet(setOf(BytecodeLookupHelpers.descriptorToInternal(v.descriptorString())))
                v is Long || v is Double -> AbsVal.WideUnknown
                else -> AbsVal.Unknown
            }
        env.push(pushed)
    }

    private fun stepArrayLoad(
        el: ArrayLoadInstruction,
        env: SimEnv,
    ) {
        val idx = env.pop()
        val arr = env.pop()
        val pushed =
            when {
                el.opcode() == Opcode.AALOAD && arr is AbsVal.ClassArray -> resolveArrayElement(arr, idx)
                el.typeKind() == TypeKind.LONG || el.typeKind() == TypeKind.DOUBLE -> AbsVal.WideUnknown
                else -> AbsVal.Unknown
            }
        env.push(pushed)
    }

    private fun resolveArrayElement(
        arr: AbsVal.ClassArray,
        idx: AbsVal,
    ): AbsVal =
        when {
            idx is AbsVal.IntConst && idx.value in arr.slots.indices -> arr.slots[idx.value]?.let(AbsVal::ClassSet) ?: AbsVal.Unknown
            arr.slots.all { it != null } -> AbsVal.ClassSet(arr.slots.flatMapTo(LinkedHashSet()) { it.orEmpty() })
            else -> AbsVal.Unknown
        }

    private fun stepArrayStore(
        el: ArrayStoreInstruction,
        env: SimEnv,
    ) {
        val value = env.pop()
        val idx = env.pop()
        val arr = env.pop()
        if (el.opcode() == Opcode.AASTORE && arr is AbsVal.ClassArray) {
            if (idx is AbsVal.IntConst && idx.value in arr.slots.indices) {
                arr.slots[idx.value] = if (value is AbsVal.ClassSet) value.names else null
            } else {
                arr.slots.fill(null)
            }
        }
    }

    private fun stepField(
        el: FieldInstruction,
        env: SimEnv,
        state: AnalysisState,
        clinitCtx: ClinitContext?,
    ) {
        val desc = el.typeSymbol().descriptorString()
        when (el.opcode()) {
            Opcode.GETSTATIC -> stepGetStatic(el, desc, env, state, clinitCtx)
            Opcode.PUTSTATIC -> stepPutStatic(el, desc, env, clinitCtx)
            Opcode.GETFIELD -> {
                env.pop()
                env.push(unknownForDescriptor(desc))
            }
            Opcode.PUTFIELD -> env.popCount(2)
            else -> Unit
        }
    }

    private fun stepGetStatic(
        el: FieldInstruction,
        desc: String,
        env: SimEnv,
        state: AnalysisState,
        clinitCtx: ClinitContext?,
    ) {
        if (desc == CLASS_ARRAY_DESC) {
            val fieldOwner = el.owner().asInternalName()
            val fieldName = el.name().stringValue()
            val slots =
                if (clinitCtx != null && fieldOwner == clinitCtx.owner) {
                    clinitCtx.recordedStatics[fieldName]
                } else {
                    resolveClassInitStatics(fieldOwner, state)[fieldName]
                }
            if (slots != null) {
                env.push(AbsVal.ClassArray(slots.toMutableList()))
                return
            }
        }
        env.push(unknownForDescriptor(desc))
    }

    private fun stepPutStatic(
        el: FieldInstruction,
        desc: String,
        env: SimEnv,
        clinitCtx: ClinitContext?,
    ) {
        val value = env.pop()
        if (clinitCtx == null || desc != CLASS_ARRAY_DESC) {
            return
        }
        val fieldOwner = el.owner().asInternalName()
        val fieldName = el.name().stringValue()
        if (fieldOwner != clinitCtx.owner || fieldName !in clinitCtx.finalStaticFields) {
            return
        }
        if (fieldName in clinitCtx.poisonedStatics) {
            clinitCtx.recordedStatics.remove(fieldName)
            return
        }
        if (value is AbsVal.ClassArray && value.slots.all { it != null } && fieldName !in clinitCtx.recordedStatics) {
            clinitCtx.recordedStatics[fieldName] = value.slots.mapNotNull { it }
        } else {
            clinitCtx.poisonedStatics.add(fieldName)
            clinitCtx.recordedStatics.remove(fieldName)
        }
    }

    private fun stepControlOrMisc(
        el: CodeElement,
        env: SimEnv,
    ) {
        if (stepAllocation(el, env)) return
        when (el) {
            is InvokeInstruction -> stepInvoke(el, env)
            is InvokeDynamicInstruction -> stepInvokeDynamic(el, env)
            is OperatorInstruction -> stepOperator(el, env)
            is ConvertInstruction -> stepConvert(el, env)
            is TypeCheckInstruction -> if (el.opcode() == Opcode.INSTANCEOF) {
                env.pop()
                env.push(AbsVal.Unknown)
            }
            is BranchInstruction -> stepBranch(el.opcode(), env)
            is ReturnInstruction, is ThrowInstruction -> env.clearStack()
            is TableSwitchInstruction, is LookupSwitchInstruction, is MonitorInstruction -> env.pop()
            else -> Unit
        }
    }

    private fun stepConvert(
        el: ConvertInstruction,
        env: SimEnv,
    ) {
        env.pop()
        val wide = el.toType() == TypeKind.LONG || el.toType() == TypeKind.DOUBLE
        env.push(if (wide) AbsVal.WideUnknown else AbsVal.Unknown)
    }

    private fun stepAllocation(
        el: CodeElement,
        env: SimEnv,
    ): Boolean =
        when (el) {
            is NewReferenceArrayInstruction -> {
                stepNewRefArray(el, env)
                true
            }
            is NewObjectInstruction -> {
                env.push(AbsVal.Unknown)
                true
            }
            is NewPrimitiveArrayInstruction -> {
                env.pop()
                env.push(AbsVal.Unknown)
                true
            }
            is NewMultiArrayInstruction -> {
                env.popCount(el.dimensions())
                env.push(AbsVal.Unknown)
                true
            }
            else -> false
        }

    private fun stepNewRefArray(
        el: NewReferenceArrayInstruction,
        env: SimEnv,
    ) {
        val count = env.pop()
        if (el.componentType().asInternalName() == CLASS_INTERNAL &&
            count is AbsVal.IntConst &&
            count.value in 1..MAX_ARRAY_LEN
        ) {
            env.push(AbsVal.ClassArray(MutableList(count.value) { null }))
        } else {
            env.push(AbsVal.Unknown)
        }
    }

    private fun stepInvoke(
        el: InvokeInstruction,
        env: SimEnv,
    ) {
        val mtd = el.typeSymbol()
        val extraReceiver = if (el.opcode() == Opcode.INVOKESTATIC) 0 else 1
        env.popCount(mtd.parameterCount() + extraReceiver)
        val retDesc = mtd.returnType().descriptorString()
        if (retDesc != "V") {
            env.push(unknownForDescriptor(retDesc))
        }
    }

    private fun stepInvokeDynamic(
        el: InvokeDynamicInstruction,
        env: SimEnv,
    ) {
        val mtd = el.typeSymbol()
        env.popCount(mtd.parameterCount())
        val retDesc = mtd.returnType().descriptorString()
        if (retDesc != "V") {
            env.push(unknownForDescriptor(retDesc))
        }
    }

    private fun stepOperator(
        el: OperatorInstruction,
        env: SimEnv,
    ) {
        val op = el.opcode()
        env.popCount(if (op in unaryOpcodes) 1 else 2)
        val wide =
            (el.typeKind() == TypeKind.LONG || el.typeKind() == TypeKind.DOUBLE) &&
                op !in nonWideComparisonOpcodes
        env.push(if (wide) AbsVal.WideUnknown else AbsVal.Unknown)
    }

    private fun stepBranch(
        op: Opcode,
        env: SimEnv,
    ) {
        when {
            op == Opcode.GOTO || op == Opcode.GOTO_W -> env.clearStack()
            op in oneArgBranches -> env.pop()
            else -> env.popCount(2)
        }
    }

    private fun unknownForDescriptor(desc: String): AbsVal = if (desc == "J" || desc == "D") AbsVal.WideUnknown else AbsVal.Unknown

    private fun emitCartesianTuples(
        slots: List<Set<String>?>,
        out: MutableSet<List<String>>,
    ) {
        if (slots.isEmpty() || slots.any { it.isNullOrEmpty() }) {
            return
        }
        val slotLists = slots.map { checkNotNull(it).sorted() }
        var total = 1L
        for (choices in slotLists) {
            total *= choices.size
            if (total > MAX_TUPLES_PER_SITE) {
                return
            }
        }
        var acc: List<List<String>> = listOf(emptyList())
        for (choices in slotLists) {
            acc = acc.flatMap { prefix -> choices.map { choice -> prefix + choice } }
        }
        for (tuple in acc) {
            out.add(tuple.distinct().sorted())
        }
    }
}
