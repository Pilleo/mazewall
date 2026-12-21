package io.mazewall.sbob.graalvm.internal

import io.mazewall.sbob.core.ClasspathUniverse
import io.mazewall.sbob.core.MethodSignature
import io.mazewall.sbob.graalvm.SvmCFunctionSinkCatalog
import io.mazewall.sbob.schema.EscapeKind
import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.JvmEffect
import io.mazewall.sbob.schema.SbobFailureException
import io.mazewall.sbob.schema.SbobJvmProfile
import io.mazewall.sbob.schema.SbobWaivers
import io.mazewall.sbob.schema.SbobWaivers.WaiverEntry
import java.lang.classfile.ClassFile
import java.lang.classfile.ClassModel
import java.lang.classfile.CodeElement
import java.lang.classfile.Label
import java.lang.classfile.Opcode
import java.lang.classfile.PseudoInstruction
import java.lang.classfile.instruction.ArrayStoreInstruction
import java.lang.classfile.instruction.BranchInstruction
import java.lang.classfile.instruction.ConstantInstruction
import java.lang.classfile.instruction.ExceptionCatch
import java.lang.classfile.instruction.FieldInstruction
import java.lang.classfile.instruction.InvokeDynamicInstruction
import java.lang.classfile.instruction.InvokeInstruction
import java.lang.classfile.instruction.LabelTarget
import java.lang.classfile.instruction.LookupSwitchInstruction
import java.lang.classfile.instruction.ReturnInstruction
import java.lang.classfile.instruction.StackInstruction
import java.lang.classfile.instruction.StoreInstruction
import java.lang.classfile.instruction.TableSwitchInstruction
import java.lang.classfile.instruction.ThrowInstruction
import java.lang.constant.DirectMethodHandleDesc
import java.lang.constant.DirectMethodHandleDesc.Kind
import java.nio.charset.StandardCharsets
import java.time.LocalDate
import java.time.ZoneOffset

// @ref: docs/architecture/proposal-sbob-graalvm-native.md

/**
 * Internal OpenJDK 25 + SubstrateVM `@CFunction` sink and native-method soundness inspector
 * for GraalVM Path B `PointsToUniverseExtractor`.
 */
internal object GraalBytecodeSinkLookup {
    private const val OPEN_OPTION_LOOKBACK = 20
    private const val SINK_TABLE_RESOURCE = "/io/mazewall/sbob/core/jdk-sink-catalog.tsv"
    private const val SINK_TABLE_COLUMNS = 3
    private const val EFFECT_PREFIX = "JVM_EFFECT_"
    private const val OPEN_OPTION_OWNER = "java/nio/file/StandardOpenOption"

    /** Sink data shared byte-for-byte with Path A (`:sbob:core` `SinkCatalog`) via [SINK_TABLE_RESOURCE]. */
    private class SharedSinkTable(
        val exact: Map<String, Set<JvmEffect>>,
        val openOptions: Set<String>,
        val randomAccessModes: Set<String>,
    )

    internal class AppliedWaiverRecorder {
        private val matchedWaivers = LinkedHashMap<String, WaiverEntry>()
        private val coveredMethodsByWaiverId = LinkedHashMap<String, MutableSet<String>>()
        val matchedJniWaivers: LinkedHashSet<WaiverEntry> = LinkedHashSet()

        fun recordJni(
            waiver: WaiverEntry,
            methodSig: String,
        ) {
            matchedWaivers[waiver.id] = waiver
            matchedJniWaivers.add(waiver)
            if (waiver.isWildcard) {
                coveredMethodsByWaiverId.computeIfAbsent(waiver.id) { sortedSetOf() }.add(methodSig)
            }
        }

        fun recordFfi(waiver: WaiverEntry) {
            matchedWaivers[waiver.id] = waiver
        }

        fun toAppliedWaivers(): List<SbobJvmProfile.AppliedWaiver> =
            matchedWaivers.values
                .sortedBy { it.id }
                .map { w ->
                    SbobJvmProfile.AppliedWaiver(
                        id = w.id,
                        sha256 = w.auditDigest(),
                        expiresOnUtc = w.expiresOnUtc,
                        coveredMethods = coveredMethodsByWaiverId[w.id]?.sorted().orEmpty(),
                    )
                }
    }

    private data class ScanContext(
        val caller: MethodSignature,
        val waivers: SbobWaivers,
        val classModelCache: MutableMap<String, ClassModel>,
        val universe: ClasspathUniverse?,
        val outEffects: MutableSet<JvmEffect>,
        val waiverRecorder: AppliedWaiverRecorder?,
    )

    private val sinkTable: SharedSinkTable = loadSharedSinkTable()

    /** Number of fixed-effect signatures loaded from the shared table (exposed for parity tests). */
    val exactSinkCount: Int get() = sinkTable.exact.size

    /** Fixed effects for the exact JDK signature [sig] (`owner#name(desc)`), empty when not a catalogued sink. */
    fun effectsForExactSignature(sig: String): Set<JvmEffect> = sinkTable.exact[sig].orEmpty()

    /** True when [sig] is a `RandomAccessFile` constructor whose effects depend on its mode argument. */
    fun isRandomAccessFileModeSink(sig: String): Boolean = sig in sinkTable.randomAccessModes

    private fun loadSharedSinkTable(): SharedSinkTable {
        val stream =
            ClasspathUniverse::class.java.getResourceAsStream(SINK_TABLE_RESOURCE)
                ?: throw SbobFailureException(
                    ExitCode.ERR_INVALID_CONFIGURATION,
                    "Missing shared sink catalog resource $SINK_TABLE_RESOURCE",
                )
        val lines = stream.use { String(it.readAllBytes(), StandardCharsets.UTF_8) }.lines()
        val exact = linkedMapOf<String, Set<JvmEffect>>()
        val openOptions = linkedSetOf<String>()
        val randomAccess = linkedSetOf<String>()
        for (raw in lines) {
            val line = raw.trim()
            if (line.isNotEmpty() && !line.startsWith("#")) {
                parseSinkTableLine(line, exact, openOptions, randomAccess)
            }
        }
        return SharedSinkTable(exact, openOptions, randomAccess)
    }

    private fun parseSinkTableLine(
        line: String,
        exact: MutableMap<String, Set<JvmEffect>>,
        openOptions: MutableSet<String>,
        randomAccess: MutableSet<String>,
    ) {
        val cols = line.split('\t')
        if (cols.size != SINK_TABLE_COLUMNS) {
            throw SbobFailureException(ExitCode.ERR_INVALID_CONFIGURATION, "Malformed sink catalog line: $line")
        }
        val sig = MethodSignature.parse(cols[1]).toString()
        when (cols[0]) {
            "EXACT" -> exact[sig] = cols[2].split(',').map { JvmEffect.valueOf(EFFECT_PREFIX + it.trim()) }.toSet()
            "OPEN_OPTIONS" -> openOptions.add(sig)
            "RAF_MODE" -> randomAccess.add(sig)
            else -> throw SbobFailureException(ExitCode.ERR_INVALID_CONFIGURATION, "Unknown sink catalog kind: ${cols[0]}")
        }
    }

    fun inspectInvokedMethod(
        sig: MethodSignature,
        isNative: Boolean,
        classModelCache: MutableMap<String, ClassModel>,
        universe: ClasspathUniverse?,
        waivers: SbobWaivers,
        waiverRecorder: AppliedWaiverRecorder? = null,
    ): Set<JvmEffect> {
        val effects = sortedSetOf<JvmEffect>()
        val svm = SvmCFunctionSinkCatalog.resolve(sig.owner, sig.name)
        if (svm.matched) {
            effects.addAll(svm.effects)
        }
        val jniBuiltin = GraalNativeCatalog.builtinJniForClass(sig.owner)
        if (jniBuiltin.isNotEmpty()) {
            effects.addAll(jniBuiltin)
        }
        effects.addAll(
            GraalNativeCatalog.effectsForCallWithSupertypes(sig, classModelCache, universe, ::effectsForExactSignature),
        )

        val model = GraalNativeCatalog.loadClassModel(sig.owner, classModelCache, universe)
        val methodModel = model?.methods()?.firstOrNull { m ->
            m.methodName().equalsString(sig.name) && m.methodTypeSymbol().descriptorString() == sig.descriptor
        }
        val hasNativeFlag = isNative || ((methodModel?.flags()?.flagsMask() ?: 0) and ClassFile.ACC_NATIVE) != 0
        if (hasNativeFlag && !GraalNativeCatalog.isJdkOrSvmOwner(sig.owner) && !svm.matched && jniBuiltin.isEmpty()) {
            val nativeWaiver = resolveJniWaiver(sig.toString(), waivers) ?: throw SbobFailureException(
                ExitCode.ERR_UNMODELED_NATIVE_METHOD,
                "Unmodeled native method reachable in GraalVM points-to graph: $sig",
            )
            waiverRecorder?.recordJni(nativeWaiver, sig.toString())
            effects.addAll(nativeWaiver.declaredEffects)
        }

        val code = methodModel?.code()?.orElse(null)
        if (code != null) {
            val ctx = ScanContext(sig, waivers, classModelCache, universe, effects, waiverRecorder)
            scanCodeElements(ctx, code.elementList())
        }
        return effects
    }

    fun validateWaiverDates(
        waivers: SbobWaivers,
        referenceDate: LocalDate?,
    ): LocalDate {
        val evalDate = referenceDate ?: LocalDate.now(ZoneOffset.UTC)
        for (waiver in waivers.waivers) {
            if (waiver.isExpiredOn(evalDate)) {
                val exp = waiver.expiresOnUtc.orEmpty()
                throw SbobFailureException(
                    ExitCode.ERR_EXPIRED_WAIVER,
                    "Waiver '${waiver.id}' for '${waiver.caller}' expired on $exp (ref date: $evalDate)",
                )
            }
        }
        return evalDate
    }

    private fun scanCodeElements(
        ctx: ScanContext,
        elements: List<CodeElement>,
    ) {
        val jumpTargets = collectJumpTargets(elements)
        for (idx in elements.indices) {
            val el = elements[idx]
            if (el is InvokeInstruction) {
                inspectInvoke(ctx, elements, idx, el, jumpTargets)
            } else if (el is InvokeDynamicInstruction) {
                for (arg in el.bootstrapArgs()) {
                    if (arg is DirectMethodHandleDesc) {
                        inspectDirectMethodHandle(ctx, arg)
                    }
                }
            } else if (el is ConstantInstruction) {
                val value = el.constantValue()
                if (value is DirectMethodHandleDesc) {
                    inspectDirectMethodHandle(ctx, value)
                }
            }
        }
    }

    private fun inspectInvoke(
        ctx: ScanContext,
        elements: List<CodeElement>,
        idx: Int,
        invoke: InvokeInstruction,
        jumpTargets: Set<Label>,
    ) {
        val callee = MethodSignature(invoke.owner().asInternalName(), invoke.name().stringValue(), invoke.typeSymbol().descriptorString())
        val key = callee.toString()
        if (!isExemptBuiltinFfiCall(ctx.caller, callee)) {
            recordBaseCalleeEffects(ctx, callee)
        }
        if (key in sinkTable.openOptions) {
            ctx.outEffects.addAll(classifyChannelOptions(elements, idx, jumpTargets))
        }
        if (key in sinkTable.randomAccessModes) {
            ctx.outEffects.addAll(classifyRandomAccessFileMode(elements, idx, jumpTargets))
        }
        checkFfiDowncall(ctx, callee)
    }

    private fun inspectDirectMethodHandle(
        ctx: ScanContext,
        arg: DirectMethodHandleDesc,
    ) {
        val kind = arg.kind()
        if (kind == Kind.GETTER || kind == Kind.SETTER || kind == Kind.STATIC_GETTER || kind == Kind.STATIC_SETTER) {
            return
        }
        val desc = arg.owner().descriptorString()
        val owner = if (desc.startsWith('L') && desc.endsWith(';')) desc.substring(1, desc.length - 1) else desc
        val target = MethodSignature(owner, arg.methodName(), arg.lookupDescriptor())
        val key = target.toString()
        if (!isExemptBuiltinFfiCall(ctx.caller, target)) {
            recordBaseCalleeEffects(ctx, target)
        }
        if (key in sinkTable.openOptions || key in sinkTable.randomAccessModes) {
            ctx.outEffects.add(JvmEffect.JVM_EFFECT_FS_READ)
            ctx.outEffects.add(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE)
        }
        checkFfiDowncall(ctx, target)
    }

    private fun isExemptBuiltinFfiCall(
        caller: MethodSignature,
        callee: MethodSignature,
    ): Boolean =
        callee.owner == "java/lang/foreign/Linker" &&
            callee.name == "downcallHandle" &&
            GraalNativeCatalog.isBuiltinFfiCaller(caller.toString())

    private fun recordBaseCalleeEffects(
        ctx: ScanContext,
        callee: MethodSignature,
    ) {
        val svm = SvmCFunctionSinkCatalog.resolve(callee.owner, callee.name)
        if (svm.matched) {
            ctx.outEffects.addAll(svm.effects)
        }
        ctx.outEffects.addAll(GraalNativeCatalog.builtinJniForClass(callee.owner))
        ctx.outEffects.addAll(
            GraalNativeCatalog.effectsForCallWithSupertypes(callee, ctx.classModelCache, ctx.universe, ::effectsForExactSignature),
        )
    }

    private fun checkFfiDowncall(
        ctx: ScanContext,
        callee: MethodSignature,
    ) {
        if (callee.owner != "java/lang/foreign/Linker" || callee.name != "downcallHandle") {
            return
        }
        val callerSig = ctx.caller.toString()
        if (GraalNativeCatalog.isBuiltinFfiCaller(callerSig)) {
            return
        }
        val ffiWaiver = ctx.waivers.waivers.firstOrNull {
            it.escapeKind == EscapeKind.FFI_DOWNCALL && it.caller == callerSig
        } ?: throw SbobFailureException(
            ExitCode.ERR_UNBOUND_REFLECTION_OR_ESCAPE,
            "Unwaived FFI downcallHandle in GraalVM points-to graph: ${ctx.caller}",
        )
        ctx.waiverRecorder?.recordFfi(ffiWaiver)
        ctx.outEffects.addAll(ffiWaiver.declaredEffects)
    }

    /**
     * Most specific `JNI_NATIVE_SUMMARY` waiver covering [sig]: an exact caller wins, otherwise the longest
     * `owner#*` / `pkg/` + `**` pattern (mirrors Path A `JniLibraryCatalog.resolveWaiver`).
     */
    private fun resolveJniWaiver(
        sig: String,
        waivers: SbobWaivers,
    ): WaiverEntry? =
        waivers.waivers
            .filter { it.escapeKind == EscapeKind.JNI_NATIVE_SUMMARY && it.matchesCaller(sig) }
            .maxByOrNull { if (it.isWildcard) it.caller.length else Int.MAX_VALUE }

    private fun prevRealInstruction(
        elements: List<CodeElement>,
        beforeIndex: Int,
        jumpTargets: Set<Label>,
    ): CodeElement? {
        for (idx in (beforeIndex - 1) downTo 0) {
            val el = elements[idx]
            if (el is LabelTarget && el.label() in jumpTargets) {
                return null
            }
            if (el !is PseudoInstruction) {
                return el
            }
        }
        return null
    }

    private fun classifyRandomAccessFileMode(
        elements: List<CodeElement>,
        callIndex: Int,
        jumpTargets: Set<Label>,
    ): Set<JvmEffect> {
        val modeArg = prevRealInstruction(elements, callIndex, jumpTargets)
        val mode: Any? = (modeArg as? ConstantInstruction)?.constantValue()
        return if (mode == "r") {
            setOf(JvmEffect.JVM_EFFECT_FS_READ)
        } else {
            setOf(JvmEffect.JVM_EFFECT_FS_READ, JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE)
        }
    }

    private enum class OpenOptionStep { STOP, SKIP, IGNORE, READ, WRITE }

    private fun classifyChannelOptions(
        elements: List<CodeElement>,
        callIndex: Int,
        jumpTargets: Set<Label>,
    ): Set<JvmEffect> {
        val invoke = elements[callIndex] as? InvokeInstruction
        val isVarargsOpenOption = invoke?.typeSymbol()?.descriptorString()?.contains("[Ljava/nio/file/OpenOption;") == true
        var sawWriteOption = false
        var sawReadOption = false
        var inspected = 0
        var i = callIndex - 1
        while (i >= 0 && inspected < OPEN_OPTION_LOOKBACK) {
            val step = classifyOpenOptionStep(elements, i, jumpTargets, isVarargsOpenOption)
            if (step == OpenOptionStep.STOP) break
            if (step != OpenOptionStep.SKIP) {
                inspected++
                if (step == OpenOptionStep.READ) sawReadOption = true
                if (step == OpenOptionStep.WRITE) sawWriteOption = true
            }
            i--
        }
        return if (sawReadOption && !sawWriteOption) {
            setOf(JvmEffect.JVM_EFFECT_FS_READ)
        } else {
            setOf(JvmEffect.JVM_EFFECT_FS_READ, JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE)
        }
    }

    private fun classifyOpenOptionStep(
        elements: List<CodeElement>,
        index: Int,
        jumpTargets: Set<Label>,
        isVarargsOpenOption: Boolean,
    ): OpenOptionStep {
        val el = elements[index]
        return when {
            el is LabelTarget -> if (el.label() in jumpTargets) OpenOptionStep.STOP else OpenOptionStep.SKIP
            el is PseudoInstruction -> OpenOptionStep.SKIP
            isStatementBoundary(el) || isOpenOptionChannelInvoke(el) -> OpenOptionStep.STOP
            isVarargsOpenOption && el is ArrayStoreInstruction ->
                if (isPrecededByReadOpenOption(elements, index, jumpTargets)) OpenOptionStep.IGNORE else OpenOptionStep.WRITE
            el is FieldInstruction && el.owner().asInternalName() == OPEN_OPTION_OWNER ->
                if (el.name().stringValue() == "READ") OpenOptionStep.READ else OpenOptionStep.WRITE
            else -> OpenOptionStep.IGNORE
        }
    }

    private fun collectJumpTargets(elements: List<CodeElement>): Set<Label> {
        val targets = HashSet<Label>()
        elements.forEach { el -> addJumpTargets(el, targets) }
        return targets
    }

    private fun addJumpTargets(
        el: CodeElement,
        targets: MutableSet<Label>,
    ) {
        if (el is BranchInstruction) targets.add(el.target())
        if (el is ExceptionCatch) targets.add(el.handler())
        if (el is TableSwitchInstruction) {
            targets.add(el.defaultTarget())
            el.cases().forEach { targets.add(it.target()) }
        }
        if (el is LookupSwitchInstruction) {
            targets.add(el.defaultTarget())
            el.cases().forEach { targets.add(it.target()) }
        }
    }

    private fun isStatementBoundary(el: CodeElement): Boolean =
        el is BranchInstruction ||
            el is TableSwitchInstruction ||
            el is LookupSwitchInstruction ||
            el is ThrowInstruction ||
            el is ReturnInstruction ||
            el is StoreInstruction ||
            (el is StackInstruction && (el.opcode() == Opcode.POP || el.opcode() == Opcode.POP2)) ||
            (el is FieldInstruction && el.opcode().name.startsWith("PUT")) ||
            (el is InvokeInstruction && el.typeSymbol().returnType().descriptorString() == "V")

    private fun isOpenOptionChannelInvoke(el: CodeElement): Boolean {
        val invoke = el as? InvokeInstruction ?: return false
        val sig = MethodSignature(invoke.owner().asInternalName(), invoke.name().stringValue(), invoke.typeSymbol().descriptorString()).toString()
        return sig in sinkTable.openOptions
    }

    private fun isPrecededByReadOpenOption(
        elements: List<CodeElement>,
        arrayStoreIndex: Int,
        jumpTargets: Set<Label>,
    ): Boolean {
        val prev = prevRealInstruction(elements, arrayStoreIndex, jumpTargets)
        return prev is FieldInstruction &&
            prev.owner().asInternalName() == OPEN_OPTION_OWNER &&
            prev.name().stringValue() == "READ"
    }
}
