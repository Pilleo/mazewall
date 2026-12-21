package io.mazewall.sbob.graalvm.internal

import io.mazewall.sbob.core.ClasspathUniverse
import io.mazewall.sbob.core.MethodSignature
import io.mazewall.sbob.graalvm.SvmCFunctionSinkCatalog
import io.mazewall.sbob.schema.EscapeKind
import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.JvmEffect
import io.mazewall.sbob.schema.SbobFailureException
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
import java.lang.classfile.instruction.InvokeInstruction
import java.lang.classfile.instruction.LabelTarget
import java.lang.classfile.instruction.LookupSwitchInstruction
import java.lang.classfile.instruction.ReturnInstruction
import java.lang.classfile.instruction.StackInstruction
import java.lang.classfile.instruction.StoreInstruction
import java.lang.classfile.instruction.TableSwitchInstruction
import java.lang.classfile.instruction.ThrowInstruction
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

    /** Sink data shared byte-for-byte with Path A (`:sbob:core` `SinkCatalog`) via [SINK_TABLE_RESOURCE]. */
    private class SharedSinkTable(
        val exact: Map<String, Set<JvmEffect>>,
        val openOptions: Set<String>,
        val randomAccessModes: Set<String>,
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

    private val jniEpollEffects = setOf(
        JvmEffect.JVM_EFFECT_NET_BIND_LISTEN,
        JvmEffect.JVM_EFFECT_NET_ACCEPT,
        JvmEffect.JVM_EFFECT_NET_CONNECT_TCP,
        JvmEffect.JVM_EFFECT_NET_DATAGRAM,
        JvmEffect.JVM_EFFECT_NET_UNIX_SOCKET,
        JvmEffect.JVM_EFFECT_NATIVE_LIB_LOAD,
        JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE,
    )

    private val jniUringEffects = jniEpollEffects + JvmEffect.JVM_EFFECT_IO_URING

    fun inspectInvokedMethod(
        sig: MethodSignature,
        isNative: Boolean,
        classModelCache: MutableMap<String, ClassModel>,
        universe: ClasspathUniverse?,
        waivers: SbobWaivers,
    ): Set<JvmEffect> {
        val effects = sortedSetOf<JvmEffect>()
        val svm = SvmCFunctionSinkCatalog.resolve(sig.owner, sig.name)
        if (svm.matched) {
            effects.addAll(svm.effects)
        }
        val jniBuiltin = builtinJniForClass(sig.owner)
        if (jniBuiltin.isNotEmpty()) {
            effects.addAll(jniBuiltin)
        }
        effects.addAll(effectsForExactSignature(sig.toString()))

        val model = loadClassModel(sig.owner, classModelCache, universe)
        val methodModel = model?.methods()?.firstOrNull { m ->
            m.methodName().equalsString(sig.name) && m.methodTypeSymbol().descriptorString() == sig.descriptor
        }
        val hasNativeFlag = isNative || ((methodModel?.flags()?.flagsMask() ?: 0) and ClassFile.ACC_NATIVE) != 0
        if (hasNativeFlag && !isJdkOrSvmOwner(sig.owner) && !svm.matched && jniBuiltin.isEmpty()) {
            val nativeWaiver = resolveJniWaiver(sig.toString(), waivers) ?: throw SbobFailureException(
                ExitCode.ERR_UNMODELED_NATIVE_METHOD,
                "Unmodeled native method reachable in GraalVM points-to graph: $sig",
            )
            effects.addAll(nativeWaiver.declaredEffects)
        }

        val code = methodModel?.code()?.orElse(null)
        if (code != null) {
            scanCodeElements(sig, code.elementList(), waivers, effects)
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
        caller: MethodSignature,
        elements: List<CodeElement>,
        waivers: SbobWaivers,
        outEffects: MutableSet<JvmEffect>,
    ) {
        for (idx in elements.indices) {
            val invoke = elements[idx] as? InvokeInstruction ?: continue
            val owner = invoke.owner().asInternalName()
            val name = invoke.name().stringValue()
            val desc = invoke.typeSymbol().descriptorString()
            val callee = MethodSignature(owner, name, desc)

            val svm = SvmCFunctionSinkCatalog.resolve(owner, name)
            if (svm.matched) {
                outEffects.addAll(svm.effects)
            }
            outEffects.addAll(builtinJniForClass(owner))
            val key = callee.toString()
            outEffects.addAll(effectsForExactSignature(key))
            if (key in sinkTable.openOptions) {
                outEffects.addAll(classifyChannelOptions(elements, idx))
            }
            if (key in sinkTable.randomAccessModes) {
                outEffects.addAll(classifyRandomAccessFileMode(elements, idx))
            }
            if (owner == "java/lang/foreign/Linker" && name == "downcallHandle") {
                val ffiWaiver = waivers.waivers.firstOrNull {
                    it.escapeKind == EscapeKind.FFI_DOWNCALL && it.caller == caller.toString()
                } ?: throw SbobFailureException(
                    ExitCode.ERR_UNBOUND_REFLECTION_OR_ESCAPE,
                    "Unwaived FFI downcallHandle in GraalVM points-to graph: $caller",
                )
                outEffects.addAll(ffiWaiver.declaredEffects)
            }
        }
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

    private fun classifyRandomAccessFileMode(
        elements: List<CodeElement>,
        callIndex: Int,
    ): Set<JvmEffect> {
        val modeArg =
            (callIndex - 1 downTo 0)
                .asSequence()
                .map { elements[it] }
                .firstOrNull { it !is PseudoInstruction }
        val mode: Any? = (modeArg as? ConstantInstruction)?.constantValue()
        return if (mode == "r") {
            setOf(JvmEffect.JVM_EFFECT_FS_READ)
        } else {
            setOf(JvmEffect.JVM_EFFECT_FS_READ, JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE)
        }
    }

    private const val OPEN_OPTION_OWNER = "java/nio/file/StandardOpenOption"

    private enum class OpenOptionStep { STOP, SKIP, IGNORE, READ, WRITE }

    private fun classifyChannelOptions(
        elements: List<CodeElement>,
        callIndex: Int,
    ): Set<JvmEffect> {
        val invoke = elements[callIndex] as? InvokeInstruction
        val isVarargsOpenOption = invoke?.typeSymbol()?.descriptorString()?.contains("[Ljava/nio/file/OpenOption;") == true
        val jumpTargets = collectJumpTargets(elements)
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
                if (isPrecededByReadOpenOption(elements, index)) OpenOptionStep.IGNORE else OpenOptionStep.WRITE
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
    ): Boolean {
        val prev =
            (arrayStoreIndex - 1 downTo 0)
                .asSequence()
                .map { elements[it] }
                .firstOrNull { it !is PseudoInstruction }
        return prev is FieldInstruction &&
            prev.owner().asInternalName() == OPEN_OPTION_OWNER &&
            prev.name().stringValue() == "READ"
    }

    private fun loadClassModel(
        internalName: String,
        cache: MutableMap<String, ClassModel>,
        universe: ClasspathUniverse?,
    ): ClassModel? {
        cache[internalName]?.let { return it }
        val bytes = universe?.findClassBytes(internalName) ?: return null
        return ClassFile.of().parse(bytes).also { cache[internalName] = it }
    }

    private fun builtinJniForClass(owner: String): Set<JvmEffect> =
        when {
            owner.startsWith("io/netty/channel/uring/") -> jniUringEffects
            owner.startsWith("io/netty/channel/epoll/") -> jniEpollEffects
            else -> emptySet()
        }

    private fun isJdkOrSvmOwner(owner: String): Boolean =
        owner.startsWith("java/") ||
            owner.startsWith("javax/") ||
            owner.startsWith("jdk/") ||
            owner.startsWith("sun/") ||
            owner.startsWith("com/sun/") ||
            owner.startsWith("com/oracle/svm/") ||
            owner.startsWith("org/graalvm/")
}
