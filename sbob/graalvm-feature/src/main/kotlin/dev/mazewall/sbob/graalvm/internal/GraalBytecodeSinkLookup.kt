package dev.mazewall.sbob.graalvm.internal

import dev.mazewall.sbob.core.ClasspathUniverse
import dev.mazewall.sbob.core.MethodSignature
import dev.mazewall.sbob.core.internal.BytecodeLookupShared
import dev.mazewall.sbob.graalvm.SvmCFunctionSinkCatalog
import dev.mazewall.sbob.schema.EscapeKind
import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.JvmEffect
import dev.mazewall.sbob.schema.SbobFailureException
import dev.mazewall.sbob.schema.SbobJvmProfile
import dev.mazewall.sbob.schema.SbobWaivers
import dev.mazewall.sbob.schema.SbobWaivers.WaiverEntry
import java.lang.classfile.ClassFile
import java.lang.classfile.ClassModel
import java.lang.classfile.CodeElement
import java.lang.classfile.Label
import java.lang.classfile.instruction.ConstantInstruction
import java.lang.classfile.instruction.InvokeDynamicInstruction
import java.lang.classfile.instruction.InvokeInstruction
import java.lang.constant.DirectMethodHandleDesc
import java.lang.constant.DirectMethodHandleDesc.Kind
import java.lang.constant.DynamicConstantDesc
import java.nio.charset.StandardCharsets
import java.time.LocalDate
import java.time.ZoneOffset

// @ref: docs/architecture/proposal-sbob-graalvm-native.md

/**
 * Internal OpenJDK 25 + SubstrateVM `@CFunction` sink and native-method soundness inspector
 * for GraalVM Path B `PointsToUniverseExtractor`.
 */
internal object GraalBytecodeSinkLookup {
    private const val SINK_TABLE_RESOURCE = "/dev/mazewall/sbob/core/jdk-sink-catalog.tsv"
    private const val SINK_TABLE_COLUMNS = 3
    private const val EFFECT_PREFIX = "JVM_EFFECT_"
    private const val MAX_CONDY_DEPTH = 16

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
        val jumpTargets = BytecodeLookupShared.collectJumpTargets(elements)
        for (idx in elements.indices) {
            val el = elements[idx]
            if (el is InvokeInstruction) {
                inspectInvoke(ctx, elements, idx, el, jumpTargets)
            } else if (el is InvokeDynamicInstruction) {
                inspectConstantDesc(ctx, el.bootstrapMethod(), depth = 0, visited = HashSet())
                for (arg in el.bootstrapArgs()) {
                    inspectConstantDesc(ctx, arg, depth = 0, visited = HashSet())
                }
            } else if (el is ConstantInstruction) {
                inspectConstantDesc(ctx, el.constantValue(), depth = 0, visited = HashSet())
            }
        }
    }

    private fun inspectConstantDesc(
        ctx: ScanContext,
        value: Any?,
        depth: Int,
        visited: MutableSet<DynamicConstantDesc<*>>,
    ) {
        if (value == null) return
        if (depth > MAX_CONDY_DEPTH) {
            throw SbobFailureException(
                ExitCode.ERR_UNBOUND_REFLECTION_OR_ESCAPE,
                "DynamicConstantDesc nesting exceeds limit ($MAX_CONDY_DEPTH) in ${ctx.caller}",
            )
        }
        when (value) {
            is DirectMethodHandleDesc -> inspectDirectMethodHandle(ctx, value)
            is DynamicConstantDesc<*> -> {
                if (visited.add(value)) {
                    inspectConstantDesc(ctx, value.bootstrapMethod(), depth + 1, visited)
                    for (arg in value.bootstrapArgsList()) {
                        inspectConstantDesc(ctx, arg, depth + 1, visited)
                    }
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
        if (!isExemptBuiltinFfiCall(ctx.caller, callee, ctx.universe)) {
            recordBaseCalleeEffects(ctx, callee)
        }
        if (key in sinkTable.openOptions) {
            ctx.outEffects.addAll(
                BytecodeLookupShared.classifyChannelOpenEffects(
                    elements = elements,
                    callIndex = idx,
                    jumpTargets = jumpTargets,
                    isStatementBoundary = BytecodeLookupShared::isBaseStatementBoundary,
                    isConfigurableChannelInvoke = ::isOpenOptionChannelInvoke,
                ),
            )
        }
        if (key in sinkTable.randomAccessModes) {
            ctx.outEffects.addAll(BytecodeLookupShared.classifyRandomAccessFileMode(elements, idx, jumpTargets))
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
        val owner = BytecodeLookupShared.descriptorToInternal(arg.owner().descriptorString())
        val target = MethodSignature(owner, arg.methodName(), arg.lookupDescriptor())
        val key = target.toString()
        if (!isExemptBuiltinFfiCall(ctx.caller, target, ctx.universe)) {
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
        universe: ClasspathUniverse?,
    ): Boolean =
        callee.owner == "java/lang/foreign/Linker" &&
            callee.name == "downcallHandle" &&
            GraalNativeCatalog.isBuiltinFfiCaller(caller.toString(), universe)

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
        if (callee.owner != "java/lang/foreign/Linker" || (callee.name != "downcallHandle" && callee.name != "upcallStub")) {
            return
        }
        val callerSig = ctx.caller.toString()
        if (callee.name == "downcallHandle" && GraalNativeCatalog.isBuiltinFfiCaller(callerSig, ctx.universe)) {
            return
        }
        val ffiWaiver =
            ctx.waivers.waivers
                .filter { it.escapeKind == EscapeKind.FFI_DOWNCALL && it.matchesCaller(callerSig) }
                .maxByOrNull { if (it.isWildcard) it.caller.length else Int.MAX_VALUE }
                ?: throw SbobFailureException(
                    ExitCode.ERR_UNBOUND_REFLECTION_OR_ESCAPE,
                    "Unwaived FFI ${callee.name} in GraalVM points-to graph: ${ctx.caller}",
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

    private fun isOpenOptionChannelInvoke(el: CodeElement): Boolean {
        val invoke = el as? InvokeInstruction ?: return false
        val sig = MethodSignature(invoke.owner().asInternalName(), invoke.name().stringValue(), invoke.typeSymbol().descriptorString()).toString()
        return sig in sinkTable.openOptions
    }
}
