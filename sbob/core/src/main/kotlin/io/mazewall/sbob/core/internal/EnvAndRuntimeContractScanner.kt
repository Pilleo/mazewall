package io.mazewall.sbob.core.internal

import io.mazewall.sbob.core.ClasspathUniverse
import io.mazewall.sbob.core.ConfigResolutionKind
import io.mazewall.sbob.core.ConfigSourceKind
import io.mazewall.sbob.core.DiscoveredConfigAccess
import io.mazewall.sbob.core.MethodSignature
import io.mazewall.sbob.core.SinkSiteTier
import io.mazewall.sbob.schema.JvmEffect
import io.mazewall.sbob.schema.SbobJvmProfile
import java.lang.classfile.ClassFile
import java.lang.classfile.ClassModel
import java.lang.classfile.CodeElement
import java.lang.classfile.Label
import java.lang.classfile.PseudoInstruction
import java.lang.classfile.instruction.BranchInstruction
import java.lang.classfile.instruction.ConstantInstruction
import java.lang.classfile.instruction.InvokeInstruction
import java.lang.classfile.instruction.LabelTarget
import java.lang.classfile.instruction.LookupSwitchInstruction
import java.lang.classfile.instruction.ReturnInstruction
import java.lang.classfile.instruction.StoreInstruction
import java.lang.classfile.instruction.TableSwitchInstruction
import java.lang.classfile.instruction.ThrowInstruction
import java.util.TreeMap
import java.util.TreeSet

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Bytecode scanner extracting environment-variable reads, JVM system-property reads,
 * classfile major bounds, preview-feature usage, and `--enable-native-access` requirements.
 */
internal object EnvAndRuntimeContractScanner {
    private const val PREVIEW_MINOR_VERSION = 0xFFFF
    private const val MAX_LOOKBACK = 8
    private const val MAX_CALLERS_PER_ENTRY = 5

    private val twoArgSysPropDescs =
        setOf(
            "(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;",
            "(Ljava/lang/String;I)Ljava/lang/Integer;",
            "(Ljava/lang/String;Ljava/lang/Integer;)Ljava/lang/Integer;",
            "(Ljava/lang/String;J)Ljava/lang/Long;",
            "(Ljava/lang/String;Ljava/lang/Long;)Ljava/lang/Long;",
        )

    private val oneArgSysPropCalls =
        setOf(
            Triple("java/lang/System", "getProperty", "(Ljava/lang/String;)Ljava/lang/String;"),
            Triple("java/lang/Boolean", "getBoolean", "(Ljava/lang/String;)Z"),
            Triple("java/lang/Integer", "getInteger", "(Ljava/lang/String;)Ljava/lang/Integer;"),
            Triple("java/lang/Long", "getLong", "(Ljava/lang/String;)Ljava/lang/Long;"),
        )

    private val twoArgSysPropOwners = setOf("java/lang/System", "java/lang/Integer", "java/lang/Long")

    internal data class ScanResult(
        val environmentContract: SbobJvmProfile.EnvironmentContract,
        val environmentReads: List<DiscoveredConfigAccess>,
        val systemPropertyReads: List<DiscoveredConfigAccess>,
        val minClassfileMajor: Int?,
        val maxClassfileMajor: Int?,
        val requiresPreviewFeatures: Boolean,
        val requiresNativeAccess: Boolean,
    )

    private data class AccessKey(
        val source: ConfigSourceKind,
        val resolution: ConfigResolutionKind,
        val key: String?,
        val tier: SinkSiteTier,
    ) : Comparable<AccessKey> {
        override fun compareTo(other: AccessKey): Int = compareValuesBy(this, other, { it.source.ordinal }, { it.tier.ordinal }, { it.resolution.ordinal }, { it.key.orEmpty() })
    }

    private class Accumulator {
        var minMajor: Int? = null
        var maxMajor: Int? = null
        var requiresPreview: Boolean = false
        val appEnvVars = TreeSet<String>()
        val libEnvVars = TreeSet<String>()
        var hasUnresolvedEnv = false
        var readsFullEnv = false
        val appSysProps = TreeSet<String>()
        val libSysProps = TreeSet<String>()
        var hasUnresolvedSysProp = false
        var readsFullSysProps = false
        val accesses = TreeMap<AccessKey, TreeSet<String>>()

        fun recordVersion(
            major: Int,
            minor: Int,
        ) {
            minMajor = minMajor?.let { minOf(it, major) } ?: major
            maxMajor = maxMajor?.let { maxOf(it, major) } ?: major
            if (minor == PREVIEW_MINOR_VERSION) {
                requiresPreview = true
            }
        }

        fun recordAccess(
            source: ConfigSourceKind,
            resolution: ConfigResolutionKind,
            key: String?,
            tier: SinkSiteTier,
            caller: MethodSignature,
        ) {
            updateContractFields(source, resolution, key, tier)
            val entry = accesses.computeIfAbsent(AccessKey(source, resolution, key, tier)) { TreeSet() }
            if (entry.size < MAX_CALLERS_PER_ENTRY) {
                entry.add(caller.toString())
            }
        }

        private fun updateContractFields(
            source: ConfigSourceKind,
            resolution: ConfigResolutionKind,
            key: String?,
            tier: SinkSiteTier,
        ) {
            when (resolution) {
                ConfigResolutionKind.LITERAL -> key?.let { recordLiteralKey(source, it, tier) }
                ConfigResolutionKind.UNRESOLVED_KEY ->
                    if (source == ConfigSourceKind.ENV_VAR) hasUnresolvedEnv = true else hasUnresolvedSysProp = true
                ConfigResolutionKind.FULL_MAP_DUMP ->
                    if (source == ConfigSourceKind.ENV_VAR) readsFullEnv = true else readsFullSysProps = true
            }
        }

        private fun recordLiteralKey(
            source: ConfigSourceKind,
            key: String,
            tier: SinkSiteTier,
        ) {
            val target =
                if (source == ConfigSourceKind.ENV_VAR) {
                    if (tier == SinkSiteTier.APPLICATION) appEnvVars else libEnvVars
                } else {
                    if (tier == SinkSiteTier.APPLICATION) appSysProps else libSysProps
                }
            target.add(key)
        }
    }

    fun scan(
        universe: ClasspathUniverse,
        outcome: RtaCallGraphEngine.AnalysisOutcome,
    ): ScanResult {
        val acc = Accumulator()
        val cf = ClassFile.of()
        val methodsByOwner = outcome.callGraph.phaseAMethods.groupBy { it.owner }
        val reachableClasses = outcome.callGraph.reachableClasses
        for (owner in reachableClasses.sorted()) {
            val bytes = universe.findClassBytes(owner) ?: continue
            val model = cf.parse(bytes)
            acc.recordVersion(model.majorVersion(), model.minorVersion())
            val methods = methodsByOwner[owner] ?: continue
            val tier = if (owner in universe.appClassNames) SinkSiteTier.APPLICATION else SinkSiteTier.LIBRARY_INTERNAL
            scanClassMethods(model, methods.toSet(), tier, acc)
        }
        val requiresNative =
            JvmEffect.JVM_EFFECT_NATIVE_LIB_LOAD in outcome.phaseAEffects ||
                JvmEffect.JVM_EFFECT_FFI_DOWNCALL in outcome.phaseAEffects ||
                outcome.callGraph.nativeMethods.isNotEmpty()
        val envReads = buildAccessList(acc, ConfigSourceKind.ENV_VAR)
        val propReads = buildAccessList(acc, ConfigSourceKind.SYSTEM_PROPERTY)
        return ScanResult(
            environmentContract =
                SbobJvmProfile.EnvironmentContract(
                    appEnvVars = acc.appEnvVars.toList(),
                    libraryEnvVars = acc.libEnvVars.toList(),
                    hasUnresolvedEnvLookup = acc.hasUnresolvedEnv,
                    readsFullEnvironmentMap = acc.readsFullEnv,
                    appSystemProperties = acc.appSysProps.toList(),
                    librarySystemProperties = acc.libSysProps.toList(),
                    hasUnresolvedSystemPropertyLookup = acc.hasUnresolvedSysProp,
                    readsFullSystemProperties = acc.readsFullSysProps,
                ),
            environmentReads = envReads,
            systemPropertyReads = propReads,
            minClassfileMajor = acc.minMajor,
            maxClassfileMajor = acc.maxMajor,
            requiresPreviewFeatures = acc.requiresPreview,
            requiresNativeAccess = requiresNative,
        )
    }

    private fun scanClassMethods(
        model: ClassModel,
        targetMethods: Set<MethodSignature>,
        tier: SinkSiteTier,
        acc: Accumulator,
    ) {
        val owner = model.thisClass().asInternalName()
        for (method in model.methods()) {
            val sig = MethodSignature(owner, method.methodName().stringValue(), method.methodTypeSymbol().descriptorString())
            if (sig !in targetMethods) continue
            val code = method.code().orElse(null) ?: continue
            val elements = code.elementList()
            val jumpTargets = BytecodeLookupHelpers.collectJumpTargets(elements)
            for (idx in elements.indices) {
                val invoke = elements[idx] as? InvokeInstruction ?: continue
                inspectInvoke(invoke, elements, idx, jumpTargets, sig, tier, acc)
            }
        }
    }

    private fun inspectInvoke(
        invoke: InvokeInstruction,
        elements: List<CodeElement>,
        idx: Int,
        jumpTargets: Set<Label>,
        caller: MethodSignature,
        tier: SinkSiteTier,
        acc: Accumulator,
    ) {
        val owner = invoke.owner().asInternalName()
        val name = invoke.name().stringValue()
        val desc = invoke.typeSymbol().descriptorString()
        val call = Triple(owner, name, desc)
        when {
            call == Triple("java/lang/System", "getenv", "()Ljava/util/Map;") ->
                acc.recordAccess(ConfigSourceKind.ENV_VAR, ConfigResolutionKind.FULL_MAP_DUMP, null, tier, caller)
            call == Triple("java/lang/System", "getenv", "(Ljava/lang/String;)Ljava/lang/String;") ->
                recordLiteralOrUnresolved(ConfigSourceKind.ENV_VAR, argLiteral(elements, idx, jumpTargets, 0), tier, caller, acc)
            call == Triple("java/lang/System", "getProperties", "()Ljava/util/Properties;") ->
                acc.recordAccess(ConfigSourceKind.SYSTEM_PROPERTY, ConfigResolutionKind.FULL_MAP_DUMP, null, tier, caller)
            call in oneArgSysPropCalls ->
                recordLiteralOrUnresolved(ConfigSourceKind.SYSTEM_PROPERTY, argLiteral(elements, idx, jumpTargets, 0), tier, caller, acc)
            owner in twoArgSysPropOwners && (name == "getProperty" || name == "getInteger" || name == "getLong") && desc in twoArgSysPropDescs ->
                recordLiteralOrUnresolved(ConfigSourceKind.SYSTEM_PROPERTY, argLiteral(elements, idx, jumpTargets, 1), tier, caller, acc)
        }
    }

    private fun recordLiteralOrUnresolved(
        source: ConfigSourceKind,
        key: String?,
        tier: SinkSiteTier,
        caller: MethodSignature,
        acc: Accumulator,
    ) {
        val resolution = if (key != null) ConfigResolutionKind.LITERAL else ConfigResolutionKind.UNRESOLVED_KEY
        acc.recordAccess(source, resolution, key, tier, caller)
    }

    private fun argLiteral(
        elements: List<CodeElement>,
        callIndex: Int,
        jumpTargets: Set<Label>,
        skipTrailingArgs: Int,
    ): String? {
        val targetSlot = skipTrailingArgs + 1
        val collected = mutableListOf<CodeElement>()
        var idx = callIndex - 1
        var inspected = 0
        var blocked = false
        while (!blocked && idx >= 0 && inspected < MAX_LOOKBACK && collected.size < targetSlot) {
            val el = elements[idx]
            if (isControlBoundary(el, jumpTargets)) {
                blocked = true
            } else if (el !is PseudoInstruction) {
                collected.add(el)
                inspected++
            }
            idx--
        }
        val keyElement = if (!blocked) collected.getOrNull(skipTrailingArgs) else null
        val trailingOk = skipTrailingArgs == 0 || (collected.isNotEmpty() && isSimpleConstantLoad(collected[0]))
        val raw: Any? = if (trailingOk) (keyElement as? ConstantInstruction)?.constantValue() else null
        return raw as? String
    }

    private fun isSimpleConstantLoad(el: CodeElement): Boolean = el is ConstantInstruction

    private fun isControlBoundary(
        el: CodeElement,
        jumpTargets: Set<Label>,
    ): Boolean =
        when (el) {
            is LabelTarget -> el.label() in jumpTargets
            is BranchInstruction,
            is TableSwitchInstruction,
            is LookupSwitchInstruction,
            is ReturnInstruction,
            is ThrowInstruction,
            is StoreInstruction,
            is InvokeInstruction,
            -> true
            else -> false
        }

    private fun buildAccessList(
        acc: Accumulator,
        source: ConfigSourceKind,
    ): List<DiscoveredConfigAccess> =
        acc.accesses.entries
            .filter { it.key.source == source }
            .map { (k, callers) ->
                DiscoveredConfigAccess(
                    source = k.source,
                    resolution = k.resolution,
                    key = k.key,
                    tier = k.tier,
                    callerMethods = callers.toList(),
                )
            }
}
