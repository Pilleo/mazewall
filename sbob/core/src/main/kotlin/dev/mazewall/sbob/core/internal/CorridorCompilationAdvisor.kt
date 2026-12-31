package dev.mazewall.sbob.core.internal

import dev.mazewall.sbob.core.AttributionRoot
import dev.mazewall.sbob.core.AttributionRootKind
import dev.mazewall.sbob.core.CorridorEnforcementAdvice
import dev.mazewall.sbob.core.EnforcementPrecondition
import dev.mazewall.sbob.core.EnforcementTargetRecommendation
import dev.mazewall.sbob.core.MatchConfidence
import dev.mazewall.sbob.core.ObservedValueState
import dev.mazewall.sbob.core.ReconciledObservation
import dev.mazewall.sbob.core.SinkOriginKind
import dev.mazewall.sbob.core.SinkReachabilityWindow
import dev.mazewall.sbob.core.SinkSite
import dev.mazewall.sbob.core.SinkSiteBinding
import dev.mazewall.sbob.core.SinkSiteManifest
import dev.mazewall.sbob.core.SinkSiteTier
import dev.mazewall.sbob.core.StaticHoleArgument
import dev.mazewall.sbob.schema.JvmEffect
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import java.util.SortedSet
import java.util.TreeSet

// @ref: docs/architecture/proposal-sbob-static-generator.md
// @ref: docs/architecture/security-model.md

/**
 * Pure advisory classifier mapping reconciled primary [SinkSite]s to safe enforcement backends
 * (`MODE_B_LIVE_CANDIDATE`, `PORTAL_ISOLATION_REQUIRED`, `TIER1_LANDLOCK_ONLY`, or unexercised states).
 */
internal object CorridorCompilationAdvisor {
    private val modeBEligibleRootKinds: Set<AttributionRootKind> =
        setOf(
            AttributionRootKind.SBOB_SCOPE,
            AttributionRootKind.WEB_ENDPOINT,
            AttributionRootKind.MESSAGE_LISTENER,
            AttributionRootKind.SCHEDULED_TASK,
        )

    private val modeBOpenSyscalls: Set<String> = setOf("open", "openat")

    private val modeBNioReadSinkKeys: Set<String> =
        setOf(
            "java/nio/file/Files#readAllBytes",
            "java/nio/file/Files#readString",
            "java/nio/file/Files#readAllLines",
            "java/nio/file/Files#lines",
            "java/nio/file/Files#newInputStream",
            "java/nio/file/Files#newBufferedReader",
            "java/nio/file/Files#newByteChannel",
            "java/nio/file/Files#mismatch",
            "java/nio/channels/FileChannel#open",
            "sun/nio/fs/UnixNativeDispatcher#open0",
            "sun/nio/fs/UnixNativeDispatcher#openat0",
        )

    private const val MODE_B_FILES_COPY_TO_STREAM =
        "java/nio/file/Files#copy(Ljava/nio/file/Path;Ljava/io/OutputStream;)J"

    private val legacyJavaIoReadOwners: Set<String> =
        setOf(
            "java/io/FileInputStream",
            "java/io/FileReader",
            "java/io/RandomAccessFile",
            "java/util/zip/ZipFile",
            "java/util/jar/JarFile",
        )

    private val asyncChannelOwners: Set<String> =
        setOf(
            "java/nio/channels/AsynchronousFileChannel",
            "java/nio/channels/AsynchronousSocketChannel",
            "java/nio/channels/AsynchronousServerSocketChannel",
            "java/nio/channels/AsynchronousByteChannel",
            "java/nio/channels/AsynchronousChannel",
        )

    private val forbiddenModeBCallerPrefixes: List<String> =
        listOf(
            "java/lang/invoke/",
            "java/lang/reflect/",
            "jdk/internal/reflect/",
            "java/lang/foreign/",
            "jdk/internal/foreign/",
            "jdk/internal/loader/",
        )

    private val nonModeBCompartmentEffects: Set<JvmEffect> =
        setOf(
            JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE,
            JvmEffect.JVM_EFFECT_NET_CONNECT_TCP,
            JvmEffect.JVM_EFFECT_NET_BIND_LISTEN,
            JvmEffect.JVM_EFFECT_NET_ACCEPT,
            JvmEffect.JVM_EFFECT_NET_DATAGRAM,
            JvmEffect.JVM_EFFECT_NET_UNIX_SOCKET,
            JvmEffect.JVM_EFFECT_PROCESS_EXEC,
            JvmEffect.JVM_EFFECT_JVM_ATTACH_JMX,
            JvmEffect.JVM_EFFECT_IO_URING,
        )

    private val nativeOrigins: Set<SinkOriginKind> =
        setOf(SinkOriginKind.JNI_BUILTIN, SinkOriginKind.JNI_WAIVER, SinkOriginKind.FFI_DOWNCALL)

    private val modeBCorePreconditions: Set<EnforcementPrecondition> =
        setOf(
            EnforcementPrecondition.TIER1_DENY_TARGET_ROOT,
            EnforcementPrecondition.CLOSED_BYTECODE_NO_NATIVE_ACE,
            EnforcementPrecondition.PLATFORM_THREAD_REQUIRED,
            EnforcementPrecondition.READ_ONLY_HELPER_ROOT_REQUIRED,
        )

    private data class SiteContext(
        val site: SinkSite,
        val observedValues: List<String>,
        val scopedWitnesses: List<ReconciledObservation.ScopedWitness>,
        val sharedAsyncWitnesses: List<ReconciledObservation.SharedAsyncWitness>,
        val staticAiToolReachable: Boolean,
        val scopedRootIds: List<String>,
        val corridorChain: List<String>,
        val staticLiteral: String?,
        val isUnresolved: Boolean,
        val basePreconditions: Set<EnforcementPrecondition>,
        val traceHealthWarnings: List<String>,
    )

    private data class Decision(
        val target: EnforcementTargetRecommendation,
        val preconditions: Set<EnforcementPrecondition>,
        val rationale: String,
    )

    fun advise(
        manifest: SinkSiteManifest,
        bindings: List<SinkSiteBinding>,
        observations: List<ReconciledObservation>,
        hasOutOfModelEscapes: Boolean,
        traceHealthWarnings: List<String> = emptyList(),
    ): List<CorridorEnforcementAdvice> {
        val bindingsById = bindings.associateBy { it.siteId }
        val rootsById = manifest.attributionRoots.associateBy { it.id }
        val scopedBySite = LinkedHashMap<String, MutableList<ReconciledObservation.ScopedWitness>>()
        val asyncBySite = LinkedHashMap<String, MutableList<ReconciledObservation.SharedAsyncWitness>>()
        indexWitnesses(observations, scopedBySite, asyncBySite)
        val basePreconditions =
            if (hasOutOfModelEscapes) {
                setOf(EnforcementPrecondition.RESOLVE_OUT_OF_MODEL_ESCAPES_FIRST)
            } else {
                emptySet()
            }

        return manifest.primaryDenominatorSites.map { site ->
            val ctx =
                buildSiteContext(
                    site,
                    bindingsById[site.id],
                    rootsById,
                    scopedBySite,
                    asyncBySite,
                    basePreconditions,
                    traceHealthWarnings,
                )
            val decision = classify(ctx)
            CorridorEnforcementAdvice(
                siteId = site.id,
                callerMethod = site.callerMethod,
                sinkCallee = site.sinkCallee,
                phase = site.phase,
                target = decision.target,
                preconditions = sortedPreconditions(decision.preconditions),
                rationale = decision.rationale,
                observedValues = ctx.observedValues,
                staticLiteralHint = ctx.staticLiteral,
                scopedRootIds = ctx.scopedRootIds,
                candidateCorridorChain = ctx.corridorChain,
            )
        }
    }

    fun appendAdviceText(
        sb: StringBuilder,
        advice: List<CorridorEnforcementAdvice>,
    ) {
        sb.appendLine()
        sb.appendLine("Enforcement-Target Advice (Advisory Only, policy_eligibility=false)")
        if (advice.isEmpty()) {
            sb.appendLine("  (none)")
            return
        }
        val counts =
            EnforcementTargetRecommendation.entries.joinToString(", ") { rec ->
                "${rec.name}=${advice.count { it.target == rec }}"
            }
        sb.appendLine("  summary: $counts")
        for (entry in advice) {
            val siteId = term(entry.siteId)
            val caller = term(entry.callerMethod)
            val callee = term(entry.sinkCallee)
            sb.appendLine("  - [$siteId] ${entry.target.name} $caller -> $callee")
            if (entry.preconditions.isNotEmpty()) {
                sb.appendLine("    preconditions=${entry.preconditions.joinToString(",") { it.name }}")
            }
            val hint = entry.staticLiteralHint?.let { " literal=${term(it)}" }.orEmpty()
            if (entry.observedValues.isNotEmpty() || hint.isNotEmpty()) {
                val safeValues = entry.observedValues.map(::term)
                sb.appendLine("    values=$safeValues$hint")
            }
            sb.appendLine("    rationale: ${term(entry.rationale)}")
        }
    }

    private fun term(raw: String): String = MarkdownSanitizer.sanitizeTerminal(raw)

    fun encodeAdviceJson(advice: List<CorridorEnforcementAdvice>): JsonArray =
        buildJsonArray {
            for (entry in advice) {
                add(
                    buildJsonObject {
                        put("siteId", entry.siteId)
                        put("callerMethod", entry.callerMethod)
                        put("sinkCallee", entry.sinkCallee)
                        put("phase", entry.phase.name)
                        put("target", entry.target.name)
                        put(
                            "preconditions",
                            buildJsonArray {
                                entry.preconditions
                                    .sortedBy(EnforcementPrecondition::ordinal)
                                    .forEach { add(JsonPrimitive(it.name)) }
                            },
                        )
                        put("rationale", entry.rationale)
                        put("observedValues", strArray(entry.observedValues))
                        entry.staticLiteralHint?.let { put("staticLiteralHint", it) }
                        put("scopedRootIds", strArray(entry.scopedRootIds))
                        put("candidateCorridorChain", strArray(entry.candidateCorridorChain))
                    },
                )
            }
        }

    private fun indexWitnesses(
        observations: List<ReconciledObservation>,
        scopedBySite: MutableMap<String, MutableList<ReconciledObservation.ScopedWitness>>,
        asyncBySite: MutableMap<String, MutableList<ReconciledObservation.SharedAsyncWitness>>,
    ) {
        for (obs in observations) {
            when (obs) {
                is ReconciledObservation.ScopedWitness ->
                    obs.sinkSiteIds.forEach { id -> scopedBySite.computeIfAbsent(id) { mutableListOf() }.add(obs) }
                is ReconciledObservation.SharedAsyncWitness ->
                    obs.sinkSiteIds.forEach { id -> asyncBySite.computeIfAbsent(id) { mutableListOf() }.add(obs) }
                is ReconciledObservation.UnattributedAmbient,
                is ReconciledObservation.JdkImplicitPlumbing,
                is ReconciledObservation.OutOfModelEscape,
                -> Unit
            }
        }
    }

    private fun buildSiteContext(
        site: SinkSite,
        binding: SinkSiteBinding?,
        rootsById: Map<String, AttributionRoot>,
        scopedBySite: Map<String, List<ReconciledObservation.ScopedWitness>>,
        asyncBySite: Map<String, List<ReconciledObservation.SharedAsyncWitness>>,
        basePreconditions: Set<EnforcementPrecondition>,
        traceHealthWarnings: List<String>,
    ): SiteContext {
        val scoped = scopedBySite[site.id].orEmpty()
        val async = asyncBySite[site.id].orEmpty()
        val observedValues =
            (binding?.valueState as? ObservedValueState.Observed)?.values.orEmpty()
        val scopedRootIds = scoped.map { it.rootId }.distinct().sorted()
        val staticLiteral = (site.argumentHint as? StaticHoleArgument.StaticLiteral)?.value
        val staticAiTool = site.reachableFromRoots.any { id -> rootsById[id]?.kind == AttributionRootKind.AI_TOOL }
        return SiteContext(
            site = site,
            observedValues = observedValues,
            scopedWitnesses = scoped,
            sharedAsyncWitnesses = async,
            staticAiToolReachable = staticAiTool,
            scopedRootIds = scopedRootIds,
            corridorChain = resolveCorridorChain(site, scopedRootIds, rootsById),
            staticLiteral = staticLiteral,
            isUnresolved = site.argumentHint is StaticHoleArgument.Unresolved,
            basePreconditions = basePreconditions,
            traceHealthWarnings = traceHealthWarnings,
        )
    }

    private fun classify(ctx: SiteContext): Decision {
        val observed = ctx.scopedWitnesses.isNotEmpty() || ctx.sharedAsyncWitnesses.isNotEmpty()
        val hasAiTool =
            ctx.staticAiToolReachable || ctx.scopedWitnesses.any { it.rootKind == AttributionRootKind.AI_TOOL }
        return when {
            !observed -> classifyUnobserved(ctx)
            isNativeOrFfi(ctx.site) ->
                portalDecision(
                    ctx,
                    "Native JNI/FFM call shares process memory (CLONE_VM) and can forge in-process LiveStackContext",
                )
            hasIoUring(ctx) ->
                portalDecision(
                    ctx,
                    "io_uring bypasses synchronous syscall inspection; isolate via :portals:*",
                )
            hasAiTool ->
                portalDecision(
                    ctx,
                    "AI tool boundary processes untrusted prompt-driven inputs and Mode B rejects tool adapters",
                )
            ctx.site.phase == SinkReachabilityWindow.PHASE_A_STARTUP_ONLY ->
                tier1Decision(
                    ctx,
                    "Startup-only site enforced by startup Tier 1 Landlock/Seccomp and dropped at Stage K1",
                )
            ctx.sharedAsyncWitnesses.isNotEmpty() ->
                portalDecision(
                    ctx,
                    "Observed off-stack as SHARED_ASYNC_WITNESS; Mode B requires synchronous on-stack execution",
                )
            else -> classifyScopedObserved(ctx)
        }
    }

    private fun classifyUnobserved(ctx: SiteContext): Decision =
        if (ctx.site.phase == SinkReachabilityWindow.PHASE_A_STARTUP_ONLY) {
            Decision(
                target = EnforcementTargetRecommendation.STARTUP_ONLY_UNEXERCISED,
                preconditions = ctx.basePreconditions,
                rationale = "Startup-only sink site has zero observed runtime witnesses",
            )
        } else {
            val hintNote = ctx.staticLiteral?.let { " (static literal hint: ${term(it)})" }.orEmpty()
            Decision(
                target = EnforcementTargetRecommendation.UNEXERCISED_STEADY_STATE,
                preconditions = withReviewIfUnresolved(ctx.basePreconditions, ctx.isUnresolved),
                rationale = "Steady-state sink site has zero observed runtime witnesses$hintNote",
            )
        }

    private fun isModeBEligible(ctx: SiteContext): Boolean =
        ctx.site.tier == SinkSiteTier.APPLICATION &&
            isModeBNioReadOpenSink(ctx.site) &&
            ctx.scopedWitnesses.all { witness ->
                witness.rootKind in modeBEligibleRootKinds &&
                    witness.confidence == MatchConfidence.OBSERVED &&
                    witness.syscall.lowercase(java.util.Locale.ROOT) in modeBOpenSyscalls &&
                    witness.effects == setOf(JvmEffect.JVM_EFFECT_FS_READ)
            }

    private fun classifyScopedObserved(ctx: SiteContext): Decision {
        val modeBEligible = isModeBEligible(ctx)
        val appEligible =
            ctx.site.tier == SinkSiteTier.APPLICATION &&
                ctx.scopedWitnesses.any { it.rootKind in modeBEligibleRootKinds }
        return when {
            modeBEligible && ctx.traceHealthWarnings.isNotEmpty() ->
                tier1Decision(
                    ctx,
                    "Trace health warning(s) prevent Mode B live candidate recommendation: " +
                        ctx.traceHealthWarnings.joinToString("; "),
                )
            modeBEligible ->
                Decision(
                    target = EnforcementTargetRecommendation.MODE_B_LIVE_CANDIDATE,
                    preconditions = withReviewIfUnresolved(ctx.basePreconditions + modeBCorePreconditions, ctx.isUnresolved),
                    rationale =
                        "Read-only NIO open corridor observed synchronously under eligible root; " +
                            "requires Tier 1 secret-root denial, sealed bytecode, and platform threads",
                )
            ctx.site.tier == SinkSiteTier.APPLICATION && isAsynchronousChannelSink(ctx.site) ->
                portalDecision(
                    ctx,
                    "Asynchronous channel executes I/O on pooled threads outside synchronous Mode B hooks; " +
                        "isolate via :portals:*",
                )
            appEligible && isLegacyJavaIoReadSink(ctx.site) ->
                portalDecision(
                    ctx,
                    "Legacy libjava/libzip read bypasses UnixNativeDispatcher.open0/openat0 so Mode B fails closed; " +
                        "migrate to java.nio.file.Files or isolate via :portals:*",
                )
            appEligible && ctx.site.effects.any { it in nonModeBCompartmentEffects } ->
                portalDecision(
                    ctx,
                    "Non-read-only effect (${ctx.site.effects.joinToString(",") { it.name }}) cannot be confined by " +
                        "Mode B open0/openat0 hooks; use :portals:* for compartment isolation",
                )
            else ->
                tier1Decision(
                    ctx,
                    "Library boundary, ambient root, or read-only metadata/directory sink best enforced via Tier 1 Landlock/Seccomp",
                )
        }
    }

    private fun portalDecision(
        ctx: SiteContext,
        rationale: String,
    ): Decision =
        Decision(
            target = EnforcementTargetRecommendation.PORTAL_ISOLATION_REQUIRED,
            preconditions =
                withReviewIfUnresolved(
                    ctx.basePreconditions + EnforcementPrecondition.SEPARATE_PROCESS_BOUNDARY_REQUIRED,
                    ctx.isUnresolved,
                ),
            rationale = rationale,
        )

    private fun tier1Decision(
        ctx: SiteContext,
        rationale: String,
    ): Decision =
        Decision(
            target = EnforcementTargetRecommendation.TIER1_LANDLOCK_ONLY,
            preconditions = withReviewIfUnresolved(ctx.basePreconditions, ctx.isUnresolved),
            rationale = rationale,
        )

    private fun withReviewIfUnresolved(
        base: Set<EnforcementPrecondition>,
        isUnresolved: Boolean,
    ): Set<EnforcementPrecondition> = if (isUnresolved) base + EnforcementPrecondition.MANUAL_TARGET_REVIEW_REQUIRED else base

    private fun sortedPreconditions(preconditions: Set<EnforcementPrecondition>): SortedSet<EnforcementPrecondition> =
        TreeSet(compareBy(EnforcementPrecondition::ordinal)).apply { addAll(preconditions) }

    private fun resolveCorridorChain(
        site: SinkSite,
        scopedRootIds: List<String>,
        rootsById: Map<String, AttributionRoot>,
    ): List<String> {
        val rootWitness =
            scopedRootIds
                .asSequence()
                .mapNotNull { id -> rootsById[id]?.witnessesBySinkSiteId?.get(site.id) }
                .firstOrNull { it.isNotEmpty() }
        return rootWitness ?: site.witnessChain
    }

    private fun isModeBNioReadOpenSink(site: SinkSite): Boolean {
        val validOrigin = site.originKind == SinkOriginKind.JDK_CATALOG
        val callerOwner = site.callerMethod.substringBefore('#')
        val callerName = site.callerMethod.substringAfter('#').substringBefore('(')
        val allowedCaller =
            callerName != "<clinit>" &&
                forbiddenModeBCallerPrefixes.none { callerOwner.startsWith(it) }
        val readOnly = site.effects == listOf(JvmEffect.JVM_EFFECT_FS_READ)
        val sinkKey = site.sinkCallee.substringBefore('(')
        val allowedSink = sinkKey in modeBNioReadSinkKeys || site.sinkCallee == MODE_B_FILES_COPY_TO_STREAM
        return validOrigin && allowedCaller && readOnly && allowedSink
    }

    private fun isAsynchronousChannelSink(site: SinkSite): Boolean = site.sinkCallee.substringBefore('#') in asyncChannelOwners

    private fun isLegacyJavaIoReadSink(site: SinkSite): Boolean = site.sinkCallee.substringBefore('#') in legacyJavaIoReadOwners

    private fun hasIoUring(ctx: SiteContext): Boolean =
        JvmEffect.JVM_EFFECT_IO_URING in ctx.site.effects ||
            ctx.scopedWitnesses.any { JvmEffect.JVM_EFFECT_IO_URING in it.effects } ||
            ctx.sharedAsyncWitnesses.any { JvmEffect.JVM_EFFECT_IO_URING in it.effects }

    private fun isNativeOrFfi(site: SinkSite): Boolean =
        site.originKind in nativeOrigins ||
            JvmEffect.JVM_EFFECT_FFI_DOWNCALL in site.effects ||
            JvmEffect.JVM_EFFECT_NATIVE_LIB_LOAD in site.effects

    private fun strArray(values: List<String>): JsonArray = buildJsonArray { values.forEach { add(JsonPrimitive(it)) } }
}
