package io.mazewall.profiler.compiler

import io.mazewall.enforcer.api.execution.LiveCorridorEntry
import io.mazewall.enforcer.api.execution.LiveCorridorFrame
import io.mazewall.enforcer.api.execution.LiveCorridorPlan
import io.mazewall.enforcer.api.execution.LiveCorridorProvenance
import io.mazewall.enforcer.api.execution.LiveCorridorRoute
import io.mazewall.enforcer.api.execution.PinnedPlanArtifact
import io.mazewall.profiler.api.ProfileDocument
import io.mazewall.profiler.api.ProfileStrategy
import io.mazewall.profiler.api.StackFrameDetail
import io.mazewall.profiler.api.TraceEvent
import java.io.IOException
import java.nio.file.Files
import java.nio.file.Path
import java.util.Locale

internal data class LiveCorridorExportOptions(
    val entry: LiveCorridorFrame,
    val pinnedJars: List<PinnedJarSpec>,
    val readRoot: Path? = null,
)

internal data class SkippedCorridorCandidate(
    val syscall: String,
    val topFrame: String?,
    val reason: String,
)

internal data class ExportedFrameReview(
    val frame: LiveCorridorFrame,
    val originLabel: String,
    val isBridge: Boolean,
)

internal data class ExportedCorridorReview(
    val route: LiveCorridorRoute,
    val frames: List<ExportedFrameReview>,
)

internal data class LiveCorridorReviewSummary(
    val strategy: ProfileStrategy,
    val complete: Boolean,
    val coverageWarnings: List<String>,
    val provenance: LiveCorridorProvenance,
    val entry: LiveCorridorFrame,
    val pinnedArtifacts: List<PinnedPlanArtifact>,
    val corridors: List<ExportedCorridorReview>,
    val skipped: List<SkippedCorridorCandidate>,
) {
    fun formatReviewReport(planSha256: String?): String =
        buildString {
            val banner =
                if (strategy == ProfileStrategy.EBPF) {
                    "UNTRUSTED OBSERVATIONAL SEED — OPERATOR REVIEW REQUIRED"
                } else {
                    "OBSERVATIONAL SEED — OPERATOR REVIEW REQUIRED"
                }
            appendLine("=== $banner ===")
            appendLine("strategy: $strategy")
            appendLine("coverage_complete: $complete")
            appendLine("provenance_source: ${provenance.source}")
            appendLine("policy_eligibility_note: ${provenance.policyEligibilityNote}")
            appendLine("plan_sha256: ${planSha256 ?: "<none>"}")
            appendLine("entry: ${formatFrame(entry)}")
            appendPinnedArtifacts()
            appendCoverageWarnings()
            appendCorridors()
            appendSkipped()
        }

    private fun StringBuilder.appendPinnedArtifacts() {
        appendLine("pinned_artifacts (${pinnedArtifacts.size}):")
        for (artifact in pinnedArtifacts) {
            val pathSuffix = artifact.canonicalPath?.let { " path=$it" }.orEmpty()
            appendLine("  - ${artifact.label} sha256=${artifact.sha256}$pathSuffix")
        }
    }

    private fun StringBuilder.appendCoverageWarnings() {
        if (coverageWarnings.isEmpty()) return
        appendLine("coverage_warnings (${coverageWarnings.size}):")
        for (warning in coverageWarnings) {
            appendLine("  - $warning")
        }
    }

    private fun StringBuilder.appendCorridors() {
        appendLine("exported_corridors (${corridors.size}):")
        for ((index, corridor) in corridors.withIndex()) {
            appendLine("  [${index + 1}] route=${corridor.route.name}")
            for (frame in corridor.frames) {
                val bridgeTag = if (frame.isBridge) " [bridge]" else ""
                appendLine("      - ${formatFrame(frame.frame)} [${frame.originLabel}]$bridgeTag")
            }
        }
    }

    private fun StringBuilder.appendSkipped() {
        if (skipped.isEmpty()) return
        appendLine("skipped_candidates (${skipped.size}):")
        for (item in skipped) {
            appendLine("  - syscall=${item.syscall} top=${item.topFrame ?: "<none>"} reason=${item.reason}")
        }
    }
}

internal sealed interface LiveCorridorExportResult {
    data class Success(
        val plan: LiveCorridorPlan,
        val planJson: String,
        val planSha256: String,
        val review: LiveCorridorReviewSummary,
    ) : LiveCorridorExportResult

    data class NoEligibleCorridors(
        val review: LiveCorridorReviewSummary,
    ) : LiveCorridorExportResult
}

/**
 * Exports an operator-reviewable [LiveCorridorPlan] v1 JSON artifact from any
 * [ProfileDocument] (`MazewallProfiler` `USER_NOTIF` or `JvmtiEbpfProfiler` `EBPF`)
 * per ADR-008. Uses offline JDK 25 `java.lang.classfile` verification over
 * `jrt:/modules/java.base` and operator-pinned JARs without classloading user code.
 */
internal object LiveCorridorPlanExporter {
    private val FORBIDDEN_OWNER_PREFIXES =
        listOf(
            "java.lang.invoke.",
            "java.lang.reflect.",
            "jdk.internal.reflect.",
            "java.lang.foreign.",
            "jdk.internal.foreign.",
            "jdk.internal.loader.",
        )

    private val FORBIDDEN_EXACT_OWNERS =
        setOf("sun.misc.Unsafe", "jdk.internal.misc.Unsafe")

    private val FORBIDDEN_CLASSLOADER_METHODS =
        setOf("loadClass", "findClass", "defineClass")

    private val FORBIDDEN_CLASS_METHODS =
        setOf("forName", "newInstance")

    private val OPEN_SYSCALL_NAMES = setOf("OPEN", "OPENAT")

    fun parseCorridorEntry(spec: String): LiveCorridorFrame {
        val hashIndex = spec.indexOf('#')
        require(hashIndex > 0 && hashIndex == spec.lastIndexOf('#')) {
            "Corridor entry must use '<owner>#<name><descriptor>' format: $spec"
        }
        val owner = spec.substring(0, hashIndex)
        val member = spec.substring(hashIndex + 1)
        val parenIndex = member.indexOf('(')
        require(parenIndex > 0) {
            "Corridor entry must include method descriptor '<owner>#<name>(...)...': $spec"
        }
        return LiveCorridorFrame(
            owner = owner,
            name = member.substring(0, parenIndex),
            descriptor = member.substring(parenIndex),
        )
    }

    fun export(
        document: ProfileDocument,
        options: LiveCorridorExportOptions,
    ): LiveCorridorExportResult {
        val normalizedReadRoot = options.readRoot?.let(::normalizeReadRoot)
        val provenance = provenanceFor(document.coverage.strategy)
        LiveCorridorClassIndex(options.pinnedJars).use { index ->
            validateEntry(options.entry, index)
            val resolvedMap = LinkedHashMap<LiveCorridorEntry, ExportedCorridorReview>()
            val skipped = ArrayList<SkippedCorridorCandidate>()
            for ((event, traces) in document.behavior.stackProfile) {
                val syscall = event.syscallName.uppercase(Locale.ROOT)
                if (syscall !in OPEN_SYSCALL_NAMES) continue
                if (!matchesReadRoot(event, normalizedReadRoot)) {
                    skipped.add(
                        SkippedCorridorCandidate(
                            syscall = syscall,
                            topFrame = traces.firstOrNull()?.firstOrNull()?.let { "${it.className}.${it.methodName}" },
                            reason = "Observed path outside operator readRoot",
                        ),
                    )
                    continue
                }
                processEventTraces(event, syscall, traces, options.entry, index, resolvedMap, skipped)
            }
            val sortedEntries =
                resolvedMap.keys.sortedWith(
                    compareBy<LiveCorridorEntry> { it.route.name }
                        .thenBy { entry -> entry.frames.joinToString("->") { formatFrame(it) } },
                )
            val sortedReviews = sortedEntries.map { resolvedMap.getValue(it) }
            val review =
                LiveCorridorReviewSummary(
                    strategy = document.coverage.strategy,
                    complete = document.coverage.complete,
                    coverageWarnings = document.coverage.warnings,
                    provenance = provenance,
                    entry = options.entry,
                    pinnedArtifacts = index.pinnedArtifacts,
                    corridors = sortedReviews,
                    skipped = skipped,
                )
            if (sortedEntries.isEmpty()) {
                return LiveCorridorExportResult.NoEligibleCorridors(review)
            }
            val plan =
                LiveCorridorPlan(
                    provenance = provenance,
                    entry = options.entry,
                    pinnedArtifacts = index.pinnedArtifacts,
                    corridors = sortedEntries,
                )
            val json = plan.toJson()
            return LiveCorridorExportResult.Success(
                plan = plan,
                planJson = json,
                planSha256 = plan.sha256(),
                review = review,
            )
        }
    }

    private fun processEventTraces(
        event: TraceEvent,
        syscall: String,
        traces: List<Array<StackTraceElement>>,
        entry: LiveCorridorFrame,
        index: LiveCorridorClassIndex,
        resolvedMap: MutableMap<LiveCorridorEntry, ExportedCorridorReview>,
        skipped: MutableList<SkippedCorridorCandidate>,
    ) {
        for (frames in traces) {
            val topLabel = frames.firstOrNull()?.let { "${it.className}.${it.methodName}" }
            val details = event.stackFrameDetails?.takeIf { it.size == frames.size }
            when (val candidate = resolveCorridor(frames, details, entry, index)) {
                is CandidateResult.Accepted -> {
                    resolvedMap.putIfAbsent(candidate.entry, candidate.review)
                }
                is CandidateResult.Rejected -> {
                    skipped.add(SkippedCorridorCandidate(syscall, topLabel, candidate.reason))
                }
            }
        }
    }

    private fun resolveCorridor(
        frames: Array<StackTraceElement>,
        details: List<StackFrameDetail>?,
        entry: LiveCorridorFrame,
        index: LiveCorridorClassIndex,
    ): CandidateResult {
        val route = frames.firstOrNull()?.let { matchBoundaryRoute(it, details?.get(0)?.descriptor) }
        val entryIndex = if (route != null) findEntryIndex(frames, details, entry) else null
        return when {
            frames.isEmpty() -> CandidateResult.Rejected("Empty stack trace")
            route == null -> CandidateResult.Rejected("Top frame is not UnixNativeDispatcher.open0/openat0")
            entryIndex == null -> CandidateResult.Rejected("Stack does not reach operator entry ${entry.owner}#${entry.name}")
            else -> resolveCorridorFrames(route, frames, details, entryIndex, entry, index)
        }
    }

    private fun resolveCorridorFrames(
        route: LiveCorridorRoute,
        frames: Array<StackTraceElement>,
        details: List<StackFrameDetail>?,
        entryIndex: Int,
        entry: LiveCorridorFrame,
        index: LiveCorridorClassIndex,
    ): CandidateResult {
        val resolvedFrames = ArrayList<LiveCorridorFrame>(entryIndex + 1)
        val reviewedFrames = ArrayList<ExportedFrameReview>(entryIndex + 1)
        val boundary = route.boundaryFrame()
        resolvedFrames.add(boundary)
        reviewedFrames.add(ExportedFrameReview(boundary, ClassOrigin.JavaBase.displayLabel, isBridge = false))

        for (frameIndex in 1..entryIndex) {
            val explicitDescriptor =
                if (frameIndex == entryIndex) {
                    entry.descriptor
                } else {
                    details?.get(frameIndex)?.descriptor?.takeIf { it.isNotBlank() }
                }
            when (val step = resolveFrame(frames[frameIndex], explicitDescriptor, resolvedFrames[frameIndex - 1], index)) {
                is FrameResolution.Resolved -> {
                    resolvedFrames.add(step.frame)
                    reviewedFrames.add(ExportedFrameReview(step.frame, step.originLabel, step.isBridge))
                }
                is FrameResolution.Rejected -> return CandidateResult.Rejected(step.reason)
            }
        }
        return CandidateResult.Accepted(
            entry = LiveCorridorEntry(route, resolvedFrames),
            review = ExportedCorridorReview(route, reviewedFrames),
        )
    }

    private fun resolveFrame(
        element: StackTraceElement,
        explicitDescriptor: String?,
        previousCallee: LiveCorridorFrame,
        index: LiveCorridorClassIndex,
    ): FrameResolution {
        val owner = element.className
        val name = element.methodName
        val precheckError =
            forbiddenOwnerReason(owner)
                ?: if (name == "<clinit>") "Class initializer <clinit> forbidden: $owner.$name" else null
        return if (precheckError != null) {
            FrameResolution.Rejected(precheckError)
        } else {
            when (val lookup = index.lookup(owner)) {
                ClassLookup.Missing -> FrameResolution.Rejected("Unpinned class $owner")
                is ClassLookup.Ambiguous -> FrameResolution.Rejected(lookup.reason)
                is ClassLookup.Found -> resolveKnownFrame(owner, name, element.lineNumber, explicitDescriptor, lookup.info, previousCallee, index)
            }
        }
    }

    private fun resolveKnownFrame(
        owner: String,
        name: String,
        lineNumber: Int,
        explicitDescriptor: String?,
        info: OfflineClassInfo,
        previousCallee: LiveCorridorFrame,
        index: LiveCorridorClassIndex,
    ): FrameResolution {
        val methodError = forbiddenReflectionMethodReason(owner, name, index)
        if (methodError != null) return FrameResolution.Rejected(methodError)
        val matched =
            if (explicitDescriptor != null) {
                matchExplicitMethod(owner, name, explicitDescriptor, info, previousCallee, index)
            } else {
                matchInferredMethod(owner, name, lineNumber, info, previousCallee, index)
            }
        return when (matched) {
            is MethodMatch.Found ->
                FrameResolution.Resolved(
                    frame = LiveCorridorFrame(owner, name, matched.method.descriptor),
                    originLabel = info.origin.displayLabel,
                    isBridge = matched.method.isBridge,
                )
            is MethodMatch.Rejected -> FrameResolution.Rejected(matched.reason)
        }
    }

    private fun matchExplicitMethod(
        owner: String,
        name: String,
        descriptor: String,
        info: OfflineClassInfo,
        previousCallee: LiveCorridorFrame,
        index: LiveCorridorClassIndex,
    ): MethodMatch {
        val candidates = info.methods.filter { it.name == name && it.descriptor == descriptor }
        val method =
            candidates.singleOrNull()
                ?: return MethodMatch.Rejected("Method not uniquely found: $owner#$name$descriptor")
        val invalidReason = validateMethodModifiers(owner, method, previousCallee, index)
        return if (invalidReason != null) MethodMatch.Rejected(invalidReason) else MethodMatch.Found(method)
    }

    private fun matchInferredMethod(
        owner: String,
        name: String,
        lineNumber: Int,
        info: OfflineClassInfo,
        previousCallee: LiveCorridorFrame,
        index: LiveCorridorClassIndex,
    ): MethodMatch {
        var candidates =
            info.methods.filter { method ->
                method.name == name &&
                    !method.isAbstract &&
                    !method.isNative &&
                    (method.isBridge || !method.isSynthetic) &&
                    (!method.isBridge || isValidSingleTargetBridge(method, previousCallee, index))
            }
        if (candidates.size > 1) {
            val callingPrev =
                candidates.filter { method ->
                    method.invokes.any { invokeMatches(it, previousCallee, index) }
                }
            if (callingPrev.isNotEmpty()) candidates = callingPrev
        }
        if (candidates.size > 1 && lineNumber > 0) {
            candidates = narrowByLineNumber(candidates, lineNumber)
        }
        return if (candidates.size == 1) {
            MethodMatch.Found(candidates.single())
        } else {
            MethodMatch.Rejected("Could not uniquely resolve descriptor for $owner.$name (matches=${candidates.size})")
        }
    }

    private fun narrowByLineNumber(
        candidates: List<OfflineMethodInfo>,
        lineNumber: Int,
    ): List<OfflineMethodInfo> {
        val exact = candidates.filter { lineNumber in it.lines }
        if (exact.isNotEmpty()) return exact
        val ranged = candidates.filter { it.minLine != null && it.maxLine != null && lineNumber in it.minLine..it.maxLine }
        return ranged.ifEmpty { candidates }
    }

    private fun validateMethodModifiers(
        owner: String,
        method: OfflineMethodInfo,
        previousCallee: LiveCorridorFrame,
        index: LiveCorridorClassIndex,
    ): String? =
        when {
            method.isAbstract -> "Abstract method forbidden: $owner#${method.name}${method.descriptor}"
            method.isNative -> "Non-boundary native method forbidden: $owner#${method.name}${method.descriptor}"
            method.isBridge && !isValidSingleTargetBridge(method, previousCallee, index) ->
                "Bridge method is not single-target to callee: $owner#${method.name}${method.descriptor}"
            !method.isBridge && method.isSynthetic ->
                "Synthetic non-bridge method forbidden: $owner#${method.name}${method.descriptor}"
            else -> null
        }

    private fun isValidSingleTargetBridge(
        method: OfflineMethodInfo,
        expectedCallee: LiveCorridorFrame,
        index: LiveCorridorClassIndex,
    ): Boolean = method.invokes.size == 1 && invokeMatches(method.invokes.single(), expectedCallee, index)

    private fun invokeMatches(
        invoke: OfflineInvokeTarget,
        callee: LiveCorridorFrame,
        index: LiveCorridorClassIndex,
    ): Boolean =
        invoke.name == callee.name &&
            invoke.descriptor == callee.descriptor &&
            index.isSameOrSupertype(invoke.owner, callee.owner)

    private fun validateEntry(
        entry: LiveCorridorFrame,
        index: LiveCorridorClassIndex,
    ) {
        val ownerError = forbiddenOwnerReason(entry.owner)
        require(ownerError == null) { ownerError ?: "Forbidden entry owner" }
        val info =
            when (val lookup = index.lookup(entry.owner)) {
                is ClassLookup.Found -> lookup.info
                ClassLookup.Missing -> throw IllegalArgumentException("Entry class not found in java.base or pinned JARs: ${entry.owner}")
                is ClassLookup.Ambiguous -> throw IllegalArgumentException(lookup.reason)
            }
        val methodError = forbiddenReflectionMethodReason(entry.owner, entry.name, index)
        require(methodError == null) { methodError ?: "Forbidden entry method" }
        val method =
            requireNotNull(info.methods.singleOrNull { it.name == entry.name && it.descriptor == entry.descriptor }) {
                "Entry method not uniquely found: ${formatFrame(entry)}"
            }
        require(!method.isAbstract) { "Entry method cannot be abstract: ${formatFrame(entry)}" }
        require(!method.isNative) { "Entry method cannot be native: ${formatFrame(entry)}" }
        require(method.isBridge || !method.isSynthetic) {
            "Entry method cannot be synthetic non-bridge: ${formatFrame(entry)}"
        }
    }

    private fun forbiddenOwnerReason(owner: String): String? =
        when {
            '/' in owner || "\$\$Lambda" in owner || "\$Proxy" in owner ->
                "Hidden, lambda, or proxy class forbidden: $owner"
            owner in FORBIDDEN_EXACT_OWNERS || FORBIDDEN_OWNER_PREFIXES.any { owner.startsWith(it) } ->
                "Forbidden frame owner package or class: $owner"
            else -> null
        }

    private fun forbiddenReflectionMethodReason(
        owner: String,
        name: String,
        index: LiveCorridorClassIndex,
    ): String? =
        when {
            name in FORBIDDEN_CLASSLOADER_METHODS && index.isSameOrSupertype("java.lang.ClassLoader", owner) ->
                "ClassLoader method forbidden: $owner.$name"
            owner == "java.lang.Class" && name in FORBIDDEN_CLASS_METHODS ->
                "Reflective Class method forbidden: $owner.$name"
            else -> null
        }

    private fun matchBoundaryRoute(
        frame: StackTraceElement,
        descriptor: String?,
    ): LiveCorridorRoute? {
        if (frame.className != "sun.nio.fs.UnixNativeDispatcher") return null
        return when (frame.methodName) {
            "open0" -> if (descriptor == null || descriptor == "(JII)I") LiveCorridorRoute.OPEN0 else null
            "openat0" -> if (descriptor == null || descriptor == "(IJII)I") LiveCorridorRoute.OPENAT0 else null
            else -> null
        }
    }

    private fun findEntryIndex(
        frames: Array<StackTraceElement>,
        details: List<StackFrameDetail>?,
        entry: LiveCorridorFrame,
    ): Int? {
        for (i in 1 until frames.size) {
            val element = frames[i]
            val desc = details?.get(i)?.descriptor?.takeIf { it.isNotBlank() }
            if (element.className == entry.owner &&
                element.methodName == entry.name &&
                (desc == null || desc == entry.descriptor)
            ) {
                return i
            }
        }
        return null
    }

    private fun normalizeReadRoot(readRoot: Path): Path {
        require(readRoot.isAbsolute) { "readRoot must be absolute: $readRoot" }
        return if (Files.exists(readRoot)) {
            try {
                readRoot.toRealPath()
            } catch (_: IOException) {
                readRoot.toAbsolutePath().normalize()
            }
        } else {
            readRoot.toAbsolutePath().normalize()
        }
    }

    private fun matchesReadRoot(
        event: TraceEvent,
        normalizedReadRoot: Path?,
    ): Boolean {
        if (normalizedReadRoot == null) return true
        return event.paths.any { rawPath ->
            rawPath.isNotBlank() &&
                try {
                    Path.of(rawPath).normalize().startsWith(normalizedReadRoot)
                } catch (_: java.nio.file.InvalidPathException) {
                    false
                }
        }
    }

    private fun provenanceFor(strategy: ProfileStrategy): LiveCorridorProvenance =
        when (strategy) {
            ProfileStrategy.EBPF ->
                LiveCorridorProvenance(
                    source = "jvmti-ebpf-seed",
                    policyEligibilityNote =
                        "Untrusted JVMTI-eBPF observational seed (policy_eligibility=false); " +
                            "operator review and SHA-256 pinning required before enforcement",
                )
            ProfileStrategy.USER_NOTIF ->
                LiveCorridorProvenance(
                    source = "profiler-usernotif-seed",
                    policyEligibilityNote =
                        "Observational MazewallProfiler USER_NOTIF corridor seed; " +
                            "operator review and SHA-256 pinning required before enforcement",
                )
            ProfileStrategy.STRACE,
            ProfileStrategy.HYBRID_NO_URING,
            ProfileStrategy.AUTO,
            ProfileStrategy.HOTSPOT_AGENTLESS,
            ProfileStrategy.SUBPROCESS_USER_NOTIF,
            ->
                LiveCorridorProvenance(
                    source = "profiler-${strategy.name.lowercase(Locale.ROOT)}-seed",
                    policyEligibilityNote =
                        "Observational ${strategy.name} corridor seed; " +
                            "operator review and SHA-256 pinning required before enforcement",
                )
        }

    private sealed interface CandidateResult {
        data class Accepted(
            val entry: LiveCorridorEntry,
            val review: ExportedCorridorReview,
        ) : CandidateResult

        data class Rejected(
            val reason: String,
        ) : CandidateResult
    }

    private sealed interface FrameResolution {
        data class Resolved(
            val frame: LiveCorridorFrame,
            val originLabel: String,
            val isBridge: Boolean,
        ) : FrameResolution

        data class Rejected(
            val reason: String,
        ) : FrameResolution
    }

    private sealed interface MethodMatch {
        data class Found(
            val method: OfflineMethodInfo,
        ) : MethodMatch

        data class Rejected(
            val reason: String,
        ) : MethodMatch
    }
}

private fun formatFrame(frame: LiveCorridorFrame): String = "${frame.owner}#${frame.name}${frame.descriptor}"
