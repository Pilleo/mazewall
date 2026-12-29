package io.mazewall.sbob.core

import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.JvmEffect
import io.mazewall.sbob.schema.SbobFailureException
import java.nio.file.Path

// @ref: docs/architecture/proposal-sbob-xray-diff.md

/** Deterministic capability lockfile differ comparing baseline and candidate [XrayReport] snapshots. */
public object XrayReportDiffer {
    private val highImpactEffects =
        setOf(
            JvmEffect.JVM_EFFECT_PROCESS_EXEC,
            JvmEffect.JVM_EFFECT_NET_CONNECT_TCP,
            JvmEffect.JVM_EFFECT_NET_BIND_LISTEN,
            JvmEffect.JVM_EFFECT_NET_ACCEPT,
            JvmEffect.JVM_EFFECT_NET_DATAGRAM,
            JvmEffect.JVM_EFFECT_NET_UNIX_SOCKET,
            JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE,
            JvmEffect.JVM_EFFECT_NATIVE_LIB_LOAD,
            JvmEffect.JVM_EFFECT_FFI_DOWNCALL,
            JvmEffect.JVM_EFFECT_IO_URING,
            JvmEffect.JVM_EFFECT_JVM_ATTACH_JMX,
        )
    private val privilegedRoles =
        setOf(
            XrayArtifactRole.JVM_AGENT,
            XrayArtifactRole.ANNOTATION_PROCESSOR,
            XrayArtifactRole.GRADLE_PLUGIN,
            XrayArtifactRole.MAVEN_PLUGIN,
        )
    private val escalatingAddedGapCodes =
        setOf(
            XrayGuaranteeGapCode.UNANALYZED_CLASSFILE,
            XrayGuaranteeGapCode.UNANALYZED_ARTIFACT,
            XrayGuaranteeGapCode.ZIP_HYGIENE_FALLBACK,
            XrayGuaranteeGapCode.SHADED_OR_UNIDENTIFIED_ARTIFACT,
            XrayGuaranteeGapCode.DUPLICATE_COORDINATE_IN_SCAN,
            XrayGuaranteeGapCode.DUPLICATE_CLASS_BYTECODE_DIVERGENCE,
            XrayGuaranteeGapCode.UNRESOLVED_IMAGE_JVM_PATH,
        )

    /** Computes the canonical escalation diff from [baseline] to [candidate]. */
    public fun diff(
        baseline: XrayReport,
        candidate: XrayReport,
    ): XrayDiffReport = diff(baseline, candidate, policy = null)

    /**
     * Computes the canonical escalation diff from [baseline] to [candidate] with an optional
     * advisory [policy]. Neither [baseline] nor [candidate] is ever mutated.
     */
    public fun diff(
        baseline: XrayReport,
        candidate: XrayReport,
        policy: XrayPolicy?,
    ): XrayDiffReport {
        requireUniqueArtifactIds(baseline.artifacts, "baseline")
        requireUniqueArtifactIds(candidate.artifacts, "candidate")
        val baseById = baseline.artifacts.associateBy { it.id }
        val candById = candidate.artifacts.associateBy { it.id }
        val diffs = mutableListOf<XrayArtifactDiff>()
        var unchanged = 0

        for (base in baseline.artifacts) {
            if (base.id !in candById) {
                diffs.add(buildRemovedDiff(base))
            }
        }
        for (cand in candidate.artifacts) {
            val base = baseById[cand.id]
            if (base == null) {
                diffs.add(buildAddedDiff(cand))
            } else {
                val matched = buildMatchedDiff(base, cand)
                if (matched == null) unchanged++ else diffs.add(matched)
            }
        }

        val policyOutcome =
            if (policy != null) {
                applyAdvisoryPolicy(candidate, diffs, policy, highImpactEffects, privilegedRoles, escalatingAddedGapCodes, ::hasMatchedEscalation)
            } else {
                PolicyDiffOutcome(diffs, policyAudit = null, effectiveCandidate = candidate)
            }
        val sortedDiffs =
            policyOutcome.artifactDiffs.sortedWith(
                compareByDescending<XrayArtifactDiff> { it.isEscalated }
                    .thenBy { it.status.ordinal }
                    .thenBy { it.id }
                    .thenBy { it.location },
            )
        val addedGlobalGaps = computeAddedGlobalGaps(baseline, candidate)
        val completenessRegressed =
            baseline.completeness == XrayCompleteness.COMPLETE_WITH_STATIC_LIMITATIONS &&
                candidate.completeness == XrayCompleteness.PARTIAL_UNVERIFIED
        val (readinessDiffs, nonJvmFileCountEscalated) =
            io.mazewall.sbob.core.internal.XrayReadinessRendererSupport
                .diffReadiness(baseline, policyOutcome.effectiveCandidate)
        val provenanceDiff = computeProvenanceDiff(baseline, candidate)
        return XrayDiffReport(
            baselineSubject = baseline.subjectName,
            candidateSubject = candidate.subjectName,
            baselineCompleteness = baseline.completeness,
            candidateCompleteness = candidate.completeness,
            completenessRegressed = completenessRegressed,
            baselineUnanalyzedCount = baseline.unanalyzedArtifactCount,
            candidateUnanalyzedCount = candidate.unanalyzedArtifactCount,
            imagePostureDiff = diffImageContext(baseline.imageContext, candidate.imageContext),
            addedGlobalGaps = addedGlobalGaps,
            candidateGuaranteeGaps = candidate.guaranteeGaps,
            artifactDiffs = sortedDiffs,
            unchangedArtifactCount = unchanged,
            readinessDiffs = readinessDiffs,
            nonJvmFileCountEscalated = nonJvmFileCountEscalated,
            provenanceDiff = provenanceDiff,
            policyAudit = policyOutcome.policyAudit,
            appPackagePrefixes = candidate.appPackagePrefixes,
        )
    }

    /** Loads baseline and candidate lockfile JSON files and computes their diff. */
    public fun diffJsonFiles(
        baselinePath: Path,
        candidatePath: Path,
    ): XrayDiffReport = diffJsonFiles(baselinePath, candidatePath, policy = null)

    /** Loads baseline and candidate lockfile JSON files and computes their diff with an optional advisory [policy]. */
    public fun diffJsonFiles(
        baselinePath: Path,
        candidatePath: Path,
        policy: XrayPolicy?,
    ): XrayDiffReport = diff(XrayReport.readJson(baselinePath), XrayReport.readJson(candidatePath), policy)

    /** Scans a JAR/WAR against a baseline JSON lockfile. */
    public fun diffAgainstJar(
        baselinePath: Path,
        jarPath: Path,
        options: DependencyXrayOptions = DependencyXrayOptions(),
    ): Pair<XrayReport, XrayDiffReport> = diffAgainstJar(baselinePath, jarPath, options, policy = null)

    /** Scans a JAR/WAR against a baseline JSON lockfile with an optional advisory [policy]. */
    public fun diffAgainstJar(
        baselinePath: Path,
        jarPath: Path,
        options: DependencyXrayOptions,
        policy: XrayPolicy?,
    ): Pair<XrayReport, XrayDiffReport> = scanAndDiff(baselinePath, policy) { DependencyXrayScanner.scanJar(jarPath, options) }

    /** Scans a directory of JARs/class trees against a baseline JSON lockfile. */
    public fun diffAgainstDirectory(
        baselinePath: Path,
        dirPath: Path,
        options: DependencyXrayOptions = DependencyXrayOptions(),
    ): Pair<XrayReport, XrayDiffReport> = diffAgainstDirectory(baselinePath, dirPath, options, policy = null)

    /** Scans a directory of JARs/class trees against a baseline JSON lockfile with an optional advisory [policy]. */
    public fun diffAgainstDirectory(
        baselinePath: Path,
        dirPath: Path,
        options: DependencyXrayOptions,
        policy: XrayPolicy?,
    ): Pair<XrayReport, XrayDiffReport> = scanAndDiff(baselinePath, policy) { DependencyXrayScanner.scanDirectory(dirPath, options) }

    /** Scans an explicit collection of JAR/WAR files and class directories against a baseline JSON lockfile. */
    public fun diffAgainstFiles(
        baselinePath: Path,
        files: Collection<Path>,
        subjectName: String,
        options: DependencyXrayOptions = DependencyXrayOptions(),
    ): Pair<XrayReport, XrayDiffReport> = diffAgainstFiles(baselinePath, files, subjectName, options, policy = null)

    /** Scans an explicit collection of JAR/WAR files and class directories against a baseline lockfile with an optional [policy]. */
    public fun diffAgainstFiles(
        baselinePath: Path,
        files: Collection<Path>,
        subjectName: String,
        options: DependencyXrayOptions,
        policy: XrayPolicy?,
    ): Pair<XrayReport, XrayDiffReport> = scanAndDiff(baselinePath, policy) { DependencyXrayScanner.scanFiles(files, subjectName, options) }

    /** Scans an OCI/Docker image archive or layout dir against a baseline JSON lockfile. */
    public fun diffAgainstImage(
        baselinePath: Path,
        imagePath: Path,
        options: DependencyXrayOptions = DependencyXrayOptions(),
    ): Pair<XrayReport, XrayDiffReport> = diffAgainstImage(baselinePath, imagePath, options, policy = null)

    /** Scans an OCI/Docker image archive or layout dir against a baseline JSON lockfile with an optional advisory [policy]. */
    public fun diffAgainstImage(
        baselinePath: Path,
        imagePath: Path,
        options: DependencyXrayOptions,
        policy: XrayPolicy?,
    ): Pair<XrayReport, XrayDiffReport> = scanAndDiff(baselinePath, policy) { DependencyXrayScanner.scanImage(imagePath, options) }

    /** Scans an unpacked container rootfs directory against a baseline JSON lockfile. */
    public fun diffAgainstRootfsDir(
        baselinePath: Path,
        rootfsDir: Path,
        options: DependencyXrayOptions = DependencyXrayOptions(),
    ): Pair<XrayReport, XrayDiffReport> = diffAgainstRootfsDir(baselinePath, rootfsDir, options, policy = null)

    /** Scans an unpacked container rootfs directory against a baseline JSON lockfile with an optional advisory [policy]. */
    public fun diffAgainstRootfsDir(
        baselinePath: Path,
        rootfsDir: Path,
        options: DependencyXrayOptions,
        policy: XrayPolicy?,
    ): Pair<XrayReport, XrayDiffReport> = scanAndDiff(baselinePath, policy) { DependencyXrayScanner.scanRootfsDir(rootfsDir, options) }

    private fun scanAndDiff(
        baselinePath: Path,
        policy: XrayPolicy?,
        scan: () -> XrayReport,
    ): Pair<XrayReport, XrayDiffReport> {
        val baseline = XrayReport.readJson(baselinePath)
        val candidate = scan()
        return candidate to diff(baseline, candidate, policy)
    }

    private fun buildRemovedDiff(base: XrayArtifactReport): XrayArtifactDiff =
        XrayArtifactDiff(
            id = base.id,
            status = XrayArtifactDiffStatus.REMOVED,
            baselineVersion = base.version,
            baselineSha256 = base.sha256,
            location = base.location,
            roles = base.roles,
            removedEffects = base.effects,
            removedClinitEffects = base.clinitEffects,
            removedRiskFlags = base.riskFlags,
            removedEnvVars = base.envVars,
            removedNativeLibraries = base.bundledNativeLibraries,
            isEscalated = false,
        )

    private fun buildAddedDiff(cand: XrayArtifactReport): XrayArtifactDiff {
        val hasHighImpactEffect = cand.effects.any { it in highImpactEffects }
        val hasPrivilegedRole = cand.roles.any { it in privilegedRoles }
        val hasEscalatingGap = cand.guaranteeGapCodes.any { it in escalatingAddedGapCodes }
        val hasEnv = cand.envVars.isNotEmpty() || cand.readsFullEnv || cand.hasDynamicEnv
        val isEscalated =
            cand.riskFlags.isNotEmpty() ||
                hasHighImpactEffect ||
                cand.clinitEffects.isNotEmpty() ||
                hasEnv ||
                cand.requiresNativeAccess ||
                cand.bundledNativeLibraries.isNotEmpty() ||
                hasPrivilegedRole ||
                hasEscalatingGap
        val witnessCategories = buildWitnessCategories(cand.effects.filter { it in highImpactEffects }, cand.clinitEffects, cand.riskFlags)
        return XrayArtifactDiff(
            id = cand.id,
            status = XrayArtifactDiffStatus.ADDED,
            candidateVersion = cand.version,
            candidateSha256 = cand.sha256,
            location = cand.location,
            roles = cand.roles,
            addedRoles = cand.roles,
            addedEffects = cand.effects,
            addedClinitEffects = cand.clinitEffects,
            addedRiskFlags = cand.riskFlags,
            addedEnvVars = cand.envVars,
            readsFullEnvEscalated = cand.readsFullEnv,
            hasDynamicEnvEscalated = cand.hasDynamicEnv,
            addedSystemProperties = cand.systemProperties,
            requiresNativeAccessEscalated = cand.requiresNativeAccess,
            addedNativeLibraries = cand.bundledNativeLibraries,
            addedHighImpactRefs = cand.referencedHighImpactArtifacts,
            addedGapCodes = cand.guaranteeGapCodes,
            newWitnesses = cand.witnesses.filter { it.category in witnessCategories },
            isEscalated = isEscalated,
        )
    }

    private fun buildMatchedDiff(
        base: XrayArtifactReport,
        cand: XrayArtifactReport,
    ): XrayArtifactDiff? {
        val shaChanged = base.sha256 != cand.sha256
        val addedEffects = addedDistinct(base.effects, cand.effects)
        val addedClinit = addedDistinct(base.clinitEffects, cand.clinitEffects)
        val addedRisks = addedDistinct(base.riskFlags, cand.riskFlags)
        val provisional =
            XrayArtifactDiff(
                id = cand.id,
                status = XrayArtifactDiffStatus.CHANGED_NO_ESCALATION,
                baselineVersion = base.version,
                candidateVersion = cand.version,
                baselineSha256 = base.sha256,
                candidateSha256 = cand.sha256,
                location = cand.location,
                roles = cand.roles,
                addedRoles = addedDistinct(base.roles, cand.roles),
                addedEffects = addedEffects,
                removedEffects = addedDistinct(cand.effects, base.effects),
                addedClinitEffects = addedClinit,
                removedClinitEffects = addedDistinct(cand.clinitEffects, base.clinitEffects),
                addedRiskFlags = addedRisks,
                removedRiskFlags = addedDistinct(cand.riskFlags, base.riskFlags),
                addedEnvVars = addedDistinct(base.envVars, cand.envVars),
                removedEnvVars = addedDistinct(cand.envVars, base.envVars),
                readsFullEnvEscalated = !base.readsFullEnv && cand.readsFullEnv,
                hasDynamicEnvEscalated = !base.hasDynamicEnv && cand.hasDynamicEnv,
                addedSystemProperties = addedDistinct(base.systemProperties, cand.systemProperties),
                requiresNativeAccessEscalated = !base.requiresNativeAccess && cand.requiresNativeAccess,
                addedNativeLibraries = addedDistinct(base.bundledNativeLibraries, cand.bundledNativeLibraries),
                removedNativeLibraries = addedDistinct(cand.bundledNativeLibraries, base.bundledNativeLibraries),
                addedHighImpactRefs = addedDistinct(base.referencedHighImpactArtifacts, cand.referencedHighImpactArtifacts),
                addedGapCodes = addedDistinct(base.guaranteeGapCodes, cand.guaranteeGapCodes),
                newWitnesses = emptyList(),
                isEscalated = false,
            )
        val isEscalated = hasMatchedEscalation(provisional, shaChanged)
        if (!isEscalated && !hasBenignChange(provisional, shaChanged)) return null
        val witnessCategories = buildWitnessCategories(addedEffects, addedClinit, addedRisks)
        val baseWitnessKeys = base.witnesses.mapTo(HashSet()) { Triple(it.category, it.caller, it.detail) }
        return provisional.copy(
            status = if (isEscalated) XrayArtifactDiffStatus.ESCALATED else XrayArtifactDiffStatus.CHANGED_NO_ESCALATION,
            newWitnesses = cand.witnesses.filter { it.category in witnessCategories && Triple(it.category, it.caller, it.detail) !in baseWitnessKeys },
            isEscalated = isEscalated,
        )
    }

    private fun hasMatchedEscalation(
        diff: XrayArtifactDiff,
        shaChanged: Boolean,
    ): Boolean {
        val booleanEsc = diff.readsFullEnvEscalated || diff.hasDynamicEnvEscalated || diff.requiresNativeAccessEscalated
        val listEsc =
            listOf(
                diff.addedEffects,
                diff.addedClinitEffects,
                diff.addedRiskFlags,
                diff.addedEnvVars,
                diff.addedNativeLibraries,
                diff.addedGapCodes,
            ).any { it.isNotEmpty() }
        val roleEsc = diff.addedRoles.any { it != XrayArtifactRole.LIBRARY }
        return booleanEsc || listEsc || roleEsc || (shaChanged && diff.addedHighImpactRefs.isNotEmpty())
    }

    private fun hasBenignChange(
        diff: XrayArtifactDiff,
        shaChanged: Boolean,
    ): Boolean =
        shaChanged ||
            diff.baselineVersion != diff.candidateVersion ||
            listOf(
                diff.addedRoles,
                diff.removedEffects,
                diff.removedClinitEffects,
                diff.removedRiskFlags,
                diff.removedEnvVars,
                diff.addedSystemProperties,
                diff.removedNativeLibraries,
                diff.addedHighImpactRefs,
            ).any { it.isNotEmpty() }

    private fun buildWitnessCategories(
        effects: List<JvmEffect>,
        clinitEffects: List<JvmEffect>,
        riskFlags: List<XrayRiskFlag>,
    ): Set<String> =
        buildSet {
            effects.forEach { add(it.name) }
            riskFlags.forEach { add(it.name) }
            if (clinitEffects.isNotEmpty()) add(XrayRiskFlag.CLINIT_OS_SINK.name)
        }

    private fun diffImageContext(
        base: XrayImageContext?,
        cand: XrayImageContext?,
    ): XrayImagePostureDiff? {
        if (base == null || cand == null) return null
        return XrayImagePostureDiff(
            runsAsRootEscalated = !base.runsAsRoot && cand.runsAsRoot,
            shellWrappedEntrypointEscalated = !base.shellWrappedEntrypoint && cand.shellWrappedEntrypoint,
            baselineUser = base.user,
            candidateUser = cand.user,
            baselineJdkFeature = base.detectedJdkFeature,
            candidateJdkFeature = cand.detectedJdkFeature,
            addedJvmFlags = addedDistinct(base.detectedJvmFlags, cand.detectedJvmFlags),
            removedJvmFlags = addedDistinct(cand.detectedJvmFlags, base.detectedJvmFlags),
            addedEnvVarNames = addedDistinct(base.envVarNames, cand.envVarNames),
            entrypointChanged = base.entrypoint != cand.entrypoint,
            cmdChanged = base.cmd != cand.cmd,
        )
    }

    private fun requireUniqueArtifactIds(
        artifacts: List<XrayArtifactReport>,
        side: String,
    ) {
        val seen = HashSet<String>(artifacts.size)
        for (artifact in artifacts) {
            if (!seen.add(artifact.id)) {
                throw SbobFailureException(ExitCode.ERR_INVALID_INPUT, "Duplicate artifact id '${artifact.id}' in $side X-Ray report")
            }
        }
    }

    private fun computeAddedGlobalGaps(
        baseline: XrayReport,
        candidate: XrayReport,
    ): List<XrayGuaranteeGap> {
        val baseGlobalSeverity =
            buildMap<Pair<XrayGuaranteeGapCode, String>, Int> {
                for (gap in baseline.guaranteeGaps) {
                    val key = gap.code to gap.subject
                    val current = this[key]
                    if (current == null || gap.severity.ordinal > current) {
                        this[key] = gap.severity.ordinal
                    }
                }
            }
        val candidateArtifactIds = candidate.artifacts.mapTo(HashSet()) { it.id }
        return candidate.guaranteeGaps.filter { gap ->
            val isGlobal = gap.subject == "<scan>" || gap.subject == "<image>" || gap.subject !in candidateArtifactIds
            val baseSeverity = baseGlobalSeverity[gap.code to gap.subject]
            isGlobal && (baseSeverity == null || gap.severity.ordinal > baseSeverity)
        }
    }

    private fun computeProvenanceDiff(
        baseline: XrayReport,
        candidate: XrayReport,
    ): XrayProvenanceDiff? =
        if (baseline.analyzerVersion != candidate.analyzerVersion ||
            baseline.catalogSha256 != candidate.catalogSha256
        ) {
            XrayProvenanceDiff(
                baselineAnalyzerVersion = baseline.analyzerVersion,
                candidateAnalyzerVersion = candidate.analyzerVersion,
                baselineCatalogSha256 = baseline.catalogSha256,
                candidateCatalogSha256 = candidate.catalogSha256,
            )
        } else {
            null
        }

    private fun <T> addedDistinct(
        base: List<T>,
        cand: List<T>,
    ): List<T> {
        val baseSet = base.toSet()
        return cand.filter { it !in baseSet }.distinct()
    }
}

private data class PolicyDiffOutcome(
    val artifactDiffs: List<XrayArtifactDiff>,
    val policyAudit: XrayPolicyAuditSummary?,
    val effectiveCandidate: XrayReport,
)

private data class PolicySuppressionSets(
    val effects: Set<String> = emptySet(),
    val clinitEffects: Set<String> = emptySet(),
    val riskFlags: Set<String> = emptySet(),
    val envSuppressed: Boolean = false,
)

private data class PolicyArtifactResult(
    val diff: XrayArtifactDiff,
    val suppressions: PolicySuppressionSets,
)

private data class PolicyRuleContext(
    val policy: XrayPolicy,
    val highImpactEffects: Set<JvmEffect>,
    val privilegedRoles: Set<XrayArtifactRole>,
    val escalatingAddedGapCodes: Set<XrayGuaranteeGapCode>,
    val hasMatchedEscalation: (XrayArtifactDiff, Boolean) -> Boolean,
)

private class PolicyAuditCollector {
    val suppressedEntries = mutableListOf<XrayPolicySuppressedEntry>()
    var omittedWitnessCount = 0

    fun recordSuppression(
        artifactId: String,
        capability: String,
        reason: String,
    ) {
        suppressedEntries.add(XrayPolicySuppressedEntry(artifactId, capability, reason))
    }

    fun toSummary(): XrayPolicyAuditSummary {
        val sorted =
            suppressedEntries.sortedWith(
                compareBy<XrayPolicySuppressedEntry> { it.artifactId }
                    .thenBy { it.capability }
                    .thenBy { it.reason },
            )
        return XrayPolicyAuditSummary(
            suppressedCount = sorted.size,
            suppressedEntries = sorted,
            omittedWitnessCount = omittedWitnessCount,
        )
    }
}

private fun applyAdvisoryPolicy(
    candidate: XrayReport,
    rawDiffs: List<XrayArtifactDiff>,
    policy: XrayPolicy,
    highImpactEffects: Set<JvmEffect>,
    privilegedRoles: Set<XrayArtifactRole>,
    escalatingAddedGapCodes: Set<XrayGuaranteeGapCode>,
    hasMatchedEscalation: (XrayArtifactDiff, Boolean) -> Boolean,
): PolicyDiffOutcome {
    val ctx = PolicyRuleContext(policy, highImpactEffects, privilegedRoles, escalatingAddedGapCodes, hasMatchedEscalation)
    val collector = PolicyAuditCollector()
    val suppressionsById = HashMap<String, PolicySuppressionSets>()
    val updatedDiffs =
        rawDiffs.map { rawDiff ->
            val result = applyPolicyToArtifactDiff(rawDiff, ctx, collector)
            suppressionsById[rawDiff.id] = result.suppressions
            result.diff
        }
    val effectiveArtifacts =
        candidate.artifacts.map { art ->
            val sup = suppressionsById[art.id] ?: return@map art
            if (sup.effects.isEmpty() && sup.clinitEffects.isEmpty() && sup.riskFlags.isEmpty()) {
                art
            } else {
                art.copy(
                    effects = art.effects.filter { it.name !in sup.effects },
                    clinitEffects = art.clinitEffects.filter { it.name !in sup.clinitEffects },
                    riskFlags = art.riskFlags.filter { it.name !in sup.riskFlags },
                )
            }
        }
    return PolicyDiffOutcome(
        artifactDiffs = updatedDiffs,
        policyAudit = collector.toSummary(),
        effectiveCandidate = candidate.copy(artifacts = effectiveArtifacts),
    )
}

private fun applyPolicyToArtifactDiff(
    rawDiff: XrayArtifactDiff,
    ctx: PolicyRuleContext,
    collector: PolicyAuditCollector,
): PolicyArtifactResult {
    if (rawDiff.status == XrayArtifactDiffStatus.REMOVED) {
        return PolicyArtifactResult(rawDiff, PolicySuppressionSets())
    }
    val capReasons = collectMatchingCapReasons(rawDiff.id, ctx.policy)
    val recordedCaps = HashSet<String>()
    val (keptEffects, supEffects) = filterNamedItems(rawDiff.id, rawDiff.addedEffects, { it.name }, capReasons, recordedCaps, collector)
    val (keptClinit, supClinit) =
        filterNamedItems(
            rawDiff.id,
            rawDiff.addedClinitEffects,
            { it.name },
            capReasons,
            recordedCaps,
            collector,
            auditLabelOf = { "clinit:${it.name}" },
        )
    val (keptRisks, supRisks) = filterNamedItems(rawDiff.id, rawDiff.addedRiskFlags, { it.name }, capReasons, recordedCaps, collector)
    val envCap = io.mazewall.sbob.core.internal.XrayPolicyLoader.ENV_READ_CAPABILITY
    val hadEnv = rawDiff.addedEnvVars.isNotEmpty() || rawDiff.readsFullEnvEscalated || rawDiff.hasDynamicEnvEscalated
    val suppressEnv = hadEnv && envCap in capReasons
    if (suppressEnv && recordedCaps.add(envCap)) {
        collector.recordSuppression(rawDiff.id, envCap, capReasons.getValue(envCap))
    }
    val supSets = PolicySuppressionSets(supEffects, supClinit, supRisks, suppressEnv)
    val dropClinitWitness =
        XrayRiskFlag.CLINIT_OS_SINK.name in supRisks ||
            (supClinit.isNotEmpty() && keptClinit.isEmpty() && keptRisks.none { it == XrayRiskFlag.CLINIT_OS_SINK })
    val filteredWitnesses = filterWitnesses(rawDiff.newWitnesses, supSets, dropClinitWitness, ctx.policy, collector)
    val provisional =
        rawDiff.copy(
            addedEffects = keptEffects,
            addedClinitEffects = keptClinit,
            addedRiskFlags = keptRisks,
            addedEnvVars = if (suppressEnv) emptyList() else rawDiff.addedEnvVars,
            readsFullEnvEscalated = if (suppressEnv) false else rawDiff.readsFullEnvEscalated,
            hasDynamicEnvEscalated = if (suppressEnv) false else rawDiff.hasDynamicEnvEscalated,
            newWitnesses = filteredWitnesses,
        )
    val recomputed = recomputeStatusAndEscalation(provisional, ctx)
    return PolicyArtifactResult(recomputed, supSets)
}

private fun collectMatchingCapReasons(
    artifactId: String,
    policy: XrayPolicy,
): Map<String, String> {
    val capReasons = LinkedHashMap<String, String>()
    for (rule in policy.ignoreRules) {
        if (!rule.matchesArtifact(artifactId)) continue
        for (cap in rule.capabilities) {
            capReasons.putIfAbsent(cap, rule.reason)
        }
    }
    return capReasons
}

private fun <T> filterNamedItems(
    artifactId: String,
    items: List<T>,
    nameOf: (T) -> String,
    capReasons: Map<String, String>,
    recordedCaps: MutableSet<String>,
    collector: PolicyAuditCollector,
    auditLabelOf: (T) -> String = nameOf,
): Pair<List<T>, Set<String>> {
    val kept = mutableListOf<T>()
    val suppressed = HashSet<String>()
    for (item in items) {
        val name = nameOf(item)
        val reason = capReasons[name]
        if (reason != null) {
            suppressed.add(name)
            val auditLabel = auditLabelOf(item)
            if (recordedCaps.add(auditLabel)) {
                collector.recordSuppression(artifactId, auditLabel, reason)
            }
        } else {
            kept.add(item)
        }
    }
    return kept to suppressed
}

private fun filterWitnesses(
    witnesses: List<XrayWitness>,
    sup: PolicySuppressionSets,
    dropClinitWitness: Boolean,
    policy: XrayPolicy,
    collector: PolicyAuditCollector,
): List<XrayWitness> =
    witnesses.filter { witness ->
        val suppressedByRule =
            witness.category in sup.effects ||
                witness.category in sup.riskFlags ||
                (dropClinitWitness && witness.category == XrayRiskFlag.CLINIT_OS_SINK.name)
        if (suppressedByRule) return@filter false
        val omitted = policy.matchesOmitPath(witness.caller) || witness.callChain.any(policy::matchesOmitPath)
        if (omitted) collector.omittedWitnessCount++
        !omitted
    }

private fun recomputeStatusAndEscalation(
    diff: XrayArtifactDiff,
    ctx: PolicyRuleContext,
): XrayArtifactDiff =
    if (diff.status == XrayArtifactDiffStatus.ADDED) {
        val hasEnv = diff.addedEnvVars.isNotEmpty() || diff.readsFullEnvEscalated || diff.hasDynamicEnvEscalated
        val isEsc =
            diff.addedRiskFlags.isNotEmpty() ||
                diff.addedEffects.any { it in ctx.highImpactEffects } ||
                diff.addedClinitEffects.isNotEmpty() ||
                hasEnv ||
                diff.requiresNativeAccessEscalated ||
                diff.addedNativeLibraries.isNotEmpty() ||
                diff.roles.any { it in ctx.privilegedRoles } ||
                diff.addedGapCodes.any { it in ctx.escalatingAddedGapCodes }
        diff.copy(isEscalated = isEsc)
    } else {
        val shaChanged = diff.baselineSha256 != diff.candidateSha256
        val isEsc = ctx.hasMatchedEscalation(diff, shaChanged)
        diff.copy(
            status = if (isEsc) XrayArtifactDiffStatus.ESCALATED else XrayArtifactDiffStatus.CHANGED_NO_ESCALATION,
            isEscalated = isEsc,
        )
    }
