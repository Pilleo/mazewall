package io.mazewall.sbob.core

import io.mazewall.sbob.schema.JvmEffect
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
            XrayGuaranteeGapCode.UNRESOLVED_IMAGE_JVM_PATH,
        )

    /** Computes the canonical escalation diff from [baseline] to [candidate]. */
    public fun diff(
        baseline: XrayReport,
        candidate: XrayReport,
    ): XrayDiffReport {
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

        val sortedDiffs =
            diffs.sortedWith(
                compareByDescending<XrayArtifactDiff> { it.isEscalated }
                    .thenBy { it.status.ordinal }
                    .thenBy { it.id },
            )
        val baseGlobalKeys = baseline.guaranteeGaps.map { it.code to it.subject }.toSet()
        val candidateArtifactIds = candidate.artifacts.map { it.id }.toSet()
        val addedGlobalGaps =
            candidate.guaranteeGaps.filter { gap ->
                val isGlobal = gap.subject == "<scan>" || gap.subject == "<image>" || gap.subject !in candidateArtifactIds
                isGlobal && (gap.code to gap.subject) !in baseGlobalKeys
            }
        val completenessRegressed =
            baseline.completeness == XrayCompleteness.COMPLETE_WITH_STATIC_LIMITATIONS &&
                candidate.completeness == XrayCompleteness.PARTIAL_UNVERIFIED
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
        )
    }

    /** Loads baseline and candidate lockfile JSON files and computes their diff. */
    public fun diffJsonFiles(
        baselinePath: Path,
        candidatePath: Path,
    ): XrayDiffReport = diff(XrayReport.readJson(baselinePath), XrayReport.readJson(candidatePath))

    /** Scans a JAR/WAR against a baseline JSON lockfile. */
    public fun diffAgainstJar(
        baselinePath: Path,
        jarPath: Path,
        options: DependencyXrayOptions = DependencyXrayOptions(),
    ): Pair<XrayReport, XrayDiffReport> = scanAndDiff(baselinePath) { DependencyXrayScanner.scanJar(jarPath, options) }

    /** Scans a directory of JARs/class trees against a baseline JSON lockfile. */
    public fun diffAgainstDirectory(
        baselinePath: Path,
        dirPath: Path,
        options: DependencyXrayOptions = DependencyXrayOptions(),
    ): Pair<XrayReport, XrayDiffReport> = scanAndDiff(baselinePath) { DependencyXrayScanner.scanDirectory(dirPath, options) }

    /** Scans an OCI/Docker image archive or layout dir against a baseline JSON lockfile. */
    public fun diffAgainstImage(
        baselinePath: Path,
        imagePath: Path,
        options: DependencyXrayOptions = DependencyXrayOptions(),
    ): Pair<XrayReport, XrayDiffReport> = scanAndDiff(baselinePath) { DependencyXrayScanner.scanImage(imagePath, options) }

    /** Scans an unpacked container rootfs directory against a baseline JSON lockfile. */
    public fun diffAgainstRootfsDir(
        baselinePath: Path,
        rootfsDir: Path,
        options: DependencyXrayOptions = DependencyXrayOptions(),
    ): Pair<XrayReport, XrayDiffReport> = scanAndDiff(baselinePath) { DependencyXrayScanner.scanRootfsDir(rootfsDir, options) }

    private fun scanAndDiff(
        baselinePath: Path,
        scan: () -> XrayReport,
    ): Pair<XrayReport, XrayDiffReport> {
        val baseline = XrayReport.readJson(baselinePath)
        val candidate = scan()
        return candidate to diff(baseline, candidate)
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
        val addedEffects = cand.effects.filterNot { it in base.effects }
        val addedClinit = cand.clinitEffects.filterNot { it in base.clinitEffects }
        val addedRisks = cand.riskFlags.filterNot { it in base.riskFlags }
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
                addedRoles = cand.roles.filterNot { it in base.roles },
                addedEffects = addedEffects,
                removedEffects = base.effects.filterNot { it in cand.effects },
                addedClinitEffects = addedClinit,
                removedClinitEffects = base.clinitEffects.filterNot { it in cand.clinitEffects },
                addedRiskFlags = addedRisks,
                removedRiskFlags = base.riskFlags.filterNot { it in cand.riskFlags },
                addedEnvVars = cand.envVars.filterNot { it in base.envVars },
                removedEnvVars = base.envVars.filterNot { it in cand.envVars },
                readsFullEnvEscalated = !base.readsFullEnv && cand.readsFullEnv,
                hasDynamicEnvEscalated = !base.hasDynamicEnv && cand.hasDynamicEnv,
                addedSystemProperties = cand.systemProperties.filterNot { it in base.systemProperties },
                requiresNativeAccessEscalated = !base.requiresNativeAccess && cand.requiresNativeAccess,
                addedNativeLibraries = cand.bundledNativeLibraries.filterNot { it in base.bundledNativeLibraries },
                removedNativeLibraries = base.bundledNativeLibraries.filterNot { it in cand.bundledNativeLibraries },
                addedHighImpactRefs = cand.referencedHighImpactArtifacts.filterNot { it in base.referencedHighImpactArtifacts },
                addedGapCodes = cand.guaranteeGapCodes.filterNot { it in base.guaranteeGapCodes },
                newWitnesses = emptyList(),
                isEscalated = false,
            )
        val isEscalated = hasMatchedEscalation(provisional, shaChanged)
        if (!isEscalated && !hasBenignChange(provisional, shaChanged)) return null
        val witnessCategories = buildWitnessCategories(addedEffects, addedClinit, addedRisks)
        return provisional.copy(
            status = if (isEscalated) XrayArtifactDiffStatus.ESCALATED else XrayArtifactDiffStatus.CHANGED_NO_ESCALATION,
            newWitnesses = cand.witnesses.filter { it.category in witnessCategories },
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
        if (cand == null) return null
        if (base == null) {
            return XrayImagePostureDiff(
                candidateUser = cand.user,
                candidateJdkFeature = cand.detectedJdkFeature,
                addedJvmFlags = cand.detectedJvmFlags,
                addedEnvVarNames = cand.envVarNames,
            )
        }
        return XrayImagePostureDiff(
            runsAsRootEscalated = !base.runsAsRoot && cand.runsAsRoot,
            shellWrappedEntrypointEscalated = !base.shellWrappedEntrypoint && cand.shellWrappedEntrypoint,
            baselineUser = base.user,
            candidateUser = cand.user,
            baselineJdkFeature = base.detectedJdkFeature,
            candidateJdkFeature = cand.detectedJdkFeature,
            addedJvmFlags = cand.detectedJvmFlags.filterNot { it in base.detectedJvmFlags },
            removedJvmFlags = base.detectedJvmFlags.filterNot { it in cand.detectedJvmFlags },
            addedEnvVarNames = cand.envVarNames.filterNot { it in base.envVarNames },
            entrypointChanged = base.entrypoint != cand.entrypoint,
            cmdChanged = base.cmd != cand.cmd,
        )
    }
}
