package io.mazewall.sbob.core

import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.SbobFailureException
import java.nio.file.Path

// @ref: docs/architecture/proposal-sbob-dependency-xray.md

/** Deterministic aggregator merging multiple [XrayReport] snapshots into a single combined report. */
public object XrayReportAggregator {
    private val nullableStringComparator: Comparator<String?> = nullsFirst()
    private val nullableIntComparator: Comparator<Int?> = nullsFirst()

    private val stringListComparator: Comparator<List<String>> =
        Comparator { a, b ->
            val sizeCmp = a.size.compareTo(b.size)
            if (sizeCmp != 0) return@Comparator sizeCmp
            for (i in a.indices) {
                val elemCmp = a[i].compareTo(b[i])
                if (elemCmp != 0) return@Comparator elemCmp
            }
            0
        }

    private val nullableStringListComparator: Comparator<List<String?>> =
        Comparator { a, b ->
            val sizeCmp = a.size.compareTo(b.size)
            if (sizeCmp != 0) return@Comparator sizeCmp
            for (i in a.indices) {
                val elemCmp = nullableStringComparator.compare(a[i], b[i])
                if (elemCmp != 0) return@Comparator elemCmp
            }
            0
        }

    private val witnessComparator: Comparator<XrayWitness> =
        compareBy<XrayWitness>(
            { it.category },
            { it.caller },
            { it.detail },
        ).thenBy(nullableStringComparator) { it.sourceFile }
            .thenBy(nullableIntComparator) { it.lineNumber }
            .thenBy(nullableStringComparator) { it.reachability?.name }
            .thenBy(stringListComparator) { it.callChain }
            .thenBy(nullableStringListComparator) { it.callChainLocations }

    private val gapComparator: Comparator<XrayGuaranteeGap> =
        compareBy(
            { it.code.name },
            { it.severity.name },
            { it.subject },
            { it.why },
            { it.whatCannotBeGuaranteed },
            { it.sampleWitnesses.joinToString("\u0000") },
        )

    private data class IndexedArtifact(
        val reportIndex: Int,
        val artifact: XrayArtifactReport,
    )

    private data class MergedArtifactGroup(
        val artifact: XrayArtifactReport,
        val origins: List<IndexedArtifact>,
    )

    private data class DisambiguationResult(
        val artifacts: List<XrayArtifactReport>,
        val duplicateGaps: List<XrayGuaranteeGap>,
        val renamesByReport: Map<Int, Map<String, String>>,
    )

    /** Merges already-parsed [reports] deterministically with deduplication, collision disambiguation, and gap propagation. */
    public fun aggregate(
        reports: List<XrayReport>,
        subjectName: String = "aggregate",
        maxWitnessesPerCategory: Int = DependencyXrayOptions.DEFAULT_MAX_WITNESSES,
    ): XrayReport {
        validateMaxWitnesses(maxWitnessesPerCategory)
        if (reports.isEmpty()) {
            throw SbobFailureException(
                ExitCode.ERR_INVALID_CONFIGURATION,
                "xrayAggregate requires at least 1 input X-Ray JSON report",
            )
        }
        return mergeReports(reports, subjectName, maxWitnessesPerCategory)
    }

    /** Reads, validates (bounded, no-symlink), and deterministically merges X-Ray JSON [reportFiles]. */
    public fun aggregateJsonFiles(
        reportFiles: List<Path>,
        subjectName: String = "aggregate",
        maxWitnessesPerCategory: Int = DependencyXrayOptions.DEFAULT_MAX_WITNESSES,
    ): XrayReport {
        validateMaxWitnesses(maxWitnessesPerCategory)
        val normalized = normalizeReportFiles(reportFiles)
        val loaded = normalized.map(XrayReport::readJson)
        return mergeReports(loaded, subjectName, maxWitnessesPerCategory)
    }

    private fun validateMaxWitnesses(maxWitnessesPerCategory: Int) {
        if (maxWitnessesPerCategory < 1) {
            throw SbobFailureException(
                ExitCode.ERR_INVALID_CONFIGURATION,
                "Invalid maxWitnessesPerCategory '$maxWitnessesPerCategory'; expected positive integer",
            )
        }
    }

    private fun normalizeReportFiles(reportFiles: List<Path>): List<Path> {
        val normalized =
            reportFiles
                .map { path -> path.toAbsolutePath().normalize() }
                .distinct()
                .sorted()
        if (normalized.isEmpty()) {
            throw SbobFailureException(
                ExitCode.ERR_INVALID_CONFIGURATION,
                "xrayAggregate requires at least 1 input X-Ray JSON report",
            )
        }
        return normalized
    }

    private fun mergeReports(
        loaded: List<XrayReport>,
        subjectName: String,
        maxWitnessesPerCategory: Int,
    ): XrayReport {
        val completeness =
            if (loaded.any(::isReportIncomplete)) {
                XrayCompleteness.PARTIAL_UNVERIFIED
            } else {
                XrayCompleteness.COMPLETE_WITH_STATIC_LIMITATIONS
            }
        val dedupedGroups =
            loaded
                .flatMapIndexed { idx, report -> report.artifacts.map { art -> IndexedArtifact(idx, art) } }
                .groupBy { entry -> entry.artifact.id to entry.artifact.sha256 }
                .entries
                .sortedWith(compareBy({ it.key.first }, { it.key.second }))
                .map { (_, group) ->
                    MergedArtifactGroup(
                        artifact = mergeArtifactGroup(group.map { it.artifact }, maxWitnessesPerCategory),
                        origins = group,
                    )
                }
        val disambiguated = disambiguateDuplicateIds(dedupedGroups)
        val totalUnanalyzed =
            loaded
                .sumOf { it.unanalyzedArtifactCount.toLong() }
                .coerceAtMost(Int.MAX_VALUE.toLong())
                .toInt()
        val remappedSourceGaps = remapSourceGaps(loaded, disambiguated.renamesByReport)
        val mergedGaps =
            (remappedSourceGaps + disambiguated.duplicateGaps)
                .distinct()
                .sortedWith(gapComparator)
        val mergedAppPrefixes =
            if (loaded.all { it.appPackagePrefixes.isNotEmpty() }) {
                loaded
                    .flatMap { it.appPackagePrefixes }
                    .distinct()
                    .sorted()
            } else {
                emptyList()
            }
        val sharedAnalyzerVersion = loaded.map { it.analyzerVersion }.distinct().singleOrNull()
        val sharedCatalogSha256 = loaded.map { it.catalogSha256 }.distinct().singleOrNull()
        val effectiveSubject = subjectName.trim().ifEmpty { "aggregate" }
        return XrayReport(
            subjectName = effectiveSubject,
            completeness = completeness,
            imageContext = null,
            artifacts = disambiguated.artifacts,
            unanalyzedArtifactCount = totalUnanalyzed,
            guaranteeGaps = mergedGaps,
            analyzerVersion = sharedAnalyzerVersion,
            catalogSha256 = sharedCatalogSha256,
            appPackagePrefixes = mergedAppPrefixes,
        )
    }

    private fun isReportIncomplete(report: XrayReport): Boolean =
        report.completeness == XrayCompleteness.PARTIAL_UNVERIFIED ||
            report.unanalyzedArtifactCount > 0 ||
            report.guaranteeGaps.any { g -> g.severity == XrayGuaranteeGapSeverity.INCOMPLETE }

    private fun remapSourceGaps(
        loaded: List<XrayReport>,
        renamesByReport: Map<Int, Map<String, String>>,
    ): List<XrayGuaranteeGap> =
        loaded.flatMapIndexed { idx, report ->
            val renameMap = renamesByReport[idx]
            if (renameMap.isNullOrEmpty()) {
                report.guaranteeGaps
            } else {
                report.guaranteeGaps.map { gap ->
                    val newSubject = if (gap.subject == "<scan>" || gap.subject == "<image>") null else renameMap[gap.subject]
                    if (newSubject != null) gap.copy(subject = newSubject) else gap
                }
            }
        }

    private fun disambiguateDuplicateIds(groups: List<MergedArtifactGroup>): DisambiguationResult {
        val candidates = mutableListOf<Triple<String, MergedArtifactGroup, Boolean>>()
        groups
            .groupBy { it.artifact.id }
            .toSortedMap()
            .forEach { (_, group) ->
                if (group.size == 1) {
                    val only = group.first()
                    candidates.add(Triple(only.artifact.id, only, false))
                } else {
                    group.sortedWith(compareBy({ it.artifact.location }, { it.artifact.sha256 })).forEach { entry ->
                        candidates.add(Triple("${entry.artifact.id}@${entry.artifact.location}", entry, true))
                    }
                }
            }
        val usedIds = HashSet<String>(candidates.size)
        val resolved = mutableListOf<Pair<XrayArtifactReport, List<IndexedArtifact>>>()
        val extraGaps = mutableListOf<XrayGuaranteeGap>()
        val rawRenames = mutableMapOf<Int, MutableMap<String, MutableSet<String>>>()
        candidates
            .sortedWith(compareBy({ it.first }, { it.second.artifact.location }, { it.second.artifact.sha256 }))
            .forEach { (desiredId, group, hadCollision) ->
                val art = group.artifact
                var finalId = desiredId
                var counter = 2
                while (!usedIds.add(finalId)) {
                    finalId = "$desiredId#$counter"
                    counter++
                }
                val renamed = hadCollision || finalId != art.id
                if (renamed) {
                    extraGaps.add(buildDuplicateCoordinateGap(art.id, finalId))
                    recordRenames(rawRenames, group.origins, art.id, finalId)
                }
                val updatedGapCodes =
                    if (renamed) {
                        (art.guaranteeGapCodes + XrayGuaranteeGapCode.DUPLICATE_COORDINATE_IN_SCAN).distinct().sorted()
                    } else {
                        art.guaranteeGapCodes
                    }
                resolved.add(art.copy(id = finalId, guaranteeGapCodes = updatedGapCodes) to group.origins)
            }
        val unambiguousRenames = toUnambiguousRenameMap(rawRenames)
        val finalArtifacts =
            resolved
                .map { (art, origins) -> remapReferencedArtifacts(art, origins, unambiguousRenames) }
                .sortedWith(compareBy({ it.id }, { it.sha256 }))
        return DisambiguationResult(finalArtifacts, extraGaps, unambiguousRenames)
    }

    private fun buildDuplicateCoordinateGap(
        originalId: String,
        finalId: String,
    ): XrayGuaranteeGap =
        XrayGuaranteeGap(
            code = XrayGuaranteeGapCode.DUPLICATE_COORDINATE_IN_SCAN,
            severity = XrayGuaranteeGapSeverity.WARNING,
            subject = finalId,
            why = "Multiple distinct artifacts resolved to coordinate '$originalId'; disambiguated to '$finalId'.",
            whatCannotBeGuaranteed = "Different subprojects may execute different bytes for the same artifact coordinate.",
        )

    private fun recordRenames(
        rawRenames: MutableMap<Int, MutableMap<String, MutableSet<String>>>,
        origins: List<IndexedArtifact>,
        originalId: String,
        finalId: String,
    ) {
        if (finalId == originalId) return
        for (origin in origins) {
            rawRenames
                .getOrPut(origin.reportIndex) { mutableMapOf() }
                .getOrPut(originalId) { mutableSetOf() }
                .add(finalId)
        }
    }

    private fun toUnambiguousRenameMap(rawRenames: Map<Int, Map<String, Set<String>>>): Map<Int, Map<String, String>> =
        rawRenames
            .mapValues { (_, idMap) ->
                idMap.mapNotNull { (oldId, newIds) -> newIds.singleOrNull()?.let { oldId to it } }.toMap()
            }.filterValues { it.isNotEmpty() }

    private fun remapReferencedArtifacts(
        art: XrayArtifactReport,
        origins: List<IndexedArtifact>,
        renamesByReport: Map<Int, Map<String, String>>,
    ): XrayArtifactReport {
        if (renamesByReport.isEmpty()) return art
        val remappedRefs =
            origins
                .flatMap { origin ->
                    val renameMap = renamesByReport[origin.reportIndex]
                    origin.artifact.referencedHighImpactArtifacts.map { ref -> renameMap?.get(ref) ?: ref }
                }.distinct()
                .sorted()
        return if (remappedRefs == art.referencedHighImpactArtifacts) art else art.copy(referencedHighImpactArtifacts = remappedRefs)
    }

    private fun mergeArtifactGroup(
        group: List<XrayArtifactReport>,
        maxWitnessesPerCategory: Int,
    ): XrayArtifactReport {
        val first = group.first()
        return XrayArtifactReport(
            id = first.id,
            version = group.mapNotNull { it.version }.sorted().firstOrNull(),
            sha256 = first.sha256,
            location = group.map { it.location }.sorted().first(),
            embeddedCoordinates = group.flatMap { it.embeddedCoordinates }.distinct().sorted(),
            roles = group.flatMap { it.roles }.distinct().sorted(),
            effects = group.flatMap { it.effects }.distinct().sorted(),
            clinitEffects = group.flatMap { it.clinitEffects }.distinct().sorted(),
            envVars = group.flatMap { it.envVars }.distinct().sorted(),
            readsFullEnv = group.any { it.readsFullEnv },
            hasDynamicEnv = group.any { it.hasDynamicEnv },
            systemProperties = group.flatMap { it.systemProperties }.distinct().sorted(),
            readsFullSysProps = group.any { it.readsFullSysProps },
            hasDynamicSysProp = group.any { it.hasDynamicSysProp },
            requiresNativeAccess = group.any { it.requiresNativeAccess },
            bundledNativeLibraries = group.flatMap { it.bundledNativeLibraries }.distinct().sorted(),
            riskFlags = group.flatMap { it.riskFlags }.distinct().sorted(),
            referencedHighImpactArtifacts = group.flatMap { it.referencedHighImpactArtifacts }.distinct().sorted(),
            guaranteeGapCodes = group.flatMap { it.guaranteeGapCodes }.distinct().sorted(),
            witnesses = capWitnessesPerCategory(group.flatMap { it.witnesses }, maxWitnessesPerCategory),
            appReachableEffects =
                group
                    .flatMap { it.appReachableEffects }
                    .distinct()
                    .sorted()
                    .toCollection(LinkedHashSet()),
        )
    }

    private fun capWitnessesPerCategory(
        witnesses: List<XrayWitness>,
        maxWitnessesPerCategory: Int,
    ): List<XrayWitness> {
        val sorted = witnesses.distinct().sortedWith(witnessComparator)
        val counts = mutableMapOf<String, Int>()
        return sorted.filter { witness ->
            val count = counts.getOrDefault(witness.category, 0)
            if (count < maxWitnessesPerCategory) {
                counts[witness.category] = count + 1
                true
            } else {
                false
            }
        }
    }
}
