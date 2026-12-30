package io.mazewall.sbob.gradle.internal

import io.mazewall.sbob.core.XrayArtifactReport
import io.mazewall.sbob.core.XrayCompleteness
import io.mazewall.sbob.core.XrayGuaranteeGap
import io.mazewall.sbob.core.XrayGuaranteeGapCode
import io.mazewall.sbob.core.XrayGuaranteeGapSeverity
import io.mazewall.sbob.core.XrayReport
import io.mazewall.sbob.core.XrayWitness
import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.SbobFailureException
import java.nio.file.Path

// @ref: docs/architecture/proposal-sbob-dependency-xray.md

internal object XrayAggregateSupport {
    private val witnessComparator: Comparator<XrayWitness> =
        compareBy(
            { it.category },
            { it.caller },
            { it.detail },
            { it.sourceFile.orEmpty() },
            { it.lineNumber ?: -1 },
            { it.reachability?.name.orEmpty() },
            { it.callChain.joinToString("\u0000") },
            { it.callChainLocations.joinToString("\u0000") { loc -> loc.orEmpty() } },
        )

    private val gapComparator: Comparator<XrayGuaranteeGap> =
        compareBy(
            { it.code.name },
            { it.severity.name },
            { it.subject },
            { it.why },
            { it.whatCannotBeGuaranteed },
            { it.sampleWitnesses.joinToString("\u0000") },
        )

    data class AggregateOutputs(
        val jsonFile: Path? = null,
        val markdownFile: Path? = null,
        val htmlFile: Path? = null,
        val textFile: Path? = null,
    )

    fun executeAggregate(
        reportFiles: List<Path>,
        subjectName: String,
        outputs: AggregateOutputs,
        allowPartial: Boolean,
    ): XrayReport {
        val seen = mutableMapOf<Path, String>()
        XrayTaskSupport.validateDistinctOutputPaths(
            listOf(
                "aggregateJsonFile" to outputs.jsonFile,
                "aggregateMarkdownFile" to outputs.markdownFile,
                "aggregateHtmlFile" to outputs.htmlFile,
                "aggregateTextFile" to outputs.textFile,
            ),
            seen,
        )
        val normalizedReports = normalizeReportFiles(reportFiles)
        normalizedReports.forEach { reportPath ->
            XrayTaskSupport.validateNoInputOutputCollision(seen, "reportFiles", reportPath, allowBaseline = false)
        }
        val merged = mergeLoadedReports(normalizedReports, subjectName)
        outputs.jsonFile?.let { GradleTaskIoSupport.writeTextAtomicallyNoSymlink(it, merged.toJson()) }
        outputs.markdownFile?.let { GradleTaskIoSupport.writeTextAtomicallyNoSymlink(it, merged.toMarkdown()) }
        outputs.htmlFile?.let { GradleTaskIoSupport.writeTextAtomicallyNoSymlink(it, merged.toHtml()) }
        outputs.textFile?.let { GradleTaskIoSupport.writeTextAtomicallyNoSymlink(it, merged.toText()) }
        XrayTaskSupport.enforceNotPartial(
            subjectName = merged.subjectName,
            completeness = merged.completeness,
            unanalyzedCount = merged.unanalyzedArtifactCount,
            gapCount = merged.guaranteeGaps.size,
            allowPartial = allowPartial,
        )
        return merged
    }

    fun aggregateReports(
        reportFiles: List<Path>,
        subjectName: String,
    ): XrayReport {
        val normalizedReports = normalizeReportFiles(reportFiles)
        return mergeLoadedReports(normalizedReports, subjectName)
    }

    private fun normalizeReportFiles(reportFiles: List<Path>): List<Path> {
        val normalized =
            reportFiles
                .map { path -> XrayTaskSupport.validateReadableNoSymlink(path, "X-Ray sub-report file") }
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

    private fun mergeLoadedReports(
        normalizedReports: List<Path>,
        subjectName: String,
    ): XrayReport {
        val loaded = normalizedReports.map { path -> XrayTaskSupport.readXrayJsonNoSymlink(path, "X-Ray sub-report file") }
        val completeness =
            if (loaded.any { it.completeness == XrayCompleteness.PARTIAL_UNVERIFIED }) {
                XrayCompleteness.PARTIAL_UNVERIFIED
            } else {
                XrayCompleteness.COMPLETE_WITH_STATIC_LIMITATIONS
            }
        val dedupedArtifacts =
            loaded
                .flatMap { it.artifacts }
                .groupBy { art -> art.id to art.sha256 }
                .entries
                .sortedWith(compareBy({ it.key.first }, { it.key.second }))
                .map { (_, group) -> mergeArtifactGroup(group) }
        val (mergedArtifacts, duplicateGaps) = disambiguateDuplicateIds(dedupedArtifacts)
        val totalUnanalyzed =
            loaded
                .sumOf { it.unanalyzedArtifactCount.toLong() }
                .coerceAtMost(Int.MAX_VALUE.toLong())
                .toInt()
        val mergedGaps =
            (loaded.flatMap { it.guaranteeGaps } + duplicateGaps)
                .distinct()
                .sortedWith(gapComparator)
        val mergedAppPrefixes =
            loaded
                .flatMap { it.appPackagePrefixes }
                .distinct()
                .sorted()
        val sharedAnalyzerVersion = loaded.map { it.analyzerVersion }.distinct().singleOrNull()
        val sharedCatalogSha256 = loaded.map { it.catalogSha256 }.distinct().singleOrNull()
        val effectiveSubject = subjectName.trim().ifEmpty { "aggregate" }
        return XrayReport(
            subjectName = effectiveSubject,
            completeness = completeness,
            imageContext = null,
            artifacts = mergedArtifacts,
            unanalyzedArtifactCount = totalUnanalyzed,
            guaranteeGaps = mergedGaps,
            analyzerVersion = sharedAnalyzerVersion,
            catalogSha256 = sharedCatalogSha256,
            appPackagePrefixes = mergedAppPrefixes,
        )
    }

    private fun disambiguateDuplicateIds(artifacts: List<XrayArtifactReport>): Pair<List<XrayArtifactReport>, List<XrayGuaranteeGap>> {
        val candidates = mutableListOf<Triple<String, XrayArtifactReport, Boolean>>()
        artifacts
            .groupBy { it.id }
            .toSortedMap()
            .forEach { (_, group) ->
                if (group.size == 1) {
                    val only = group.first()
                    candidates.add(Triple(only.id, only, false))
                } else {
                    group.sortedWith(compareBy({ it.location }, { it.sha256 })).forEach { art ->
                        candidates.add(Triple("${art.id}@${art.location}", art, true))
                    }
                }
            }
        val usedIds = HashSet<String>(candidates.size)
        val resolved = mutableListOf<XrayArtifactReport>()
        val extraGaps = mutableListOf<XrayGuaranteeGap>()
        candidates
            .sortedWith(compareBy({ it.first }, { it.second.location }, { it.second.sha256 }))
            .forEach { (desiredId, art, hadCollision) ->
                var finalId = desiredId
                var counter = 2
                while (!usedIds.add(finalId)) {
                    finalId = "$desiredId#$counter"
                    counter++
                }
                if (hadCollision || finalId != art.id) {
                    extraGaps.add(
                        XrayGuaranteeGap(
                            code = XrayGuaranteeGapCode.DUPLICATE_COORDINATE_IN_SCAN,
                            severity = XrayGuaranteeGapSeverity.WARNING,
                            subject = finalId,
                            why = "Multiple distinct artifacts resolved to coordinate '${art.id}'; disambiguated to '$finalId'.",
                            whatCannotBeGuaranteed = "Different subprojects may execute different bytes for the same artifact coordinate.",
                        ),
                    )
                }
                val updatedGapCodes =
                    if (hadCollision || finalId != art.id) {
                        (art.guaranteeGapCodes + XrayGuaranteeGapCode.DUPLICATE_COORDINATE_IN_SCAN).distinct().sorted()
                    } else {
                        art.guaranteeGapCodes
                    }
                resolved.add(art.copy(id = finalId, guaranteeGapCodes = updatedGapCodes))
            }
        return resolved.sortedWith(compareBy({ it.id }, { it.sha256 })) to extraGaps
    }

    private fun mergeArtifactGroup(group: List<XrayArtifactReport>): XrayArtifactReport {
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
            witnesses = group.flatMap { it.witnesses }.distinct().sortedWith(witnessComparator),
            appReachableEffects =
                group
                    .flatMap { it.appReachableEffects }
                    .distinct()
                    .sorted()
                    .toCollection(LinkedHashSet()),
        )
    }
}
