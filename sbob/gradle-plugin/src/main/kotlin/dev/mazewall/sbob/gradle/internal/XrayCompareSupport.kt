package dev.mazewall.sbob.gradle.internal

import dev.mazewall.sbob.core.DependencyXrayOptions
import dev.mazewall.sbob.core.DependencyXrayScanner
import dev.mazewall.sbob.core.XrayComparisonReport
import dev.mazewall.sbob.core.XrayCompleteness
import dev.mazewall.sbob.core.XrayLibraryComparator
import dev.mazewall.sbob.core.XrayReport
import dev.mazewall.sbob.core.internal.GavCoordinate
import dev.mazewall.sbob.core.internal.MavenGavResolutionOptions
import dev.mazewall.sbob.core.internal.MavenGavResolver
import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.SbobFailureException
import java.nio.file.Path

// @ref: docs/architecture/proposal-sbob-dependency-xray.md

internal object XrayCompareSupport {
    private const val MIN_COMPARE_INPUTS = 2

    data class GavConfig(
        val repositories: List<String> = emptyList(),
        val m2CacheDir: Path? = null,
        val transitive: Boolean = true,
        val offline: Boolean = false,
    )

    data class CompareOutputs(
        val jsonFile: Path? = null,
        val markdownFile: Path? = null,
        val htmlFile: Path? = null,
        val textFile: Path? = null,
    )

    data class CompareRequest(
        val candidateJars: List<Path>,
        val reportFiles: List<Path>,
        val gavCoordinates: List<String>,
        val gavConfig: GavConfig,
        val options: DependencyXrayOptions,
        val outputs: CompareOutputs,
        val allowPartial: Boolean,
    )

    fun resolveGav(
        rawGav: String,
        gavConfig: GavConfig,
        options: DependencyXrayOptions,
    ): XrayReport {
        val coord = GavCoordinate.parse(rawGav)
        val userAgent =
            XrayCompareSupport::class.java.`package`
                ?.implementationVersion
                ?.takeIf(String::isNotBlank)
                ?.let { version -> "sbob-gradle-plugin/$version" }
                ?: "sbob-gradle-plugin"
        val gavOptions =
            MavenGavResolutionOptions(
                repositories = gavConfig.repositories,
                m2CacheDir = gavConfig.m2CacheDir,
                transitive = gavConfig.transitive,
                offline = gavConfig.offline,
                userAgent = userAgent,
            )
        val resolved = MavenGavResolver.resolve(coord, gavOptions)
        return DependencyXrayScanner.scanFiles(
            files = resolved.jarPaths,
            subjectName = resolved.root.displayCoordinates,
            options = options,
        )
    }

    fun executeCompare(request: CompareRequest): XrayComparisonReport {
        val jarPaths = request.candidateJars
            .map { it.toAbsolutePath().normalize() }
            .distinct()
            .sorted()
        val reportPaths =
            request.reportFiles
                .map { path -> XrayTaskSupport.validateReadableNoSymlink(path, "X-Ray report file") }
                .distinct()
                .sorted()
        val gavs =
            request.gavCoordinates
                .map { raw -> GavCoordinate.parse(raw).displayCoordinates }
                .distinct()
        val totalInputs = jarPaths.size + reportPaths.size + gavs.size
        if (totalInputs < MIN_COMPARE_INPUTS) {
            throw SbobFailureException(
                ExitCode.ERR_INVALID_CONFIGURATION,
                "xrayCompareSbob requires at least $MIN_COMPARE_INPUTS total inputs across " +
                    "candidateJars, reportFiles, and gavCoordinates (got $totalInputs)",
            )
        }
        val normalizedExtraSinks = XrayTaskSupport.validateAndNormalizeExtraSinks(request.options.extraSinksPaths)
        val scanOptions =
            if (normalizedExtraSinks != request.options.extraSinksPaths) {
                request.options.copy(extraSinksPaths = normalizedExtraSinks)
            } else {
                request.options
            }
        validateComparePaths(request.outputs, jarPaths, reportPaths, normalizedExtraSinks)
        val (reports, partialLiveScans) = collectReports(jarPaths, reportPaths, gavs, request.gavConfig, scanOptions)
        val comparison = XrayLibraryComparator.compare(reports)
        writeOutputs(comparison, request.outputs)
        rejectPartialLiveScans(partialLiveScans, request.allowPartial)
        return comparison
    }

    private fun validateComparePaths(
        outputs: CompareOutputs,
        jarPaths: List<Path>,
        reportPaths: List<Path>,
        extraSinks: List<Path>,
    ) {
        val seen = mutableMapOf<Path, String>()
        XrayTaskSupport.validateDistinctOutputPaths(
            listOf(
                "compareJsonFile" to outputs.jsonFile,
                "compareMarkdownFile" to outputs.markdownFile,
                "compareHtmlFile" to outputs.htmlFile,
                "compareTextFile" to outputs.textFile,
            ),
            seen,
        )
        jarPaths.forEach { jar ->
            XrayTaskSupport.validateNoInputOutputCollision(seen, "candidateJars", jar, allowBaseline = false)
        }
        reportPaths.forEach { report ->
            XrayTaskSupport.validateNoInputOutputCollision(seen, "reportFiles", report, allowBaseline = false)
        }
        extraSinks.forEach { sink ->
            XrayTaskSupport.validateNoInputOutputCollision(seen, "extraSinksFiles", sink, allowBaseline = false)
        }
    }

    private fun collectReports(
        jarPaths: List<Path>,
        reportPaths: List<Path>,
        gavs: List<String>,
        gavConfig: GavConfig,
        scanOptions: DependencyXrayOptions,
    ): Pair<List<XrayReport>, List<XrayReport>> {
        val reports = mutableListOf<XrayReport>()
        val partialLiveScans = mutableListOf<XrayReport>()
        for (jar in jarPaths) {
            val report = DependencyXrayScanner.scanJar(jar, scanOptions)
            reports.add(report)
            if (report.completeness == XrayCompleteness.PARTIAL_UNVERIFIED) {
                partialLiveScans.add(report)
            }
        }
        for (reportPath in reportPaths) {
            reports.add(XrayTaskSupport.readXrayJsonNoSymlink(reportPath, "X-Ray report file"))
        }
        for (gav in gavs) {
            val report = resolveGav(gav, gavConfig, scanOptions)
            reports.add(report)
            if (report.completeness == XrayCompleteness.PARTIAL_UNVERIFIED) {
                partialLiveScans.add(report)
            }
        }
        return reports to partialLiveScans
    }

    private fun writeOutputs(
        comparison: XrayComparisonReport,
        outputs: CompareOutputs,
    ) {
        outputs.jsonFile?.let { GradleTaskIoSupport.writeTextAtomicallyNoSymlink(it, comparison.toJson()) }
        outputs.markdownFile?.let { GradleTaskIoSupport.writeTextAtomicallyNoSymlink(it, comparison.toMarkdown()) }
        outputs.htmlFile?.let { GradleTaskIoSupport.writeTextAtomicallyNoSymlink(it, comparison.toHtml()) }
        outputs.textFile?.let { GradleTaskIoSupport.writeTextAtomicallyNoSymlink(it, comparison.toText()) }
    }

    private fun rejectPartialLiveScans(
        partialLiveScans: List<XrayReport>,
        allowPartial: Boolean,
    ) {
        if (partialLiveScans.isEmpty() || allowPartial) return
        val subjects = partialLiveScans.joinToString(", ") { "'${XrayGitHubSummaryRenderer.sanitizeInline(it.subjectName)}'" }
        throw SbobFailureException(
            ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED,
            "X-Ray comparison includes PARTIAL_UNVERIFIED scan(s): $subjects; set allowPartial=true to accept incomplete results",
        )
    }
}
