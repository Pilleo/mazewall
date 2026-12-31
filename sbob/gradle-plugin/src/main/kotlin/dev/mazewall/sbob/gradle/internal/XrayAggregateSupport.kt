package dev.mazewall.sbob.gradle.internal

import dev.mazewall.sbob.core.DependencyXrayOptions
import dev.mazewall.sbob.core.XrayReport
import dev.mazewall.sbob.core.XrayReportAggregator
import java.nio.file.Path

// @ref: docs/architecture/proposal-sbob-dependency-xray.md

internal object XrayAggregateSupport {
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
        maxWitnessesPerCategory: Int = DependencyXrayOptions.DEFAULT_MAX_WITNESSES,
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
        val merged = XrayReportAggregator.aggregateJsonFiles(normalizedReports, subjectName, maxWitnessesPerCategory)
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
        maxWitnessesPerCategory: Int = DependencyXrayOptions.DEFAULT_MAX_WITNESSES,
    ): XrayReport {
        val normalizedReports = normalizeReportFiles(reportFiles)
        return XrayReportAggregator.aggregateJsonFiles(normalizedReports, subjectName, maxWitnessesPerCategory)
    }

    private fun normalizeReportFiles(reportFiles: List<Path>): List<Path> =
        reportFiles
            .map { path -> XrayTaskSupport.validateReadableNoSymlink(path, "X-Ray sub-report file") }
            .distinct()
            .sorted()
}
