@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.kernelhound.internal.sbob

import dev.mazewall.kernelhound.api.SbobEscapeAssertionError
import dev.mazewall.kernelhound.internal.testing.ViolationDiagnostics
import dev.mazewall.sbob.core.ReconciledObservation
import dev.mazewall.sbob.core.RuntimeStackFrame
import dev.mazewall.sbob.core.SinkSiteReconciliationReport
import java.util.Locale

// @ref: docs/architecture/proposal-testing-profiler.md

/**
 * Optional SBoB reconciliation failure formatter and enforcer.
 *
 * Kept separate from [TestObservationRecorder] so core Layer 2 observation recording and prewarm
 * paths never load `dev.mazewall.sbob.*` types when `:sbob:core` is absent from the classpath.
 */
internal object SbobReconciliationEnforcer {
    private const val MAX_DISPLAYED_ESCAPES = 10
    private const val MAX_DISPLAYED_FRAMES = 12

    internal fun enforceOrThrow(
        report: SinkSiteReconciliationReport,
        failOnOutOfModelEscape: Boolean,
        minPrimaryCoveragePercent: Double,
    ) {
        val hasEscapes = failOnOutOfModelEscape && report.outOfModelEscapes.isNotEmpty()
        val coverageFailed = report.primaryObservedCoveragePercent < minPrimaryCoveragePercent
        if (!hasEscapes && !coverageFailed) return
        val message =
            buildString {
                if (hasEscapes) {
                    appendEscapeSummary(report)
                }
                if (coverageFailed) {
                    if (isNotEmpty()) append('\n')
                    appendCoverageSummary(report, minPrimaryCoveragePercent)
                }
            }
        throw SbobEscapeAssertionError(message, report)
    }

    private fun StringBuilder.appendEscapeSummary(report: SinkSiteReconciliationReport) {
        append("SBoB reconciliation detected ")
        append(report.outOfModelEscapes.size)
        append(" out-of-model escape(s) for ")
        append(sanitizeField(report.jarName))
        append(" (non-governing report; policy_eligibility=false):")
        val shown = report.outOfModelEscapes.take(MAX_DISPLAYED_ESCAPES)
        for ((idx, escape) in shown.withIndex()) {
            append("\n  [")
            append(idx + 1)
            append("] ")
            append(sanitizeField(escape.syscall))
            append(' ')
            append(escape.resources.joinToString(prefix = "[", postfix = "]") { sanitizeField(it) })
            append(" reason=")
            append(sanitizeField(escape.reason))
            appendFrozenStack(escape)
        }
        val omitted = report.outOfModelEscapes.size - shown.size
        if (omitted > 0) {
            append("\n  ... ")
            append(omitted)
            append(" more escape(s) omitted")
        }
    }

    private fun StringBuilder.appendFrozenStack(escape: ReconciledObservation.OutOfModelEscape) {
        if (escape.rawStack.isEmpty()) {
            append("\n      at <empty frozen stack>")
            return
        }
        val frames = escape.rawStack.take(MAX_DISPLAYED_FRAMES)
        for (frame in frames) {
            append("\n      at ")
            append(sanitizeField(formatFrame(frame)))
        }
        val omitted = escape.rawStack.size - frames.size
        if (omitted > 0) {
            append("\n      ... ")
            append(omitted)
            append(" more frame(s) omitted")
        }
    }

    private fun StringBuilder.appendCoverageSummary(
        report: SinkSiteReconciliationReport,
        requiredPercent: Double,
    ) {
        val actual = String.format(Locale.ROOT, "%.1f", report.primaryObservedCoveragePercent)
        val required = String.format(Locale.ROOT, "%.1f", requiredPercent)
        append("SBoB primary sink-site coverage ")
        append(actual)
        append("% (")
        append(report.primaryObservedCount)
        append('/')
        append(report.primaryTotalCount)
        append(") is below required minimum ")
        append(required)
        append('%')
        if (report.unexercisedPrimarySites.isNotEmpty()) {
            append("; unexercised primary site IDs: ")
            append(report.unexercisedPrimarySites.joinToString(", ") { sanitizeField(it.id) })
        }
    }

    private fun formatFrame(frame: RuntimeStackFrame): String {
        val fileName = frame.fileName
        val location =
            when {
                fileName != null && frame.lineNumber >= 0 -> "$fileName:${frame.lineNumber}"
                fileName != null -> fileName
                else -> "Unknown Source"
            }
        return "${frame.className}.${frame.methodName}($location)"
    }

    private fun sanitizeField(raw: String): String = ViolationDiagnostics.sanitizeAsciiText(raw)
}
