package dev.mazewall.sbob.core.internal

import dev.mazewall.sbob.core.ObservedValueState
import dev.mazewall.sbob.core.ReconciledObservation
import dev.mazewall.sbob.core.SinkSiteBinding
import dev.mazewall.sbob.core.SinkSiteReconciliationReport
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put

internal object SinkSiteReconciliationReportRenderer {
    private val PRETTY_JSON: Json = Json { prettyPrint = true }

    fun toText(report: SinkSiteReconciliationReport): String =
        buildString {
            appendLine("SBoB Sink-Site Reconciliation Report (policy_eligibility=${report.policyEligibility}, governing=${report.governing})")
            appendLine("  jarName: ${MarkdownSanitizer.sanitizeTerminal(report.jarName)}")
            appendLine("  canonicalContentSha256: ${MarkdownSanitizer.sanitizeTerminal(report.canonicalContentSha256)}")
            appendLine(
                "  primaryCoverage: observed=${report.primaryObservedCount}/${report.primaryTotalCount} " +
                    "(inferredOnly=${report.primaryInferredOnlyCount}, unexercised=${report.primaryUnexercisedCount})",
            )
            appendLine("  steadyStateCoverage: observed=${report.steadyStatePrimaryObservedCount}/${report.steadyStatePrimaryTotalCount}")
            appendLine(
                "  observations: total=${report.observations.size} " +
                    "(scoped=${report.observations.count { it is ReconciledObservation.ScopedWitness }}, " +
                    "sharedAsync=${report.observations.count { it is ReconciledObservation.SharedAsyncWitness }}, " +
                    "inferredAmbient=${report.observations.count { it is ReconciledObservation.UnattributedAmbient }}, " +
                    "jdkPlumbing=${report.observations.count { it is ReconciledObservation.JdkImplicitPlumbing }}, " +
                    "outOfModel=${report.outOfModelEscapes.size})",
            )
            appendLine()
            if (report.traceHealthWarnings.isNotEmpty()) {
                appendLine("Trace Health Warnings")
                for (warning in report.traceHealthWarnings) {
                    appendLine("  - ${MarkdownSanitizer.sanitizeTerminal(warning)}")
                }
                appendLine()
            }
            appendBoundSites(this, report)
            appendUnexercisedSites(this, report)
            appendEscapes(this, report)
            CorridorCompilationAdvisor.appendAdviceText(this, report.enforcementAdvice)
        }

    fun toJson(report: SinkSiteReconciliationReport): String {
        val root =
            buildJsonObject {
                put("jarName", report.jarName)
                put("canonicalContentSha256", report.canonicalContentSha256)
                put("policyEligibility", report.policyEligibility)
                put("governing", report.governing)
                put("primaryTotalCount", report.primaryTotalCount)
                put("primaryObservedCount", report.primaryObservedCount)
                put("primaryInferredOnlyCount", report.primaryInferredOnlyCount)
                put("primaryUnexercisedCount", report.primaryUnexercisedCount)
                put("steadyStatePrimaryTotalCount", report.steadyStatePrimaryTotalCount)
                put("steadyStatePrimaryObservedCount", report.steadyStatePrimaryObservedCount)
                put("siteBindings", buildJsonArray { report.siteBindings.forEach { add(encodeBinding(it)) } })
                put("unexercisedPrimarySiteIds", strArray(report.unexercisedPrimarySites.map { it.id }))
                put("observations", buildJsonArray { report.observations.forEach { add(encodeObservation(it)) } })
                put("outOfModelEscapes", buildJsonArray { report.outOfModelEscapes.forEach { add(encodeObservation(it)) } })
                put("enforcementAdvice", CorridorCompilationAdvisor.encodeAdviceJson(report.enforcementAdvice))
                put("traceHealthWarnings", strArray(report.traceHealthWarnings))
            }
        return PRETTY_JSON.encodeToString(JsonObject.serializer(), root)
    }

    private fun appendBoundSites(
        sb: StringBuilder,
        report: SinkSiteReconciliationReport,
    ) {
        val bound = report.siteBindings.mapNotNull { binding -> (binding.valueState as? ObservedValueState.Observed)?.let { binding to it } }
        sb.appendLine("Bound Primary Sink Sites")
        if (bound.isEmpty()) {
            sb.appendLine("  (none)")
        } else {
            for ((binding, obs) in bound) {
                val safeId = MarkdownSanitizer.sanitizeTerminal(binding.siteId)
                val safeCaller = MarkdownSanitizer.sanitizeTerminal(binding.callerMethod)
                val safeCallee = MarkdownSanitizer.sanitizeTerminal(binding.sinkCallee)
                val safeValues = obs.values.map(MarkdownSanitizer::sanitizeTerminal)
                sb.appendLine("  - [$safeId] ${binding.tier.name} $safeCaller -> $safeCallee")
                sb.appendLine("    values=$safeValues witnesses=${obs.witnessKinds.sorted()}")
            }
        }
        sb.appendLine()
    }

    private fun appendUnexercisedSites(
        sb: StringBuilder,
        report: SinkSiteReconciliationReport,
    ) {
        sb.appendLine("Unexercised Primary Sink Sites")
        if (report.unexercisedPrimarySites.isEmpty()) {
            sb.appendLine("  (none)")
        } else {
            for (site in report.unexercisedPrimarySites) {
                val safeId = MarkdownSanitizer.sanitizeTerminal(site.id)
                val safeCaller = MarkdownSanitizer.sanitizeTerminal(site.callerMethod)
                val safeCallee = MarkdownSanitizer.sanitizeTerminal(site.sinkCallee)
                sb.appendLine("  - [$safeId] ${site.phase.name} $safeCaller -> $safeCallee")
            }
        }
        sb.appendLine()
    }

    private fun appendEscapes(
        sb: StringBuilder,
        report: SinkSiteReconciliationReport,
    ) {
        sb.appendLine("Out-of-Model Escapes / Catalog Gaps")
        if (report.outOfModelEscapes.isEmpty()) {
            sb.appendLine("  (none)")
            return
        }
        for (escape in report.outOfModelEscapes) {
            val safeSyscall = MarkdownSanitizer.sanitizeTerminal(escape.syscall)
            val safeResources = escape.resources.map(MarkdownSanitizer::sanitizeTerminal)
            val safeReason = MarkdownSanitizer.sanitizeTerminal(escape.reason)
            sb.appendLine("  - $safeSyscall $safeResources reason=$safeReason")
            escape.topNonJdkFrame?.let { top ->
                val safeTop = MarkdownSanitizer.sanitizeTerminal(top)
                val safeSink = MarkdownSanitizer.sanitizeTerminal(escape.sinkFrame ?: "unknown")
                sb.appendLine("    caller=$safeTop sink=$safeSink")
            }
        }
    }

    private fun encodeBinding(binding: SinkSiteBinding): JsonObject =
        buildJsonObject {
            put("siteId", binding.siteId)
            put("tier", binding.tier.name)
            put("callerMethod", binding.callerMethod)
            put("sinkCallee", binding.sinkCallee)
            when (val state = binding.valueState) {
                ObservedValueState.Unobserved -> put("state", "UNOBSERVED")
                is ObservedValueState.Observed -> {
                    put("state", "OBSERVED")
                    put("values", strArray(state.values))
                    put("witnessKinds", strArray(state.witnessKinds.sorted()))
                }
            }
        }

    private fun encodeObservation(obs: ReconciledObservation): JsonObject =
        buildJsonObject {
            put("syscall", obs.syscall)
            put("effects", buildJsonArray { obs.effects.sortedBy { it.ordinal }.forEach { add(JsonPrimitive(it.name)) } })
            put("resources", strArray(obs.resources))
            when (obs) {
                is ReconciledObservation.ScopedWitness -> {
                    put("kind", "SCOPED_WITNESS")
                    put("confidence", obs.confidence.name)
                    put("rootId", obs.rootId)
                    put("rootKind", obs.rootKind.name)
                    put("sinkSiteIds", strArray(obs.sinkSiteIds))
                    obs.boundarySiteId?.let { put("boundarySiteId", it) }
                }
                is ReconciledObservation.SharedAsyncWitness -> {
                    put("kind", "SHARED_ASYNC_WITNESS")
                    put("confidence", obs.confidence.name)
                    put("sinkSiteIds", strArray(obs.sinkSiteIds))
                    obs.boundarySiteId?.let { put("boundarySiteId", it) }
                    put("candidateRootIds", strArray(obs.candidateRootIds))
                }
                is ReconciledObservation.UnattributedAmbient -> {
                    put("kind", "UNATTRIBUTED_AMBIENT")
                    put("confidence", obs.confidence.name)
                    put("candidateSinkSiteIds", strArray(obs.candidateSinkSiteIds))
                }
                is ReconciledObservation.JdkImplicitPlumbing -> {
                    put("kind", "JDK_IMPLICIT_PLUMBING")
                    put("ruleId", obs.ruleId)
                }
                is ReconciledObservation.OutOfModelEscape -> {
                    put("kind", "OUT_OF_MODEL_ESCAPE")
                    put("reason", obs.reason)
                    obs.topNonJdkFrame?.let { put("topNonJdkFrame", it) }
                    obs.sinkFrame?.let { put("sinkFrame", it) }
                }
            }
        }

    private fun strArray(values: List<String>): JsonArray = buildJsonArray { values.forEach { add(JsonPrimitive(it)) } }
}
