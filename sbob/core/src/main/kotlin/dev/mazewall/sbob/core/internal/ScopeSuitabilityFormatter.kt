package dev.mazewall.sbob.core.internal

import dev.mazewall.sbob.core.ScopeCleanupTip
import dev.mazewall.sbob.core.ScopeFinding
import dev.mazewall.sbob.core.ScopeFindingSeverity
import dev.mazewall.sbob.core.ScopeSuitabilityVerdict
import dev.mazewall.sbob.core.ScopeTargetAssessment
import dev.mazewall.sbob.schema.JvmEffect
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put

// @ref: docs/architecture/proposal-sbob-scope-suitability.md

internal object ScopeSuitabilityFormatter {
    fun describeEffect(effect: JvmEffect): String =
        when (effect) {
            JvmEffect.JVM_EFFECT_PROCESS_EXEC -> "spawning child OS processes"
            JvmEffect.JVM_EFFECT_NET_BIND_LISTEN -> "opening listening network ports"
            JvmEffect.JVM_EFFECT_NET_ACCEPT -> "accepting incoming network connections"
            JvmEffect.JVM_EFFECT_NET_CONNECT_TCP -> "outbound TCP network connections"
            JvmEffect.JVM_EFFECT_NET_DATAGRAM -> "sending or receiving UDP datagrams"
            JvmEffect.JVM_EFFECT_NET_UNIX_SOCKET -> "connecting over local Unix domain sockets"
            JvmEffect.JVM_EFFECT_FS_READ -> "reading files from disk"
            JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE -> "writing or modifying files on disk"
            JvmEffect.JVM_EFFECT_NATIVE_LIB_LOAD -> "loading native shared libraries"
            JvmEffect.JVM_EFFECT_FFI_DOWNCALL -> "calling native foreign functions (FFM)"
            JvmEffect.JVM_EFFECT_JVM_ATTACH_JMX -> "attaching JVM diagnostics or JMX"
            JvmEffect.JVM_EFFECT_IO_URING -> "using io_uring kernel I/O"
        }

    fun verdictHeadline(
        verdict: ScopeSuitabilityVerdict,
        cleanupTipCount: Int,
        waiverIds: List<String>,
    ): String =
        when (verdict) {
            ScopeSuitabilityVerdict.GOOD_CANDIDATE ->
                when (cleanupTipCount) {
                    0 -> "GOOD CANDIDATE FOR @SbobScope (Thread Sandbox)"
                    1 -> "GOOD CANDIDATE FOR @SbobScope (Thread Sandbox) — 1 easy improvement"
                    else -> "GOOD CANDIDATE FOR @SbobScope (Thread Sandbox) — $cleanupTipCount easy improvements"
                }
            ScopeSuitabilityVerdict.BETTER_AS_PORTAL_PROCESS ->
                "CONSIDER SEPARATE PROCESS (:portals:* / MazewallProcess) — reaches native/FFI code in shared memory"
            ScopeSuitabilityVerdict.ALLOWED_VIA_WAIVER ->
                "ALLOWED VIA WAIVER (${waiverIds.joinToString(", ")}) — thread sandbox bypass explicitly waived"
            ScopeSuitabilityVerdict.LOW_VALUE_SCOPE ->
                "SAFE BUT NO EXTRA OS RESTRICTION — matches your whole-app post-startup sandbox"
            ScopeSuitabilityVerdict.DO_NOT_USE_SBOB_SCOPE ->
                "DO NOT USE @SbobScope (BUILD WILL FAIL) — leave under whole-app sandbox"
        }

    fun appendAssessment(
        sb: StringBuilder,
        assessment: ScopeTargetAssessment,
    ) {
        val label = if (assessment.isExplicitScope) "@SbobScope target" else "Target"
        val scopeSuffix =
            assessment.scopeId
                ?.takeIf { it != assessment.methodSignature }
                ?.let { " (id: ${term(it)})" }
                .orEmpty()
        val emptyAllowedLabel =
            if (assessment.hasBlockingError) {
                "none statically detected (see blocking errors below)"
            } else {
                "no OS access (pure in-memory computation)"
            }
        sb.appendLine("$label: ${term(assessment.displaySignature)}$scopeSuffix")
        sb.appendLine("  Verdict: ${term(assessment.verdictHeadline)}")
        sb.appendLine("  Allowed inside this method: ${formatEffectList(assessment.allowedEffects, emptyLabel = emptyAllowedLabel)}")
        sb.appendLine(
            "  Blocked compared to the rest of your running app: " +
                formatEffectList(assessment.blockedEffectsVsSteadyState, emptyLabel = "none"),
        )
        if (assessment.cleanupTips.isNotEmpty()) {
            sb.appendLine("  Cleanup tips:")
            for (tip in assessment.cleanupTips) {
                sb.appendLine("    - ${term(tip.message)}")
            }
        }
        if (assessment.findings.isNotEmpty()) {
            sb.appendLine("  Checks:")
            for (finding in assessment.findings) {
                val tag = severityTag(finding.severity)
                val waiverSuffix = finding.waivedById?.let { " (waived by ${term(it)})" }.orEmpty()
                sb.appendLine("    [$tag] ${term(finding.summary)}$waiverSuffix")
                sb.appendLine("      ${term(finding.detail)}")
                for (witness in finding.witnesses) {
                    sb.appendLine("      Witness: ${term(witness)}")
                }
            }
        }
    }

    private fun term(raw: String): String = MarkdownSanitizer.sanitizeTerminal(raw)

    fun toJsonObject(assessment: ScopeTargetAssessment): JsonObject =
        buildJsonObject {
            put("methodSignature", assessment.methodSignature)
            put("displaySignature", assessment.displaySignature)
            put("isExplicitScope", assessment.isExplicitScope)
            assessment.scopeId?.let { put("scopeId", it) }
            put("isReachable", assessment.isReachable)
            put("verdict", assessment.verdict.name)
            put("verdictHeadline", assessment.verdictHeadline)
            put("hasBlockingError", assessment.hasBlockingError)
            put("allowedEffects", effectsJsonArray(assessment.allowedEffects))
            put("blockedEffectsVsSteadyState", effectsJsonArray(assessment.blockedEffectsVsSteadyState))
            put("appliedWaiverIds", stringListJsonArray(assessment.appliedWaiverIds))
            put("cleanupTips", buildJsonArray { assessment.cleanupTips.forEach { add(tipJsonObject(it)) } })
            put("findings", buildJsonArray { assessment.findings.forEach { add(findingJsonObject(it)) } })
        }

    private fun tipJsonObject(tip: ScopeCleanupTip): JsonObject =
        buildJsonObject {
            put("effect", tip.effect.name)
            put("effectDescription", tip.effectDescription)
            put("callerMethod", tip.callerMethod)
            put("sourceLocation", tip.sourceLocation)
            put("calleeMethod", tip.calleeMethod)
            put("yieldsZeroOsAccess", tip.yieldsZeroOsAccess)
            put("message", tip.message)
        }

    private fun findingJsonObject(finding: ScopeFinding): JsonObject =
        buildJsonObject {
            put("kind", finding.kind.name)
            put("severity", finding.severity.name)
            put("summary", finding.summary)
            put("detail", finding.detail)
            put("witnesses", stringListJsonArray(finding.witnesses))
            finding.waivedById?.let { put("waivedById", it) }
        }

    private fun severityTag(severity: ScopeFindingSeverity): String =
        when (severity) {
            ScopeFindingSeverity.ERROR -> "ERROR"
            ScopeFindingSeverity.WAIVED -> "WAIVED"
            ScopeFindingSeverity.WARNING -> "WARN"
            ScopeFindingSeverity.INFO -> "INFO"
        }

    private fun formatEffectList(
        effects: List<JvmEffect>,
        emptyLabel: String,
    ): String = if (effects.isEmpty()) emptyLabel else effects.joinToString(", ") { describeEffect(it) }

    private fun effectsJsonArray(effects: List<JvmEffect>): JsonArray = buildJsonArray { effects.forEach { add(JsonPrimitive(it.name)) } }

    private fun stringListJsonArray(values: List<String>): JsonArray = buildJsonArray { values.forEach { add(JsonPrimitive(it)) } }
}
