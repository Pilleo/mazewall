package io.mazewall.sbob.core.internal

import io.mazewall.sbob.core.XrayArtifactDiff
import io.mazewall.sbob.core.XrayArtifactRole
import io.mazewall.sbob.core.XrayDiffReport
import io.mazewall.sbob.core.XrayGuaranteeGapSeverity
import java.util.TreeSet

// @ref: docs/architecture/proposal-sbob-xray-diff.md

/** Generates deterministic, advisory `xray-policy.yaml` snippets for suppressible X-Ray diff escalations. */
internal object XrayPolicySnippetGenerator {
    private const val EFFECT_PREFIX = "JVM_EFFECT_"
    private const val MAX_SNIPPET_RULES = 25
    private const val DEFAULT_REASON = "TODO: Explain why this capability is required (ticket/PR link)"
    private val privilegedRoles =
        setOf(
            XrayArtifactRole.JVM_AGENT,
            XrayArtifactRole.ANNOTATION_PROCESSOR,
            XrayArtifactRole.GRADLE_PLUGIN,
            XrayArtifactRole.MAVEN_PLUGIN,
        )

    private data class SuggestedRule(
        val artifactId: String,
        val capabilities: Set<String>,
    )

    fun renderSuggestedPolicyYaml(diff: XrayDiffReport): String? {
        if (!diff.hasEscalation) return null
        val rules = collectSuggestedRules(diff)
        if (rules.isEmpty()) return null
        val shown = rules.take(MAX_SNIPPET_RULES)
        val omittedCount = rules.size - shown.size
        val nonSuppressibleNotes = collectNonSuppressibleNotes(diff)
        return buildString {
            appendLine("version: 1")
            appendLine("ignore:")
            for (rule in shown) {
                appendLine("  - artifact: \"${escapeYamlDoubleQuoted(rule.artifactId)}\"")
                appendLine("    capabilities:")
                for (cap in rule.capabilities) {
                    appendLine("      - $cap")
                }
                appendLine("    reason: \"$DEFAULT_REASON\"")
            }
            if (omittedCount > 0) {
                appendLine("# ... +$omittedCount additional escalated artifact(s) omitted")
            }
            if (nonSuppressibleNotes.isNotEmpty()) {
                appendLine(
                    "# Note: non-suppressible escalations remain (${nonSuppressibleNotes.joinToString(", ")}); " +
                        "review or update baseline.",
                )
            }
        }.trimEnd('\n')
    }

    private fun collectSuggestedRules(diff: XrayDiffReport): List<SuggestedRule> =
        diff.artifactDiffs
            .filter { it.isEscalated }
            .mapNotNull(::toSuggestedRule)
            .groupBy { it.artifactId }
            .entries
            .sortedBy { it.key }
            .map { (artifactId, entries) ->
                val merged = TreeSet<String>()
                entries.forEach { merged.addAll(it.capabilities) }
                SuggestedRule(artifactId, merged)
            }

    private fun toSuggestedRule(art: XrayArtifactDiff): SuggestedRule? {
        val safeId = MarkdownSanitizer.sanitizeTerminal(art.id).trim()
        if (safeId.isEmpty()) return null
        val caps = TreeSet<String>()
        for (effect in art.addedEffects) {
            caps.add(effect.name.removePrefix(EFFECT_PREFIX))
        }
        for (effect in art.addedClinitEffects) {
            caps.add(effect.name.removePrefix(EFFECT_PREFIX))
        }
        for (flag in art.addedRiskFlags) {
            caps.add(flag.name)
        }
        if (art.addedEnvVars.isNotEmpty() || art.readsFullEnvEscalated || art.hasDynamicEnvEscalated) {
            caps.add("ENV")
        }
        if (caps.isEmpty()) return null
        return SuggestedRule(safeId, caps)
    }

    private fun collectNonSuppressibleNotes(diff: XrayDiffReport): List<String> {
        val notes = LinkedHashSet<String>()
        if (diff.completenessRegressed) notes.add("completeness regression")
        if (diff.candidateUnanalyzedCount > diff.baselineUnanalyzedCount) notes.add("unanalyzed artifact increase")
        if (diff.imagePostureDiff?.hasEscalation == true) notes.add("container posture regression")
        if (diff.nonJvmFileCountEscalated) notes.add("non-JVM container file increase")
        if (diff.addedGlobalGaps.any { it.severity != XrayGuaranteeGapSeverity.LIMITATION }) notes.add("added global gaps")
        collectArtifactNonSuppressibleNotes(diff, notes)
        return notes.toList()
    }

    private fun collectArtifactNonSuppressibleNotes(
        diff: XrayDiffReport,
        notes: MutableSet<String>,
    ) {
        for (art in diff.artifactDiffs) {
            if (!art.isEscalated) continue
            if (art.addedRoles.any { it in privilegedRoles }) notes.add("privileged roles")
            if (art.requiresNativeAccessEscalated) notes.add("--enable-native-access")
            if (art.addedNativeLibraries.isNotEmpty()) notes.add("bundled native libraries")
            if (art.addedGapCodes.isNotEmpty()) notes.add("added guarantee gaps")
            if (art.baselineSha256 != art.candidateSha256 && art.addedHighImpactRefs.isNotEmpty()) {
                notes.add("added high-impact refs")
            }
        }
    }

    private fun escapeYamlDoubleQuoted(raw: String): String =
        buildString(raw.length) {
            for (ch in raw) {
                when (ch) {
                    '\\' -> append("\\\\")
                    '"' -> append("\\\"")
                    else -> append(ch)
                }
            }
        }
}
