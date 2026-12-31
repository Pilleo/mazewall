package dev.mazewall.sbob.core.internal

import dev.mazewall.sbob.core.XrayArtifactDiff
import dev.mazewall.sbob.core.XrayArtifactDiffStatus
import dev.mazewall.sbob.core.XrayArtifactRole
import dev.mazewall.sbob.core.XrayDiffReport
import dev.mazewall.sbob.core.XrayGuaranteeGapSeverity
import java.util.TreeSet

// @ref: docs/architecture/proposal-sbob-xray-diff.md

/** Generates deterministic, advisory `xray-policy.yaml` snippets for suppressible X-Ray diff escalations. */
internal object XrayPolicySnippetGenerator {
    private const val EFFECT_PREFIX = "JVM_EFFECT_"
    private const val MAX_SNIPPET_RULES = 25
    private const val DEFAULT_REASON = "TODO: Explain why this capability is required (ticket/PR link)"
    private const val UNSAFE_ID_NOTE = "artifact IDs with wildcards or unsafe characters"
    private const val LINE_SEPARATOR_CHAR = 0x2028
    private const val PARAGRAPH_SEPARATOR_CHAR = 0x2029
    private const val YAML_PRINTABLE_MIN = 0x20
    private const val YAML_PRINTABLE_ASCII_MAX = 0x7E
    private const val YAML_PRINTABLE_LATIN1_MIN = 0xA0
    private const val YAML_PRINTABLE_BMP_LOW_MAX = 0xD7FF
    private const val YAML_PRINTABLE_BMP_HIGH_MIN = 0xE000
    private const val YAML_PRINTABLE_BMP_MAX = 0xFFFD
    private const val YAML_PRINTABLE_SUPP_MIN = 0x10000
    private const val YAML_PRINTABLE_SUPP_MAX = 0x10FFFF

    private data class SuggestedRule(
        val artifactId: String,
        val capabilities: Set<String>,
    )

    private data class CollectedRules(
        val rules: List<SuggestedRule>,
        val hasUnsafeArtifactId: Boolean,
    )

    fun renderSuggestedPolicyYaml(diff: XrayDiffReport): String? {
        val collected = if (diff.hasEscalation) collectSuggestedRules(diff) else return null
        if (collected.rules.isEmpty()) return null
        val candidateRules = collected.rules.take(MAX_SNIPPET_RULES)
        val baseNotes = collectNonSuppressibleNotes(diff, collected.hasUnsafeArtifactId, emptySet())
        val footerReserve = estimateMaxFooterBytes(collected.rules.size, baseNotes)
        val budgetForRules = XrayPolicyLoader.MAX_POLICY_BYTES - footerReserve
        val header = "version: 1\nignore:\n"
        var usedBytes = XrayReportJsonCodec.utf8ByteLengthBounded(header, XrayPolicyLoader.MAX_POLICY_BYTES)
        val shown = mutableListOf<SuggestedRule>()
        val shownBlocks = mutableListOf<String>()
        for (rule in candidateRules) {
            val block = renderRuleBlock(rule)
            val blockBytes = XrayReportJsonCodec.utf8ByteLengthBounded(block, XrayPolicyLoader.MAX_POLICY_BYTES)
            if (usedBytes + blockBytes > budgetForRules) break
            shown.add(rule)
            shownBlocks.add(block)
            usedBytes += blockBytes
        }
        return if (shown.isEmpty()) {
            null
        } else {
            val omittedCount = collected.rules.size - shown.size
            val finalNotes = collectNonSuppressibleNotes(diff, collected.hasUnsafeArtifactId, shown.mapTo(HashSet()) { it.artifactId })
            val footer = renderFooter(omittedCount, finalNotes)
            (header + shownBlocks.joinToString("") + footer).trimEnd('\n')
        }
    }

    private fun renderRuleBlock(rule: SuggestedRule): String =
        buildString {
            appendLine("  - artifact: \"${escapeYamlDoubleQuoted(rule.artifactId)}\"")
            appendLine("    capabilities:")
            for (cap in rule.capabilities) {
                appendLine("      - $cap")
            }
            appendLine("    reason: \"$DEFAULT_REASON\"")
        }

    private fun renderFooter(
        omittedCount: Int,
        notes: List<String>,
    ): String =
        buildString {
            if (omittedCount > 0) {
                appendLine("# ... +$omittedCount additional escalated artifact(s) omitted")
            }
            if (notes.isNotEmpty()) {
                appendLine("# Note: non-suppressible escalations remain (${notes.joinToString(", ")}); review or update baseline.")
            }
        }

    private fun estimateMaxFooterBytes(
        totalRules: Int,
        baseNotes: List<String>,
    ): Long {
        val maxNotes = (baseNotes + "enforcement readiness regression").distinct()
        val worstFooter = renderFooter(totalRules, maxNotes)
        return XrayReportJsonCodec.utf8ByteLengthBounded(worstFooter, XrayPolicyLoader.MAX_POLICY_BYTES)
    }

    private fun collectSuggestedRules(diff: XrayDiffReport): CollectedRules {
        var hasUnsafeArtifactId = false
        val grouped =
            diff.artifactDiffs
                .filter { it.isEscalated }
                .mapNotNull { art ->
                    val caps = collectSuppressibleCapabilities(art)
                    if (caps.isEmpty()) {
                        null
                    } else if (!isSafeLiteralPolicyArtifactId(art.id)) {
                        hasUnsafeArtifactId = true
                        null
                    } else {
                        SuggestedRule(art.id, caps)
                    }
                }.groupBy { it.artifactId }
                .entries
                .sortedBy { it.key }
                .map { (artifactId, entries) ->
                    val merged = TreeSet<String>()
                    entries.forEach { merged.addAll(it.capabilities) }
                    SuggestedRule(artifactId, merged)
                }
        return CollectedRules(grouped, hasUnsafeArtifactId)
    }

    private fun collectSuppressibleCapabilities(art: XrayArtifactDiff): Set<String> {
        val caps = TreeSet<String>()
        val effects =
            if (art.status == XrayArtifactDiffStatus.ADDED) {
                art.addedEffects.filter { it in XrayEscalationCriteria.highImpactEffects }
            } else {
                art.addedEffects
            }
        for (effect in effects) {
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
        return caps
    }

    private fun isSafeLiteralPolicyArtifactId(id: String): Boolean = id.isNotBlank() && '*' !in id && hasOnlySafeYamlCodePoints(id)

    private fun hasOnlySafeYamlCodePoints(id: String): Boolean {
        var idx = 0
        var valid = true
        while (idx < id.length && valid) {
            val ch = id[idx]
            val next = nextYamlCodePoint(id, idx, ch)
            if (next == null || MarkdownSanitizer.isControlOrBidiChar(ch) || !isSafeYamlPrintableCodePoint(next.first)) {
                valid = false
            } else {
                idx = next.second
            }
        }
        return valid
    }

    private fun nextYamlCodePoint(
        id: String,
        idx: Int,
        ch: Char,
    ): Pair<Int, Int>? =
        when {
            Character.isHighSurrogate(ch) -> {
                if (idx + 1 < id.length && Character.isLowSurrogate(id[idx + 1])) {
                    Character.toCodePoint(ch, id[idx + 1]) to (idx + 2)
                } else {
                    null
                }
            }
            Character.isLowSurrogate(ch) -> null
            else -> ch.code to (idx + 1)
        }

    private fun isSafeYamlPrintableCodePoint(cp: Int): Boolean {
        if (cp == LINE_SEPARATOR_CHAR || cp == PARAGRAPH_SEPARATOR_CHAR) return false
        return cp in YAML_PRINTABLE_MIN..YAML_PRINTABLE_ASCII_MAX ||
            cp in YAML_PRINTABLE_LATIN1_MIN..YAML_PRINTABLE_BMP_LOW_MAX ||
            cp in YAML_PRINTABLE_BMP_HIGH_MIN..YAML_PRINTABLE_BMP_MAX ||
            cp in YAML_PRINTABLE_SUPP_MIN..YAML_PRINTABLE_SUPP_MAX
    }

    private fun collectNonSuppressibleNotes(
        diff: XrayDiffReport,
        hasUnsafeArtifactId: Boolean,
        shownRuleArtifactIds: Set<String>,
    ): List<String> {
        val notes = LinkedHashSet<String>()
        if (hasUnsafeArtifactId) notes.add(UNSAFE_ID_NOTE)
        if (diff.completenessRegressed) notes.add("completeness regression")
        if (diff.candidateUnanalyzedCount > diff.baselineUnanalyzedCount) notes.add("unanalyzed artifact increase")
        if (diff.imagePostureDiff?.hasEscalation == true) notes.add("container posture regression")
        if (diff.nonJvmFileCountEscalated) notes.add("non-JVM container file increase")
        if (diff.addedGlobalGaps.any { it.severity != XrayGuaranteeGapSeverity.LIMITATION }) notes.add("added global gaps")
        if (hasNonSuppressibleReadinessRegression(diff, shownRuleArtifactIds)) notes.add("enforcement readiness regression")
        collectArtifactNonSuppressibleNotes(diff, notes)
        return notes.toList()
    }

    private fun hasNonSuppressibleReadinessRegression(
        diff: XrayDiffReport,
        shownRuleArtifactIds: Set<String>,
    ): Boolean =
        diff.readinessDiffs.any { rd ->
            rd.regressed && (rd.addedBlockers.isEmpty() || rd.addedBlockers.any { it !in shownRuleArtifactIds })
        }

    private fun collectArtifactNonSuppressibleNotes(
        diff: XrayDiffReport,
        notes: MutableSet<String>,
    ) {
        diff.artifactDiffs.filter { it.isEscalated }.forEach { art ->
            if (art.status == XrayArtifactDiffStatus.ADDED) {
                collectAddedNotes(art, notes)
            } else {
                collectMatchedNotes(art, notes)
            }
            if (art.requiresNativeAccessEscalated) notes.add("--enable-native-access")
            if (art.addedNativeLibraries.isNotEmpty()) notes.add("bundled native libraries")
        }
    }

    private fun collectAddedNotes(
        art: XrayArtifactDiff,
        notes: MutableSet<String>,
    ) {
        if (art.roles.any { it in XrayEscalationCriteria.privilegedRoles }) notes.add("privileged roles")
        if (art.addedGapCodes.any { it in XrayEscalationCriteria.escalatingAddedGapCodes }) notes.add("added guarantee gaps")
    }

    private fun collectMatchedNotes(
        art: XrayArtifactDiff,
        notes: MutableSet<String>,
    ) {
        if (art.addedRoles.any { it != XrayArtifactRole.LIBRARY }) notes.add("added artifact roles")
        if (art.addedGapCodes.isNotEmpty()) notes.add("added guarantee gaps")
        if (art.baselineSha256 != art.candidateSha256 && art.addedHighImpactRefs.isNotEmpty()) {
            notes.add("added high-impact refs")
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
