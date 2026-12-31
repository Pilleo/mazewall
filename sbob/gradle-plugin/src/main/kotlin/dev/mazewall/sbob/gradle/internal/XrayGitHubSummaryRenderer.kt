package dev.mazewall.sbob.gradle.internal

import dev.mazewall.sbob.core.XrayCompleteness
import dev.mazewall.sbob.core.XrayDiffReport
import dev.mazewall.sbob.core.XrayPolicyAuditSummary
import dev.mazewall.sbob.core.XrayProvenanceDiff

// @ref: docs/architecture/proposal-sbob-xray-diff.md

internal object XrayGitHubSummaryRenderer {
    const val MAX_GITHUB_SUMMARY_BYTES: Int = 900 * 1024
    private const val MAX_HEADER_VALUE_CHARS = 256
    private const val MAX_AUDIT_SAMPLE_ENTRIES = 5
    private const val SHORT_SHA_LEN = 12
    private const val C0_END = 0x1F
    private const val DEL_CHAR = 0x7F
    private const val C1_END = 0x9F
    private const val UTF8_MAX_1BYTE = 0x7F
    private const val UTF8_MAX_2BYTE = 0x7FF
    private const val UTF8_MAX_3BYTE = 0xFFFF
    private const val UTF8_3BYTE_LEN = 3
    private const val UTF8_4BYTE_LEN = 4
    private const val SUMMARY_OPEN = "<details>\n<summary>Full X-Ray Diff Report</summary>\n\n"
    private const val SUMMARY_CLOSE = "\n\n</details>\n"
    private const val TRUNCATION_NOTICE =
        "\n\n... (truncated to fit GitHub step summary limit; inspect full diffMarkdownFile/diffJsonFile artifact for remaining entries.)"
    private val ansiOscRegex = Regex("""(?:\u001B\]|\u009D)[^\u0007\u001B\u009C]*(?:\u0007|\u001B\\|\u009C)?""")
    private val ansiCsiRegex = Regex("""(?:\u001B\[|\u009B)[0-?]*[ -/]*[@-~]""")
    private val ansiTwoCharEscapeRegex = Regex("""\u001B[@-Z\\-_]""")
    private val detailsTagRegex = Regex("""<(/?details)""", RegexOption.IGNORE_CASE)

    fun render(
        diff: XrayDiffReport,
        bootstrapped: Boolean = false,
        maxBytes: Int = MAX_GITHUB_SUMMARY_BYTES,
    ): String {
        if (maxBytes <= 0) return ""
        val header = neutralizeDetailsTags(buildSummaryHeader(diff, bootstrapped))
        val body = neutralizeDetailsTags(diff.toMarkdown())
        val headerBytes = utf8Length(header)
        val openBytes = utf8Length(SUMMARY_OPEN)
        val closeBytes = utf8Length(SUMMARY_CLOSE)
        val overheadBytes = openBytes + closeBytes
        if (headerBytes + overheadBytes + utf8Length(body) <= maxBytes) {
            return "$header$SUMMARY_OPEN$body$SUMMARY_CLOSE"
        }
        val noticeBytes = utf8Length(TRUNCATION_NOTICE)
        return when {
            headerBytes + overheadBytes + noticeBytes <= maxBytes -> {
                val truncatedBody = truncateUtf8Safely(body, maxBytes - headerBytes - overheadBytes - noticeBytes)
                "$header$SUMMARY_OPEN$truncatedBody$TRUNCATION_NOTICE$SUMMARY_CLOSE"
            }
            overheadBytes + noticeBytes <= maxBytes -> {
                val truncatedHeader = truncateUtf8Safely(header, maxBytes - overheadBytes - noticeBytes)
                "$truncatedHeader$SUMMARY_OPEN$TRUNCATION_NOTICE$SUMMARY_CLOSE"
            }
            overheadBytes <= maxBytes -> {
                val truncatedHeader = truncateUtf8Safely(header, maxBytes - overheadBytes)
                "$truncatedHeader$SUMMARY_OPEN$SUMMARY_CLOSE"
            }
            closeBytes <= maxBytes -> SUMMARY_CLOSE
            else -> truncateUtf8Safely(SUMMARY_CLOSE.trimStart(), maxBytes)
        }
    }

    private fun buildSummaryHeader(
        diff: XrayDiffReport,
        bootstrapped: Boolean,
    ): String {
        val title = if (bootstrapped) "## SBoB X-Ray Diff (Baseline Bootstrapped)" else "## SBoB X-Ray Diff"
        val status = resolveSummaryStatus(diff, bootstrapped)
        val counts =
            "Escalated artifacts: ${diff.escalatedArtifactCount} | " +
                "Changed/added/removed: ${diff.artifactDiffs.size} | " +
                "Unchanged: ${diff.unchangedArtifactCount} | " +
                "Unanalyzed: ${diff.baselineUnanalyzedCount} -> ${diff.candidateUnanalyzedCount}"
        val sb = StringBuilder()
        sb.append(title).append('\n')
        sb.append("**Status:** ").append(status).append('\n')
        sb.append(counts).append("\n\n")
        if (bootstrapped) {
            sb.append("> **Note:** No prior baseline existed; baseline was bootstrapped from the candidate scan.\n\n")
        }
        appendProvenanceNotice(sb, diff.provenanceDiff)
        appendPolicyAuditNotice(sb, diff.policyAudit)
        return sb.toString()
    }

    private fun resolveSummaryStatus(
        diff: XrayDiffReport,
        bootstrapped: Boolean,
    ): String =
        when {
            diff.candidateCompleteness == XrayCompleteness.PARTIAL_UNVERIFIED -> "PARTIAL_UNVERIFIED"
            bootstrapped -> "BASELINE BOOTSTRAPPED"
            diff.hasEscalation -> "ESCALATION DETECTED"
            else -> "NO ESCALATION"
        }

    private fun appendProvenanceNotice(
        sb: StringBuilder,
        provenance: XrayProvenanceDiff?,
    ) {
        if (provenance == null || !provenance.hasDrift) {
            return
        }
        val baseVer = truncateChars(sanitizeToken(provenance.baselineAnalyzerVersion), MAX_HEADER_VALUE_CHARS)
        val candVer = truncateChars(sanitizeToken(provenance.candidateAnalyzerVersion), MAX_HEADER_VALUE_CHARS)
        val baseCat = truncatePrefix(sanitizeToken(provenance.baselineCatalogSha256), SHORT_SHA_LEN)
        val candCat = truncatePrefix(sanitizeToken(provenance.candidateCatalogSha256), SHORT_SHA_LEN)
        sb
            .append("> **Note:** Analyzer/catalog provenance changed (non-escalating): version `")
            .append(baseVer)
            .append("` -> `")
            .append(candVer)
            .append("`, catalog `")
            .append(baseCat)
            .append("` -> `")
            .append(candCat)
            .append("`\n\n")
    }

    private fun appendPolicyAuditNotice(
        sb: StringBuilder,
        policyAudit: XrayPolicyAuditSummary?,
    ) {
        if (policyAudit == null || (policyAudit.suppressedCount <= 0 && policyAudit.omittedWitnessCount <= 0)) {
            return
        }
        sb
            .append("> **Policy audit:** suppressed ")
            .append(policyAudit.suppressedCount)
            .append(" finding(s), omitted ")
            .append(policyAudit.omittedWitnessCount)
            .append(" witness frame(s)")
        val sampleEntries = policyAudit.suppressedEntries.take(MAX_AUDIT_SAMPLE_ENTRIES)
        if (sampleEntries.isNotEmpty()) {
            sb.append(" - ")
            sb.append(
                sampleEntries.joinToString(", ") { entry ->
                    val artifact = truncateChars(sanitizeToken(entry.artifactId), MAX_HEADER_VALUE_CHARS)
                    val capability = truncateChars(sanitizeToken(entry.capability), MAX_HEADER_VALUE_CHARS)
                    val reason = mdCode(truncateChars(sanitizeInline(entry.reason).trim().ifEmpty { "unknown" }, MAX_HEADER_VALUE_CHARS))
                    "`$artifact` (`$capability`: $reason)"
                },
            )
            val remaining = policyAudit.suppressedEntries.size - sampleEntries.size
            if (remaining > 0) {
                sb.append(" (+").append(remaining).append(" more)")
            }
        }
        sb.append("\n\n")
    }

    private fun sanitizeToken(raw: String?): String = sanitizeInline(raw).replace("`", "").trim().ifEmpty { "unknown" }

    internal fun sanitizeInline(raw: String?): String {
        if (raw == null) return ""
        val withoutOsc = ansiOscRegex.replace(raw, "")
        val withoutCsi = ansiCsiRegex.replace(withoutOsc, "")
        val stripped = ansiTwoCharEscapeRegex.replace(withoutCsi, "")
        return buildString(stripped.length) {
            for (ch in stripped) {
                when {
                    isBidiChar(ch) -> Unit
                    ch.code <= C0_END || ch.code in DEL_CHAR..C1_END -> append(' ')
                    else -> append(ch)
                }
            }
        }
    }

    private fun mdCode(raw: String): String {
        val base = sanitizeInline(raw).trim()
        if (base.isEmpty()) return "`unknown`"
        var longest = 0
        var current = 0
        for (ch in base) {
            if (ch == '`') {
                current++
                if (current > longest) longest = current
            } else {
                current = 0
            }
        }
        val fence = "`".repeat(longest + 1)
        val padded = if (base.startsWith('`') || base.endsWith('`')) " $base " else base
        return "$fence$padded$fence"
    }

    private fun isBidiChar(ch: Char): Boolean = ch == '\u061C' || ch in '\u200E'..'\u200F' || ch in '\u202A'..'\u202E' || ch in '\u2066'..'\u2069'

    private fun neutralizeDetailsTags(text: String): String = detailsTagRegex.replace(text, "&lt;$1")

    private fun truncatePrefix(
        text: String,
        maxChars: Int,
    ): String {
        if (text.length <= maxChars) return text
        val cut =
            if (maxChars > 0 && Character.isHighSurrogate(text[maxChars - 1])) {
                maxChars - 1
            } else {
                maxChars
            }
        return text.substring(0, cut)
    }

    private fun truncateChars(
        text: String,
        maxChars: Int,
    ): String = if (text.length <= maxChars) text else truncatePrefix(text, maxChars) + "..."

    private fun truncateUtf8Safely(
        text: String,
        maxBytes: Int,
    ): String {
        if (maxBytes <= 0) return ""
        var usedBytes = 0
        var lastGoodIndex = 0
        var lastNewlineIndex = -1
        var index = 0
        while (index < text.length) {
            val cp = text.codePointAt(index)
            val cpBytes = utf8ByteLength(cp)
            if (usedBytes + cpBytes > maxBytes) {
                break
            }
            usedBytes += cpBytes
            if (cp == '\n'.code) {
                lastNewlineIndex = index
            }
            index += Character.charCount(cp)
            lastGoodIndex = index
        }
        if (index == text.length) return text
        return if (lastNewlineIndex > 0) text.substring(0, lastNewlineIndex) else text.substring(0, lastGoodIndex)
    }

    private fun utf8Length(text: String): Int {
        var total = 0
        var index = 0
        while (index < text.length) {
            val cp = text.codePointAt(index)
            total += utf8ByteLength(cp)
            index += Character.charCount(cp)
        }
        return total
    }

    private fun utf8ByteLength(codePoint: Int): Int =
        when {
            codePoint <= UTF8_MAX_1BYTE -> 1
            codePoint <= UTF8_MAX_2BYTE -> 2
            codePoint <= UTF8_MAX_3BYTE -> UTF8_3BYTE_LEN
            else -> UTF8_4BYTE_LEN
        }
}
