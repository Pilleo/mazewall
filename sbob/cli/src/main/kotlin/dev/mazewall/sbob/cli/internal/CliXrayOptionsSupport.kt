package dev.mazewall.sbob.cli.internal

import dev.mazewall.sbob.core.DependencyXrayOptions
import dev.mazewall.sbob.core.DependencyXrayScanner
import dev.mazewall.sbob.core.XrayArtifactDiffStatus
import dev.mazewall.sbob.core.XrayCompleteness
import dev.mazewall.sbob.core.XrayDiffReport
import dev.mazewall.sbob.core.XrayGuaranteeGapSeverity
import dev.mazewall.sbob.core.XrayPolicyAuditSummary
import dev.mazewall.sbob.core.XrayProvenanceDiff
import dev.mazewall.sbob.core.XrayReport
import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.SbobFailureException
import java.io.IOException
import java.nio.ByteBuffer
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.attribute.BasicFileAttributes

// @ref: docs/architecture/proposal-sbob-dependency-xray.md

internal object CliXrayOptionsSupport {
    internal const val MAX_XRAY_JSON_BYTES: Long = 32L * 1024L * 1024L
    internal const val MAX_GITHUB_SUMMARY_BYTES: Int = 900 * 1024
    private const val MAX_HEADER_VALUE_CHARS = 256
    private const val MAX_POLICY_AUDIT_PREVIEW = 5
    private const val MAX_POLICY_AUDIT_FIELD_CHARS = 80
    private const val SHORT_SHA_LEN = 12
    private const val C0_END = 0x1F
    private const val DEL_CHAR = 0x7F
    private const val C1_END = 0x9F
    private const val BIDI_ALM = 0x061C
    private const val BIDI_LRM = 0x200E
    private const val BIDI_RLM = 0x200F
    private const val BIDI_EMBED_START = 0x202A
    private const val BIDI_EMBED_END = 0x202E
    private const val BIDI_ISOLATE_START = 0x2066
    private const val BIDI_ISOLATE_END = 0x2069
    private const val UTF8_MAX_1BYTE = 0x7F
    private const val UTF8_MAX_2BYTE = 0x7FF
    private const val UTF8_MAX_3BYTE = 0xFFFF
    private const val UTF8_3BYTE_LEN = 3
    private const val UTF8_4BYTE_LEN = 4
    private const val MIN_MARKDOWN_FENCE_LEN = 3
    private const val GITHUB_SUMMARY_OPEN = "<details>\n<summary>Full X-Ray Diff Report</summary>\n\n"
    private const val GITHUB_SUMMARY_CLOSE = "\n\n</details>\n"
    private const val GITHUB_SUMMARY_TRUNCATION =
        "\n\n> _Truncated to stay within GitHub Step Summary size limits (see full diff artifact)._"
    private val ansiOscRegex = Regex("""(?:\u001B\]|\u009D)[^\u0007\u001B\u009C]*(?:\u0007|\u001B\\|\u009C)?""")
    private val ansiCsiRegex = Regex("""(?:\u001B\[|\u009B)[0-?]*[ -/]*[@-~]""")
    private val ansiTwoCharEscapeRegex = Regex("""\u001B[@-Z\\-_]""")
    private val detailsTagRegex = Regex("""<(/?details)""", RegexOption.IGNORE_CASE)

    fun resolveSingleInput(
        parsed: ParsedCliArgs,
        flags: List<String>,
    ): Pair<String, Path> {
        val provided = flags.filter { parsed.optionalSingle(it) != null }
        if (provided.size != 1) {
            val expected = flags.joinToString(", ") { "--$it" }
            throw SbobFailureException(
                ExitCode.ERR_INVALID_CONFIGURATION,
                "Expected exactly one of $expected (got ${provided.map { "--$it" }})",
            )
        }
        val mode = provided.first()
        return mode to Path.of(parsed.requiredSingle(mode))
    }

    fun parseOptions(parsed: ParsedCliArgs): DependencyXrayOptions {
        val extraSinksPaths =
            parsed
                .multi("extra-sinks")
                .map { raw ->
                    CliFileIoSupport.validateReadableNoSymlink(Path.of(raw), "extra sinks catalog")
                }.distinct()
        return DependencyXrayOptions(
            platform = parsed.optionalSingle("platform"),
            imageTag = parsed.optionalSingle("image-tag"),
            maxWitnessesPerCategory = parseMaxWitnesses(parsed.optionalSingle("max-witnesses")),
            targetJdkHome = parsed.optionalSingle("target-jdk-home")?.let(Path::of),
            entryClass = parsed.optionalSingle("entry-class"),
            appPackagePrefixes = parsed.multi("app-package"),
            extraSinksPaths = extraSinksPaths,
        )
    }

    fun scanTarget(
        mode: String,
        targetPath: Path,
        options: DependencyXrayOptions,
    ): XrayReport =
        when (mode) {
            "image" -> DependencyXrayScanner.scanImage(targetPath, options)
            "rootfs-dir" -> DependencyXrayScanner.scanRootfsDir(targetPath, options)
            "jar" -> DependencyXrayScanner.scanJar(targetPath, options)
            "dir" -> DependencyXrayScanner.scanDirectory(targetPath, options)
            else -> CliFileIoSupport.failConfig("Unsupported X-Ray scan target mode: '$mode'")
        }

    fun readXrayJsonNoSymlink(
        path: Path,
        label: String = "X-Ray JSON file",
    ): XrayReport {
        val attrs =
            try {
                Files.readAttributes(path, BasicFileAttributes::class.java, LinkOption.NOFOLLOW_LINKS)
            } catch (ex: IOException) {
                invalidInput("Missing $label: $path", ex)
            }
        if (!attrs.isRegularFile) {
            invalidInput("Missing or non-regular $label: $path")
        }
        if (attrs.size() > MAX_XRAY_JSON_BYTES) {
            invalidInput("$label '$path' (${attrs.size()} bytes) exceeds limit ($MAX_XRAY_JSON_BYTES bytes)")
        }
        val bytes =
            try {
                Files.newInputStream(path, LinkOption.NOFOLLOW_LINKS).use { input ->
                    input.readNBytes((MAX_XRAY_JSON_BYTES + 1L).toInt())
                }
            } catch (ex: IOException) {
                invalidInput("Failed to read $label '$path': ${ex.message.orEmpty()}", ex)
            }
        if (bytes.size.toLong() > MAX_XRAY_JSON_BYTES) {
            invalidInput("$label '$path' exceeds limit ($MAX_XRAY_JSON_BYTES bytes)")
        }
        val text =
            try {
                StandardCharsets.UTF_8
                    .newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(bytes))
                    .toString()
            } catch (ex: CharacterCodingException) {
                invalidInput("Failed to decode $label '$path' as UTF-8: ${ex.message.orEmpty()}", ex)
            }
        return XrayReport.fromJson(text)
    }

    private fun invalidInput(
        message: String,
        cause: Throwable? = null,
    ): Nothing = throw SbobFailureException(ExitCode.ERR_INVALID_INPUT, message, cause = cause)

    fun validateOutputTargets(targets: List<Triple<String, Path, String>>) {
        val seen = linkedMapOf<Path, String>()
        for ((flag, path, label) in targets) {
            val normalized = CliFileIoSupport.validateAtomicOutputTarget(path, label)
            val existing = seen.putIfAbsent(normalized, flag)
            if (existing != null) {
                CliFileIoSupport.failConfig(
                    "Conflicting output paths: '--$existing' and '--$flag' both resolve to '$normalized'",
                )
            }
        }
    }

    fun rejectInputOutputCollisions(
        outputTargets: List<Triple<String, Path, String>>,
        inputs: List<Pair<String, Path>>,
        allowBaselineForFlag: String? = null,
    ) {
        val normalizedInputs = inputs.map { (flag, path) -> flag to path.toAbsolutePath().normalize() }
        for ((outFlag, outPath, _) in outputTargets) {
            val outNorm = outPath.toAbsolutePath().normalize()
            for ((inFlag, inNorm) in normalizedInputs) {
                val allowedSame = allowBaselineForFlag == inFlag && outFlag == "baseline"
                if (!allowedSame && outNorm == inNorm) {
                    CliFileIoSupport.failConfig(
                        "Conflicting output paths: '$inFlag' and '--$outFlag' both resolve to '$outNorm'",
                    )
                }
            }
        }
    }

    fun <F> resolveMultiOutputs(
        parsed: ParsedCliArgs,
        specs: List<Pair<String, F>>,
    ): List<Triple<String, F, Path>> =
        specs.mapNotNull { (flag, format) ->
            parsed.optionalSingle(flag)?.let { raw -> Triple(flag, format, Path.of(raw)) }
        }

    fun writeUtf8File(
        dest: Path,
        content: String,
        label: String,
    ) = CliFileIoSupport.writeTextAtomicallyNoSymlink(dest, content, label)

    fun formatGitHubSummary(
        diff: XrayDiffReport,
        bootstrappedPath: Path? = null,
        maxBytes: Int = MAX_GITHUB_SUMMARY_BYTES,
    ): String {
        if (maxBytes <= 0) return ""
        val header = neutralizeDetailsTags(buildGitHubSummaryHeader(diff, bootstrappedPath))
        val body = neutralizeDetailsTags(diff.toMarkdown().trimEnd('\n'))
        val snippetBlock =
            if (diff.hasEscalation) {
                diff.renderSuggestedPolicyYaml()?.let(::buildSuggestedPolicyDetailsBlock).orEmpty()
            } else {
                ""
            }
        val headerBytes = utf8Length(header)
        val snippetBytes = utf8Length(snippetBlock)
        val bodyBytes = utf8Length(body)
        val overheadBytes = utf8Length(GITHUB_SUMMARY_OPEN) + utf8Length(GITHUB_SUMMARY_CLOSE)
        val noticeBytes = utf8Length(GITHUB_SUMMARY_TRUNCATION)
        val includeSnippet =
            snippetBlock.isNotEmpty() &&
                (
                    headerBytes + snippetBytes + overheadBytes + bodyBytes <= maxBytes ||
                        (headerBytes + overheadBytes + bodyBytes > maxBytes && headerBytes + snippetBytes + overheadBytes + noticeBytes <= maxBytes)
                )
        val prefix = if (includeSnippet) "$header$snippetBlock" else header
        val prefixBytes = utf8Length(prefix)
        return when {
            prefixBytes + overheadBytes + bodyBytes <= maxBytes -> "$prefix$GITHUB_SUMMARY_OPEN$body$GITHUB_SUMMARY_CLOSE"
            prefixBytes + overheadBytes + noticeBytes <= maxBytes -> {
                val availableForBody = maxBytes - prefixBytes - overheadBytes - noticeBytes
                val truncatedBody = MarkdownFenceTruncator.truncate(body, availableForBody)
                "$prefix$GITHUB_SUMMARY_OPEN$truncatedBody$GITHUB_SUMMARY_TRUNCATION$GITHUB_SUMMARY_CLOSE"
            }
            overheadBytes + noticeBytes <= maxBytes -> {
                val truncatedHeader = truncateUtf8(header, maxBytes - overheadBytes - noticeBytes)
                "$truncatedHeader$GITHUB_SUMMARY_OPEN$GITHUB_SUMMARY_TRUNCATION$GITHUB_SUMMARY_CLOSE"
            }
            overheadBytes <= maxBytes -> {
                val truncatedHeader = truncateUtf8(header, maxBytes - overheadBytes)
                "$truncatedHeader$GITHUB_SUMMARY_OPEN$GITHUB_SUMMARY_CLOSE"
            }
            else -> truncateUtf8(header, maxBytes)
        }
    }

    private fun buildSuggestedPolicyDetailsBlock(snippet: String): String {
        val safeSnippet = neutralizeDetailsTags(snippet)
        val fence = yamlFence(safeSnippet)
        return "<details>\n<summary>Suggested xray-policy.yaml snippet (review before adopting)</summary>\n\n" +
            "${fence}yaml\n$safeSnippet\n$fence\n\n</details>\n\n"
    }

    private fun yamlFence(content: String): String {
        var longest = 0
        var current = 0
        for (ch in content) {
            if (ch == '`') {
                current++
                if (current > longest) longest = current
            } else {
                current = 0
            }
        }
        return "`".repeat(maxOf(MIN_MARKDOWN_FENCE_LEN, longest + 1))
    }

    fun sanitizeInline(raw: String): String {
        val withoutOsc = ansiOscRegex.replace(raw, "")
        val withoutCsi = ansiCsiRegex.replace(withoutOsc, "")
        val stripped = ansiTwoCharEscapeRegex.replace(withoutCsi, "")
        return buildString(stripped.length) {
            for (ch in stripped) {
                when {
                    isBidiControlChar(ch) -> Unit
                    isControlChar(ch) -> append(' ')
                    else -> append(ch)
                }
            }
        }
    }

    fun mdCode(raw: String): String {
        val base = sanitizeInline(raw)
        if (base.isEmpty()) return "(empty)"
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

    private fun buildGitHubSummaryHeader(
        diff: XrayDiffReport,
        bootstrappedPath: Path?,
    ): String =
        buildString {
            val status =
                when {
                    diff.candidateCompleteness == XrayCompleteness.PARTIAL_UNVERIFIED -> "PARTIAL_UNVERIFIED"
                    diff.hasEscalation -> "ESCALATION DETECTED"
                    else -> "NO ESCALATION DETECTED"
                }
            val baseSubject = truncateChars(diff.baselineSubject, MAX_HEADER_VALUE_CHARS)
            val candSubject = truncateChars(diff.candidateSubject, MAX_HEADER_VALUE_CHARS)
            val addedCount = diff.artifactDiffs.count { it.status == XrayArtifactDiffStatus.ADDED }
            val removedCount = diff.artifactDiffs.count { it.status == XrayArtifactDiffStatus.REMOVED }
            val otherCount = diff.artifactDiffs.count { it.status == XrayArtifactDiffStatus.CHANGED_NO_ESCALATION }
            appendLine("## SBoB X-Ray Diff: $status")
            appendLine()
            appendLine("**Baseline:** ${mdCode(baseSubject)} -> **Candidate:** ${mdCode(candSubject)}")
            appendLine(
                "**Completeness:** `${diff.baselineCompleteness.name}` -> `${diff.candidateCompleteness.name}` | " +
                    "**Unanalyzed:** `${diff.baselineUnanalyzedCount}` -> `${diff.candidateUnanalyzedCount}` | " +
                    "**Escalated:** `${diff.escalatedArtifactCount}` | **Unchanged:** `${diff.unchangedArtifactCount}` | " +
                    "**Added/Removed/Other:** `$addedCount` / `$removedCount` / `$otherCount`",
            )
            if (bootstrappedPath != null) {
                val displayPath = truncateChars(bootstrappedPath.toString(), MAX_HEADER_VALUE_CHARS)
                appendLine()
                appendLine("> **Baseline bootstrapped:** No prior baseline existed at ${mdCode(displayPath)}; initialized from this scan.")
            }
            if (diff.hasEscalation) {
                appendLine()
                appendLine(buildEscalationNotice(diff))
            }
            diff.provenanceDiff?.takeIf { it.hasDrift }?.let { prov ->
                appendLine()
                appendLine(buildProvenanceNotice(prov))
            }
            diff.policyAudit?.takeIf { it.suppressedCount > 0 || it.omittedWitnessCount > 0 }?.let { audit ->
                appendLine()
                appendLine(buildPolicyAuditNotice(audit))
            }
            appendLine()
        }

    private fun buildEscalationNotice(diff: XrayDiffReport): String {
        val unanalyzedIncreased = diff.candidateUnanalyzedCount > diff.baselineUnanalyzedCount
        val postureEscalated = diff.imagePostureDiff?.hasEscalation == true
        val escalatingGlobalGaps = diff.addedGlobalGaps.count { it.severity != XrayGuaranteeGapSeverity.LIMITATION }
        return "> **Warning:** Capability escalation detected " +
            "(completenessRegressed=`${diff.completenessRegressed}`, unanalyzedIncreased=`$unanalyzedIncreased`, " +
            "postureEscalated=`$postureEscalated`, readinessRegressed=`${diff.hasReadinessRegression}`, " +
            "escalatingGlobalGaps=`$escalatingGlobalGaps`, escalatedArtifacts=`${diff.escalatedArtifactCount}`)."
    }

    private fun buildProvenanceNotice(prov: XrayProvenanceDiff): String {
        val baseVer = mdCode(truncateChars(prov.baselineAnalyzerVersion ?: "unknown", MAX_HEADER_VALUE_CHARS))
        val candVer = mdCode(truncateChars(prov.candidateAnalyzerVersion ?: "unknown", MAX_HEADER_VALUE_CHARS))
        val baseCat = mdCode(shortDigest(prov.baselineCatalogSha256))
        val candCat = mdCode(shortDigest(prov.candidateCatalogSha256))
        return "> **Note (non-escalating provenance drift):** " +
            "Analyzer version or sink catalog changed (analyzer: $baseVer -> $candVer, catalog: $baseCat -> $candCat)."
    }

    private fun buildPolicyAuditNotice(audit: XrayPolicyAuditSummary): String {
        val details =
            audit.suppressedEntries
                .take(MAX_POLICY_AUDIT_PREVIEW)
                .joinToString(", ") { entry ->
                    val artifact = mdCode(truncateChars(sanitizeInline(entry.artifactId), MAX_POLICY_AUDIT_FIELD_CHARS))
                    val capability = mdCode(truncateChars(sanitizeInline(entry.capability), MAX_POLICY_AUDIT_FIELD_CHARS))
                    val reason = mdCode(truncateChars(sanitizeInline(entry.reason), MAX_POLICY_AUDIT_FIELD_CHARS))
                    "$artifact:$capability ($reason)"
                }
        val remaining = audit.suppressedEntries.size - MAX_POLICY_AUDIT_PREVIEW
        val suffix =
            when {
                details.isEmpty() -> ""
                remaining > 0 -> " — $details, +$remaining more"
                else -> " — $details"
            }
        return "> **Policy audit:** `${audit.suppressedCount}` suppressed finding(s), " +
            "`${audit.omittedWitnessCount}` omitted witness frame(s)$suffix."
    }

    private fun shortDigest(sha256: String?): String {
        val value = sha256?.takeIf { it.isNotBlank() } ?: return "unknown"
        return truncatePrefix(value, SHORT_SHA_LEN)
    }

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

    internal fun truncateUtf8(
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

    internal fun utf8Length(text: String): Int {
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

    fun isDisallowedClasspathChar(ch: Char): Boolean = isControlChar(ch) || isBidiControlChar(ch) || ch == '\u2028' || ch == '\u2029'

    private fun isControlChar(ch: Char): Boolean {
        val code = ch.code
        return code <= C0_END || code in DEL_CHAR..C1_END
    }

    private fun isBidiControlChar(ch: Char): Boolean {
        val code = ch.code
        return code == BIDI_ALM ||
            code in BIDI_LRM..BIDI_RLM ||
            code in BIDI_EMBED_START..BIDI_EMBED_END ||
            code in BIDI_ISOLATE_START..BIDI_ISOLATE_END
    }

    internal fun parseMaxWitnesses(raw: String?): Int {
        if (raw == null) return DependencyXrayOptions.DEFAULT_MAX_WITNESSES
        return raw.toIntOrNull()?.takeIf { it >= 1 }
            ?: throw SbobFailureException(
                ExitCode.ERR_INVALID_CONFIGURATION,
                "Invalid --max-witnesses '$raw'; expected positive integer",
            )
    }
}

private object MarkdownFenceTruncator {
    private const val MIN_FENCE_LEN = 3
    private const val MAX_ATTEMPTS = 4

    private data class FenceState(
        val char: Char? = null,
        val length: Int = 0,
    )

    fun truncate(
        body: String,
        maxBytes: Int,
    ): String {
        var budget = maxBytes
        var result = ""
        var attempt = 0
        while (budget > 0 && attempt < MAX_ATTEMPTS) {
            val truncated = CliXrayOptionsSupport.truncateUtf8(body, budget)
            val suffix = unclosedFenceSuffix(truncated)
            val fits = suffix.isEmpty() || CliXrayOptionsSupport.utf8Length(truncated) + CliXrayOptionsSupport.utf8Length(suffix) <= maxBytes
            if (fits) {
                result = truncated + suffix
                break
            }
            budget = (maxBytes - CliXrayOptionsSupport.utf8Length(suffix)).coerceAtLeast(0)
            attempt++
        }
        return result
    }

    private fun unclosedFenceSuffix(markdown: String): String {
        var state = FenceState()
        for (rawLine in markdown.lineSequence()) {
            state = nextFenceState(state, rawLine)
        }
        return state.char?.let { "\n" + it.toString().repeat(state.length) }.orEmpty()
    }

    private fun nextFenceState(
        current: FenceState,
        rawLine: String,
    ): FenceState {
        val stripped = stripUpToThreeLeadingSpaces(rawLine)
        val first = stripped.firstOrNull()
        val count =
            if (first == '`' || first == '~') {
                stripped.takeWhile { it == first }.length
            } else {
                0
            }
        return if (count < MIN_FENCE_LEN) {
            current
        } else {
            val rest = stripped.substring(count)
            applyFenceMarker(current, checkNotNull(first), count, rest)
        }
    }

    private fun applyFenceMarker(
        current: FenceState,
        markerChar: Char,
        markerLen: Int,
        rest: String,
    ): FenceState =
        when {
            current.char == null && !(markerChar == '`' && '`' in rest) -> FenceState(markerChar, markerLen)
            current.char == markerChar && markerLen >= current.length && rest.isBlank() -> FenceState()
            else -> current
        }

    private fun stripUpToThreeLeadingSpaces(line: String): String {
        var idx = 0
        while (idx < line.length && idx < MIN_FENCE_LEN && line[idx] == ' ') idx++
        return line.substring(idx)
    }
}
