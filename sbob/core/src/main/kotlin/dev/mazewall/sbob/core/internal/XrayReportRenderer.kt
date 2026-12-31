package dev.mazewall.sbob.core.internal

import dev.mazewall.sbob.core.XrayArtifactReport
import dev.mazewall.sbob.core.XrayCompleteness
import dev.mazewall.sbob.core.XrayGuaranteeGap
import dev.mazewall.sbob.core.XrayGuaranteeGapSeverity
import dev.mazewall.sbob.core.XrayImageContext
import dev.mazewall.sbob.core.XrayReachability
import dev.mazewall.sbob.core.XrayReport
import dev.mazewall.sbob.core.XrayRiskFlag
import dev.mazewall.sbob.core.XrayWitness
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put

// @ref: docs/architecture/proposal-sbob-dependency-xray.md

private const val RULE_SCAN_INCOMPLETE = "SBOB_XRAY_SCAN_INCOMPLETE"
private const val RULE_SCAN_GLOBAL_GAP = "SBOB_XRAY_GLOBAL_GAP"
private const val RULE_SCAN_IMAGE_POSTURE = "SBOB_XRAY_IMAGE_POSTURE"
private const val RULE_SCAN_RISK_FLAG = "SBOB_XRAY_RISK_FLAG"
private const val RULE_SCAN_CLINIT_SINK = "SBOB_XRAY_CLINIT_SINK"
private const val RULE_SCAN_PRIVILEGED_ROLE = "SBOB_XRAY_PRIVILEGED_ROLE"
private const val RULE_SCAN_OS_EFFECT = "SBOB_XRAY_OS_EFFECT"
private const val RULE_SCAN_NATIVE_OR_FFI = "SBOB_XRAY_NATIVE_OR_FFI"
private const val RULE_SCAN_ENV_ACCESS = "SBOB_XRAY_ENV_ACCESS"

private val scanRuleDescriptions: Map<String, String> =
    mapOf(
        RULE_SCAN_INCOMPLETE to "Scan completeness is PARTIAL_UNVERIFIED or one or more artifacts could not be analyzed.",
        RULE_SCAN_GLOBAL_GAP to "WARNING or INCOMPLETE global X-Ray guarantee gap present in scan.",
        RULE_SCAN_IMAGE_POSTURE to "Container runtime posture includes root user, shell-wrapped entrypoint, or risky JVM flags.",
        RULE_SCAN_RISK_FLAG to "Artifact carries a high-signal X-Ray supply-chain risk flag.",
        RULE_SCAN_CLINIT_SINK to "Artifact executes a high-impact OS sink in a static initializer (<clinit>).",
        RULE_SCAN_PRIVILEGED_ROLE to "Artifact declares a privileged runtime or build-hook role.",
        RULE_SCAN_OS_EFFECT to "Artifact contains JVM OS-boundary effect bytecode.",
        RULE_SCAN_NATIVE_OR_FFI to "Artifact bundles native libraries or requires --enable-native-access.",
        RULE_SCAN_ENV_ACCESS to "Artifact reads the full environment or performs dynamic environment variable lookups.",
    )

/** Deterministic zero-reflection renderers for [XrayReport] (text, markdown, json, SARIF 2.1.0, and offline HTML). */
internal object XrayReportRenderer {
    private const val HTML_TEMPLATE_PATH = "/dev/mazewall/sbob/core/xray-report.html"
    private const val HTML_DATA_PLACEHOLDER = "/*__SBOB_XRAY_JSON__*/"
    private const val MAX_INLINE_EFFECTS_MD = 6
    internal const val SHORT_CATALOG_SHA_LEN = 12

    fun renderText(report: XrayReport): String =
        buildString {
            appendLine("SBoB Dependency & Image X-Ray: ${term(report.subjectName)}")
            appendLine(
                "Completeness: ${report.completeness.name} " +
                    "(${report.artifacts.size} JVM artifacts analyzed, ${report.unanalyzedArtifactCount} unanalyzed)",
            )
            formatProvenanceLine(report, ::term)?.let { appendLine("Analyzer: $it") }
            if (report.appPackagePrefixes.isNotEmpty()) {
                appendLine("App packages: ${report.appPackagePrefixes.joinToString(", ", transform = ::term)}")
            }
            report.imageContext?.let { appendTextImageContext(this, it) }
            XrayReadinessRendererSupport.appendTextReadiness(this, report.enforcementReadiness())
            appendTextGuaranteeBanner(this, report.guaranteeGaps)
            appendTextHighSignalFindings(this, report.artifacts)
            val showAppReachable =
                report.appPackagePrefixes.isNotEmpty() ||
                    report.artifacts.any { it.appReachableEffects.isNotEmpty() || it.witnesses.any { w -> w.reachability != null } }
            appendTextArtifacts(this, report.artifacts, showAppReachable)
        }

    private fun formatProvenanceLine(
        report: XrayReport,
        formatValue: (String) -> String,
    ): String? {
        val parts =
            buildList {
                report.analyzerVersion?.let { add("version=${formatValue(it)}") }
                report.catalogSha256?.let { add("catalogSha256=${formatValue(it.take(SHORT_CATALOG_SHA_LEN))}") }
            }
        return parts.takeIf { it.isNotEmpty() }?.joinToString(" | ")
    }

    private fun appendTextGuaranteeBanner(
        sb: StringBuilder,
        gaps: List<XrayGuaranteeGap>,
    ) {
        sb.appendLine()
        sb.appendLine("WHAT THIS X-RAY CANNOT GUARANTEE (READ BEFORE TRUSTING)")
        if (gaps.isEmpty()) {
            sb.appendLine("  (none recorded)")
        } else {
            gaps.forEach { gap -> appendSingleGapText(sb, gap) }
        }
        sb.appendLine("  -> To enforce hard OS boundaries regardless of reflection, native code, or cross-JAR calls,")
        sb.appendLine("     constrain the process at the Linux kernel with MazeWall (ProcessLockdown / MazewallProcess / Portals).")
        sb.appendLine()
    }

    private fun appendSingleGapText(
        sb: StringBuilder,
        gap: XrayGuaranteeGap,
    ) {
        sb.appendLine("  [${gap.severity.name}] ${gap.code.name} (${term(gap.subject)})")
        sb.appendLine("    Why: ${term(gap.why)}")
        sb.appendLine("    Cannot guarantee: ${term(gap.whatCannotBeGuaranteed)}")
        if (gap.sampleWitnesses.isNotEmpty()) {
            sb.appendLine("    Samples: ${gap.sampleWitnesses.joinToString("; ", transform = ::term)}")
        }
    }

    private fun appendTextHighSignalFindings(
        sb: StringBuilder,
        artifacts: List<XrayArtifactReport>,
    ) {
        val flagged = artifacts.filter { it.riskFlags.isNotEmpty() }
        sb.appendLine("HIGH-SIGNAL FINDINGS (${flagged.size} artifact(s))")
        if (flagged.isEmpty()) {
            sb.appendLine("  (none)")
            return
        }
        for (artifact in flagged) {
            val ver = artifact.version?.let { " (${term(it)})" }.orEmpty()
            val flags = artifact.riskFlags.joinToString(",") { "[${it.name}]" }
            val detailParts =
                buildList {
                    if (artifact.clinitEffects.isNotEmpty()) add("clinit=${artifact.clinitEffects.joinToString(",") { it.name }}")
                    if (artifact.effects.isNotEmpty()) add("effects=${artifact.effects.size}")
                    if (artifact.witnesses.isNotEmpty()) add("witnesses=${artifact.witnesses.size}")
                }
            val summarySuffix = if (detailParts.isNotEmpty()) " — ${detailParts.joinToString("; ")} (details in ARTIFACTS)" else ""
            sb.appendLine("  $flags ${term(artifact.id)}$ver @ ${term(artifact.location)}$summarySuffix")
        }
    }

    private fun appendTextArtifacts(
        sb: StringBuilder,
        artifacts: List<XrayArtifactReport>,
        hasAppPrefixes: Boolean,
    ) {
        sb.appendLine()
        sb.appendLine("ARTIFACTS (${artifacts.size})")
        for (artifact in artifacts) {
            val ver = artifact.version?.let { " (${term(it)})" }.orEmpty()
            sb.appendLine("  - ${term(artifact.id)}$ver [${artifact.roles.joinToString(",") { it.name }}] @ ${term(artifact.location)}")
            appendArtifactSummaryText(sb, artifact, hasAppPrefixes)
        }
    }

    fun renderMarkdown(report: XrayReport): String =
        buildString {
            appendLine("# SBoB X-Ray: ${mdCode(report.subjectName)}")
            appendLine()
            appendLine(
                "**Completeness:** `${report.completeness.name}` " +
                    "(${report.artifacts.size} analyzed, ${report.unanalyzedArtifactCount} unanalyzed)",
            )
            formatProvenanceLine(report, ::mdCode)?.let { appendLine("**Analyzer:** $it") }
            if (report.appPackagePrefixes.isNotEmpty()) {
                appendLine("**App packages:** ${report.appPackagePrefixes.joinToString(", ") { mdCode(it) }}")
            }
            report.imageContext?.let { appendMarkdownImageContext(this, it) }
            XrayReadinessRendererSupport.appendMarkdownReadiness(this, report.enforcementReadiness())
            appendMarkdownGuaranteeBanner(this, report.guaranteeGaps)
            val showAppReachable =
                report.appPackagePrefixes.isNotEmpty() ||
                    report.artifacts.any { it.appReachableEffects.isNotEmpty() || it.witnesses.any { w -> w.reachability != null } }
            appendMarkdownArtifactsTable(this, report.artifacts, showAppReachable)
            appendMarkdownWitnesses(this, report.artifacts)
        }

    private fun appendMarkdownImageContext(
        sb: StringBuilder,
        ctx: XrayImageContext,
    ) {
        sb.appendLine()
        sb.appendLine("## Container Runtime Posture")
        sb.appendLine("- Format: ${mdCode(ctx.imageFormat)}${ctx.platform?.let { " | Platform: ${mdCode(it)}" }.orEmpty()}")
        ctx.detectedJdkFeature?.let { sb.appendLine("- Detected JDK feature: `$it`") }
        sb.appendLine("- User: ${mdCode(formatUserDisplay(ctx))} (`runsAsRoot=${ctx.runsAsRoot}`)")
        sb.appendLine("- Shell-wrapped ENTRYPOINT/CMD: `${ctx.shellWrappedEntrypoint}`")
        if (ctx.detectedJvmFlags.isNotEmpty()) sb.appendLine("- JVM flags: ${ctx.detectedJvmFlags.joinToString(", ") { mdCode(it) }}")
        if (ctx.envVarNames.isNotEmpty()) sb.appendLine("- Env var names (values never stored): ${ctx.envVarNames.joinToString(", ") { mdCode(it) }}")
        if (ctx.skippedJdkRoots.isNotEmpty()) sb.appendLine("- Skipped JDK roots: ${ctx.skippedJdkRoots.joinToString(", ") { mdCode(it) }}")
    }

    private fun appendMarkdownGuaranteeBanner(
        sb: StringBuilder,
        gaps: List<XrayGuaranteeGap>,
    ) {
        sb.appendLine()
        sb.appendLine("> **WHAT THIS X-RAY CANNOT GUARANTEE**")
        sb.appendLine(">")
        for (gap in gaps) {
            sb.appendLine(
                "> - **[${gap.severity.name}] `${gap.code.name}`** (${mdCode(gap.subject)}): " +
                    "${MarkdownSanitizer.sanitizeMd(gap.why)} *Cannot guarantee:* ${MarkdownSanitizer.sanitizeMd(gap.whatCannotBeGuaranteed)}",
            )
            if (gap.sampleWitnesses.isNotEmpty()) {
                val samples = gap.sampleWitnesses.joinToString(", ") { mdCode(it) }
                sb.appendLine(">   - Samples: $samples")
            }
        }
        sb.appendLine(">")
        sb
            .appendLine(
                "> To enforce hard OS boundaries regardless of reflection, native code, or cross-JAR calls, constrain the process with MazeWall (`ProcessLockdown` / `MazewallProcess` / Portals).",
            )
    }

    private fun appendMarkdownArtifactsTable(
        sb: StringBuilder,
        artifacts: List<XrayArtifactReport>,
        showAppReachable: Boolean,
    ) {
        sb.appendLine()
        sb.appendLine("## Artifacts (${artifacts.size})")
        sb.appendLine()
        if (showAppReachable) {
            sb.appendLine("| Artifact | Roles | Risk Flags | Effects | App-reachable effects | Cross-JAR High-Impact Refs |")
            sb.appendLine("|---|---|---|---|---|---|")
        } else {
            sb.appendLine("| Artifact | Roles | Risk Flags | Effects | Cross-JAR High-Impact Refs |")
            sb.appendLine("|---|---|---|---|---|")
        }
        for (art in artifacts) {
            val idCell = "${mdCode(art.id, inTable = true)}${art.version?.let { " (${mdCode(it, inTable = true)})" }.orEmpty()}"
            val roles = art.roles.joinToString(", ") { it.name }
            val risks = art.riskFlags.joinToString(", ") { "`${it.name}`" }.ifEmpty { "—" }
            val fx = formatEffectsMd(art)
            val refs = art.referencedHighImpactArtifacts.joinToString(", ") { mdCode(it, inTable = true) }.ifEmpty { "—" }
            if (showAppReachable) {
                val appFx =
                    art.appReachableEffects
                        .map { it.name }
                        .sorted()
                        .joinToString(", ")
                        .ifEmpty { "—" }
                sb.appendLine("| $idCell | $roles | $risks | $fx | $appFx | $refs |")
            } else {
                sb.appendLine("| $idCell | $roles | $risks | $fx | $refs |")
            }
        }
    }

    private fun formatEffectsMd(art: XrayArtifactReport): String {
        val head = art.effects.take(MAX_INLINE_EFFECTS_MD).joinToString(", ") { it.name }
        return if (art.effects.size > MAX_INLINE_EFFECTS_MD) {
            "$head (+${art.effects.size - MAX_INLINE_EFFECTS_MD})"
        } else {
            head.ifEmpty { "—" }
        }
    }

    private fun appendMarkdownWitnesses(
        sb: StringBuilder,
        artifacts: List<XrayArtifactReport>,
    ) {
        val withWitnesses = artifacts.filter { it.witnesses.isNotEmpty() }
        if (withWitnesses.isEmpty()) return
        sb.appendLine()
        sb.appendLine("## Sample Witnesses")
        for (art in withWitnesses) {
            sb.appendLine()
            sb.appendLine("### ${mdCode(art.id)}")
            art.witnesses.forEach { w ->
                val reachTag = formatWitnessReachability(w.reachability, markdown = true)
                val locSuffix = formatWitnessLocation(w.sourceFile, w.lineNumber, markdown = true)
                val chainSuffix = formatWitnessChain(w.callChain, markdown = true, callChainLocations = w.callChainLocations)
                sb.appendLine("- **${mdCode(w.category)}**$reachTag ${mdCode(w.caller)}$locSuffix — ${MarkdownSanitizer.sanitizeMd(w.detail)}$chainSuffix")
            }
        }
    }

    internal fun isSafeSourceFileName(name: String): Boolean =
        name.isNotBlank() &&
            name.trim() == name &&
            name != "." &&
            '/' !in name &&
            '\\' !in name &&
            ".." !in name &&
            name.none(MarkdownSanitizer::isControlOrBidiChar)

    internal fun formatWitnessLocation(
        sourceFile: String?,
        lineNumber: Int?,
        markdown: Boolean,
    ): String =
        when {
            sourceFile != null && lineNumber != null ->
                if (markdown) " (${mdCode("$sourceFile:$lineNumber")})" else " (${term(sourceFile)}:$lineNumber)"
            sourceFile != null ->
                if (markdown) " (${mdCode(sourceFile)})" else " (${term(sourceFile)})"
            lineNumber != null -> " (:$lineNumber)"
            else -> ""
        }

    internal fun formatWitnessChain(
        callChain: List<String>,
        markdown: Boolean,
        callChainLocations: List<String?> = emptyList(),
    ): String =
        if (callChain.isEmpty()) {
            ""
        } else {
            val alignedLocs = callChainLocations.size == callChain.size
            val formatted =
                callChain
                    .mapIndexed { idx, frame ->
                        val loc =
                            if (alignedLocs) {
                                callChainLocations[idx]?.takeIf { parseValidatedSourceLocation(it) != null }
                            } else {
                                null
                            }
                        val renderedFrame = if (markdown) mdCode(frame) else term(frame)
                        when {
                            loc == null -> renderedFrame
                            markdown -> "$renderedFrame (${mdCode(loc)})"
                            else -> "$renderedFrame (${term(loc)})"
                        }
                    }.joinToString(" -> ")
            " [chain: $formatted]"
        }

    private fun formatUserDisplay(ctx: XrayImageContext): String = ctx.user ?: if (ctx.imageFormat == "rootfs-dir") "<unknown (rootfs-dir)>" else "<default/root>"

    private fun mdCode(
        raw: String,
        inTable: Boolean = false,
    ): String = MarkdownSanitizer.mdCode(raw, inTable)

    fun renderJson(report: XrayReport): String =
        buildJsonObject {
            put("subjectName", report.subjectName)
            put("completeness", report.completeness.name)
            report.analyzerVersion?.let { put("analyzerVersion", it) }
            report.catalogSha256?.let { put("catalogSha256", it) }
            if (report.appPackagePrefixes.isNotEmpty()) {
                put("appPackagePrefixes", stringArray(report.appPackagePrefixes))
            }
            put("analyzedArtifactCount", report.artifacts.size)
            put("unanalyzedArtifactCount", report.unanalyzedArtifactCount)
            report.imageContext?.let { put("imageContext", imageContextJson(it)) }
            put("enforcementReadiness", XrayReadinessRendererSupport.readinessJson(report.enforcementReadiness()))
            put("guaranteeGaps", buildJsonArray { report.guaranteeGaps.forEach { add(guaranteeGapJson(it)) } })
            put("artifacts", buildJsonArray { report.artifacts.forEach { add(artifactJson(it)) } })
        }.toString()

    fun renderSarif(report: XrayReport): String {
        val inc = report.guaranteeGaps.count { it.severity == XrayGuaranteeGapSeverity.INCOMPLETE }
        val warn = report.guaranteeGaps.count { it.severity == XrayGuaranteeGapSeverity.WARNING }
        val lim = report.guaranteeGaps.count { it.severity == XrayGuaranteeGapSeverity.LIMITATION }
        val properties =
            buildJsonObject {
                put("completeness", report.completeness.name)
                put("analyzedArtifactCount", report.artifacts.size)
                put("unanalyzedArtifactCount", report.unanalyzedArtifactCount)
                put("incompleteGapCount", inc)
                put("warningGapCount", warn)
                put("limitationGapCount", lim)
                report.analyzerVersion?.let { put("analyzerVersion", it) }
                report.catalogSha256?.let { put("catalogSha256", it) }
                put("disclaimer", XraySarifSupport.GUARANTEE_DISCLAIMER)
            }
        val notification =
            XraySarifSupport.NOTIFICATION_STATIC_LIMITATIONS to
                "Active gaps: INCOMPLETE=$inc, WARNING=$warn, LIMITATION=$lim. " +
                "${XraySarifSupport.GUARANTEE_DISCLAIMER} ${XraySarifSupport.CONFINEMENT_NOTE}"
        return XraySarifSupport.renderDocument(
            driverName = "mazewall-sbob-xray",
            ruleDescriptions = scanRuleDescriptions,
            findings = buildScanSarifFindings(report),
            properties = properties,
            notifications = listOf(notification),
        )
    }

    fun renderHtml(report: XrayReport): String = XrayHtmlTemplateSupport.renderInlineJsonHtml(HTML_TEMPLATE_PATH, HTML_DATA_PLACEHOLDER, renderJson(report))

    internal fun escapeJsonForInlineScript(json: String): String = XrayHtmlTemplateSupport.escapeJsonForInlineScript(json)

    private fun appendTextImageContext(
        sb: StringBuilder,
        ctx: XrayImageContext,
    ) {
        val plat = ctx.platform?.let { " | platform=${term(it)}" }.orEmpty()
        val jdk = ctx.detectedJdkFeature?.let { " | jdk=$it" }.orEmpty()
        sb.appendLine("Image: format=${term(ctx.imageFormat)}$plat$jdk | user=${term(formatUserDisplay(ctx))} (root=${ctx.runsAsRoot}) | nonJvmFiles=${ctx.nonJvmFileCount}")
        if (ctx.entrypoint.isNotEmpty()) sb.appendLine("  entrypoint: ${ctx.entrypoint.joinToString(" ", transform = ::term)}")
        if (ctx.cmd.isNotEmpty()) sb.appendLine("  cmd: ${ctx.cmd.joinToString(" ", transform = ::term)}")
        if (ctx.detectedJvmFlags.isNotEmpty()) sb.appendLine("  jvmFlags: ${ctx.detectedJvmFlags.joinToString(" ", transform = ::term)}")
        if (ctx.envVarNames.isNotEmpty()) sb.appendLine("  envVarNames (values redacted): ${ctx.envVarNames.joinToString(", ", transform = ::term)}")
        if (ctx.skippedJdkRoots.isNotEmpty()) sb.appendLine("  skippedJdkRoots: ${ctx.skippedJdkRoots.joinToString(", ", transform = ::term)}")
    }

    private fun appendArtifactSummaryText(
        sb: StringBuilder,
        art: XrayArtifactReport,
        hasAppPrefixes: Boolean,
    ) {
        appendCsvLine(sb, "riskFlags", art.riskFlags.map { it.name })
        appendCsvLine(sb, "effects", art.effects.map { it.name })
        if (hasAppPrefixes || art.appReachableEffects.isNotEmpty()) {
            val reachable =
                art.appReachableEffects
                    .map { it.name }
                    .sorted()
                    .ifEmpty { listOf("(none)") }
            appendCsvLine(sb, "App-reachable effects", reachable)
        }
        appendCsvLine(sb, "clinitEffects", art.clinitEffects.map { it.name })
        val envDesc =
            buildList {
                addAll(art.envVars)
                if (art.readsFullEnv) add("<System.getenv()>")
                if (art.hasDynamicEnv) add("<dynamic>")
            }
        appendCsvLine(sb, "envReads", envDesc)
        val sysPropDesc =
            buildList {
                addAll(art.systemProperties)
                if (art.readsFullSysProps) add("<System.getProperties()>")
                if (art.hasDynamicSysProp) add("<dynamic>")
            }
        appendCsvLine(sb, "sysProps", sysPropDesc)
        if (art.requiresNativeAccess) {
            sb.appendLine("    nativeAccess: requires --enable-native-access")
        }
        appendCsvLine(sb, "nativeLibs", art.bundledNativeLibraries)
        appendCsvLine(sb, "refsHighImpact", art.referencedHighImpactArtifacts)
        appendCsvLine(sb, "gaps", art.guaranteeGapCodes.map { it.name })
        art.witnesses.forEach { w ->
            val reachTag = formatWitnessReachability(w.reachability, markdown = false)
            val locSuffix = formatWitnessLocation(w.sourceFile, w.lineNumber, markdown = false)
            val chainSuffix = formatWitnessChain(w.callChain, markdown = false, callChainLocations = w.callChainLocations)
            sb.appendLine("    witness [${term(w.category)}]$reachTag ${term(w.caller)}$locSuffix — ${term(w.detail)}$chainSuffix")
        }
    }

    private fun appendCsvLine(
        sb: StringBuilder,
        label: String,
        values: List<String>,
    ) {
        if (values.isNotEmpty()) {
            sb.appendLine("    $label: ${values.joinToString(", ", transform = ::term)}")
        }
    }

    private fun term(raw: String): String = MarkdownSanitizer.sanitizeTerminal(raw)

    private fun imageContextJson(ctx: XrayImageContext): JsonObject =
        buildJsonObject {
            put("imageFormat", ctx.imageFormat)
            ctx.platform?.let { put("platform", it) }
            ctx.imageDigest?.let { put("imageDigest", it) }
            ctx.detectedJdkFeature?.let { put("detectedJdkFeature", it) }
            ctx.user?.let { put("user", it) }
            put("runsAsRoot", ctx.runsAsRoot)
            put("entrypoint", stringArray(ctx.entrypoint))
            put("cmd", stringArray(ctx.cmd))
            put("shellWrappedEntrypoint", ctx.shellWrappedEntrypoint)
            put("envVarNames", stringArray(ctx.envVarNames))
            put("detectedJvmFlags", stringArray(ctx.detectedJvmFlags))
            put("skippedJdkRoots", stringArray(ctx.skippedJdkRoots))
            put("nonJvmFileCount", ctx.nonJvmFileCount)
        }

    internal fun guaranteeGapJson(gap: XrayGuaranteeGap): JsonObject =
        buildJsonObject {
            put("code", gap.code.name)
            put("severity", gap.severity.name)
            put("subject", gap.subject)
            put("why", gap.why)
            put("whatCannotBeGuaranteed", gap.whatCannotBeGuaranteed)
            put("sampleWitnesses", stringArray(gap.sampleWitnesses))
        }

    private fun artifactJson(art: XrayArtifactReport): JsonObject =
        buildJsonObject {
            put("id", art.id)
            art.version?.let { put("version", it) }
            put("sha256", art.sha256)
            put("location", art.location)
            put("embeddedCoordinates", stringArray(art.embeddedCoordinates))
            put("roles", stringArray(art.roles.map { it.name }))
            put("effects", stringArray(art.effects.map { it.name }))
            if (art.appReachableEffects.isNotEmpty()) {
                put("appReachableEffects", stringArray(art.appReachableEffects.map { it.name }.sorted()))
            }
            put("clinitEffects", stringArray(art.clinitEffects.map { it.name }))
            put("envVars", stringArray(art.envVars))
            put("readsFullEnv", art.readsFullEnv)
            put("hasDynamicEnv", art.hasDynamicEnv)
            put("systemProperties", stringArray(art.systemProperties))
            put("readsFullSysProps", art.readsFullSysProps)
            put("hasDynamicSysProp", art.hasDynamicSysProp)
            put("requiresNativeAccess", art.requiresNativeAccess)
            put("bundledNativeLibraries", stringArray(art.bundledNativeLibraries))
            put("riskFlags", stringArray(art.riskFlags.map { it.name }))
            put("referencedHighImpactArtifacts", stringArray(art.referencedHighImpactArtifacts))
            put("guaranteeGapCodes", stringArray(art.guaranteeGapCodes.map { it.name }))
            put("witnesses", buildJsonArray { art.witnesses.forEach { add(witnessJson(it)) } })
        }

    internal fun witnessJson(w: XrayWitness): JsonObject =
        buildJsonObject {
            put("category", w.category)
            put("caller", w.caller)
            put("detail", w.detail)
            put("callChain", stringArray(w.callChain))
            w.sourceFile?.let { put("sourceFile", it) }
            w.lineNumber?.let { put("lineNumber", it) }
            w.reachability?.let { put("reachability", it.name) }
            if (w.callChainLocations.isNotEmpty()) {
                put("callChainLocations", nullableStringArray(w.callChainLocations))
            }
        }

    internal fun stringArray(values: List<String>): JsonArray = buildJsonArray { values.forEach { add(JsonPrimitive(it)) } }
}

internal fun nullableStringArray(values: List<String?>): JsonArray = buildJsonArray { values.forEach { add(if (it == null) JsonNull else JsonPrimitive(it)) } }

internal fun parseValidatedSourceLocation(raw: String): Pair<String, Int?>? {
    val colonIdx = raw.lastIndexOf(':')
    return when {
        colonIdx < 0 -> raw.takeIf(XrayReportRenderer::isSafeSourceFileName)?.let { it to null }
        raw.indexOf(':') != colonIdx -> null
        else -> {
            val sourceFile = raw.substring(0, colonIdx)
            val linePart = raw.substring(colonIdx + 1)
            val validSource = XrayReportRenderer.isSafeSourceFileName(sourceFile)
            val validLine = linePart.isNotEmpty() && linePart.all { it in '0'..'9' }
            val line = if (validSource && validLine) linePart.toIntOrNull()?.takeIf { it > 0 } else null
            line?.let { sourceFile to it }
        }
    }
}

internal fun formatWitnessReachability(
    reachability: XrayReachability?,
    markdown: Boolean,
): String =
    when (reachability) {
        XrayReachability.APP_REACHABLE -> if (markdown) " `[app-reachable]`" else " [app-reachable]"
        XrayReachability.PRESENT_IN_JAR_ONLY -> if (markdown) " `[jar-only]`" else " [jar-only]"
        null -> ""
    }

private fun buildScanSarifFindings(report: XrayReport): List<SarifFinding> =
    buildList {
        if (report.completeness == XrayCompleteness.PARTIAL_UNVERIFIED || report.unanalyzedArtifactCount > 0) {
            add(
                SarifFinding(
                    ruleId = RULE_SCAN_INCOMPLETE,
                    level = "error",
                    subject = "<scan>",
                    message = "Scan completeness is ${report.completeness.name}; unanalyzedArtifactCount=${report.unanalyzedArtifactCount}.",
                ),
            )
        }
        addScanGlobalGapFindings(report, this)
        report.imageContext?.let { addScanPostureFinding(it, this) }
        val appPrefixes = XraySarifSupport.normalizeAppPrefixesForMatch(report.appPackagePrefixes)
        val hasAppPrefixes = report.appPackagePrefixes.isNotEmpty()
        report.artifacts.forEach { art -> addScanArtifactSarifFindings(art, hasAppPrefixes, appPrefixes, this) }
    }

private fun addScanGlobalGapFindings(
    report: XrayReport,
    out: MutableList<SarifFinding>,
) {
    val artifactIds = report.artifacts.mapTo(HashSet()) { it.id }
    for (g in report.guaranteeGaps) {
        val isGlobal = g.subject == "<scan>" || g.subject == "<image>" || g.subject !in artifactIds
        if (g.severity == XrayGuaranteeGapSeverity.LIMITATION || !isGlobal) continue
        val level = if (g.severity == XrayGuaranteeGapSeverity.INCOMPLETE) "error" else "warning"
        out.add(SarifFinding(RULE_SCAN_GLOBAL_GAP, level, g.subject, "${g.code.name}: ${MarkdownSanitizer.sanitizeTerminal(g.why)}"))
    }
}

private fun addScanPostureFinding(
    ctx: XrayImageContext,
    out: MutableList<SarifFinding>,
) {
    val hasErrorPosture = ctx.runsAsRoot || ctx.shellWrappedEntrypoint
    if (!hasErrorPosture && ctx.detectedJvmFlags.isEmpty()) return
    val level = if (hasErrorPosture) "error" else "warning"
    val flags = ctx.detectedJvmFlags.map(MarkdownSanitizer::sanitizeTerminal)
    out.add(
        SarifFinding(
            ruleId = RULE_SCAN_IMAGE_POSTURE,
            level = level,
            subject = "<image>",
            message = "Container runtime posture risk (root=${ctx.runsAsRoot}, shell=${ctx.shellWrappedEntrypoint}, jvmFlags=$flags)",
        ),
    )
}

private fun addScanArtifactSarifFindings(
    art: XrayArtifactReport,
    hasAppPrefixes: Boolean,
    appPrefixes: List<String>,
    out: MutableList<SarifFinding>,
) {
    val safeId = MarkdownSanitizer.sanitizeTerminal(art.id)
    val privRoles = art.roles.filter { it in XraySarifSupport.privilegedRoles }
    val nativeParts = (if (art.requiresNativeAccess) listOf("--enable-native-access") else emptyList()) + art.bundledNativeLibraries
    val envParts =
        buildList {
            if (art.readsFullEnv) add("<System.getenv()>")
            if (art.hasDynamicEnv) add("<dynamic>")
        }
    addScanSarifIf(art.riskFlags.isNotEmpty(), out, RULE_SCAN_RISK_FLAG, "error", art, art.riskFlags.mapTo(HashSet()) { it.name }, appPrefixes) {
        "$safeId risk flags: ${art.riskFlags.joinToString(", ") { it.name }}"
    }
    addScanSarifIf(art.clinitEffects.isNotEmpty(), out, RULE_SCAN_CLINIT_SINK, "error", art, setOf(XrayRiskFlag.CLINIT_OS_SINK.name), appPrefixes) {
        "$safeId <clinit> effects: ${art.clinitEffects.joinToString(", ") { it.name }}"
    }
    addScanSarifIf(privRoles.isNotEmpty(), out, RULE_SCAN_PRIVILEGED_ROLE, "error", art, emptySet(), appPrefixes) {
        "$safeId privileged roles: ${privRoles.joinToString(", ") { it.name }}"
    }
    if (art.effects.isNotEmpty()) {
        val jarOnly =
            hasAppPrefixes &&
                art.appReachableEffects.isEmpty() &&
                art.witnesses.any { it.reachability == XrayReachability.PRESENT_IN_JAR_ONLY } &&
                art.witnesses.none { it.reachability == null }
        val level = if (jarOnly) "note" else "warning"
        val reachSuffix = if (jarOnly) " (jar-only)" else ""
        addScanSarifIf(true, out, RULE_SCAN_OS_EFFECT, level, art, art.effects.mapTo(HashSet()) { it.name }, appPrefixes) {
            "$safeId OS effects: ${art.effects.joinToString(", ") { it.name }}$reachSuffix"
        }
    }
    addScanSarifIf(nativeParts.isNotEmpty(), out, RULE_SCAN_NATIVE_OR_FFI, "warning", art, XraySarifSupport.nativeWitnessCategories, appPrefixes) {
        "$safeId native/FFI surface: ${nativeParts.joinToString(", ", transform = MarkdownSanitizer::sanitizeTerminal)}"
    }
    addScanSarifIf(envParts.isNotEmpty(), out, RULE_SCAN_ENV_ACCESS, "warning", art, XraySarifSupport.envWitnessCategories, appPrefixes) {
        "$safeId environment access: ${envParts.joinToString(", ")}"
    }
}

private fun addScanSarifIf(
    condition: Boolean,
    out: MutableList<SarifFinding>,
    ruleId: String,
    level: String,
    art: XrayArtifactReport,
    preferredCategories: Set<String>?,
    appPrefixes: List<String>,
    message: () -> String,
) {
    if (!condition) return
    val loc = XraySarifSupport.resolveWitnessLocation(art.witnesses, art.location, preferredCategories, appPrefixes)
    val msg = MarkdownSanitizer.sanitizeTerminal(message())
    out.add(SarifFinding(ruleId, level, loc.uri, msg, startLine = loc.startLine, fingerprintSeed = "$ruleId\n${art.id}\n${loc.witnessKey ?: msg}"))
}
