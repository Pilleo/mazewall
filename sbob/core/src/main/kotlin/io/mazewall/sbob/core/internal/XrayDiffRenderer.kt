package io.mazewall.sbob.core.internal

import io.mazewall.sbob.core.XrayArtifactDiff
import io.mazewall.sbob.core.XrayArtifactDiffStatus
import io.mazewall.sbob.core.XrayArtifactRole
import io.mazewall.sbob.core.XrayDiffReport
import io.mazewall.sbob.core.XrayGuaranteeGapSeverity
import io.mazewall.sbob.core.XrayImagePostureDiff
import io.mazewall.sbob.core.XrayPolicyAuditSummary
import io.mazewall.sbob.core.XrayProvenanceDiff
import io.mazewall.sbob.core.XrayReachability
import io.mazewall.sbob.core.XrayRiskFlag
import io.mazewall.sbob.core.XrayWitness
import io.mazewall.sbob.schema.JvmEffect
import io.mazewall.sbob.schema.Sha256
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.addJsonObject
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.putJsonObject
import java.nio.charset.StandardCharsets

// @ref: docs/architecture/proposal-sbob-xray-diff.md

private const val GUARANTEE_DISCLAIMER =
    "NO ESCALATION does not mean guaranteed safe; offline static bytecode analysis cannot prove absence of dynamic, reflective, native, or non-JVM behavior."
private const val CONFINEMENT_NOTE =
    "Enforce hard OS boundaries at the Linux kernel with MazeWall (ProcessLockdown / MazewallProcess / Portals)."
private const val RULE_COMPLETENESS = "SBOB_XRAY_COMPLETENESS_REGRESSION"
private const val RULE_GLOBAL_GAP = "SBOB_XRAY_GLOBAL_GAP"
private const val RULE_POSTURE = "SBOB_XRAY_IMAGE_POSTURE_REGRESSION"
private const val RULE_RISK_FLAG = "SBOB_XRAY_NEW_RISK_FLAG"
private const val RULE_CLINIT = "SBOB_XRAY_NEW_CLINIT_SINK"
private const val RULE_EFFECT = "SBOB_XRAY_NEW_OS_EFFECT"
private const val RULE_NATIVE = "SBOB_XRAY_NEW_NATIVE_OR_FFI"
private const val RULE_ENV = "SBOB_XRAY_NEW_ENV_ESCALATION"
private const val RULE_ROLE = "SBOB_XRAY_NEW_PRIVILEGED_ROLE"
private const val RULE_GAP_CODE = "SBOB_XRAY_NEW_GAP_CODE"
private const val RULE_HIGH_IMPACT_REF = "SBOB_XRAY_NEW_HIGH_IMPACT_REF"
private const val RULE_ADDED_HIGH_IMPACT = "SBOB_XRAY_ADDED_HIGH_IMPACT_ARTIFACT"
private const val HEX_DIGITS = "0123456789ABCDEF"
private const val BYTE_MASK = 0xFF
private const val NIBBLE_SHIFT = 4
private const val NIBBLE_MASK = 0x0F

private val nativeWitnessCategories =
    setOf(XrayRiskFlag.NATIVE_OR_FFI_CODE.name, JvmEffect.JVM_EFFECT_NATIVE_LIB_LOAD.name, JvmEffect.JVM_EFFECT_FFI_DOWNCALL.name)
private val envWitnessCategories = setOf(XrayRiskFlag.ENV_AND_NET_EXFIL_PAIR.name)
private val highImpactWitnessCategories = XrayRiskFlag.entries.mapTo(HashSet()) { it.name }

private val ruleDescriptions: Map<String, String> =
    mapOf(
        RULE_COMPLETENESS to "Scan completeness regressed to PARTIAL_UNVERIFIED or unanalyzed count increased.",
        RULE_GLOBAL_GAP to "New WARNING or INCOMPLETE global X-Ray guarantee gap introduced.",
        RULE_POSTURE to "Container runtime posture regressed (root user, shell entrypoint, or new JVM flags).",
        RULE_RISK_FLAG to "Artifact introduced a new high-signal X-Ray supply-chain risk flag.",
        RULE_CLINIT to "Artifact introduced a new high-impact static initializer (<clinit>) OS sink.",
        RULE_EFFECT to "Artifact gained a new JVM OS-boundary effect.",
        RULE_NATIVE to "Artifact introduced native libraries or requires --enable-native-access.",
        RULE_ENV to "Artifact introduced new or unresolved environment variable reads.",
        RULE_ROLE to "Artifact gained a privileged runtime or build-hook role.",
        RULE_GAP_CODE to "Artifact introduced a new static guarantee gap code.",
        RULE_HIGH_IMPACT_REF to "Modified artifact added direct reference(s) to high-impact I/O artifact(s).",
        RULE_ADDED_HIGH_IMPACT to "Newly added artifact carries high-impact OS, native, env, or privileged capabilities.",
        XrayReadinessRendererSupport.RULE_READINESS_REGRESSION to XrayReadinessRendererSupport.RULE_READINESS_DESCRIPTION,
    )

private data class SarifFinding(
    val ruleId: String,
    val level: String,
    val subject: String,
    val message: String,
    val startLine: Int? = null,
    val fingerprintSeed: String = "$ruleId\n$subject\n$message",
)

private data class ResolvedLocation(
    val uri: String,
    val startLine: Int?,
    val witnessKey: String?,
)

/** Deterministic renderers for [XrayDiffReport] (`text`, `markdown`, `json`, SARIF 2.1.0, and offline HTML). */
internal object XrayDiffRenderer {
    private const val HTML_TEMPLATE_PATH = "/io/mazewall/sbob/core/xray-diff-report.html"
    private const val HTML_DATA_PLACEHOLDER = "/*__SBOB_XRAY_DIFF_JSON__*/"

    fun renderHtml(diff: XrayDiffReport): String = XrayHtmlTemplateSupport.renderInlineJsonHtml(HTML_TEMPLATE_PATH, HTML_DATA_PLACEHOLDER, renderJson(diff))

    fun renderText(diff: XrayDiffReport): String =
        buildString {
            val status = if (diff.hasEscalation) "ESCALATION DETECTED" else "NO ESCALATION DETECTED"
            appendLine("SBoB X-Ray Diff: ${term(diff.baselineSubject)} -> ${term(diff.candidateSubject)} ($status)")
            appendLine(
                "Completeness: ${diff.baselineCompleteness.name} -> ${diff.candidateCompleteness.name} | " +
                    "unanalyzed: ${diff.baselineUnanalyzedCount} -> ${diff.candidateUnanalyzedCount} | " +
                    "escalated=${diff.escalatedArtifactCount}, unchanged=${diff.unchangedArtifactCount}",
            )
            appendTextGuaranteeNote(this, diff)
            diff.policyAudit?.takeIf(::hasPolicyAuditActivity)?.let { appendPolicyAudit(this, it, markdown = false) }
            diff.provenanceDiff?.takeIf { it.hasDrift }?.let { appendProvenanceDrift(this, it, markdown = false) }
            diff.imagePostureDiff?.takeIf { it.hasAnyChange }?.let { appendTextPosture(this, it) }
            XrayReadinessRendererSupport.appendTextReadinessDiffs(this, diff)
            if (diff.addedGlobalGaps.isNotEmpty()) {
                appendLine("ADDED GLOBAL GAPS (${diff.addedGlobalGaps.size})")
                diff.addedGlobalGaps.forEach { gap ->
                    appendLine("  [${gap.severity.name}] ${gap.code.name} (${term(gap.subject)}): ${term(gap.why)}")
                }
                appendLine()
            }
            val escalated = diff.artifactDiffs.filter { it.isEscalated }
            val other = diff.artifactDiffs.filterNot { it.isEscalated }
            appendLine("ESCALATED ARTIFACTS (${escalated.size})")
            if (escalated.isEmpty()) appendLine("  (none)") else escalated.forEach { appendTextArtifactDiff(this, it) }
            if (other.isNotEmpty()) {
                appendLine()
                appendLine("NON-ESCALATED CHANGES (${other.size})")
                other.forEach { art ->
                    appendLine("  [${art.status.name}] ${term(art.id)}${term(versionTransition(art))} @ ${term(art.location)}")
                }
            }
        }

    fun renderMarkdown(diff: XrayDiffReport): String =
        buildString {
            val status = if (diff.hasEscalation) "ESCALATION DETECTED" else "NO ESCALATION DETECTED"
            appendLine("# SBoB X-Ray Diff: ${mdCode(diff.baselineSubject)} -> ${mdCode(diff.candidateSubject)}")
            appendLine()
            appendLine(
                "**Status:** `$status` | **Completeness:** `${diff.baselineCompleteness.name}` -> `${diff.candidateCompleteness.name}` | " +
                    "**Escalated:** `${diff.escalatedArtifactCount}` | **Unchanged:** `${diff.unchangedArtifactCount}`",
            )
            appendMarkdownGuaranteeNote(this, diff)
            diff.policyAudit?.takeIf(::hasPolicyAuditActivity)?.let { appendPolicyAudit(this, it, markdown = true) }
            diff.provenanceDiff?.takeIf { it.hasDrift }?.let { appendProvenanceDrift(this, it, markdown = true) }
            diff.imagePostureDiff?.takeIf { it.hasAnyChange }?.let { appendMarkdownPosture(this, it) }
            XrayReadinessRendererSupport.appendMarkdownReadinessDiffs(this, diff)
            if (diff.addedGlobalGaps.isNotEmpty()) {
                appendLine()
                appendLine("## Added Global Gaps (${diff.addedGlobalGaps.size})")
                diff.addedGlobalGaps.forEach { g ->
                    appendLine("- **[${g.severity.name}] `${g.code.name}`** (${mdCode(g.subject)}): ${MarkdownSanitizer.sanitizeMd(g.why)}")
                }
            }
            val escalated = diff.artifactDiffs.filter { it.isEscalated }
            val other = diff.artifactDiffs.filterNot { it.isEscalated }
            appendLine()
            appendLine("## Escalated Artifacts (${escalated.size})")
            if (escalated.isEmpty()) {
                appendLine()
                appendLine("_No escalated artifacts._")
            } else {
                appendMarkdownEscalatedTable(this, escalated)
                appendMarkdownWitnesses(this, escalated)
            }
            if (other.isNotEmpty()) {
                appendLine()
                appendLine("## Non-Escalated Changes (${other.size})")
                other.forEach { art ->
                    appendLine("- `${art.status.name}` ${mdCode(art.id)}${versionTransition(art, markdown = true)}")
                }
            }
        }

    fun renderJson(diff: XrayDiffReport): String =
        buildJsonObject {
            put("baselineSubject", diff.baselineSubject)
            put("candidateSubject", diff.candidateSubject)
            put("hasEscalation", diff.hasEscalation)
            put("hasReadinessRegression", diff.hasReadinessRegression)
            put("nonJvmFileCountEscalated", diff.nonJvmFileCountEscalated)
            put("escalatedArtifactCount", diff.escalatedArtifactCount)
            put("unchangedArtifactCount", diff.unchangedArtifactCount)
            put("baselineCompleteness", diff.baselineCompleteness.name)
            put("candidateCompleteness", diff.candidateCompleteness.name)
            put("completenessRegressed", diff.completenessRegressed)
            put("baselineUnanalyzedCount", diff.baselineUnanalyzedCount)
            put("candidateUnanalyzedCount", diff.candidateUnanalyzedCount)
            if (diff.appPackagePrefixes.isNotEmpty()) {
                put("appPackagePrefixes", XrayReportRenderer.stringArray(diff.appPackagePrefixes))
            }
            diff.policyAudit?.let { put("policyAudit", policyAuditJson(it)) }
            diff.provenanceDiff?.takeIf { it.hasDrift }?.let { put("provenanceDiff", provenanceDiffJson(it)) }
            diff.imagePostureDiff?.let { put("imagePostureDiff", postureJson(it)) }
            put("readinessDiffs", XrayReadinessRendererSupport.readinessDiffsJson(diff.readinessDiffs))
            put("guaranteeLimitations", guaranteeLimitationsJson(diff))
            put("addedGlobalGaps", buildJsonArray { diff.addedGlobalGaps.forEach { add(XrayReportRenderer.guaranteeGapJson(it)) } })
            put("candidateGuaranteeGapCount", diff.candidateGuaranteeGaps.size)
            put("candidateGuaranteeGaps", buildJsonArray { diff.candidateGuaranteeGaps.forEach { add(XrayReportRenderer.guaranteeGapJson(it)) } })
            put("artifactDiffs", buildJsonArray { diff.artifactDiffs.forEach { add(artifactDiffJson(it)) } })
        }.toString()

    fun renderSarif(diff: XrayDiffReport): String {
        val findings = buildSarifFindings(diff)
        val ruleIds = findings.map { it.ruleId }.distinct()
        val inc = diff.candidateGuaranteeGaps.count { it.severity == XrayGuaranteeGapSeverity.INCOMPLETE }
        val warn = diff.candidateGuaranteeGaps.count { it.severity == XrayGuaranteeGapSeverity.WARNING }
        val lim = diff.candidateGuaranteeGaps.count { it.severity == XrayGuaranteeGapSeverity.LIMITATION }
        return buildJsonObject {
            put("\$schema", "https://json.schemastore.org/sarif-2.1.0.json")
            put("version", "2.1.0")
            putJsonArray("runs") {
                addJsonObject {
                    putJsonObject("tool") {
                        putJsonObject("driver") {
                            put("name", "mazewall-sbob-xray-diff")
                            put("informationUri", "https://github.com/Pilleo/mazewall")
                            putJsonArray("rules") {
                                ruleIds.forEach { id ->
                                    addJsonObject {
                                        put("id", id)
                                        putJsonObject("shortDescription") { put("text", ruleDescriptions[id].orEmpty()) }
                                    }
                                }
                            }
                        }
                    }
                    put("properties", guaranteeLimitationsJson(diff))
                    putJsonArray("invocations") {
                        addJsonObject {
                            put("executionSuccessful", true)
                            putJsonArray("toolExecutionNotifications") {
                                addJsonObject {
                                    put("level", "note")
                                    putJsonObject("descriptor") { put("id", "SBOB_XRAY_STATIC_LIMITATIONS") }
                                    putJsonObject("message") {
                                        put("text", "Candidate active gaps: INCOMPLETE=$inc, WARNING=$warn, LIMITATION=$lim. $GUARANTEE_DISCLAIMER $CONFINEMENT_NOTE")
                                    }
                                }
                                diff.policyAudit?.takeIf(::hasPolicyAuditActivity)?.let { audit ->
                                    addJsonObject {
                                        put("level", "note")
                                        putJsonObject("descriptor") { put("id", "SBOB_XRAY_POLICY_SUPPRESSIONS") }
                                        putJsonObject("message") { put("text", formatPolicyAuditNotification(audit)) }
                                    }
                                }
                                diff.provenanceDiff?.takeIf { it.hasDrift }?.let { p ->
                                    addJsonObject {
                                        put("level", "note")
                                        putJsonObject("descriptor") { put("id", "SBOB_XRAY_PROVENANCE_DRIFT") }
                                        putJsonObject("message") { put("text", formatProvenanceDriftNotification(p)) }
                                    }
                                }
                            }
                        }
                    }
                    putJsonArray("results") {
                        findings.forEach { f ->
                            addJsonObject {
                                put("ruleId", f.ruleId)
                                put("level", f.level)
                                putJsonObject("message") { put("text", term(f.message)) }
                                putJsonObject("partialFingerprints") { put("sbobXrayFindingV1", Sha256.hexUtf8(f.fingerprintSeed)) }
                                putJsonArray("locations") {
                                    addJsonObject {
                                        putJsonObject("physicalLocation") {
                                            putJsonObject("artifactLocation") { put("uri", toSarifUri(f.subject)) }
                                            f.startLine?.let { line -> putJsonObject("region") { put("startLine", line) } }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }.toString()
    }

    private fun appendTextGuaranteeNote(
        sb: StringBuilder,
        diff: XrayDiffReport,
    ) {
        val incomplete = diff.candidateGuaranteeGaps.count { it.severity == XrayGuaranteeGapSeverity.INCOMPLETE }
        val warnings = diff.candidateGuaranteeGaps.count { it.severity == XrayGuaranteeGapSeverity.WARNING }
        val limits = diff.candidateGuaranteeGaps.count { it.severity == XrayGuaranteeGapSeverity.LIMITATION }
        sb.appendLine()
        sb.appendLine("GUARANTEE LIMITATIONS (NO ESCALATION != GUARANTEED SAFE)")
        sb.appendLine("  Candidate active gaps: INCOMPLETE=$incomplete, WARNING=$warnings, LIMITATION=$limits")
        sb.appendLine("  Enforce hard OS boundaries at the Linux kernel with MazeWall (ProcessLockdown / MazewallProcess / Portals).")
        sb.appendLine()
    }

    private fun appendTextPosture(
        sb: StringBuilder,
        p: XrayImagePostureDiff,
    ) {
        sb.appendLine("CONTAINER POSTURE CHANGES (escalated=${p.hasEscalation})")
        if (p.runsAsRootEscalated) sb.appendLine("  + runsAsRoot: false -> true")
        if (p.shellWrappedEntrypointEscalated) sb.appendLine("  + shellWrappedEntrypoint: false -> true")
        if (p.baselineUser != p.candidateUser) {
            sb.appendLine("  ~ user: ${term(p.baselineUser ?: "<none>")} -> ${term(p.candidateUser ?: "<none>")}")
        }
        if (p.baselineJdkFeature != p.candidateJdkFeature) {
            sb.appendLine("  ~ jdkFeature: ${p.baselineJdkFeature ?: "<none>"} -> ${p.candidateJdkFeature ?: "<none>"}")
        }
        if (p.addedJvmFlags.isNotEmpty()) sb.appendLine("  + jvmFlags: ${p.addedJvmFlags.joinToString(" ") { term(it) }}")
        if (p.removedJvmFlags.isNotEmpty()) sb.appendLine("  - jvmFlags: ${p.removedJvmFlags.joinToString(" ") { term(it) }}")
        if (p.addedEnvVarNames.isNotEmpty()) sb.appendLine("  + envVarNames: ${p.addedEnvVarNames.joinToString(", ") { term(it) }}")
        if (p.entrypointChanged) sb.appendLine("  ~ entrypoint changed")
        if (p.cmdChanged) sb.appendLine("  ~ cmd changed")
        sb.appendLine()
    }

    private fun appendTextArtifactDiff(
        sb: StringBuilder,
        art: XrayArtifactDiff,
    ) {
        sb.appendLine("  [${art.status.name}] ${term(art.id)}${term(versionTransition(art))} @ ${term(art.location)}")
        if (art.addedRiskFlags.isNotEmpty()) sb.appendLine("    + riskFlags: ${art.addedRiskFlags.joinToString(", ") { it.name }}")
        if (art.addedRoles.isNotEmpty()) sb.appendLine("    + roles: ${art.addedRoles.joinToString(", ") { it.name }}")
        if (art.addedEffects.isNotEmpty()) sb.appendLine("    + effects: ${art.addedEffects.joinToString(", ") { it.name }}")
        if (art.addedClinitEffects.isNotEmpty()) sb.appendLine("    + clinitEffects: ${art.addedClinitEffects.joinToString(", ") { it.name }}")
        val envList = envAdditions(art)
        if (envList.isNotEmpty()) sb.appendLine("    + envReads: ${envList.joinToString(", ") { term(it) }}")
        if (art.requiresNativeAccessEscalated) sb.appendLine("    + nativeAccess: requires --enable-native-access")
        if (art.addedNativeLibraries.isNotEmpty()) sb.appendLine("    + nativeLibs: ${art.addedNativeLibraries.joinToString(", ") { term(it) }}")
        if (art.addedHighImpactRefs.isNotEmpty()) sb.appendLine("    + highImpactRefs: ${art.addedHighImpactRefs.joinToString(", ") { term(it) }}")
        if (art.addedGapCodes.isNotEmpty()) sb.appendLine("    + gaps: ${art.addedGapCodes.joinToString(", ") { it.name }}")
        art.newWitnesses.forEach { w ->
            val reachTag = formatWitnessReachability(w.reachability, markdown = false)
            val locSuffix = XrayReportRenderer.formatWitnessLocation(w.sourceFile, w.lineNumber, markdown = false)
            val chainSuffix = XrayReportRenderer.formatWitnessChain(w.callChain, markdown = false, callChainLocations = w.callChainLocations)
            sb.appendLine("    witness [${term(w.category)}]$reachTag ${term(w.caller)}$locSuffix — ${term(w.detail)}$chainSuffix")
        }
    }

    private fun appendMarkdownGuaranteeNote(
        sb: StringBuilder,
        diff: XrayDiffReport,
    ) {
        val incomplete = diff.candidateGuaranteeGaps.count { it.severity == XrayGuaranteeGapSeverity.INCOMPLETE }
        val warnings = diff.candidateGuaranteeGaps.count { it.severity == XrayGuaranteeGapSeverity.WARNING }
        val limits = diff.candidateGuaranteeGaps.count { it.severity == XrayGuaranteeGapSeverity.LIMITATION }
        sb.appendLine()
        sb.appendLine("> **Static Guarantee Note:** _NO ESCALATION_ does not mean guaranteed safe.")
        sb.appendLine("> Candidate active gaps: `INCOMPLETE=$incomplete`, `WARNING=$warnings`, `LIMITATION=$limits`.")
        sb.appendLine("> Enforce hard OS boundaries at the Linux kernel with MazeWall (`ProcessLockdown` / `MazewallProcess` / Portals).")
    }

    private fun appendMarkdownPosture(
        sb: StringBuilder,
        p: XrayImagePostureDiff,
    ) {
        sb.appendLine()
        sb.appendLine("## Container Posture Changes")
        sb.appendLine()
        sb.appendLine("| Attribute | Change |")
        sb.appendLine("|---|---|")
        if (p.runsAsRootEscalated) sb.appendLine("| `runsAsRoot` | `false` -> `true` (**escalated**) |")
        if (p.shellWrappedEntrypointEscalated) sb.appendLine("| `shellWrappedEntrypoint` | `false` -> `true` (**escalated**) |")
        if (p.baselineUser != p.candidateUser) sb.appendLine("| `user` | ${mdCode(p.baselineUser ?: "<none>", true)} -> ${mdCode(p.candidateUser ?: "<none>", true)} |")
        if (p.baselineJdkFeature != p.candidateJdkFeature) sb.appendLine("| `jdkFeature` | `${p.baselineJdkFeature ?: "none"}` -> `${p.candidateJdkFeature ?: "none"}` |")
        if (p.addedJvmFlags.isNotEmpty()) sb.appendLine("| `+jvmFlags` | ${p.addedJvmFlags.joinToString(", ") { mdCode(it, true) }} |")
        if (p.removedJvmFlags.isNotEmpty()) sb.appendLine("| `-jvmFlags` | ${p.removedJvmFlags.joinToString(", ") { mdCode(it, true) }} |")
        if (p.addedEnvVarNames.isNotEmpty()) sb.appendLine("| `+envVarNames` | ${p.addedEnvVarNames.joinToString(", ") { mdCode(it, true) }} |")
        if (p.entrypointChanged) sb.appendLine("| `entrypoint` | changed |")
        if (p.cmdChanged) sb.appendLine("| `cmd` | changed |")
    }

    private fun appendMarkdownEscalatedTable(
        sb: StringBuilder,
        escalated: List<XrayArtifactDiff>,
    ) {
        sb.appendLine()
        sb.appendLine("| Artifact | Status | Added Risks / Roles | Added Effects / `<clinit>` | Env / Native / Gaps |")
        sb.appendLine("|---|---|---|---|---|")
        for (art in escalated) {
            val idCell = "${mdCode(art.id, true)}${versionTransition(art, markdown = true, inTable = true)}"
            val risksAndRoles = (art.addedRiskFlags.map { "`${it.name}`" } + art.addedRoles.map { "`${it.name}`" }).joinToString(", ").ifEmpty { "—" }
            val fx = (art.addedEffects.map { "`${it.name}`" } + art.addedClinitEffects.map { "`clinit:${it.name}`" }).joinToString(", ").ifEmpty { "—" }
            val envList = envAdditions(art)
            val extras =
                buildList {
                    if (envList.isNotEmpty()) add("env=${envList.joinToString(",") { mdCode(it, true) }}")
                    if (art.requiresNativeAccessEscalated) add("`--enable-native-access`")
                    if (art.addedNativeLibraries.isNotEmpty()) add("nativeLibs=${art.addedNativeLibraries.joinToString(",") { mdCode(it, true) }}")
                    if (art.addedHighImpactRefs.isNotEmpty()) add("refs=${art.addedHighImpactRefs.joinToString(",") { mdCode(it, true) }}")
                    art.addedGapCodes.forEach { add("`${it.name}`") }
                }.joinToString(", ").ifEmpty { "—" }
            sb.appendLine("| $idCell | `${art.status.name}` | $risksAndRoles | $fx | $extras |")
        }
    }

    private fun appendMarkdownWitnesses(
        sb: StringBuilder,
        escalated: List<XrayArtifactDiff>,
    ) {
        val withWitnesses = escalated.filter { it.newWitnesses.isNotEmpty() }
        if (withWitnesses.isEmpty()) return
        sb.appendLine()
        sb.appendLine("### Escalation Witnesses")
        for (art in withWitnesses) {
            sb.appendLine()
            sb.appendLine("#### ${mdCode(art.id)}")
            art.newWitnesses.forEach { w ->
                val reachTag = formatWitnessReachability(w.reachability, markdown = true)
                val locSuffix = XrayReportRenderer.formatWitnessLocation(w.sourceFile, w.lineNumber, markdown = true)
                val chainSuffix = XrayReportRenderer.formatWitnessChain(w.callChain, markdown = true, callChainLocations = w.callChainLocations)
                sb.appendLine("- **${mdCode(w.category)}**$reachTag ${mdCode(w.caller)}$locSuffix — ${MarkdownSanitizer.sanitizeMd(w.detail)}$chainSuffix")
            }
        }
    }

    private fun guaranteeLimitationsJson(diff: XrayDiffReport): JsonObject =
        buildJsonObject {
            put("incompleteCount", diff.candidateGuaranteeGaps.count { it.severity == XrayGuaranteeGapSeverity.INCOMPLETE })
            put("warningCount", diff.candidateGuaranteeGaps.count { it.severity == XrayGuaranteeGapSeverity.WARNING })
            put("limitationCount", diff.candidateGuaranteeGaps.count { it.severity == XrayGuaranteeGapSeverity.LIMITATION })
            put("disclaimer", GUARANTEE_DISCLAIMER)
            put("confinementNote", CONFINEMENT_NOTE)
        }

    private fun postureJson(p: XrayImagePostureDiff): JsonObject =
        buildJsonObject {
            put("hasEscalation", p.hasEscalation)
            put("runsAsRootEscalated", p.runsAsRootEscalated)
            put("shellWrappedEntrypointEscalated", p.shellWrappedEntrypointEscalated)
            p.baselineUser?.let { put("baselineUser", it) }
            p.candidateUser?.let { put("candidateUser", it) }
            p.baselineJdkFeature?.let { put("baselineJdkFeature", it) }
            p.candidateJdkFeature?.let { put("candidateJdkFeature", it) }
            put("addedJvmFlags", XrayReportRenderer.stringArray(p.addedJvmFlags))
            put("removedJvmFlags", XrayReportRenderer.stringArray(p.removedJvmFlags))
            put("addedEnvVarNames", XrayReportRenderer.stringArray(p.addedEnvVarNames))
            put("entrypointChanged", p.entrypointChanged)
            put("cmdChanged", p.cmdChanged)
        }

    private fun artifactDiffJson(art: XrayArtifactDiff): JsonObject =
        buildJsonObject {
            put("id", art.id)
            put("status", art.status.name)
            put("isEscalated", art.isEscalated)
            art.baselineVersion?.let { put("baselineVersion", it) }
            art.candidateVersion?.let { put("candidateVersion", it) }
            art.baselineSha256?.let { put("baselineSha256", it) }
            art.candidateSha256?.let { put("candidateSha256", it) }
            put("location", art.location)
            put("roles", XrayReportRenderer.stringArray(art.roles.map { it.name }))
            put("addedRoles", XrayReportRenderer.stringArray(art.addedRoles.map { it.name }))
            put("addedEffects", XrayReportRenderer.stringArray(art.addedEffects.map { it.name }))
            put("removedEffects", XrayReportRenderer.stringArray(art.removedEffects.map { it.name }))
            put("addedClinitEffects", XrayReportRenderer.stringArray(art.addedClinitEffects.map { it.name }))
            put("removedClinitEffects", XrayReportRenderer.stringArray(art.removedClinitEffects.map { it.name }))
            put("addedRiskFlags", XrayReportRenderer.stringArray(art.addedRiskFlags.map { it.name }))
            put("removedRiskFlags", XrayReportRenderer.stringArray(art.removedRiskFlags.map { it.name }))
            put("addedEnvVars", XrayReportRenderer.stringArray(art.addedEnvVars))
            put("removedEnvVars", XrayReportRenderer.stringArray(art.removedEnvVars))
            put("readsFullEnvEscalated", art.readsFullEnvEscalated)
            put("hasDynamicEnvEscalated", art.hasDynamicEnvEscalated)
            put("addedSystemProperties", XrayReportRenderer.stringArray(art.addedSystemProperties))
            put("requiresNativeAccessEscalated", art.requiresNativeAccessEscalated)
            put("addedNativeLibraries", XrayReportRenderer.stringArray(art.addedNativeLibraries))
            put("removedNativeLibraries", XrayReportRenderer.stringArray(art.removedNativeLibraries))
            put("addedHighImpactRefs", XrayReportRenderer.stringArray(art.addedHighImpactRefs))
            put("addedGapCodes", XrayReportRenderer.stringArray(art.addedGapCodes.map { it.name }))
            put("newWitnesses", buildJsonArray { art.newWitnesses.forEach { w -> add(XrayReportRenderer.witnessJson(w)) } })
        }

    private fun term(value: String): String = MarkdownSanitizer.sanitizeTerminal(value)

    private fun mdCode(
        raw: String,
        inTable: Boolean = false,
    ): String = MarkdownSanitizer.mdCode(raw, inTable)

    private fun toSarifUri(subject: String): String {
        val raw =
            when (subject) {
                "<scan>" -> "sbob-xray/scan"
                "<image>" -> "sbob-xray/image"
                else -> subject.trimStart('/').ifEmpty { "sbob-xray/unknown" }
            }
        return percentEncodeSarifUri(raw, BYTE_MASK, HEX_DIGITS, NIBBLE_SHIFT, NIBBLE_MASK)
    }
}

private fun shortSha(sha: String?): String = sha?.take(XrayReportRenderer.SHORT_CATALOG_SHA_LEN) ?: "<unknown>"

private fun appendProvenanceDrift(
    sb: StringBuilder,
    p: XrayProvenanceDiff,
    markdown: Boolean,
) {
    val fmt: (String) -> String = if (markdown) MarkdownSanitizer::mdCode else MarkdownSanitizer::sanitizeTerminal
    if (markdown) {
        sb.appendLine()
        sb.appendLine("> **Analyzer/Catalog Drift (non-escalating):** Baseline and candidate were analyzed with different analyzer versions or sink catalogs.")
    } else {
        sb.appendLine("ANALYZER/CATALOG DRIFT (non-escalating; baseline and candidate used different analyzer versions or sink catalogs)")
    }
    if (p.baselineAnalyzerVersion != p.candidateAnalyzerVersion) {
        val line = "${fmt(p.baselineAnalyzerVersion ?: "<unknown>")} -> ${fmt(p.candidateAnalyzerVersion ?: "<unknown>")}"
        sb.appendLine(if (markdown) "> - `analyzerVersion`: $line" else "  ~ analyzerVersion: $line")
    }
    if (p.baselineCatalogSha256 != p.candidateCatalogSha256) {
        val line = "${fmt(shortSha(p.baselineCatalogSha256))} -> ${fmt(shortSha(p.candidateCatalogSha256))}"
        sb.appendLine(if (markdown) "> - `catalogSha256`: $line" else "  ~ catalogSha256: $line")
    }
    if (!markdown) sb.appendLine()
}

private fun formatProvenanceDriftNotification(p: XrayProvenanceDiff): String {
    val term = MarkdownSanitizer::sanitizeTerminal
    val parts = mutableListOf<String>()
    if (p.baselineAnalyzerVersion != p.candidateAnalyzerVersion) {
        parts.add("analyzerVersion ${term(p.baselineAnalyzerVersion ?: "<unknown>")} -> ${term(p.candidateAnalyzerVersion ?: "<unknown>")}")
    }
    if (p.baselineCatalogSha256 != p.candidateCatalogSha256) {
        parts.add("catalogSha256 ${term(shortSha(p.baselineCatalogSha256))} -> ${term(shortSha(p.candidateCatalogSha256))}")
    }
    return "Non-escalating analyzer/catalog drift detected: ${parts.joinToString("; ")}."
}

private fun provenanceDiffJson(p: XrayProvenanceDiff): JsonObject =
    buildJsonObject {
        put("hasDrift", p.hasDrift)
        p.baselineAnalyzerVersion?.let { put("baselineAnalyzerVersion", it) }
        p.candidateAnalyzerVersion?.let { put("candidateAnalyzerVersion", it) }
        p.baselineCatalogSha256?.let { put("baselineCatalogSha256", it) }
        p.candidateCatalogSha256?.let { put("candidateCatalogSha256", it) }
    }

private fun hasPolicyAuditActivity(audit: XrayPolicyAuditSummary): Boolean = audit.suppressedCount > 0 || audit.omittedWitnessCount > 0

private fun appendPolicyAudit(
    sb: StringBuilder,
    audit: XrayPolicyAuditSummary,
    markdown: Boolean,
) {
    val term = MarkdownSanitizer::sanitizeTerminal
    if (markdown) sb.appendLine()
    val header =
        if (markdown) {
            "> **Advisory Policy Audit:** suppressed=`${audit.suppressedCount}`, omittedWitnesses=`${audit.omittedWitnessCount}`"
        } else {
            "POLICY AUDIT (advisory suppressions=${audit.suppressedCount}, omittedWitnesses=${audit.omittedWitnessCount})"
        }
    sb.appendLine(header)
    audit.suppressedEntries.forEach { entry ->
        val line =
            if (markdown) {
                "> - ${MarkdownSanitizer.mdCode(entry.artifactId)} ${MarkdownSanitizer.mdCode(entry.capability)}: ${MarkdownSanitizer.sanitizeMd(entry.reason)}"
            } else {
                "  - ${term(entry.artifactId)} [${term(entry.capability)}]: ${term(entry.reason)}"
            }
        sb.appendLine(line)
    }
    if (!markdown) sb.appendLine()
}

private fun formatPolicyAuditNotification(audit: XrayPolicyAuditSummary): String {
    val term = MarkdownSanitizer::sanitizeTerminal
    val details = audit.suppressedEntries.joinToString("; ") { "${term(it.artifactId)}:${term(it.capability)} (${term(it.reason)})" }
    val suffix = if (details.isEmpty()) "" else " Entries: $details."
    return "Advisory policy applied: suppressed=${audit.suppressedCount}, omittedWitnesses=${audit.omittedWitnessCount}.$suffix"
}

private fun policyAuditJson(audit: XrayPolicyAuditSummary): JsonObject =
    buildJsonObject {
        put("suppressedCount", audit.suppressedCount)
        put("omittedWitnessCount", audit.omittedWitnessCount)
        putJsonArray("suppressedEntries") {
            audit.suppressedEntries.forEach { e ->
                addJsonObject {
                    put("artifactId", e.artifactId)
                    put("capability", e.capability)
                    put("reason", e.reason)
                }
            }
        }
    }

private fun buildSarifFindings(diff: XrayDiffReport): List<SarifFinding> =
    buildList {
        if (diff.completenessRegressed || diff.candidateUnanalyzedCount > diff.baselineUnanalyzedCount) {
            val msg = "Completeness ${diff.baselineCompleteness.name} -> ${diff.candidateCompleteness.name}; unanalyzed ${diff.baselineUnanalyzedCount} -> ${diff.candidateUnanalyzedCount}"
            add(SarifFinding(RULE_COMPLETENESS, "error", "<scan>", msg))
        }
        diff.addedGlobalGaps.filter { it.severity != XrayGuaranteeGapSeverity.LIMITATION }.forEach { g ->
            val level = if (g.severity == XrayGuaranteeGapSeverity.INCOMPLETE) "error" else "warning"
            add(SarifFinding(RULE_GLOBAL_GAP, level, g.subject, "${g.code.name}: ${MarkdownSanitizer.sanitizeTerminal(g.why)}"))
        }
        diff.imagePostureDiff?.takeIf { it.hasEscalation }?.let { p ->
            val flags = p.addedJvmFlags.map(MarkdownSanitizer::sanitizeTerminal)
            add(SarifFinding(RULE_POSTURE, "error", "<image>", "Container posture regressed (root=${p.runsAsRootEscalated}, shell=${p.shellWrappedEntrypointEscalated}, addedFlags=$flags)"))
        }
        XrayReadinessRendererSupport.collectSarifReadinessMessages(diff).forEach { f ->
            add(SarifFinding(XrayReadinessRendererSupport.RULE_READINESS_REGRESSION, f.level, f.subject, MarkdownSanitizer.sanitizeTerminal(f.message)))
        }
        val appPrefixes = normalizeAppPrefixesForMatch(diff.appPackagePrefixes)
        diff.artifactDiffs.filter { it.isEscalated }.forEach { addArtifactSarifFindings(it, appPrefixes, this) }
    }

private fun addArtifactSarifFindings(
    art: XrayArtifactDiff,
    appPrefixes: List<String>,
    out: MutableList<SarifFinding>,
) {
    val privRoles = art.addedRoles.filter { it != XrayArtifactRole.LIBRARY }
    if (art.status == XrayArtifactDiffStatus.ADDED) {
        val level = if (art.addedRiskFlags.isNotEmpty() || art.addedClinitEffects.isNotEmpty() || privRoles.isNotEmpty()) "error" else "warning"
        addSarifIf(true, out, RULE_ADDED_HIGH_IMPACT, level, art, preferredCategories = null, appPrefixes = appPrefixes) {
            describeAddedArtifactEscalation(art, privRoles)
        }
        return
    }
    val safeId = MarkdownSanitizer.sanitizeTerminal(art.id)
    val envList = envAdditions(art)
    val nativeParts = (if (art.requiresNativeAccessEscalated) listOf("--enable-native-access") else emptyList()) + art.addedNativeLibraries
    addSarifIf(art.addedRiskFlags.isNotEmpty(), out, RULE_RISK_FLAG, "error", art, art.addedRiskFlags.mapTo(HashSet()) { it.name }, appPrefixes) {
        "$safeId added risk flags: ${art.addedRiskFlags.joinToString(", ") { it.name }}"
    }
    addSarifIf(art.addedClinitEffects.isNotEmpty(), out, RULE_CLINIT, "error", art, setOf(XrayRiskFlag.CLINIT_OS_SINK.name), appPrefixes) {
        "$safeId added <clinit> effects: ${art.addedClinitEffects.joinToString(", ") { it.name }}"
    }
    addSarifIf(art.addedEffects.isNotEmpty(), out, RULE_EFFECT, "warning", art, art.addedEffects.mapTo(HashSet()) { it.name }, appPrefixes) {
        "$safeId added OS effects: ${art.addedEffects.joinToString(", ") { it.name }}"
    }
    addSarifIf(nativeParts.isNotEmpty(), out, RULE_NATIVE, "warning", art, nativeWitnessCategories, appPrefixes) {
        "$safeId escalated native/FFI surface: ${nativeParts.joinToString(", ", transform = MarkdownSanitizer::sanitizeTerminal)}"
    }
    addSarifIf(envList.isNotEmpty(), out, RULE_ENV, "warning", art, envWitnessCategories, appPrefixes) {
        "$safeId escalated environment variable reads: ${envList.joinToString(", ", transform = MarkdownSanitizer::sanitizeTerminal)}"
    }
    addSarifIf(privRoles.isNotEmpty(), out, RULE_ROLE, "error", art, emptySet(), appPrefixes) {
        "$safeId added roles: ${privRoles.joinToString(", ") { it.name }}"
    }
    addSarifIf(art.addedGapCodes.isNotEmpty(), out, RULE_GAP_CODE, "warning", art, emptySet(), appPrefixes) {
        "$safeId added gap codes: ${art.addedGapCodes.joinToString(", ") { it.name }}"
    }
    addSarifIf(art.baselineSha256 != art.candidateSha256 && art.addedHighImpactRefs.isNotEmpty(), out, RULE_HIGH_IMPACT_REF, "warning", art, emptySet(), appPrefixes) {
        "$safeId added high-impact refs: ${art.addedHighImpactRefs.joinToString(", ", transform = MarkdownSanitizer::sanitizeTerminal)}"
    }
}

private fun describeAddedArtifactEscalation(
    art: XrayArtifactDiff,
    privRoles: List<XrayArtifactRole>,
): String {
    val parts = mutableListOf<String>()
    val addPart: (String, List<String>) -> Unit = { label, items -> if (items.isNotEmpty()) parts.add("$label=${items.joinToString(",")}") }
    addPart("riskFlags", art.addedRiskFlags.map { it.name })
    addPart("roles", privRoles.map { it.name })
    addPart("effects", art.addedEffects.map { it.name })
    addPart("clinit", art.addedClinitEffects.map { it.name })
    addPart("env", envAdditions(art).map(MarkdownSanitizer::sanitizeTerminal))
    if (art.requiresNativeAccessEscalated) parts.add("nativeAccess=--enable-native-access")
    addPart("nativeLibs", art.addedNativeLibraries.map(MarkdownSanitizer::sanitizeTerminal))
    addPart("gaps", art.addedGapCodes.map { it.name })
    val suffix = if (parts.isEmpty()) "" else " (${parts.joinToString("; ")})"
    return "Added high-impact artifact ${MarkdownSanitizer.sanitizeTerminal(art.id)}$suffix"
}

private fun envAdditions(art: XrayArtifactDiff): List<String> =
    art.addedEnvVars +
        (if (art.readsFullEnvEscalated) listOf("<System.getenv()>") else emptyList()) +
        (if (art.hasDynamicEnvEscalated) listOf("<dynamic>") else emptyList())

private fun addSarifIf(
    condition: Boolean,
    out: MutableList<SarifFinding>,
    ruleId: String,
    level: String,
    art: XrayArtifactDiff,
    preferredCategories: Set<String>?,
    appPrefixes: List<String>,
    message: () -> String,
) {
    if (!condition) return
    val loc = resolveArtifactLocation(art, preferredCategories, appPrefixes)
    val msg = MarkdownSanitizer.sanitizeTerminal(message())
    out.add(SarifFinding(ruleId, level, loc.uri, msg, startLine = loc.startLine, fingerprintSeed = "$ruleId\n${art.id}\n${loc.witnessKey ?: msg}"))
}

private fun resolveArtifactLocation(
    art: XrayArtifactDiff,
    preferredCategories: Set<String>?,
    appPrefixes: List<String>,
): ResolvedLocation {
    val candidates =
        if (preferredCategories == null) {
            art.newWitnesses.filter { it.category in highImpactWitnessCategories } +
                art.newWitnesses.filterNot { it.category in highImpactWitnessCategories }
        } else {
            art.newWitnesses.filter { it.category in preferredCategories }
        }
    val appLoc = if (appPrefixes.isEmpty()) null else candidates.firstNotNullOfOrNull { resolveDeepestAppFrame(it, appPrefixes) }
    val fb = candidates.firstOrNull { it.sourceFile != null && (it.lineNumber ?: 0) >= 1 && XrayReportRenderer.isSafeSourceFileName(it.sourceFile) }
    return appLoc
        ?: fb?.let { ResolvedLocation(deriveSourceUri(it.caller, requireNotNull(it.sourceFile)), it.lineNumber, witnessFingerprintKey(it)) }
        ?: ResolvedLocation(art.location, startLine = null, witnessKey = null)
}

private fun witnessFingerprintKey(witness: XrayWitness): String = "${witness.category}\u0000${witness.caller}\u0000${witness.detail}"

private fun resolveDeepestAppFrame(
    witness: XrayWitness,
    appPrefixes: List<String>,
): ResolvedLocation? {
    val chain = witness.callChain
    val locs = witness.callChainLocations
    val eligible = witness.reachability == XrayReachability.APP_REACHABLE && chain.isNotEmpty() && chain.size == locs.size
    if (!eligible) return null
    return (chain.lastIndex downTo 0).firstNotNullOfOrNull { idx ->
        val frame = chain[idx]
        val owner = frame.substringBefore('#')
        val rawLoc = locs[idx]
        val parsed = if (rawLoc != null && appPrefixes.any(owner::startsWith)) parseValidatedSourceLocation(rawLoc) else null
        val line = parsed?.second
        if (parsed != null && line != null) {
            ResolvedLocation(uri = deriveSourceUri(frame, parsed.first), startLine = line, witnessKey = witnessFingerprintKey(witness))
        } else {
            null
        }
    }
}

private fun normalizeAppPrefixesForMatch(rawPrefixes: List<String>): List<String> =
    rawPrefixes.mapNotNull { raw ->
        val trimmed = raw.trim()
        if (trimmed.isEmpty() || trimmed.any(MarkdownSanitizer::isControlOrBidiChar)) {
            null
        } else {
            val slashed = trimmed.replace('.', '/').trimEnd('/')
            if (slashed.isEmpty() || slashed.startsWith('/')) null else "$slashed/"
        }
    }

private fun deriveSourceUri(
    caller: String,
    safeSource: String,
): String {
    val owner = caller.substringBefore('#')
    if ('/' !in owner) return safeSource
    val pkgPath = owner.substringBeforeLast('/')
    val safePkg =
        pkgPath.isNotEmpty() &&
            '\\' !in pkgPath &&
            pkgPath.split('/').all { seg ->
                seg.isNotEmpty() && seg != "." && seg != ".." && seg.none(MarkdownSanitizer::isControlOrBidiChar)
            }
    return if (safePkg) "$pkgPath/$safeSource" else safeSource
}

private fun versionTransition(
    art: XrayArtifactDiff,
    markdown: Boolean = false,
    inTable: Boolean = false,
): String {
    val fmt: (String) -> String = { raw -> if (markdown) MarkdownSanitizer.mdCode(raw, inTable) else raw }
    return when {
        art.baselineVersion != null && art.candidateVersion != null && art.baselineVersion != art.candidateVersion ->
            " (${fmt(art.baselineVersion)} -> ${fmt(art.candidateVersion)})"
        art.candidateVersion != null -> " (${fmt(art.candidateVersion)})"
        art.baselineVersion != null -> " (${fmt(art.baselineVersion)})"
        else -> ""
    }
}

internal fun percentEncodeSarifUri(
    raw: String,
    byteMask: Int = 0xFF,
    hexDigits: String = "0123456789ABCDEF",
    nibbleShift: Int = 4,
    nibbleMask: Int = 0x0F,
): String {
    val bytes = raw.toByteArray(StandardCharsets.UTF_8)
    return buildString(bytes.size) {
        for (b in bytes) {
            val c = b.toInt() and byteMask
            val safe =
                c in 'A'.code..'Z'.code ||
                    c in 'a'.code..'z'.code ||
                    c in '0'.code..'9'.code ||
                    c == '-'.code ||
                    c == '.'.code ||
                    c == '_'.code ||
                    c == '~'.code ||
                    c == '/'.code
            if (safe) {
                append(c.toChar())
            } else {
                append('%')
                append(hexDigits[c ushr nibbleShift])
                append(hexDigits[c and nibbleMask])
            }
        }
    }
}
