package io.mazewall.sbob.core.internal

import io.mazewall.sbob.core.XrayArtifactDiff
import io.mazewall.sbob.core.XrayArtifactDiffStatus
import io.mazewall.sbob.core.XrayArtifactRole
import io.mazewall.sbob.core.XrayDiffReport
import io.mazewall.sbob.core.XrayGuaranteeGapSeverity
import io.mazewall.sbob.core.XrayImagePostureDiff
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.addJsonObject
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.putJsonObject
import java.nio.charset.StandardCharsets

// @ref: docs/architecture/proposal-sbob-xray-diff.md

/** Deterministic renderers for [XrayDiffReport] (`text`, `markdown`, `json`, and SARIF 2.1.0). */
internal object XrayDiffRenderer {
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
        )

    private data class SarifFinding(
        val ruleId: String,
        val level: String,
        val subject: String,
        val message: String,
    )

    fun renderText(diff: XrayDiffReport): String =
        buildString {
            val status = if (diff.hasEscalation) "ESCALATION DETECTED" else "NO ESCALATION DETECTED"
            appendLine("SBoB X-Ray Diff: ${diff.baselineSubject} -> ${diff.candidateSubject} ($status)")
            appendLine(
                "Completeness: ${diff.baselineCompleteness.name} -> ${diff.candidateCompleteness.name} | " +
                    "unanalyzed: ${diff.baselineUnanalyzedCount} -> ${diff.candidateUnanalyzedCount} | " +
                    "escalated=${diff.escalatedArtifactCount}, unchanged=${diff.unchangedArtifactCount}",
            )
            appendTextGuaranteeNote(this, diff)
            diff.imagePostureDiff?.takeIf { it.hasAnyChange }?.let { appendTextPosture(this, it) }
            if (diff.addedGlobalGaps.isNotEmpty()) {
                appendLine("ADDED GLOBAL GAPS (${diff.addedGlobalGaps.size})")
                diff.addedGlobalGaps.forEach { gap ->
                    appendLine("  [${gap.severity.name}] ${gap.code.name} (${gap.subject}): ${gap.why}")
                }
                appendLine()
            }
            val escalated = diff.artifactDiffs.filter { it.isEscalated }
            val other = diff.artifactDiffs.filterNot { it.isEscalated }
            appendLine("ESCALATED ARTIFACTS (${escalated.size})")
            if (escalated.isEmpty()) {
                appendLine("  (none)")
            } else {
                escalated.forEach { appendTextArtifactDiff(this, it) }
            }
            if (other.isNotEmpty()) {
                appendLine()
                appendLine("NON-ESCALATED CHANGES (${other.size})")
                other.forEach { art ->
                    appendLine("  [${art.status.name}] ${art.id}${versionTransition(art)} @ ${art.location}")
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
            diff.imagePostureDiff?.takeIf { it.hasAnyChange }?.let { appendMarkdownPosture(this, it) }
            if (diff.addedGlobalGaps.isNotEmpty()) {
                appendLine()
                appendLine("## Added Global Gaps (${diff.addedGlobalGaps.size})")
                diff.addedGlobalGaps.forEach { g ->
                    appendLine("- **[${g.severity.name}] `${g.code.name}`** (${mdCode(g.subject)}): ${sanitizeMd(g.why)}")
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
                    appendLine("- `${art.status.name}` ${mdCode(art.id)}${versionTransitionMd(art)}")
                }
            }
        }

    fun renderJson(diff: XrayDiffReport): String =
        buildJsonObject {
            put("baselineSubject", diff.baselineSubject)
            put("candidateSubject", diff.candidateSubject)
            put("hasEscalation", diff.hasEscalation)
            put("escalatedArtifactCount", diff.escalatedArtifactCount)
            put("unchangedArtifactCount", diff.unchangedArtifactCount)
            put("baselineCompleteness", diff.baselineCompleteness.name)
            put("candidateCompleteness", diff.candidateCompleteness.name)
            put("completenessRegressed", diff.completenessRegressed)
            put("baselineUnanalyzedCount", diff.baselineUnanalyzedCount)
            put("candidateUnanalyzedCount", diff.candidateUnanalyzedCount)
            diff.imagePostureDiff?.let { put("imagePostureDiff", postureJson(it)) }
            put("guaranteeLimitations", guaranteeLimitationsJson(diff))
            put("addedGlobalGaps", buildJsonArray { diff.addedGlobalGaps.forEach { add(gapJson(it)) } })
            put("candidateGuaranteeGapCount", diff.candidateGuaranteeGaps.size)
            put("candidateGuaranteeGaps", buildJsonArray { diff.candidateGuaranteeGaps.forEach { add(gapJson(it)) } })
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
                            }
                        }
                    }
                    putJsonArray("results") {
                        findings.forEach { f ->
                            addJsonObject {
                                put("ruleId", f.ruleId)
                                put("level", f.level)
                                putJsonObject("message") { put("text", f.message) }
                                putJsonArray("locations") {
                                    addJsonObject {
                                        putJsonObject("physicalLocation") {
                                            putJsonObject("artifactLocation") { put("uri", toSarifUri(f.subject)) }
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
        if (p.baselineUser != p.candidateUser) sb.appendLine("  ~ user: ${p.baselineUser ?: "<none>"} -> ${p.candidateUser ?: "<none>"}")
        if (p.baselineJdkFeature != p.candidateJdkFeature) sb.appendLine("  ~ jdkFeature: ${p.baselineJdkFeature ?: "<none>"} -> ${p.candidateJdkFeature ?: "<none>"}")
        if (p.addedJvmFlags.isNotEmpty()) sb.appendLine("  + jvmFlags: ${p.addedJvmFlags.joinToString(" ")}")
        if (p.removedJvmFlags.isNotEmpty()) sb.appendLine("  - jvmFlags: ${p.removedJvmFlags.joinToString(" ")}")
        if (p.addedEnvVarNames.isNotEmpty()) sb.appendLine("  + envVarNames: ${p.addedEnvVarNames.joinToString(", ")}")
        if (p.entrypointChanged) sb.appendLine("  ~ entrypoint changed")
        if (p.cmdChanged) sb.appendLine("  ~ cmd changed")
        sb.appendLine()
    }

    private fun appendTextArtifactDiff(
        sb: StringBuilder,
        art: XrayArtifactDiff,
    ) {
        sb.appendLine("  [${art.status.name}] ${art.id}${versionTransition(art)} @ ${art.location}")
        if (art.addedRiskFlags.isNotEmpty()) sb.appendLine("    + riskFlags: ${art.addedRiskFlags.joinToString(", ") { it.name }}")
        if (art.addedRoles.isNotEmpty()) sb.appendLine("    + roles: ${art.addedRoles.joinToString(", ") { it.name }}")
        if (art.addedEffects.isNotEmpty()) sb.appendLine("    + effects: ${art.addedEffects.joinToString(", ") { it.name }}")
        if (art.addedClinitEffects.isNotEmpty()) sb.appendLine("    + clinitEffects: ${art.addedClinitEffects.joinToString(", ") { it.name }}")
        val envList = envAdditions(art)
        if (envList.isNotEmpty()) sb.appendLine("    + envReads: ${envList.joinToString(", ")}")
        if (art.requiresNativeAccessEscalated) sb.appendLine("    + nativeAccess: requires --enable-native-access")
        if (art.addedNativeLibraries.isNotEmpty()) sb.appendLine("    + nativeLibs: ${art.addedNativeLibraries.joinToString(", ")}")
        if (art.addedHighImpactRefs.isNotEmpty()) sb.appendLine("    + highImpactRefs: ${art.addedHighImpactRefs.joinToString(", ")}")
        if (art.addedGapCodes.isNotEmpty()) sb.appendLine("    + gaps: ${art.addedGapCodes.joinToString(", ") { it.name }}")
        art.newWitnesses.forEach { w -> sb.appendLine("    witness [${w.category}] ${w.caller} — ${w.detail}") }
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
            val idCell = "${mdCode(art.id, true)}${versionTransitionMd(art, inTable = true)}"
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
                sb.appendLine("- **${mdCode(w.category)}** ${mdCode(w.caller)} — ${sanitizeMd(w.detail)}")
            }
        }
    }

    private fun buildSarifFindings(diff: XrayDiffReport): List<SarifFinding> =
        buildList {
            if (diff.completenessRegressed || diff.candidateUnanalyzedCount > diff.baselineUnanalyzedCount) {
                add(
                    SarifFinding(
                        RULE_COMPLETENESS,
                        "error",
                        "<scan>",
                        "Completeness ${diff.baselineCompleteness.name} -> ${diff.candidateCompleteness.name}; " +
                            "unanalyzed ${diff.baselineUnanalyzedCount} -> ${diff.candidateUnanalyzedCount}",
                    ),
                )
            }
            diff.addedGlobalGaps
                .filter { it.severity != XrayGuaranteeGapSeverity.LIMITATION }
                .forEach { g ->
                    add(SarifFinding(RULE_GLOBAL_GAP, if (g.severity == XrayGuaranteeGapSeverity.INCOMPLETE) "error" else "warning", g.subject, "${g.code.name}: ${g.why}"))
                }
            diff.imagePostureDiff?.takeIf { it.hasEscalation }?.let { p ->
                add(
                    SarifFinding(
                        RULE_POSTURE,
                        "error",
                        "<image>",
                        "Container posture regressed (root=${p.runsAsRootEscalated}, shell=${p.shellWrappedEntrypointEscalated}, addedFlags=${p.addedJvmFlags})",
                    ),
                )
            }
            diff.artifactDiffs.filter { it.isEscalated }.forEach { addArtifactSarifFindings(it, this) }
        }

    private fun addArtifactSarifFindings(
        art: XrayArtifactDiff,
        out: MutableList<SarifFinding>,
    ) {
        val privRoles = art.addedRoles.filter { it != XrayArtifactRole.LIBRARY }
        if (art.status == XrayArtifactDiffStatus.ADDED) {
            val level = if (art.addedRiskFlags.isNotEmpty() || art.addedClinitEffects.isNotEmpty() || privRoles.isNotEmpty()) "error" else "warning"
            out.add(SarifFinding(RULE_ADDED_HIGH_IMPACT, level, art.location, describeAddedArtifactEscalation(art, privRoles)))
            return
        }
        val envList = envAdditions(art)
        val nativeParts =
            buildList {
                if (art.requiresNativeAccessEscalated) add("--enable-native-access")
                addAll(art.addedNativeLibraries)
            }
        addSarifIf(art.addedRiskFlags.isNotEmpty(), out, RULE_RISK_FLAG, "error", art.location) {
            "${art.id} added risk flags: ${art.addedRiskFlags.joinToString(", ") { it.name }}"
        }
        addSarifIf(art.addedClinitEffects.isNotEmpty(), out, RULE_CLINIT, "error", art.location) {
            "${art.id} added <clinit> effects: ${art.addedClinitEffects.joinToString(", ") { it.name }}"
        }
        addSarifIf(art.addedEffects.isNotEmpty(), out, RULE_EFFECT, "warning", art.location) {
            "${art.id} added OS effects: ${art.addedEffects.joinToString(", ") { it.name }}"
        }
        addSarifIf(nativeParts.isNotEmpty(), out, RULE_NATIVE, "warning", art.location) {
            "${art.id} escalated native/FFI surface: ${nativeParts.joinToString(", ")}"
        }
        addSarifIf(envList.isNotEmpty(), out, RULE_ENV, "warning", art.location) {
            "${art.id} escalated environment variable reads: ${envList.joinToString(", ")}"
        }
        addSarifIf(privRoles.isNotEmpty(), out, RULE_ROLE, "error", art.location) {
            "${art.id} added roles: ${privRoles.joinToString(", ") { it.name }}"
        }
        addSarifIf(art.addedGapCodes.isNotEmpty(), out, RULE_GAP_CODE, "warning", art.location) {
            "${art.id} added gap codes: ${art.addedGapCodes.joinToString(", ") { it.name }}"
        }
        addSarifIf(art.baselineSha256 != art.candidateSha256 && art.addedHighImpactRefs.isNotEmpty(), out, RULE_HIGH_IMPACT_REF, "warning", art.location) {
            "${art.id} added high-impact refs: ${art.addedHighImpactRefs.joinToString(", ")}"
        }
    }

    private fun describeAddedArtifactEscalation(
        art: XrayArtifactDiff,
        privRoles: List<XrayArtifactRole>,
    ): String {
        val parts = mutableListOf<String>()
        val addPart: (String, List<String>) -> Unit = { label, items ->
            if (items.isNotEmpty()) parts.add("$label=${items.joinToString(",")}")
        }
        addPart("riskFlags", art.addedRiskFlags.map { it.name })
        addPart("roles", privRoles.map { it.name })
        addPart("effects", art.addedEffects.map { it.name })
        addPart("clinit", art.addedClinitEffects.map { it.name })
        addPart("env", envAdditions(art))
        if (art.requiresNativeAccessEscalated) parts.add("nativeAccess=--enable-native-access")
        addPart("nativeLibs", art.addedNativeLibraries)
        addPart("gaps", art.addedGapCodes.map { it.name })
        val suffix = if (parts.isEmpty()) "" else " (${parts.joinToString("; ")})"
        return "Added high-impact artifact ${art.id}$suffix"
    }

    private fun envAdditions(art: XrayArtifactDiff): List<String> =
        buildList {
            addAll(art.addedEnvVars)
            if (art.readsFullEnvEscalated) add("<System.getenv()>")
            if (art.hasDynamicEnvEscalated) add("<dynamic>")
        }

    private fun addSarifIf(
        condition: Boolean,
        out: MutableList<SarifFinding>,
        ruleId: String,
        level: String,
        location: String,
        message: () -> String,
    ) {
        if (condition) out.add(SarifFinding(ruleId, level, location, message()))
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
            put("addedJvmFlags", strArr(p.addedJvmFlags))
            put("removedJvmFlags", strArr(p.removedJvmFlags))
            put("addedEnvVarNames", strArr(p.addedEnvVarNames))
            put("entrypointChanged", p.entrypointChanged)
            put("cmdChanged", p.cmdChanged)
        }

    private fun gapJson(g: io.mazewall.sbob.core.XrayGuaranteeGap): JsonObject =
        buildJsonObject {
            put("code", g.code.name)
            put("severity", g.severity.name)
            put("subject", g.subject)
            put("why", g.why)
            put("whatCannotBeGuaranteed", g.whatCannotBeGuaranteed)
            put("sampleWitnesses", strArr(g.sampleWitnesses))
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
            put("roles", strArr(art.roles.map { it.name }))
            put("addedRoles", strArr(art.addedRoles.map { it.name }))
            put("addedEffects", strArr(art.addedEffects.map { it.name }))
            put("removedEffects", strArr(art.removedEffects.map { it.name }))
            put("addedClinitEffects", strArr(art.addedClinitEffects.map { it.name }))
            put("removedClinitEffects", strArr(art.removedClinitEffects.map { it.name }))
            put("addedRiskFlags", strArr(art.addedRiskFlags.map { it.name }))
            put("removedRiskFlags", strArr(art.removedRiskFlags.map { it.name }))
            put("addedEnvVars", strArr(art.addedEnvVars))
            put("removedEnvVars", strArr(art.removedEnvVars))
            put("readsFullEnvEscalated", art.readsFullEnvEscalated)
            put("hasDynamicEnvEscalated", art.hasDynamicEnvEscalated)
            put("addedSystemProperties", strArr(art.addedSystemProperties))
            put("requiresNativeAccessEscalated", art.requiresNativeAccessEscalated)
            put("addedNativeLibraries", strArr(art.addedNativeLibraries))
            put("removedNativeLibraries", strArr(art.removedNativeLibraries))
            put("addedHighImpactRefs", strArr(art.addedHighImpactRefs))
            put("addedGapCodes", strArr(art.addedGapCodes.map { it.name }))
            put(
                "newWitnesses",
                buildJsonArray {
                    art.newWitnesses.forEach { w ->
                        add(
                            buildJsonObject {
                                put("category", w.category)
                                put("caller", w.caller)
                                put("detail", w.detail)
                                put("callChain", strArr(w.callChain))
                            },
                        )
                    }
                },
            )
        }

    private fun strArr(values: List<String>): JsonArray = buildJsonArray { values.forEach { add(JsonPrimitive(it)) } }

    private fun versionTransition(art: XrayArtifactDiff): String =
        when {
            art.baselineVersion != null && art.candidateVersion != null && art.baselineVersion != art.candidateVersion -> " (${art.baselineVersion} -> ${art.candidateVersion})"
            art.candidateVersion != null -> " (${art.candidateVersion})"
            art.baselineVersion != null -> " (${art.baselineVersion})"
            else -> ""
        }

    private fun versionTransitionMd(
        art: XrayArtifactDiff,
        inTable: Boolean = false,
    ): String =
        when {
            art.baselineVersion != null && art.candidateVersion != null && art.baselineVersion != art.candidateVersion ->
                " (${mdCode(art.baselineVersion, inTable)} -> ${mdCode(art.candidateVersion, inTable)})"
            art.candidateVersion != null -> " (${mdCode(art.candidateVersion, inTable)})"
            art.baselineVersion != null -> " (${mdCode(art.baselineVersion, inTable)})"
            else -> ""
        }

    private fun sanitizeInlineText(raw: String): String = raw.replace('\r', ' ').replace('\n', ' ')

    private fun sanitizeMd(raw: String): String =
        buildString(raw.length) {
            for (ch in raw) {
                when (ch) {
                    '\r', '\n' -> append(' ')
                    '&' -> append("&amp;")
                    '<' -> append("&lt;")
                    '>' -> append("&gt;")
                    '\\', '`', '*', '_', '[', ']', '(', ')', '!', '~', '|' -> {
                        append('\\')
                        append(ch)
                    }
                    else -> append(ch)
                }
            }
        }

    private fun mdCode(
        raw: String,
        inTable: Boolean = false,
    ): String {
        val baseText = sanitizeInlineText(raw)
        if (baseText.isEmpty()) return "(empty)"
        val cleaned = if (inTable) escapeTablePipes(baseText) else baseText
        var longest = 0
        var current = 0
        for (ch in cleaned) {
            if (ch == '`') {
                current++
                if (current > longest) longest = current
            } else {
                current = 0
            }
        }
        val fence = "`".repeat(longest + 1)
        val padded = if (cleaned.startsWith('`') || cleaned.endsWith('`')) " $cleaned " else cleaned
        return "$fence$padded$fence"
    }

    private fun escapeTablePipes(text: String): String =
        buildString(text.length) {
            var pendingBackslashes = 0
            for (ch in text) {
                when (ch) {
                    '\\' -> pendingBackslashes++
                    '|' -> {
                        repeat(pendingBackslashes * 2 + 1) { append('\\') }
                        append('|')
                        pendingBackslashes = 0
                    }
                    else -> {
                        repeat(pendingBackslashes) { append('\\') }
                        pendingBackslashes = 0
                        append(ch)
                    }
                }
            }
            repeat(pendingBackslashes) { append('\\') }
        }

    private fun toSarifUri(subject: String): String {
        val raw =
            when (subject) {
                "<scan>" -> "sbob-xray/scan"
                "<image>" -> "sbob-xray/image"
                else -> subject.trimStart('/').ifEmpty { "sbob-xray/unknown" }
            }
        val bytes = raw.toByteArray(StandardCharsets.UTF_8)
        return buildString(bytes.size) {
            for (b in bytes) {
                val c = b.toInt() and BYTE_MASK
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
                    append(HEX_DIGITS[c ushr NIBBLE_SHIFT])
                    append(HEX_DIGITS[c and NIBBLE_MASK])
                }
            }
        }
    }
}
