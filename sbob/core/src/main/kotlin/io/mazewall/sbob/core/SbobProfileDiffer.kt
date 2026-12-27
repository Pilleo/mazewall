package io.mazewall.sbob.core

import io.mazewall.sbob.core.internal.MarkdownSanitizer
import io.mazewall.sbob.core.internal.ZipHygieneScanner
import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.JvmEffect
import io.mazewall.sbob.schema.LandlockTsyncPolicy
import io.mazewall.sbob.schema.ProfilePolicy
import io.mazewall.sbob.schema.SbobFailureException
import io.mazewall.sbob.schema.SbobJvmProfile
import io.mazewall.sbob.schema.SbobSealManifest
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.add
import kotlinx.serialization.json.addJsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.putJsonObject
import java.io.IOException
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path

// @ref: docs/architecture/proposal-sbob-static-generator.md

private const val UNRESOLVED_ENV_MARKER = "<unresolved-env>"
private const val FULL_ENV_MARKER = "<full-env-map>"
private const val UNRESOLVED_SYSPROP_MARKER = "<unresolved-sysprop>"
private const val FULL_SYSPROPS_MARKER = "<full-sysprops-map>"
private const val REMOVED_SCOPE_SUFFIX = " (removed)"

/** Output format for [SbobProfileDiff.render]. */
public enum class SbobDiffFormat {
    TEXT,
    JSON,
    MARKDOWN,
    SARIF,
}

/** Capability escalation on a single declared `ScopedEntrypoint`. */
public data class ScopedEntrypointEscalation(
    public val id: String,
    public val addedEffects: List<JvmEffect>,
    public val isNewEntrypoint: Boolean,
)

/** Structured capability diff comparing a baseline and candidate [SbobJvmProfile]. */
public data class SbobProfileDiff(
    public val baselineProfileName: String,
    public val candidateProfileName: String,
    public val addedStartupEffects: List<JvmEffect>,
    public val removedStartupEffects: List<JvmEffect>,
    public val addedSteadyStateEffects: List<JvmEffect>,
    public val removedSteadyStateEffects: List<JvmEffect>,
    public val addedEnvVars: List<String>,
    public val removedEnvVars: List<String>,
    public val addedSystemProperties: List<String>,
    public val addedBundledNativeLibraries: List<String>,
    public val removedBundledNativeLibraries: List<String>,
    public val addedJdkModules: List<String>,
    public val removedJdkModules: List<String>,
    public val addedWaiverIds: List<String>,
    public val removedWaiverIds: List<String>,
    public val requiresNativeAccessEscalated: Boolean,
    public val scopedEntrypointEscalations: List<ScopedEntrypointEscalation>,
) {
    /** True when the candidate widens runtime effects, env vars, native libraries, native access, waivers, or scoped entrypoints. */
    public val hasEscalation: Boolean
        get() =
            addedStartupEffects.isNotEmpty() ||
                addedSteadyStateEffects.isNotEmpty() ||
                addedEnvVars.isNotEmpty() ||
                addedSystemProperties.any { it == UNRESOLVED_SYSPROP_MARKER || it == FULL_SYSPROPS_MARKER } ||
                addedBundledNativeLibraries.isNotEmpty() ||
                addedJdkModules.isNotEmpty() ||
                addedWaiverIds.isNotEmpty() ||
                requiresNativeAccessEscalated ||
                scopedEntrypointEscalations.isNotEmpty()

    /** Renders this diff in the requested [format]. */
    public fun render(format: SbobDiffFormat): String =
        when (format) {
            SbobDiffFormat.TEXT -> toText()
            SbobDiffFormat.JSON -> toJson()
            SbobDiffFormat.MARKDOWN -> toMarkdown()
            SbobDiffFormat.SARIF -> toSarif()
        }

    /** Renders a concise human-readable text diff summary. */
    public fun toText(): String =
        buildString {
            val base = MarkdownSanitizer.sanitizeTerminal(baselineProfileName)
            val cand = MarkdownSanitizer.sanitizeTerminal(candidateProfileName)
            appendLine("SBoB Profile Diff: $base -> $cand (hasEscalation=$hasEscalation)")
            appendTextList("  + startupEffects", addedStartupEffects.map(JvmEffect::name))
            appendTextList("  - startupEffects", removedStartupEffects.map(JvmEffect::name))
            appendTextList("  + steadyStateEffects", addedSteadyStateEffects.map(JvmEffect::name))
            appendTextList("  - steadyStateEffects", removedSteadyStateEffects.map(JvmEffect::name))
            appendTextList("  + envVars", addedEnvVars)
            appendTextList("  - envVars", removedEnvVars)
            appendTextList("  + systemProperties", addedSystemProperties)
            appendTextList("  + bundledNativeLibraries", addedBundledNativeLibraries)
            appendTextList("  - bundledNativeLibraries", removedBundledNativeLibraries)
            appendTextList("  + jdkModules", addedJdkModules)
            appendTextList("  - jdkModules", removedJdkModules)
            appendTextList("  + waivers", addedWaiverIds)
            appendTextList("  - waivers", removedWaiverIds)
            if (requiresNativeAccessEscalated) {
                appendLine("  + requiresNativeAccess: false -> true")
            }
            for (esc in scopedEntrypointEscalations) {
                val label = scopedEscalationLabel(esc)
                val safeId = MarkdownSanitizer.sanitizeTerminal(esc.id)
                appendLine("  + scopedEntrypoint ($safeId, $label): ${esc.addedEffects.joinToString(", ") { it.name }}")
            }
        }

    /** Renders a deterministic JSON representation of this diff. */
    public fun toJson(): String = prettyJson.encodeToString(JsonObject.serializer(), toJsonObject())

    /** Renders a GitHub-ready Markdown summary suitable for PR comments. */
    public fun toMarkdown(): String =
        buildString {
            val status = if (hasEscalation) "ESCALATION DETECTED" else "NO ESCALATION"
            appendLine(
                "### SBoB Capability Diff: ${MarkdownSanitizer.mdCode(baselineProfileName)} -> " +
                    MarkdownSanitizer.mdCode(candidateProfileName),
            )
            appendLine()
            appendLine("**Status:** $status")
            appendLine()
            appendLine("| Category | Added | Removed |")
            appendLine("| :--- | :--- | :--- |")
            appendMarkdownRow("Startup effects", addedStartupEffects.map(JvmEffect::name), removedStartupEffects.map(JvmEffect::name))
            appendMarkdownRow("Steady-state effects", addedSteadyStateEffects.map(JvmEffect::name), removedSteadyStateEffects.map(JvmEffect::name))
            appendMarkdownRow("Environment variables", addedEnvVars, removedEnvVars)
            appendMarkdownRow("System properties", addedSystemProperties, emptyList())
            appendMarkdownRow("Bundled native libraries", addedBundledNativeLibraries, removedBundledNativeLibraries)
            appendMarkdownRow("JDK modules", addedJdkModules, removedJdkModules)
            appendMarkdownRow("Waivers", addedWaiverIds, removedWaiverIds)
            if (requiresNativeAccessEscalated) {
                appendLine("| Native access | `requiresNativeAccess: true` | — |")
            }
            if (scopedEntrypointEscalations.isNotEmpty()) {
                appendLine()
                appendLine("#### Scoped Entrypoint Escalations")
                for (esc in scopedEntrypointEscalations) {
                    val label = scopedEscalationLabel(esc)
                    val effects = esc.addedEffects.joinToString(", ") { "`${it.name}`" }.ifEmpty { "—" }
                    appendLine("- **${MarkdownSanitizer.mdCode(esc.id)}** ($label): $effects")
                }
            }
        }

    /** Renders a SARIF 2.1.0 JSON report for code-scanning integrations. */
    public fun toSarif(): String {
        val findings = buildSarifFindings()
        val ruleIds = findings.map { it.ruleId }.distinct()
        val obj =
            buildJsonObject {
                put("\$schema", "https://json.schemastore.org/sarif-2.1.0.json")
                put("version", "2.1.0")
                putJsonArray("runs") {
                    addJsonObject {
                        putJsonObject("tool") {
                            putJsonObject("driver") {
                                put("name", "mazewall-sbob-diff")
                                put("informationUri", "https://github.com/Pilleo/mazewall")
                                putJsonArray("rules") {
                                    for (ruleId in ruleIds) {
                                        addJsonObject {
                                            put("id", ruleId)
                                            putJsonObject("shortDescription") {
                                                put("text", ruleDescription(ruleId))
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        putJsonArray("results") {
                            for (finding in findings) {
                                addJsonObject {
                                    put("ruleId", finding.ruleId)
                                    put("level", sarifLevel(finding.ruleId))
                                    putJsonObject("message") {
                                        put("text", finding.message)
                                    }
                                    putJsonArray("locations") {
                                        addJsonObject {
                                            putJsonObject("physicalLocation") {
                                                putJsonObject("artifactLocation") {
                                                    put("uri", toSarifUri(finding.location))
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        return prettyJson.encodeToString(JsonObject.serializer(), obj)
    }

    private data class SarifFinding(
        val ruleId: String,
        val message: String,
        val location: String,
    )

    private fun toJsonObject(): JsonObject =
        buildJsonObject {
            put("baselineProfileName", baselineProfileName)
            put("candidateProfileName", candidateProfileName)
            put("hasEscalation", hasEscalation)
            putStringList("addedStartupEffects", addedStartupEffects.map(JvmEffect::name))
            putStringList("removedStartupEffects", removedStartupEffects.map(JvmEffect::name))
            putStringList("addedSteadyStateEffects", addedSteadyStateEffects.map(JvmEffect::name))
            putStringList("removedSteadyStateEffects", removedSteadyStateEffects.map(JvmEffect::name))
            putStringList("addedEnvVars", addedEnvVars)
            putStringList("removedEnvVars", removedEnvVars)
            putStringList("addedSystemProperties", addedSystemProperties)
            putStringList("addedBundledNativeLibraries", addedBundledNativeLibraries)
            putStringList("removedBundledNativeLibraries", removedBundledNativeLibraries)
            putStringList("addedJdkModules", addedJdkModules)
            putStringList("removedJdkModules", removedJdkModules)
            putStringList("addedWaiverIds", addedWaiverIds)
            putStringList("removedWaiverIds", removedWaiverIds)
            put("requiresNativeAccessEscalated", requiresNativeAccessEscalated)
            putJsonArray("scopedEntrypointEscalations") {
                for (esc in scopedEntrypointEscalations) {
                    addJsonObject {
                        put("id", esc.id)
                        put("isNewEntrypoint", esc.isNewEntrypoint)
                        putStringList("addedEffects", esc.addedEffects.map(JvmEffect::name))
                    }
                }
            }
        }

    private fun buildSarifFindings(): List<SarifFinding> {
        val findings = mutableListOf<SarifFinding>()
        addedSteadyStateEffects.forEach { fx ->
            findings.add(SarifFinding("SBOB-DIFF-STEADY-EFFECT", "Added steady-state effect ${fx.name} in $candidateProfileName", candidateProfileName))
        }
        addedStartupEffects.forEach { fx ->
            findings.add(SarifFinding("SBOB-DIFF-STARTUP-EFFECT", "Added startup effect ${fx.name} in $candidateProfileName", candidateProfileName))
        }
        addedEnvVars.forEach { env ->
            findings.add(SarifFinding("SBOB-DIFF-ENV-VAR", "Added environment variable read '$env' in $candidateProfileName", candidateProfileName))
        }
        addedSystemProperties
            .filter { it == UNRESOLVED_SYSPROP_MARKER || it == FULL_SYSPROPS_MARKER }
            .forEach { prop ->
                findings.add(SarifFinding("SBOB-DIFF-SYSPROP", "Added wildcard system property read '$prop' in $candidateProfileName", candidateProfileName))
            }
        addedBundledNativeLibraries.forEach { lib ->
            findings.add(SarifFinding("SBOB-DIFF-NATIVE-LIB", "Added or changed bundled native library '$lib' in $candidateProfileName", lib.substringBefore(" (sha256:")))
        }
        addedJdkModules.forEach { mod ->
            findings.add(SarifFinding("SBOB-DIFF-JDK-MODULE", "Added JDK module '$mod' in $candidateProfileName", candidateProfileName))
        }
        if (requiresNativeAccessEscalated) {
            findings.add(SarifFinding("SBOB-DIFF-NATIVE-ACCESS", "requiresNativeAccess escalated from false to true in $candidateProfileName", candidateProfileName))
        }
        addedWaiverIds.forEach { id ->
            findings.add(SarifFinding("SBOB-DIFF-WAIVER", "Added or widened waiver/exception '$id' in $candidateProfileName", candidateProfileName))
        }
        scopedEntrypointEscalations.forEach { esc ->
            val msg =
                if (esc.id.endsWith(REMOVED_SCOPE_SUFFIX)) {
                    "Scoped entrypoint '${esc.id.removeSuffix(REMOVED_SCOPE_SUFFIX)}' was removed in $candidateProfileName"
                } else {
                    "Scoped entrypoint '${esc.id}' added effects: ${esc.addedEffects.joinToString(", ") { it.name }}"
                }
            findings.add(SarifFinding("SBOB-DIFF-SCOPED-ENTRYPOINT", msg, candidateProfileName))
        }
        return findings
    }

    private companion object {
        private val prettyJson = Json { prettyPrint = true }
        private const val HEX_DIGITS = "0123456789ABCDEF"
        private const val BYTE_MASK = 0xFF
        private const val NIBBLE_SHIFT = 4
        private const val NIBBLE_MASK = 0x0F

        fun scopedEscalationLabel(esc: ScopedEntrypointEscalation): String =
            when {
                esc.id.endsWith(REMOVED_SCOPE_SUFFIX) -> "removed"
                esc.isNewEntrypoint -> "new"
                else -> "widened"
            }

        fun StringBuilder.appendTextList(
            label: String,
            items: List<String>,
        ) {
            if (items.isNotEmpty()) {
                appendLine("$label: ${items.joinToString(", ") { MarkdownSanitizer.sanitizeTerminal(it) }}")
            }
        }

        fun StringBuilder.appendMarkdownRow(
            label: String,
            added: List<String>,
            removed: List<String>,
        ) {
            if (added.isEmpty() && removed.isEmpty()) {
                return
            }
            val addedText = if (added.isEmpty()) "—" else added.joinToString(", ") { MarkdownSanitizer.mdCode(it, inTable = true) }
            val removedText = if (removed.isEmpty()) "—" else removed.joinToString(", ") { MarkdownSanitizer.mdCode(it, inTable = true) }
            appendLine("| $label | $addedText | $removedText |")
        }

        fun kotlinx.serialization.json.JsonObjectBuilder.putStringList(
            key: String,
            values: List<String>,
        ) {
            putJsonArray(key) {
                values.forEach { add(it) }
            }
        }

        fun ruleDescription(ruleId: String): String =
            when (ruleId) {
                "SBOB-DIFF-STEADY-EFFECT" -> "New steady-state JVM effect introduced"
                "SBOB-DIFF-STARTUP-EFFECT" -> "New startup JVM effect introduced"
                "SBOB-DIFF-ENV-VAR" -> "New environment variable read introduced"
                "SBOB-DIFF-SYSPROP" -> "Wildcard system property read introduced"
                "SBOB-DIFF-NATIVE-LIB" -> "New or modified bundled native library introduced"
                "SBOB-DIFF-JDK-MODULE" -> "New JDK module added to jlink closure"
                "SBOB-DIFF-NATIVE-ACCESS" -> "Native access requirement escalated"
                "SBOB-DIFF-WAIVER" -> "New or widened waiver, bounded escape, or invariant weakening introduced"
                "SBOB-DIFF-SCOPED-ENTRYPOINT" -> "Scoped entrypoint capability envelope widened or removed"
                else -> "SBoB capability escalation"
            }

        fun sarifLevel(ruleId: String): String =
            when (ruleId) {
                "SBOB-DIFF-STEADY-EFFECT",
                "SBOB-DIFF-NATIVE-ACCESS",
                "SBOB-DIFF-SCOPED-ENTRYPOINT",
                -> "error"
                else -> "warning"
            }

        fun toSarifUri(rawSubject: String): String {
            val raw = rawSubject.trimStart('/').ifEmpty { "sbob-profile" }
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
}

/** Loads and diffs [SbobJvmProfile] artifacts across YAML files, directories, and sealed JARs. */
public object SbobProfileDiffer {
    private const val MAX_PROFILE_YAML_BYTES: Long = 16L * 1024L * 1024L
    private const val MAX_PROFILE_JAR_BYTES: Long = 256L * 1024L * 1024L
    private const val SHORT_HASH_LEN = 12

    /** Loads an [SbobJvmProfile] from a YAML file, output directory, or sealed JAR archive. */
    public fun loadProfile(path: Path): SbobJvmProfile {
        if (!Files.exists(path)) {
            throw invalidInput("Missing SBoB profile path: $path")
        }
        return when {
            Files.isDirectory(path) -> loadFromDirectory(path)
            path.fileName.toString().endsWith(".jar", ignoreCase = true) -> loadFromJar(path)
            Files.isRegularFile(path) -> readYamlBounded(path)
            else -> throw invalidInput("Unsupported SBoB profile path: $path")
        }
    }

    /** Computes a structured capability diff between [baseline] and [candidate]. */
    public fun diff(
        baseline: SbobJvmProfile,
        candidate: SbobJvmProfile,
    ): SbobProfileDiff {
        val baseStartup = baseline.processEffects.required.toSet()
        val candStartup = candidate.processEffects.required.toSet()
        val baseSteady = steadyStateEffectsOf(baseline)
        val candSteady = steadyStateEffectsOf(candidate)
        val baseEnv = envVarsOf(baseline)
        val candEnv = envVarsOf(candidate)
        val baseProps = systemPropertiesOf(baseline)
        val candProps = systemPropertiesOf(candidate)
        val (addedLibs, removedLibs) = computeNativeLibDiff(baseline, candidate)
        val baseMods = baseline.jdkModules.jlinkModules.toSet()
        val candMods = candidate.jdkModules.jlinkModules.toSet()
        val (addedWaivers, removedWaivers) = computeWaiverAndExceptionDiff(baseline, candidate)
        return SbobProfileDiff(
            baselineProfileName = profileLabel(baseline),
            candidateProfileName = profileLabel(candidate),
            addedStartupEffects = (candStartup - baseStartup).sortedBy(JvmEffect::ordinal),
            removedStartupEffects = (baseStartup - candStartup).sortedBy(JvmEffect::ordinal),
            addedSteadyStateEffects = (candSteady - baseSteady).sortedBy(JvmEffect::ordinal),
            removedSteadyStateEffects = (baseSteady - candSteady).sortedBy(JvmEffect::ordinal),
            addedEnvVars = (candEnv - baseEnv).sorted(),
            removedEnvVars = (baseEnv - candEnv).sorted(),
            addedSystemProperties = (candProps - baseProps).sorted(),
            addedBundledNativeLibraries = addedLibs,
            removedBundledNativeLibraries = removedLibs,
            addedJdkModules = (candMods - baseMods).sorted(),
            removedJdkModules = (baseMods - candMods).sorted(),
            addedWaiverIds = addedWaivers,
            removedWaiverIds = removedWaivers,
            requiresNativeAccessEscalated = !baseline.runtimeInvariants.requiresNativeAccess && candidate.runtimeInvariants.requiresNativeAccess,
            scopedEntrypointEscalations = computeScopedEscalations(baseline, candidate),
        )
    }

    /** Loads both artifacts via [loadProfile] and delegates to [diff]. */
    public fun diffPaths(
        baselinePath: Path,
        candidatePath: Path,
    ): SbobProfileDiff = diff(loadProfile(baselinePath), loadProfile(candidatePath))

    private fun loadFromDirectory(dir: Path): SbobJvmProfile {
        val candidates = listOf(dir.resolve("sbob-jvm.yaml"), dir.resolve(SbobSealManifest.PATH_JVM_YAML))
        val target =
            candidates.firstOrNull(Files::isRegularFile)
                ?: throw invalidInput("No sbob-jvm.yaml found under directory: $dir")
        return readYamlBounded(target)
    }

    private fun readYamlBounded(path: Path): SbobJvmProfile =
        try {
            val size = Files.size(path)
            if (size > MAX_PROFILE_YAML_BYTES) {
                throw invalidInput("SBoB profile '$path' exceeds maximum YAML size ($MAX_PROFILE_YAML_BYTES bytes)")
            }
            SbobJvmProfile.fromYaml(Files.readString(path, StandardCharsets.UTF_8))
        } catch (ex: IOException) {
            throw invalidInput("Failed to read SBoB profile '$path': ${ex.message.orEmpty()}", ex)
        }

    private fun loadFromJar(jarPath: Path): SbobJvmProfile =
        try {
            val size = Files.size(jarPath)
            if (size > MAX_PROFILE_JAR_BYTES) {
                throw invalidInput("JAR archive '$jarPath' exceeds maximum size ($MAX_PROFILE_JAR_BYTES bytes)")
            }
            val rawBytes = Files.readAllBytes(jarPath)
            val (_, entries) =
                ZipHygieneScanner.readVerifiedEntries(
                    bytes = rawBytes,
                    sourceLabel = jarPath.toString(),
                    maxTotalUncompressedBytes = MAX_PROFILE_JAR_BYTES,
                )
            val yamlBytes =
                entries[SbobSealManifest.PATH_JVM_YAML]
                    ?: throw invalidInput("Missing ${SbobSealManifest.PATH_JVM_YAML} inside JAR: $jarPath")
            if (yamlBytes.size.toLong() > MAX_PROFILE_YAML_BYTES) {
                throw invalidInput("${SbobSealManifest.PATH_JVM_YAML} inside '$jarPath' exceeds maximum size ($MAX_PROFILE_YAML_BYTES bytes)")
            }
            SbobJvmProfile.fromYaml(String(yamlBytes, StandardCharsets.UTF_8))
        } catch (ex: IOException) {
            throw invalidInput("Failed to read JAR archive '$jarPath': ${ex.message.orEmpty()}", ex)
        }

    private fun computeNativeLibDiff(
        baseline: SbobJvmProfile,
        candidate: SbobJvmProfile,
    ): Pair<List<String>, List<String>> {
        val baseByPath = baseline.nativeLibraries.bundledLoadAllowed.groupBy { it.entryPath }
        val candByPath = candidate.nativeLibraries.bundledLoadAllowed.groupBy { it.entryPath }
        val added = sortedSetOf<String>()
        val removed = sortedSetOf<String>()
        for ((path, candEntries) in candByPath) {
            val baseEntries = baseByPath[path]
            if (baseEntries == null) {
                added.add(path)
            } else {
                val baseHashes = baseEntries.mapTo(HashSet()) { it.sha256 }
                candEntries.filter { it.sha256 !in baseHashes }.forEach {
                    added.add("$path (sha256:${it.sha256.take(SHORT_HASH_LEN)})")
                }
            }
        }
        for ((path, baseEntries) in baseByPath) {
            val candEntries = candByPath[path]
            if (candEntries == null) {
                removed.add(path)
            } else {
                val candHashes = candEntries.mapTo(HashSet()) { it.sha256 }
                baseEntries.filter { it.sha256 !in candHashes }.forEach {
                    removed.add("$path (sha256:${it.sha256.take(SHORT_HASH_LEN)})")
                }
            }
        }
        return added.toList() to removed.toList()
    }

    private fun computeWaiverAndExceptionDiff(
        baseline: SbobJvmProfile,
        candidate: SbobJvmProfile,
    ): Pair<List<String>, List<String>> {
        val added = sortedSetOf<String>()
        val removed = sortedSetOf<String>()
        val baseById = baseline.audit.appliedWaivers.groupBy { it.id }
        val candById = candidate.audit.appliedWaivers.groupBy { it.id }
        for ((id, candList) in candById) {
            val baseList = baseById[id]
            if (baseList == null) {
                added.add(id)
            } else {
                describeWidenedWaiver(id, baseList, candList)?.let(added::add)
            }
        }
        (baseById.keys - candById.keys).forEach(removed::add)
        val baseBounded = baseline.audit.boundedLibraryEscapes.toSet()
        val candBounded = candidate.audit.boundedLibraryEscapes.toSet()
        (candBounded - baseBounded).forEach { added.add("boundedLibraryEscape:$it") }
        (baseBounded - candBounded).forEach { removed.add("boundedLibraryEscape:$it") }
        computeInvariantWeakenings(baseline.runtimeInvariants, candidate.runtimeInvariants).forEach(added::add)
        return added.toList() to removed.toList()
    }

    private fun describeWidenedWaiver(
        id: String,
        baseList: List<SbobJvmProfile.AppliedWaiver>,
        candList: List<SbobJvmProfile.AppliedWaiver>,
    ): String? {
        val baseHashes = baseList.mapTo(HashSet()) { it.sha256 }
        val baseMethods = baseList.flatMapTo(HashSet()) { it.coveredMethods }
        val newHashes =
            candList
                .map { it.sha256 }
                .filter { it !in baseHashes }
                .distinct()
                .sorted()
        val newMethods =
            candList
                .flatMap { it.coveredMethods }
                .filter { it !in baseMethods }
                .distinct()
                .sorted()
        if (newHashes.isEmpty() && newMethods.isEmpty()) return null
        val details =
            buildList {
                if (newHashes.isNotEmpty()) add("sha256:${newHashes.joinToString(",") { it.take(SHORT_HASH_LEN) }}")
                if (newMethods.isNotEmpty()) add("+methods:${newMethods.joinToString(",")}")
            }
        return "$id (widened: ${details.joinToString("; ")})"
    }

    private fun computeInvariantWeakenings(
        base: SbobJvmProfile.RuntimeInvariants,
        cand: SbobJvmProfile.RuntimeInvariants,
    ): List<String> =
        buildList {
            checkBooleanHardening(base.forbidJvmAotAndAppCdsCache, cand.forbidJvmAotAndAppCdsCache, "forbidJvmAotAndAppCdsCache=false", this)
            checkBooleanHardening(base.requireReadOnlyAppRootMount, cand.requireReadOnlyAppRootMount, "requireReadOnlyAppRootMount=false", this)
            checkBooleanHardening(base.requirePerfDataDisabled, cand.requirePerfDataDisabled, "requirePerfDataDisabled=false", this)
            checkBooleanHardening(base.forbidExternalLoaderPath, cand.forbidExternalLoaderPath, "forbidExternalLoaderPath=false", this)
            checkBooleanHardening(base.forbidFileLoggingOverride, cand.forbidFileLoggingOverride, "forbidFileLoggingOverride=false", this)
            checkBooleanHardening(base.forbidImplicitJvmEnvOptions, cand.forbidImplicitJvmEnvOptions, "forbidImplicitJvmEnvOptions=false", this)
            if (!base.requiresPreviewFeatures && cand.requiresPreviewFeatures) add("runtimeInvariant:requiresPreviewFeatures=true")
            val addedLayouts = (cand.allowedPackagingLayouts.toSet() - base.allowedPackagingLayouts.toSet()).sortedBy { it.name }
            addedLayouts.forEach { add("runtimeInvariant:allowedPackagingLayout+=${it.name}") }
            if (isTsyncWeakened(base.landlockTsyncPolicy, cand.landlockTsyncPolicy)) {
                add("runtimeInvariant:landlockTsyncPolicy=${cand.landlockTsyncPolicy.name}")
            }
            if (base.profilePolicy == ProfilePolicy.STRICT && cand.profilePolicy != ProfilePolicy.STRICT) {
                add("runtimeInvariant:profilePolicy=${cand.profilePolicy.name}")
            }
            checkClassfileAndPropertyInvariants(base, cand, this)
        }

    private fun checkBooleanHardening(
        baseValue: Boolean,
        candValue: Boolean,
        label: String,
        out: MutableList<String>,
    ) {
        if (baseValue && !candValue) out.add("runtimeInvariant:$label")
    }

    private fun isTsyncWeakened(
        base: LandlockTsyncPolicy,
        cand: LandlockTsyncPolicy,
    ): Boolean =
        (base == LandlockTsyncPolicy.ALWAYS_REQUIRE_ABI_V8_TSYNC && cand != base) ||
            (base == LandlockTsyncPolicy.REQUIRE_TSYNC_FOR_PATH_SCOPED_K1 && cand == LandlockTsyncPolicy.ALLOW_SECCOMP_FALLBACK_PRE_V8)

    private fun checkClassfileAndPropertyInvariants(
        base: SbobJvmProfile.RuntimeInvariants,
        cand: SbobJvmProfile.RuntimeInvariants,
        out: MutableList<String>,
    ) {
        val baseMax = base.maxClassfileMajor
        val candMax = cand.maxClassfileMajor
        if (baseMax != null && (candMax == null || candMax > baseMax)) {
            out.add("runtimeInvariant:maxClassfileMajor=${candMax ?: "unbounded"}")
        }
        val baseMin = base.minClassfileMajor
        val candMin = cand.minClassfileMajor
        if (baseMin != null && (candMin == null || candMin < baseMin)) {
            out.add("runtimeInvariant:minClassfileMajor=${candMin ?: "unbounded"}")
        }
        if (base.compiledActiveProfiles.toSet() != cand.compiledActiveProfiles.toSet()) {
            out.add("runtimeInvariant:compiledActiveProfiles changed")
        }
        val removedProps =
            base.requiredRuntimeProperties.entries
                .filter { (k, v) -> cand.requiredRuntimeProperties[k] != v }
                .map { it.key }
                .sorted()
        removedProps.forEach { out.add("runtimeInvariant:requiredRuntimeProperty changed:$it") }
        val removedRes = (base.runtimePropertiesResourcePaths.toSet() - cand.runtimePropertiesResourcePaths.toSet()).sorted()
        removedRes.forEach { out.add("runtimeInvariant:runtimePropertiesResourcePath removed:$it") }
    }

    private fun steadyStateEffectsOf(profile: SbobJvmProfile): Set<JvmEffect> {
        val dropped = profile.processEffects.steadyStatePostStartupDrop.toSet()
        return profile.processEffects.required.filterTo(LinkedHashSet()) { it !in dropped }
    }

    private fun envVarsOf(profile: SbobJvmProfile): Set<String> =
        buildSet {
            addAll(profile.environmentContract.appEnvVars)
            addAll(profile.environmentContract.libraryEnvVars)
            if (profile.environmentContract.hasUnresolvedEnvLookup) add(UNRESOLVED_ENV_MARKER)
            if (profile.environmentContract.readsFullEnvironmentMap) add(FULL_ENV_MARKER)
        }

    private fun systemPropertiesOf(profile: SbobJvmProfile): Set<String> =
        buildSet {
            addAll(profile.environmentContract.appSystemProperties)
            addAll(profile.environmentContract.librarySystemProperties)
            if (profile.environmentContract.hasUnresolvedSystemPropertyLookup) add(UNRESOLVED_SYSPROP_MARKER)
            if (profile.environmentContract.readsFullSystemProperties) add(FULL_SYSPROPS_MARKER)
        }

    private fun profileLabel(profile: SbobJvmProfile): String = profile.subject.frameworkMetadata["profileName"]?.takeIf(String::isNotBlank) ?: profile.subject.jarName

    private fun computeScopedEscalations(
        baseline: SbobJvmProfile,
        candidate: SbobJvmProfile,
    ): List<ScopedEntrypointEscalation> {
        val baseById = baseline.scopedEntrypoints.groupBy { it.id }
        val candById = candidate.scopedEntrypoints.groupBy { it.id }
        val out = mutableListOf<ScopedEntrypointEscalation>()
        for (id in candById.keys.sorted()) {
            val baseList = baseById[id]
            val baseEffects = baseList?.flatMapTo(HashSet()) { it.envelopeEffects }.orEmpty()
            val added =
                candById
                    .getValue(id)
                    .flatMap { it.envelopeEffects }
                    .filter { it !in baseEffects }
                    .distinct()
                    .sortedBy(JvmEffect::ordinal)
            if (added.isNotEmpty()) {
                out.add(ScopedEntrypointEscalation(id = id, addedEffects = added, isNewEntrypoint = baseList == null))
            }
        }
        (baseById.keys - candById.keys).sorted().forEach { removedId ->
            out.add(
                ScopedEntrypointEscalation(
                    id = "$removedId$REMOVED_SCOPE_SUFFIX",
                    addedEffects = emptyList(),
                    isNewEntrypoint = false,
                ),
            )
        }
        return out
    }

    private fun invalidInput(
        message: String,
        cause: Throwable? = null,
    ): SbobFailureException = SbobFailureException(ExitCode.ERR_INVALID_CONFIGURATION, message, cause = cause)
}
