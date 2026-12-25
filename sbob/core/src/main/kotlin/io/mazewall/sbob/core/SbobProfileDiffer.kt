package io.mazewall.sbob.core

import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.JvmEffect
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
import java.util.zip.ZipException
import java.util.zip.ZipFile

// @ref: docs/architecture/proposal-sbob-static-generator.md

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
                addedBundledNativeLibraries.isNotEmpty() ||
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
            appendLine("SBoB Profile Diff: $baselineProfileName -> $candidateProfileName (hasEscalation=$hasEscalation)")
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
                val label = if (esc.isNewEntrypoint) "new" else "widened"
                appendLine("  + scopedEntrypoint (${esc.id}, $label): ${esc.addedEffects.joinToString(", ") { it.name }}")
            }
        }

    /** Renders a deterministic JSON representation of this diff. */
    public fun toJson(): String = prettyJson.encodeToString(JsonObject.serializer(), toJsonObject())

    /** Renders a GitHub-ready Markdown summary suitable for PR comments. */
    public fun toMarkdown(): String =
        buildString {
            val status = if (hasEscalation) "ESCALATION DETECTED" else "NO ESCALATION"
            appendLine("### SBoB Capability Diff: `$baselineProfileName` -> `$candidateProfileName`")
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
                    val label = if (esc.isNewEntrypoint) "new" else "widened"
                    val effects = esc.addedEffects.joinToString(", ") { "`${it.name}`" }
                    appendLine("- **`${esc.id}`** ($label): $effects")
                }
            }
        }

    /** Renders a SARIF 2.1.0 JSON report for code-scanning integrations. */
    public fun toSarif(): String {
        val findings = buildSarifFindings()
        val ruleIds = findings.map { it.first }.distinct()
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
                            for ((ruleId, message) in findings) {
                                addJsonObject {
                                    put("ruleId", ruleId)
                                    put("level", sarifLevel(ruleId))
                                    putJsonObject("message") {
                                        put("text", message)
                                    }
                                }
                            }
                        }
                    }
                }
            }
        return prettyJson.encodeToString(JsonObject.serializer(), obj)
    }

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

    private fun buildSarifFindings(): List<Pair<String, String>> {
        val findings = mutableListOf<Pair<String, String>>()
        addedSteadyStateEffects.forEach { fx ->
            findings.add("SBOB-DIFF-STEADY-EFFECT" to "Added steady-state effect ${fx.name} in $candidateProfileName")
        }
        addedStartupEffects.forEach { fx ->
            findings.add("SBOB-DIFF-STARTUP-EFFECT" to "Added startup effect ${fx.name} in $candidateProfileName")
        }
        addedEnvVars.forEach { env ->
            findings.add("SBOB-DIFF-ENV-VAR" to "Added environment variable read '$env' in $candidateProfileName")
        }
        addedBundledNativeLibraries.forEach { lib ->
            findings.add("SBOB-DIFF-NATIVE-LIB" to "Added bundled native library '$lib' in $candidateProfileName")
        }
        if (requiresNativeAccessEscalated) {
            findings.add("SBOB-DIFF-NATIVE-ACCESS" to "requiresNativeAccess escalated from false to true in $candidateProfileName")
        }
        addedWaiverIds.forEach { id ->
            findings.add("SBOB-DIFF-WAIVER" to "Added waiver '$id' in $candidateProfileName")
        }
        scopedEntrypointEscalations.forEach { esc ->
            val names = esc.addedEffects.joinToString(", ") { it.name }
            findings.add("SBOB-DIFF-SCOPED-ENTRYPOINT" to "Scoped entrypoint '${esc.id}' added effects: $names")
        }
        return findings
    }

    private companion object {
        private val prettyJson = Json { prettyPrint = true }

        fun StringBuilder.appendTextList(
            label: String,
            items: List<String>,
        ) {
            if (items.isNotEmpty()) {
                appendLine("$label: ${items.joinToString(", ")}")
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
            val addedText = if (added.isEmpty()) "—" else added.joinToString(", ") { "`$it`" }
            val removedText = if (removed.isEmpty()) "—" else removed.joinToString(", ") { "`$it`" }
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
                "SBOB-DIFF-NATIVE-LIB" -> "New bundled native library introduced"
                "SBOB-DIFF-NATIVE-ACCESS" -> "Native access requirement escalated"
                "SBOB-DIFF-WAIVER" -> "New build-time escape waiver introduced"
                "SBOB-DIFF-SCOPED-ENTRYPOINT" -> "Scoped entrypoint capability envelope widened"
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
    }
}

/** Loads and diffs [SbobJvmProfile] artifacts across YAML files, directories, and sealed JARs. */
public object SbobProfileDiffer {
    /** Loads an [SbobJvmProfile] from a YAML file, output directory, or sealed JAR archive. */
    public fun loadProfile(path: Path): SbobJvmProfile {
        if (!Files.exists(path)) {
            throw invalidInput("Missing SBoB profile path: $path")
        }
        return when {
            Files.isDirectory(path) -> loadFromDirectory(path)
            path.fileName.toString().endsWith(".jar", ignoreCase = true) -> loadFromJar(path)
            Files.isRegularFile(path) -> SbobJvmProfile.fromYaml(Files.readString(path, StandardCharsets.UTF_8))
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
        val baseLibs = baseline.nativeLibraries.bundledLoadAllowed
            .map { it.entryPath }
            .toSet()
        val candLibs = candidate.nativeLibraries.bundledLoadAllowed
            .map { it.entryPath }
            .toSet()
        val baseMods = baseline.jdkModules.jlinkModules.toSet()
        val candMods = candidate.jdkModules.jlinkModules.toSet()
        val baseWaivers = baseline.audit.appliedWaivers
            .map { it.id }
            .toSet()
        val candWaivers = candidate.audit.appliedWaivers
            .map { it.id }
            .toSet()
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
            addedBundledNativeLibraries = (candLibs - baseLibs).sorted(),
            removedBundledNativeLibraries = (baseLibs - candLibs).sorted(),
            addedJdkModules = (candMods - baseMods).sorted(),
            removedJdkModules = (baseMods - candMods).sorted(),
            addedWaiverIds = (candWaivers - baseWaivers).sorted(),
            removedWaiverIds = (baseWaivers - candWaivers).sorted(),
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
        return SbobJvmProfile.fromYaml(Files.readString(target, StandardCharsets.UTF_8))
    }

    private fun loadFromJar(jarPath: Path): SbobJvmProfile =
        try {
            ZipFile(jarPath.toFile()).use { zip ->
                val entry =
                    zip.getEntry(SbobSealManifest.PATH_JVM_YAML)
                        ?: throw invalidInput("Missing ${SbobSealManifest.PATH_JVM_YAML} inside JAR: $jarPath")
                val yaml = zip.getInputStream(entry).use { String(it.readAllBytes(), StandardCharsets.UTF_8) }
                SbobJvmProfile.fromYaml(yaml)
            }
        } catch (ex: ZipException) {
            throw invalidInput("Invalid JAR archive '$jarPath': ${ex.message.orEmpty()}", ex)
        } catch (ex: IOException) {
            throw invalidInput("Failed to read JAR archive '$jarPath': ${ex.message.orEmpty()}", ex)
        }

    private fun steadyStateEffectsOf(profile: SbobJvmProfile): Set<JvmEffect> {
        val dropped = profile.processEffects.steadyStatePostStartupDrop.toSet()
        return profile.processEffects.required.filterTo(LinkedHashSet()) { it !in dropped }
    }

    private fun envVarsOf(profile: SbobJvmProfile): Set<String> = (profile.environmentContract.appEnvVars + profile.environmentContract.libraryEnvVars).toSet()

    private fun systemPropertiesOf(profile: SbobJvmProfile): Set<String> = (profile.environmentContract.appSystemProperties + profile.environmentContract.librarySystemProperties).toSet()

    private fun profileLabel(profile: SbobJvmProfile): String = profile.subject.frameworkMetadata["profileName"]?.takeIf(String::isNotBlank) ?: profile.subject.jarName

    private fun computeScopedEscalations(
        baseline: SbobJvmProfile,
        candidate: SbobJvmProfile,
    ): List<ScopedEntrypointEscalation> {
        val baseById = baseline.scopedEntrypoints.associateBy { it.id }
        return candidate.scopedEntrypoints
            .sortedBy { it.id }
            .mapNotNull { cand ->
                val base = baseById[cand.id]
                val baseEffects = base?.envelopeEffects.orEmpty().toSet()
                val added = cand.envelopeEffects
                    .filter { it !in baseEffects }
                    .distinct()
                    .sortedBy(JvmEffect::ordinal)
                if (added.isEmpty()) {
                    null
                } else {
                    ScopedEntrypointEscalation(id = cand.id, addedEffects = added, isNewEntrypoint = base == null)
                }
            }
    }

    private fun invalidInput(
        message: String,
        cause: Throwable? = null,
    ): SbobFailureException = SbobFailureException(ExitCode.ERR_INVALID_CONFIGURATION, message, cause = cause)
}
