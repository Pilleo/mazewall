package dev.mazewall.sbob.core

import dev.mazewall.sbob.core.internal.MarkdownSanitizer
import dev.mazewall.sbob.schema.JvmEffect
import dev.mazewall.sbob.schema.SbobJvmProfile
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put

// @ref: docs/architecture/proposal-sbob-static-generator.md
// @ref: docs/decisions/ADR-007-library-capability-summaries-over-bytecode-heuristics.md

/** Phase in which a reported [JvmEffect] witness was observed during static analysis. */
public enum class ExplanationWindow {
    STARTUP_CEILING,
    STEADY_STATE,
}

/** Deterministic witness explaining why a single [JvmEffect] remained active in a phase. */
public data class EffectWitness(
    public val effect: JvmEffect,
    public val phase: ExplanationWindow,
    public val emitterMethod: String,
    public val origin: String,
    public val matchedSummaryId: String?,
    public val witnessChain: List<String>,
    public val sourceFile: String? = null,
    public val lineNumber: Int? = null,
) {
    /** Binary-compatible 6-argument constructor omitting source provenance fields. */
    public constructor(
        effect: JvmEffect,
        phase: ExplanationWindow,
        emitterMethod: String,
        origin: String,
        matchedSummaryId: String?,
        witnessChain: List<String>,
    ) : this(
        effect = effect,
        phase = phase,
        emitterMethod = emitterMethod,
        origin = origin,
        matchedSummaryId = matchedSummaryId,
        witnessChain = witnessChain,
        sourceFile = null,
        lineNumber = null,
    )
}

/** Summary report for an unsummarized library JAR that emitted one or more OS effects. */
public data class UnsummarizedLibraryReport(
    public val jarName: String,
    public val mavenCoords: List<String>,
    public val manifestModuleNames: List<String>,
    public val emittedStartupEffects: List<JvmEffect>,
    public val emittedSteadyStateEffects: List<JvmEffect>,
    public val suggestedModule: String,
)

/**
 * Operator-facing explanation of an offline SBoB analysis run showing effect ceilings,
 * steady-state drops, deterministic witness chains, applied summaries, and unsummarized JARs.
 */
public data class SbobExplainReport(
    public val jarName: String,
    public val profileName: String,
    public val canonicalContentSha256: String,
    public val requiredEffects: List<JvmEffect>,
    public val absentAndDeniedEffects: List<JvmEffect>,
    public val steadyStateDroppedEffects: List<JvmEffect>,
    public val steadyStateRetainedEffects: List<JvmEffect>,
    public val effectWitnesses: List<EffectWitness>,
    public val appliedLibrarySummaries: List<SbobJvmProfile.AppliedLibrarySummary>,
    public val unsummarizedLibraries: List<UnsummarizedLibraryReport>,
    public val appliedWaiverIds: List<String>,
    public val boundedLibraryEscapeCount: Int,
    public val ioSurface: SbobIoSurface = SbobIoSurface(),
    public val scopeSuitability: List<ScopeTargetAssessment> = emptyList(),
) {
    /** Renders only the scope-suitability section in plain developer English. */
    public fun renderScopeSuitabilityText(): String =
        if (scopeSuitability.isEmpty()) {
            ""
        } else {
            buildString { appendScopeSuitability(this) }
        }

    /** Renders a human-readable diagnostic report with copy-pasteable summary suggestions. */
    public fun toText(): String =
        buildString {
            appendHeader(this)
            appendProcessEffects(this)
            if (scopeSuitability.isNotEmpty()) {
                appendScopeSuitability(this)
                appendLine()
            }
            ioSurface.appendText(this)
            appendWitnessSection(this, "Startup Effect Witnesses", ExplanationWindow.STARTUP_CEILING)
            appendWitnessSection(this, "Steady-State Retained Witnesses", ExplanationWindow.STEADY_STATE)
            appendAppliedSummaries(this)
            appendUnsummarizedLibraries(this)
        }

    /** Renders a deterministic pretty-printed JSON report without reflection. */
    public fun toJson(): String {
        val root =
            buildJsonObject {
                put("jarName", jarName)
                put("profileName", profileName)
                put("canonicalContentSha256", canonicalContentSha256)
                put("requiredEffects", effectsJsonArray(requiredEffects))
                put("absentAndDeniedEffects", effectsJsonArray(absentAndDeniedEffects))
                put("steadyStateDroppedEffects", effectsJsonArray(steadyStateDroppedEffects))
                put("steadyStateRetainedEffects", effectsJsonArray(steadyStateRetainedEffects))
                put("ioSurface", ioSurface.toJsonObject())
                put("scopeSuitability", scopeSuitabilityJsonArray())
                put("effectWitnesses", witnessesJsonArray())
                put("appliedLibrarySummaries", appliedSummariesJsonArray())
                put("unsummarizedLibraries", unsummarizedJsonArray())
                put("appliedWaiverIds", stringListJsonArray(appliedWaiverIds))
                put("boundedLibraryEscapeCount", boundedLibraryEscapeCount)
            }
        return PRETTY_JSON.encodeToString(JsonObject.serializer(), root)
    }

    private fun appendHeader(sb: StringBuilder) {
        sb.appendLine("SBoB Explain Report")
        sb.appendLine("  jarName: ${term(jarName)}")
        sb.appendLine("  profileName: ${term(profileName)}")
        sb.appendLine("  canonicalContentSha256: $canonicalContentSha256")
        sb.appendLine("  appliedWaivers: ${formatNames(appliedWaiverIds)}")
        sb.appendLine("  boundedLibraryEscapeCount: $boundedLibraryEscapeCount")
        sb.appendLine()
    }

    private fun appendProcessEffects(sb: StringBuilder) {
        sb.appendLine("Process Effects")
        sb.appendLine("  required: ${formatEffects(requiredEffects)}")
        sb.appendLine("  absentAndDenied: ${formatEffects(absentAndDeniedEffects)}")
        sb.appendLine("  steadyStatePostStartupDrop: ${formatEffects(steadyStateDroppedEffects)}")
        sb.appendLine("  steadyStateRetained: ${formatEffects(steadyStateRetainedEffects)}")
        sb.appendLine()
    }

    private fun appendWitnessSection(
        sb: StringBuilder,
        title: String,
        phase: ExplanationWindow,
    ) {
        sb.appendLine(title)
        val filtered = effectWitnesses.filter { it.phase == phase }
        if (filtered.isEmpty()) {
            sb.appendLine("  (none)")
        } else {
            for (witness in filtered) {
                val summarySuffix = witness.matchedSummaryId?.let { " summary=${term(it)}" }.orEmpty()
                val sourceSuffix = formatSourceSuffix(witness.sourceFile, witness.lineNumber)
                sb.appendLine("  - ${witness.effect.name} origin=${term(witness.origin)}$summarySuffix")
                sb.appendLine("    emitter: ${term(witness.emitterMethod)}$sourceSuffix")
                sb.appendLine("    chain: ${witness.witnessChain.joinToString(" -> ") { term(it) }}")
            }
        }
        sb.appendLine()
    }

    private fun appendAppliedSummaries(sb: StringBuilder) {
        sb.appendLine("Applied Library Summaries")
        if (appliedLibrarySummaries.isEmpty()) {
            sb.appendLine("  (none)")
        } else {
            for (summary in appliedLibrarySummaries) {
                val version = term(summary.matchedVersion ?: "unknown")
                sb.appendLine("  - ${term(summary.id)} jar=${term(summary.matchedJar)} version=$version")
                sb.appendLine("    cappedEffects: ${formatEffects(summary.cappedEffects)}")
            }
        }
        sb.appendLine()
    }

    private fun appendUnsummarizedLibraries(sb: StringBuilder) {
        sb.appendLine("Unsummarized Libraries Emitting Effects")
        if (unsummarizedLibraries.isEmpty()) {
            sb.appendLine("  (none)")
            return
        }
        for (lib in unsummarizedLibraries) {
            val safeJar = term(lib.jarName)
            val safeModule = term(lib.suggestedModule)
            sb.appendLine("  - $safeJar suggestedModule=$safeModule")
            sb.appendLine("    startupEffects: ${formatEffects(lib.emittedStartupEffects)}")
            sb.appendLine("    steadyStateEffects: ${formatEffects(lib.emittedSteadyStateEffects)}")
            sb.appendLine("    hint: add a capability-summary.json entry or sbob.libraryCapabilities override for '$safeModule'")
        }
    }

    private fun appendScopeSuitability(sb: StringBuilder) {
        sb.appendLine("Scope Suitability (Can @SbobScope Isolate These Methods?)")
        if (scopeSuitability.isEmpty()) {
            sb.appendLine("  (none)")
            return
        }
        for (index in scopeSuitability.indices) {
            if (index > 0) {
                sb.appendLine()
            }
            scopeSuitability[index].appendText(sb)
        }
    }

    private fun scopeSuitabilityJsonArray(): JsonArray = buildJsonArray { scopeSuitability.forEach { add(it.toJsonObject()) } }

    private fun witnessesJsonArray(): JsonArray =
        buildJsonArray {
            for (witness in effectWitnesses) {
                add(
                    buildJsonObject {
                        put("effect", witness.effect.name)
                        put("phase", witness.phase.name)
                        put("emitterMethod", witness.emitterMethod)
                        put("origin", witness.origin)
                        witness.matchedSummaryId?.let { put("matchedSummaryId", it) }
                        put("witnessChain", stringListJsonArray(witness.witnessChain))
                        witness.sourceFile?.let { put("sourceFile", it) }
                        witness.lineNumber?.let { put("lineNumber", it) }
                    },
                )
            }
        }

    private fun appliedSummariesJsonArray(): JsonArray =
        buildJsonArray {
            for (summary in appliedLibrarySummaries) {
                add(
                    buildJsonObject {
                        put("id", summary.id)
                        put("module", summary.module)
                        put("matchedJar", summary.matchedJar)
                        summary.matchedVersion?.let { put("matchedVersion", it) }
                        put("ceilingEffects", effectsJsonArray(summary.ceilingEffects))
                        put("steadyStateEffects", effectsJsonArray(summary.steadyStateEffects))
                        put("cappedEffects", effectsJsonArray(summary.cappedEffects))
                        put("sha256", summary.sha256)
                    },
                )
            }
        }

    private fun unsummarizedJsonArray(): JsonArray =
        buildJsonArray {
            for (lib in unsummarizedLibraries) {
                add(
                    buildJsonObject {
                        put("jarName", lib.jarName)
                        put("mavenCoords", stringListJsonArray(lib.mavenCoords))
                        put("manifestModuleNames", stringListJsonArray(lib.manifestModuleNames))
                        put("emittedStartupEffects", effectsJsonArray(lib.emittedStartupEffects))
                        put("emittedSteadyStateEffects", effectsJsonArray(lib.emittedSteadyStateEffects))
                        put("suggestedModule", lib.suggestedModule)
                    },
                )
            }
        }

    private fun effectsJsonArray(effects: List<JvmEffect>): JsonArray = buildJsonArray { effects.forEach { add(JsonPrimitive(it.name)) } }

    private fun stringListJsonArray(values: List<String>): JsonArray = buildJsonArray { values.forEach { add(JsonPrimitive(it)) } }

    private fun formatEffects(effects: List<JvmEffect>): String = if (effects.isEmpty()) "(none)" else effects.joinToString(", ") { it.name }

    private fun formatNames(values: List<String>): String = if (values.isEmpty()) "(none)" else values.joinToString(", ") { term(it) }

    private fun formatSourceSuffix(
        sourceFile: String?,
        lineNumber: Int?,
    ): String =
        when {
            sourceFile != null && lineNumber != null -> " (${term(sourceFile)}:$lineNumber)"
            sourceFile != null -> " (${term(sourceFile)})"
            lineNumber != null -> " (:$lineNumber)"
            else -> ""
        }

    private fun term(value: String): String = MarkdownSanitizer.sanitizeTerminal(value)

    private companion object {
        val PRETTY_JSON: Json = Json { prettyPrint = true }
    }
}
