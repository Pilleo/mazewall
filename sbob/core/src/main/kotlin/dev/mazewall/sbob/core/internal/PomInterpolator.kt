package dev.mazewall.sbob.core.internal

import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.SbobFailureException

// @ref: docs/architecture/proposal-sbob-dependency-xray.md

private const val MAX_INTERPOLATION_DEPTH = 10
private const val MAX_INTERPOLATION_STEPS = 1_024
private const val MAX_CONTEXT_INTERPOLATION_STEPS = 16_384
private const val MAX_EXPANDED_VALUE_LENGTH = 8 * 1024

internal class PomContext(
    val properties: Map<String, String>,
    val groupId: String,
    val artifactId: String,
    val version: String,
    val parentGroupId: String?,
    val parentArtifactId: String?,
    val parentVersion: String?,
    val resolvedCache: MutableMap<String, String> = HashMap(),
    var contextSteps: Int = 0,
    var unstableEvents: Int = 0,
) {
    fun lookup(key: String): String? =
        when (key) {
            "project.groupId", "pom.groupId", "groupId" -> groupId
            "project.artifactId", "pom.artifactId", "artifactId" -> artifactId
            "project.version", "pom.version", "version" -> version
            "project.parent.groupId", "pom.parent.groupId" -> parentGroupId
            "project.parent.artifactId", "pom.parent.artifactId" -> parentArtifactId
            "project.parent.version", "pom.parent.version" -> parentVersion
            else -> properties[key]
        }
}

internal object PomInterpolator {
    private class ExpansionBudget(
        var steps: Int = 0,
    )

    fun interpolate(
        input: String,
        ctx: PomContext,
    ): String {
        if (!input.contains("\${")) return input
        return expand(input, ctx, depth = 0, visiting = emptySet(), budget = ExpansionBudget())
    }

    private fun expand(
        input: String,
        ctx: PomContext,
        depth: Int,
        visiting: Set<String>,
        budget: ExpansionBudget,
    ): String {
        if (!input.contains("\${")) {
            requireLengthWithinLimit(input.length, ctx)
            return input
        }
        if (depth >= MAX_INTERPOLATION_DEPTH) {
            ctx.unstableEvents += 1
            return input
        }
        val out = StringBuilder(minOf(input.length, MAX_EXPANDED_VALUE_LENGTH))
        var idx = 0
        while (idx < input.length) {
            val start = input.indexOf("\${", idx)
            if (start < 0) {
                appendBounded(out, input, idx, input.length, ctx)
                break
            }
            appendBounded(out, input, idx, start, ctx)
            idx = appendToken(input, start, out, ctx, depth, visiting, budget)
        }
        return out.toString()
    }

    private fun appendToken(
        input: String,
        start: Int,
        out: StringBuilder,
        ctx: PomContext,
        depth: Int,
        visiting: Set<String>,
        budget: ExpansionBudget,
    ): Int {
        val end = input.indexOf('}', start + 2)
        if (end < 0) {
            appendBounded(out, input, start, input.length, ctx)
            return input.length
        }
        consumeStep(budget, ctx)
        val key = input.substring(start + 2, end).trim()
        val replacement = resolveKey(key, input, start, end, ctx, depth, visiting, budget)
        appendBounded(out, replacement, 0, replacement.length, ctx)
        return end + 1
    }

    private fun resolveKey(
        key: String,
        input: String,
        start: Int,
        end: Int,
        ctx: PomContext,
        depth: Int,
        visiting: Set<String>,
        budget: ExpansionBudget,
    ): String {
        val cached = if (key in visiting) null else ctx.resolvedCache[key]
        return when {
            key in visiting -> {
                ctx.unstableEvents += 1
                input.substring(start, end + 1)
            }
            cached != null -> cached
            else -> evaluateUncachedKey(key, input, start, end, ctx, depth, visiting, budget)
        }
    }

    private fun evaluateUncachedKey(
        key: String,
        input: String,
        start: Int,
        end: Int,
        ctx: PomContext,
        depth: Int,
        visiting: Set<String>,
        budget: ExpansionBudget,
    ): String {
        val resolved = ctx.lookup(key) ?: return input.substring(start, end + 1)
        val unstableBefore = ctx.unstableEvents
        val expanded = expand(resolved, ctx, depth + 1, visiting + key, budget)
        if (ctx.unstableEvents == unstableBefore) {
            ctx.resolvedCache[key] = expanded
        }
        return expanded
    }

    private fun consumeStep(
        budget: ExpansionBudget,
        ctx: PomContext,
    ) {
        budget.steps += 1
        ctx.contextSteps += 1
        if (budget.steps > MAX_INTERPOLATION_STEPS || ctx.contextSteps > MAX_CONTEXT_INTERPOLATION_STEPS) {
            throw SbobFailureException(
                ExitCode.ERR_INVALID_INPUT,
                "POM property interpolation exceeded step budget for ${ctx.groupId}:${ctx.artifactId}:${ctx.version}. $NO_TRANSITIVE_HINT",
            )
        }
    }

    private fun appendBounded(
        out: StringBuilder,
        src: String,
        start: Int,
        end: Int,
        ctx: PomContext,
    ) {
        val added = end - start
        if (added > MAX_EXPANDED_VALUE_LENGTH - out.length) {
            requireLengthWithinLimit(MAX_EXPANDED_VALUE_LENGTH + 1, ctx)
        }
        out.append(src, start, end)
    }

    private fun requireLengthWithinLimit(
        length: Int,
        ctx: PomContext,
    ) {
        if (length > MAX_EXPANDED_VALUE_LENGTH) {
            throw SbobFailureException(
                ExitCode.ERR_INVALID_INPUT,
                "POM property interpolation exceeded max length ($MAX_EXPANDED_VALUE_LENGTH) for ${ctx.groupId}:${ctx.artifactId}:${ctx.version}. $NO_TRANSITIVE_HINT",
            )
        }
    }
}
