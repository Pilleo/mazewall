package dev.mazewall.sbob.runtime

import dev.mazewall.sbob.schema.SbobPatternRenderer

// @ref: docs/architecture/proposal-sbob-spec-interop.md

internal sealed interface SbobPathClassification {
    data class Literal(
        val rawPath: String,
    ) : SbobPathClassification

    data class WidenedParent(
        val parentPath: String,
        val reason: String,
    ) : SbobPathClassification

    data class UnrestrictedRoot(
        val reason: String,
    ) : SbobPathClassification

    data class DeadPattern(
        val reason: String,
    ) : SbobPathClassification
}

/**
 * Classifies SBOB v0.4.0 Chapter 2 path patterns into literal Landlock paths,
 * prefix-widened parent directories, root grants, or dead `⋯⋯` patterns.
 */
internal object SbobPathPattern {
    private const val ONE_TOKEN = SbobPatternRenderer.PATH_DYNAMIC_SEGMENT
    private const val WILDCARD = SbobPatternRenderer.PATH_WILDCARD
    private const val RUN_TOKEN = SbobPatternRenderer.ARGV_WILDCARD

    fun classify(path: String): SbobPathClassification {
        require(path.isNotEmpty()) { "SBOB path pattern must not be empty" }
        val segments = path.split('/').filter { it.isNotEmpty() }
        val firstWildcard = segments.indexOfFirst { it == WILDCARD || ONE_TOKEN in it }
        return when {
            segments.any { RUN_TOKEN in it } ->
                SbobPathClassification.DeadPattern(
                    "Run-token '$RUN_TOKEN' inside path matches nothing under SBOB 2.2.10/2.10; skipped.",
                )
            firstWildcard < 0 -> SbobPathClassification.Literal(path)
            else -> classifyPrefix(path, segments, firstWildcard)
        }
    }

    private fun classifyPrefix(
        path: String,
        segments: List<String>,
        firstWildcard: Int,
    ): SbobPathClassification {
        val literalPrefix = segments.subList(0, firstWildcard)
        if (literalPrefix.isEmpty()) {
            return SbobPathClassification.UnrestrictedRoot(
                "Pattern '$path' has no non-root literal prefix; filesystem access is unrestricted ('/').",
            )
        }
        val parentPath = if (path.startsWith("/")) "/${literalPrefix.joinToString("/")}" else literalPrefix.joinToString("/")
        val wildcardSegment = segments[firstWildcard]
        val reason =
            when {
                firstWildcard == segments.lastIndex && wildcardSegment == WILDCARD ->
                    "Trailing '*' on '$path' widened to '$parentPath'; directory inode itself is included."
                wildcardSegment == ONE_TOKEN ->
                    "One-token segment in '$path' widened to '$parentPath'; nested paths under parent are included."
                else ->
                    "Pattern '$path' widened to literal parent directory '$parentPath'."
            }
        return SbobPathClassification.WidenedParent(parentPath, reason)
    }
}
