package dev.mazewall.sbob.core

import dev.mazewall.sbob.core.internal.XrayPolicyLoader
import java.nio.file.Path

// @ref: docs/architecture/proposal-sbob-dependency-xray.md

/**
 * Single advisory suppression rule inside an [XrayPolicy], matching artifacts by exact ID or `*` glob
 * and expanding capability tokens into canonical `JvmEffect` / `XrayRiskFlag` names.
 */
public data class XrayPolicyIgnoreRule(
    public val artifactPattern: String,
    public val capabilities: Set<String>,
    public val reason: String,
) {
    /** Returns true when [artifactId] matches [artifactPattern] using non-backtracking `*` glob matching. */
    internal fun matchesArtifact(artifactId: String): Boolean = XrayPolicyLoader.matchesGlob(artifactPattern, artifactId)
}

/**
 * Dual-file advisory policy controlling which X-Ray findings are acknowledged with a required reason
 * and which call-chain witness frames are omitted from rendered summaries.
 */
public data class XrayPolicy(
    public val version: Int = 1,
    public val ignoreRules: List<XrayPolicyIgnoreRule> = emptyList(),
    public val omitPaths: List<String> = emptyList(),
) {
    /** Returns true when [frame] matches any configured [omitPaths] glob pattern. */
    internal fun matchesOmitPath(frame: String): Boolean = omitPaths.any { pattern -> XrayPolicyLoader.matchesGlob(pattern, frame) }

    public companion object {
        /** Parses and strictly validates an advisory policy YAML payload, failing closed on error. */
        public fun parseYaml(
            rawYaml: String,
            sourcePath: String = "<policy>",
        ): XrayPolicy = XrayPolicyLoader.parseYaml(rawYaml, sourcePath)

        /** Reads, parses, and validates a bounded advisory policy YAML file without following symlinks. */
        public fun readYaml(path: Path): XrayPolicy = XrayPolicyLoader.readYaml(path)
    }
}

/** Audit record describing one finding suppressed by an [XrayPolicyIgnoreRule]. */
public data class XrayPolicySuppressedEntry(
    public val artifactId: String,
    public val capability: String,
    public val reason: String,
)

/** Summary of advisory suppressions and omitted witness frames applied by an [XrayPolicy]. */
public data class XrayPolicyAuditSummary(
    public val suppressedCount: Int,
    public val suppressedEntries: List<XrayPolicySuppressedEntry>,
    public val omittedWitnessCount: Int,
)
