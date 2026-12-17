package io.mazewall.enforcer.api

import io.mazewall.enforcer.*
import io.mazewall.enforcer.api.*
import io.mazewall.enforcer.diagnostics.*
import io.mazewall.enforcer.engine.*
import io.mazewall.enforcer.state.*
import io.mazewall.sbob.BobDeserializer
import io.mazewall.sbob.PathNormalizer
import io.mazewall.sbob.PolicyTransformer
import io.mazewall.sbob.SbobProjector
import io.mazewall.sbob.schema.RuntimeProfileCodec
import io.mazewall.sbob.schema.RuntimeProfileDocument
import io.mazewall.sbob.schema.SbobFailureException
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import java.io.InputStream
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path

// @ref: docs/architecture/proposal-sbob-spec-interop.md

/**
 * A lightweight parser for Software Bill of Behavior (SBoB) JSON files.
 *
 * NOTE ON MULTI-THREADED I/O & TOCTOU: SBoB parsing performing static pruning and
 * path resolution assumes a stable filesystem layout during execution. If symlinks or
 * directories within pruned paths (e.g., /opt/app vs /opt/app/config) are modified
 * concurrently by another process or thread during parsing, static string-based/path-based
 * pruning might yield incorrect target paths.
 * Once the compiled Landlock policy is applied, however, Landlock's enforcement is
 * completely secure and immune to post-normalization rename TOCTOU attacks, because rules
 * are dynamically evaluated and bound to kernel inodes (via O_PATH file descriptors)
 * rather than path strings.
 *
 * ### ⚠️ Security Warning: Atomic Directory Symlink Swapping Incompatibility
 * Landlock sandboxing rules resolved by [SbobParser] (and applied using Landlock rulesets)
 * are inherently **incompatible with atomic directory symlink swapping** (e.g., Capistrano-style
 * deployment workflows where `/app/current` is a symlink pointing to `/app/v1` and then updated
 * atomically to point to `/app/v2`).
 *
 * This incompatibility arises because:
 * 1. During SBoB parsing, paths are resolved to their absolute physical locations on disk
 *    (e.g., `/app/v1/file`) using physical path resolution (such as `toRealPath()`) to prevent
 *    TOCTOU bypasses via path-traversal.
 * 2. When Landlock rules are registered (at `addRule` time), Landlock strictly binds the permission
 *    rules directly to the underlying filesystem directory inode via its absolute physical path.
 * 3. If a sibling thread or background process subsequently updates the symlink to point to `/app/v2`,
 *    the previously applied Landlock rule remains bound to the `/app/v1` inode, and the application
 *    will be blocked with access denied (`EACCES`/`EPERM`) when trying to access `/app/v2/file`
 *    at runtime because the new target path is not allowed in the policy.
 *
 * **Recommendation for deployment environments with dynamic directory swaps:**
 * Instead of profiling or restricting the specific dynamic targets (e.g., `/app/current` or `/app/v1`),
 * users must **profile and restrict the parent umbrella directory** (e.g., `/app/`) under which both the
 * symlink and its versioned targets reside. This ensures Landlock successfully allows traversal and
 * read/write operations under any valid resolved symlink target located within the parent umbrella directory.
 */
public object SbobParser {
    /**
     * Parses and validates an SBOB v0.4.0 `RuntimeProfile` YAML or JSON manifest.
     */
    public fun parseRuntimeProfile(yaml: String): RuntimeProfileDocument {
        val doc =
            try {
                RuntimeProfileCodec.fromYaml(yaml)
            } catch (ex: SbobFailureException) {
                throw IllegalArgumentException(ex.message ?: "Invalid RuntimeProfile manifest", ex)
            }
        SbobProjector.validateEnvelope(doc)
        return doc
    }

    /**
     * Parses and validates an SBOB v0.4.0 `RuntimeProfile` YAML or JSON file.
     */
    public fun parseRuntimeProfile(path: Path): RuntimeProfileDocument = parseRuntimeProfile(Files.readString(path, StandardCharsets.UTF_8))

    /**
     * Parses and validates an SBOB v0.4.0 `RuntimeProfile` YAML or JSON stream.
     */
    public fun parseRuntimeProfile(stream: InputStream): RuntimeProfileDocument = parseRuntimeProfile(stream.bufferedReader(StandardCharsets.UTF_8).use { it.readText() })

    /**
     * Serializes [document] into deterministic SBOB v0.4.0 YAML while preserving extra fields.
     */
    public fun toYaml(document: RuntimeProfileDocument): String = RuntimeProfileCodec.toYaml(document)

    /**
     * Serializes [document] into canonical compact SBOB v0.4.0 JSON while preserving extra fields.
     */
    public fun toJson(document: RuntimeProfileDocument): String = RuntimeProfileCodec.toJson(document)

    /**
     * Projects a validated SBOB v0.4.0 [document] onto [base] using best-effort kernel enforcement
     * and returns both the resulting [Policy] and the explicit [SbobFidelityReport].
     */
    @JvmOverloads
    public fun project(
        document: RuntimeProfileDocument,
        base: Policy<*, Uncompiled> = Policy.PURE_COMPUTE_UNSAFE,
        runtime: RuntimeProfile = RuntimeProfile.HOTSPOT_JIT,
        container: String? = null,
        baseCwd: Path? = null,
    ): SbobProjection = SbobProjector.project(document, base, runtime, container, baseCwd)

    /**
     * Parses an SBOB v0.4.0 `RuntimeProfile` YAML or JSON string and projects it onto [base].
     */
    @JvmOverloads
    public fun projectYaml(
        yaml: String,
        base: Policy<*, Uncompiled> = Policy.PURE_COMPUTE_UNSAFE,
        runtime: RuntimeProfile = RuntimeProfile.HOTSPOT_JIT,
        container: String? = null,
        baseCwd: Path? = null,
    ): SbobProjection = project(parseRuntimeProfile(yaml), base, runtime, container, baseCwd)

    /**
     * Parses a Bill of Behavior from a Path pointing to an SBoB JSON or SBOB v0.4.0 YAML file
     * and applies it to a base policy.
     */
    public fun parseToPolicy(
        path: Path,
        base: Policy<*, Uncompiled> = Policy.PURE_COMPUTE_UNSAFE,
        baseCwd: Path? = null,
    ): Policy<PolicyScope.ThreadLocalOnly, Uncompiled> {
        return parseJsonToPolicy(Files.readString(path), base, baseCwd)
    }

    /**
     * Parses a Bill of Behavior from a JSON or SBOB v0.4.0 YAML input stream and applies it to a base policy.
     */
    public fun parseToPolicy(
        stream: InputStream,
        base: Policy<*, Uncompiled> = Policy.PURE_COMPUTE_UNSAFE,
        baseCwd: Path? = null,
    ): Policy<PolicyScope.ThreadLocalOnly, Uncompiled> {
        val content = stream.bufferedReader(StandardCharsets.UTF_8).use { it.readText() }
        return parseJsonToPolicy(content, base, baseCwd)
    }

    /**
     * Parses an SBoB JSON or SBOB v0.4.0 `RuntimeProfile` YAML manifest and generates a [Policy].
     * This is policy learning: observed calls may unblock the starting [base].
     * An approval ceiling must be reapplied with [Policy.restrictFurtherWith].
     */
    public fun parseJsonToPolicy(
        json: String,
        base: Policy<*, Uncompiled> = Policy.PURE_COMPUTE_UNSAFE,
        baseCwd: Path? = null,
    ): Policy<PolicyScope.ThreadLocalOnly, Uncompiled> {
        if (isRuntimeProfileManifest(json)) {
            return projectYaml(json, base = base, baseCwd = baseCwd).policy
        }
        // 1. DESERIALIZE: Convert legacy private JSON to DTO
        val dto = BobDeserializer.deserialize(json)

        // 2. NORMALIZE & PRUNE: Handle filesystem paths
        val prunedReads = PathNormalizer.normalizeAndPrune(dto.opens + base.allowedFsReadPaths.map { it.value }, baseCwd)
        val prunedWrites = PathNormalizer.normalizeAndPrune(dto.fsWritePaths + base.allowedFsWritePaths.map { it.value }, baseCwd)

        // 3. TRANSFORM: Convert DTO data into a PolicyDefinition
        val def = PolicyTransformer.transform(dto, prunedReads, prunedWrites, base.definition)
        return Policy(def)
    }

    private fun isRuntimeProfileManifest(input: String): Boolean {
        val trimmed = input.trimStart()
        if (!trimmed.startsWith("{")) return true
        val parsed = runCatching { Json.parseToJsonElement(trimmed) }.getOrNull() as? JsonObject ?: return false
        return "kind" in parsed || "apiVersion" in parsed
    }
}
