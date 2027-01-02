package dev.mazewall.sbob.schema

import dev.mazewall.sbob.schema.internal.YamlSupport
import dev.mazewall.sbob.schema.internal.invalidConfig
import dev.mazewall.sbob.schema.internal.optionalBoolean
import dev.mazewall.sbob.schema.internal.optionalMap
import dev.mazewall.sbob.schema.internal.optionalMapList
import dev.mazewall.sbob.schema.internal.optionalString
import dev.mazewall.sbob.schema.internal.optionalStringList
import dev.mazewall.sbob.schema.internal.requireAllowedKeys
import dev.mazewall.sbob.schema.internal.requireString
import kotlinx.serialization.Serializable

// @ref: docs/architecture/proposal-sbob-static-generator.md

/** Effect ceiling attributed to a single exported public method of a library JAR. */
@Serializable
public data class LibraryEntrypointEffects(
    public val method: String,
    public val effects: List<JvmEffect>,
)

/**
 * Compositional library-level SBoB manifest (`META-INF/sbob/sbob-library.yaml`) produced for
 * standalone library JARs and auto-consumed by application SBoB builds.
 */
@Serializable
public data class SbobLibraryManifest(
    public val schemaVersion: String = SbobJvmProfile.SCHEMA_VERSION,
    public val module: String,
    public val version: String? = null,
    public val jarName: String,
    public val canonicalContentSha256: String,
    public val exportedPackages: List<String> = emptyList(),
    public val ceilingEffects: List<JvmEffect> = emptyList(),
    public val steadyStateEffects: List<JvmEffect> = emptyList(),
    public val environmentContract: SbobJvmProfile.EnvironmentContract = SbobJvmProfile.EnvironmentContract(),
    public val requiresNativeAccess: Boolean = false,
    public val bundledNativeLibraries: List<SbobJvmProfile.BundledLibrary> = emptyList(),
    public val reflectiveEscapes: List<String> = emptyList(),
    public val entrypointEffects: List<LibraryEntrypointEffects> = emptyList(),
) {
    /** Converts this library manifest into a coordinate-matched [LibraryCapabilitySummary]. */
    public fun toCapabilitySummary(): LibraryCapabilitySummary {
        val idSuffix = version?.takeIf(String::isNotBlank)?.let { ":$it" }.orEmpty()
        val ceiling = ceilingEffects.toSet()
        val steady = steadyStateEffects.toSet()
        return LibraryCapabilitySummary(
            id = "embedded-library:$module$idSuffix",
            module = module,
            versionPattern = version?.takeIf(String::isNotBlank)?.let(Regex::escape),
            ceilingEffects = ceiling,
            steadyStateEffects = steady,
            rationale = "Auto-consumed from embedded ${SbobSealManifest.PATH_LIBRARY_YAML}",
        )
    }

    /** Serializes this manifest into deterministic YAML. */
    public fun toYaml(): String = SbobLibraryManifestCodec.toYaml(this)

    public companion object {
        /** Parses a `sbob-library.yaml` payload with fail-closed validation. */
        public fun fromYaml(yaml: String): SbobLibraryManifest = SbobLibraryManifestCodec.fromYaml(yaml)
    }
}

private object SbobLibraryManifestCodec {
    private val allowedRootKeys =
        setOf(
            "schemaVersion",
            "module",
            "version",
            "jarName",
            "canonicalContentSha256",
            "exportedPackages",
            "ceilingEffects",
            "steadyStateEffects",
            "environmentContract",
            "requiresNativeAccess",
            "bundledNativeLibraries",
            "reflectiveEscapes",
            "entrypointEffects",
        )
    private val allowedEntrypointKeys = setOf("method", "effects")

    fun toYaml(manifest: SbobLibraryManifest): String {
        val out = linkedMapOf<String, Any?>()
        out["schemaVersion"] = manifest.schemaVersion
        out["module"] = manifest.module
        manifest.version?.let { out["version"] = it }
        out["jarName"] = manifest.jarName
        out["canonicalContentSha256"] = manifest.canonicalContentSha256
        out["exportedPackages"] = manifest.exportedPackages.sorted()
        out["ceilingEffects"] = manifest.ceilingEffects.map { it.name }
        out["steadyStateEffects"] = manifest.steadyStateEffects.map { it.name }
        if (!manifest.environmentContract.isEmpty()) {
            out["environmentContract"] = SbobJvmProfileCodec.encodeEnvironmentContract(manifest.environmentContract)
        }
        if (manifest.requiresNativeAccess) {
            out["requiresNativeAccess"] = true
        }
        if (manifest.bundledNativeLibraries.isNotEmpty()) {
            out["bundledNativeLibraries"] = SbobJvmProfileCodec.encodeBundledLibraries(manifest.bundledNativeLibraries)
        }
        if (manifest.reflectiveEscapes.isNotEmpty()) {
            out["reflectiveEscapes"] = manifest.reflectiveEscapes.sorted()
        }
        if (manifest.entrypointEffects.isNotEmpty()) {
            out["entrypointEffects"] =
                manifest.entrypointEffects.sortedBy { it.method }.map { entry ->
                    linkedMapOf(
                        "method" to entry.method,
                        "effects" to entry.effects.map { it.name },
                    )
                }
        }
        return YamlSupport.dumpYaml(out)
    }

    fun fromYaml(yaml: String): SbobLibraryManifest {
        val root = YamlSupport.loadRootMap(yaml, "sbob-library.yaml")
        root.requireAllowedKeys(allowedRootKeys, "sbob-library.yaml")
        val canonical = root.requireString("canonicalContentSha256", "sbob-library.yaml")
        if (!Sha256.isValidHex(canonical)) {
            throw invalidConfig("Invalid 'canonicalContentSha256' in sbob-library.yaml")
        }
        val ceilingEffects = root.optionalStringList("ceilingEffects").map(::parseEffect)
        val steadyStateEffects = root.optionalStringList("steadyStateEffects").map(::parseEffect)
        val ceilingSet = ceilingEffects.toSet()
        val unauthorizedSteady = steadyStateEffects.filterNot { it in ceilingSet }
        if (unauthorizedSteady.isNotEmpty()) {
            throw invalidConfig(
                "steadyStateEffects must be a subset of ceilingEffects in sbob-library.yaml; " +
                    "unexpected: ${unauthorizedSteady.joinToString(", ") { it.name }}",
            )
        }
        val entrypoints =
            root.optionalMapList("entrypointEffects").map { entry ->
                entry.requireAllowedKeys(allowedEntrypointKeys, "entrypointEffects")
                LibraryEntrypointEffects(
                    method = entry.requireString("method", "entrypointEffects"),
                    effects = entry.optionalStringList("effects").map(::parseEffect),
                )
            }
        return SbobLibraryManifest(
            schemaVersion = root.requireString("schemaVersion", "sbob-library.yaml"),
            module = root.requireString("module", "sbob-library.yaml"),
            version = root.optionalString("version"),
            jarName = root.requireString("jarName", "sbob-library.yaml"),
            canonicalContentSha256 = canonical,
            exportedPackages = root.optionalStringList("exportedPackages"),
            ceilingEffects = ceilingEffects,
            steadyStateEffects = steadyStateEffects,
            environmentContract = SbobJvmProfileCodec.decodeEnvironmentContract(root.optionalMap("environmentContract")),
            requiresNativeAccess = root.optionalBoolean("requiresNativeAccess") ?: false,
            bundledNativeLibraries = SbobJvmProfileCodec.decodeBundledLibraries(root.optionalMapList("bundledNativeLibraries")),
            reflectiveEscapes = root.optionalStringList("reflectiveEscapes"),
            entrypointEffects = entrypoints,
        )
    }

    private fun parseEffect(raw: String): JvmEffect =
        JvmEffect.entries.firstOrNull { it.name == raw }
            ?: throw invalidConfig("Unsupported JvmEffect value '$raw' in sbob-library.yaml")
}
