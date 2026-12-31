package dev.mazewall.sbob.schema

import dev.mazewall.sbob.schema.internal.YamlSupport
import dev.mazewall.sbob.schema.internal.invalidConfig
import dev.mazewall.sbob.schema.internal.optionalBoolean
import dev.mazewall.sbob.schema.internal.optionalMapList
import dev.mazewall.sbob.schema.internal.optionalString
import dev.mazewall.sbob.schema.internal.optionalStringList
import dev.mazewall.sbob.schema.internal.requireString
import kotlinx.serialization.Serializable
import java.util.regex.PatternSyntaxException

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Coordinate-matched upper bound describing the OS-facing [JvmEffect] capabilities a library family
 * may perform at startup ([ceilingEffects]) and after Stage K1 ([effectiveSteadyStateEffects]).
 */
@Serializable
public data class LibraryCapabilitySummary(
    public val id: String,
    public val module: String,
    public val versionPattern: String? = null,
    public val packagePrefixes: List<String> = emptyList(),
    public val ceilingEffects: Set<JvmEffect> = emptySet(),
    public val steadyStateEffects: Set<JvmEffect>? = null,
    public val rationale: String = "",
) {
    init {
        if (id.isBlank()) {
            throw invalidConfig("LibraryCapabilitySummary id must not be blank")
        }
        validateModuleCoord(module, "summary '$id'")
        validateVersionPattern(versionPattern, "summary '$id'")
        val steady = steadyStateEffects
        if (steady != null && !ceilingEffects.containsAll(steady)) {
            val excess = (steady - ceilingEffects).map { it.name }.sorted()
            throw invalidConfig(
                "LibraryCapabilitySummary '$id' steadyStateEffects $excess are not a subset of ceilingEffects",
            )
        }
    }

    /** Effective steady-state (Pass B) effect cap; defaults to [ceilingEffects] when unset. */
    public val effectiveSteadyStateEffects: Set<JvmEffect>
        get() = steadyStateEffects ?: ceilingEffects

    /** True when [module] matches every artifact within a Maven group (`groupId:*`). */
    public val isGroupWildcard: Boolean
        get() = module.endsWith(":*")

    /** Returns true when [version] matches [versionPattern] (or always true when [versionPattern] is unset). */
    public fun matchesVersion(version: String?): Boolean {
        val pattern = versionPattern?.takeIf(String::isNotBlank) ?: return true
        return version != null && Regex(pattern).matches(version)
    }

    /** Stable SHA-256 over this summary's canonical YAML encoding, used in audit records. */
    public fun auditDigest(): String = Sha256.hexUtf8(YamlSupport.dumpYaml(encodeSummary(this)))

    internal companion object {
        fun encodeSummary(summary: LibraryCapabilitySummary): Map<String, Any?> {
            val out = linkedMapOf<String, Any?>("id" to summary.id, "module" to summary.module)
            summary.versionPattern?.let { out["versionPattern"] = it }
            if (summary.packagePrefixes.isNotEmpty()) {
                out["packagePrefixes"] = summary.packagePrefixes.sorted()
            }
            out["ceilingEffects"] = summary.ceilingEffects.map { it.name }.sorted()
            summary.steadyStateEffects?.let { fx -> out["steadyStateEffects"] = fx.map { it.name }.sorted() }
            if (summary.rationale.isNotEmpty()) {
                out["rationale"] = summary.rationale
            }
            return out
        }

        fun decodeSummary(entry: Map<String, Any?>): LibraryCapabilitySummary {
            val id = entry.requireString("id", "customSummaries")
            val module = entry.requireString("module", "customSummaries")
            val ceiling = entry.optionalStringList("ceilingEffects").map(::parseEffect).toSet()
            val steady =
                if (entry.containsKey("steadyStateEffects")) {
                    entry.optionalStringList("steadyStateEffects").map(::parseEffect).toSet()
                } else {
                    null
                }
            return LibraryCapabilitySummary(
                id = id,
                module = module,
                versionPattern = entry.optionalString("versionPattern"),
                packagePrefixes = entry.optionalStringList("packagePrefixes"),
                ceilingEffects = ceiling,
                steadyStateEffects = steady,
                rationale = entry.optionalString("rationale").orEmpty(),
            )
        }
    }
}

/**
 * User-supplied widening or opt-out rule adjusting a coordinate-matched [LibraryCapabilitySummary].
 */
@Serializable
public data class LibraryCapabilityOverride(
    public val module: String,
    public val allowEffects: Set<JvmEffect> = emptySet(),
    public val allowStartupOnlyEffects: Set<JvmEffect> = emptySet(),
    public val disableSummary: Boolean = false,
    public val justification: String = "",
) {
    init {
        validateModuleCoord(module, "override '$module'")
    }

    internal companion object {
        fun encodeOverride(override: LibraryCapabilityOverride): Map<String, Any?> {
            val out = linkedMapOf<String, Any?>("module" to override.module)
            if (override.allowEffects.isNotEmpty()) {
                out["allowEffects"] = override.allowEffects.map { it.name }.sorted()
            }
            if (override.allowStartupOnlyEffects.isNotEmpty()) {
                out["allowStartupOnlyEffects"] = override.allowStartupOnlyEffects.map { it.name }.sorted()
            }
            if (override.disableSummary) {
                out["disableSummary"] = true
            }
            if (override.justification.isNotEmpty()) {
                out["justification"] = override.justification
            }
            return out
        }

        fun decodeOverride(entry: Map<String, Any?>): LibraryCapabilityOverride =
            LibraryCapabilityOverride(
                module = entry.requireString("module", "overrides"),
                allowEffects = entry.optionalStringList("allowEffects").map(::parseEffect).toSet(),
                allowStartupOnlyEffects = entry.optionalStringList("allowStartupOnlyEffects").map(::parseEffect).toSet(),
                disableSummary = entry.optionalBoolean("disableSummary") ?: false,
                justification = entry.optionalString("justification").orEmpty(),
            )
    }
}

/**
 * Build-time configuration controlling built-in, custom, and overridden library capability summaries.
 */
@Serializable
public data class LibraryCapabilityPolicy(
    public val schemaVersion: String = SbobJvmProfile.SCHEMA_VERSION,
    public val useBuiltinCatalog: Boolean = true,
    public val customSummaries: List<LibraryCapabilitySummary> = emptyList(),
    public val overrides: List<LibraryCapabilityOverride> = emptyList(),
) {
    /** Encodes this policy to deterministic YAML. */
    public fun toYaml(): String =
        YamlSupport.dumpYaml(
            linkedMapOf(
                "schemaVersion" to schemaVersion,
                "useBuiltinCatalog" to useBuiltinCatalog,
                "customSummaries" to customSummaries.map(LibraryCapabilitySummary::encodeSummary),
                "overrides" to overrides.map(LibraryCapabilityOverride::encodeOverride),
            ),
        )

    public companion object {
        /** Parses a library capability policy YAML file with fail-closed validation. */
        public fun fromYaml(yaml: String): LibraryCapabilityPolicy {
            val root = YamlSupport.loadRootMap(yaml, "sbob-library-capabilities.yaml")
            return LibraryCapabilityPolicy(
                schemaVersion = root.optionalString("schemaVersion") ?: SbobJvmProfile.SCHEMA_VERSION,
                useBuiltinCatalog = root.optionalBoolean("useBuiltinCatalog") ?: true,
                customSummaries = root.optionalMapList("customSummaries").map(LibraryCapabilitySummary::decodeSummary),
                overrides = root.optionalMapList("overrides").map(LibraryCapabilityOverride::decodeOverride),
            )
        }
    }
}

private fun validateModuleCoord(
    module: String,
    label: String,
) {
    val sep = module.indexOf(':')
    if (sep <= 0 || sep != module.lastIndexOf(':') || sep == module.lastIndex) {
        throw invalidConfig("Invalid module coordinate '$module' in $label: expected 'groupId:artifactId' or 'groupId:*'")
    }
    val groupId = module.substring(0, sep)
    val artifactId = module.substring(sep + 1)
    if (groupId.isBlank() || '*' in groupId || artifactId.isBlank() || (artifactId != "*" && '*' in artifactId)) {
        throw invalidConfig("Invalid module coordinate '$module' in $label: expected 'groupId:artifactId' or 'groupId:*'")
    }
}

private fun validateVersionPattern(
    pattern: String?,
    label: String,
) {
    if (pattern.isNullOrBlank()) {
        return
    }
    try {
        val _ = Regex(pattern)
    } catch (ex: PatternSyntaxException) {
        throw SbobFailureException(ExitCode.ERR_INVALID_CONFIGURATION, "Invalid versionPattern regex '$pattern' in $label", cause = ex)
    }
}

private fun parseEffect(name: String): JvmEffect =
    JvmEffect.entries.firstOrNull { it.name == name }
        ?: throw invalidConfig("Unsupported JvmEffect '$name' in sbob-library-capabilities.yaml")
