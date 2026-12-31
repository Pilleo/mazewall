package dev.mazewall.sbob.core

import dev.mazewall.sbob.schema.JvmEffect
import dev.mazewall.sbob.schema.TriggerType

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Describes a framework helper class that wraps `Class.forName`-style dynamic class loading.
 */
public data class ReflectiveLookupWrapper(
    public val ownerInternal: String,
    public val lookupMethods: Set<String>,
    public val presenceCheckMethods: Set<String> = emptySet(),
)

/**
 * Scoped handler entrypoint contributed by a [SbobFrameworkAdapter] for bean- or handler-scoped
 * local RTA slicing.
 */
public data class ScopedEntrypointCandidate(
    public val id: String,
    public val method: MethodSignature,
    public val triggerType: TriggerType,
    public val explicitAllowedEffects: Set<JvmEffect>? = null,
)

/**
 * Inbound HTTP endpoint metadata discovered by a [SbobFrameworkAdapter] and emitted into
 * `sbob.base.yaml` `spec.endpoints` when its handler class is reachable.
 */
public data class DiscoveredHttpEndpoint(
    public val endpointPattern: String,
    public val methods: List<String>,
    public val handlerMethod: MethodSignature,
)

/**
 * Framework-supplied contract, entrypoint roots, metadata, and analyzer hooks consumed by
 * `:sbob:core` without embedding framework-specific code in the core engine.
 */
public data class FrameworkContribution(
    public val entryClassInternal: String,
    public val launcherMainClass: String? = null,
    public val defaultProfileName: String = "jvm-app",
    public val frameworkMetadata: Map<String, String> = emptyMap(),
    public val requiredRuntimeProperties: Map<String, String> = emptyMap(),
    public val runtimePropertiesResourcePaths: List<String> = emptyList(),
    public val forbiddenJvmArgs: List<String> = emptyList(),
    public val phaseARootClasses: Set<String> = emptySet(),
    public val phaseAInstantiatedClasses: Set<String> = emptySet(),
    /** Explicit steady-state root methods; `null` reuses all Pass A roots plus universal `@SbobScope` methods. */
    public val steadyStateRootMethods: Set<MethodSignature>? = null,
    public val scopedCandidates: List<ScopedEntrypointCandidate> = emptyList(),
    public val scheduledMethods: Set<MethodSignature> = emptySet(),
    public val discoveredEndpoints: List<DiscoveredHttpEndpoint> = emptyList(),
    public val additionalEffects: Set<JvmEffect> = emptySet(),
    public val additionalLoggingXmlPaths: List<String> = emptyList(),
    public val synthesizedAnnotationInterfaces: Set<String> = emptySet(),
    public val isolatedBuildToolClassPrefixes: Set<String> = emptySet(),
    public val exemptReflectiveBootstrapOwners: Set<String> = emptySet(),
    public val reflectiveLookupWrappers: List<ReflectiveLookupWrapper> = emptyList(),
    public val syntheticGlueClasses: Set<String> = emptySet(),
)

/**
 * `ServiceLoader`-discoverable SPI allowing framework modules (outside `:sbob:core`) to
 * validate packaging contracts, inject pre-seal archive properties, and contribute entrypoint roots.
 */
public interface SbobFrameworkAdapter {
    /** Stable unique identifier used for deterministic ordering and deduplication. */
    public val id: String

    /** Selection priority when multiple adapters match; higher values take precedence. */
    public val priority: Int
        get() = 0

    /** Returns `true` when this adapter applies to [universe] under [options]. */
    public fun matches(
        universe: ClasspathUniverse,
        options: GeneratorOptions,
    ): Boolean

    /** Optional hook mutating unsealed archive entries (e.g. embedding runtime properties) before sealing. */
    public fun preparePreSealEntries(
        entries: MutableMap<String, ByteArray>,
        options: GeneratorOptions,
    ) {}

    /** Validates the framework contract and extracts entrypoint roots and analyzer metadata. */
    public fun extract(
        universe: ClasspathUniverse,
        options: GeneratorOptions,
    ): FrameworkContribution

    /** Returns `true` when [internalName] is a framework-generated class allowed below the default app classfile floor. */
    public fun isFrameworkGeneratedAppClass(
        internalName: String,
        classfileMajor: Int,
        classBytes: ByteArray,
    ): Boolean = false
}
