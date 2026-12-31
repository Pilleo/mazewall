package dev.mazewall.sbob.schema

import dev.mazewall.sbob.schema.internal.YamlSupport
import dev.mazewall.sbob.schema.internal.invalidConfig
import dev.mazewall.sbob.schema.internal.optionalBoolean
import dev.mazewall.sbob.schema.internal.optionalInt
import dev.mazewall.sbob.schema.internal.optionalMap
import dev.mazewall.sbob.schema.internal.optionalMapList
import dev.mazewall.sbob.schema.internal.optionalString
import dev.mazewall.sbob.schema.internal.optionalStringList
import dev.mazewall.sbob.schema.internal.optionalStringMap
import dev.mazewall.sbob.schema.internal.requireAllowedKeys
import dev.mazewall.sbob.schema.internal.requireString
import dev.mazewall.sbob.schema.internal.requireStringList
import kotlinx.serialization.Serializable

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Mazewall JVM & native companion behavioral enforcement contract (`META-INF/sbob/sbob-jvm.yaml`).
 */
public data class SbobJvmProfile(
    public val schemaVersion: String = SCHEMA_VERSION,
    public val runtimeKind: RuntimeKind = RuntimeKind.HOTSPOT_AOT,
    public val subject: Subject,
    public val runtimeInvariants: RuntimeInvariants = RuntimeInvariants(),
    public val classUniverse: ClassUniverse,
    public val jdkModules: JdkModules,
    public val nativeLibraries: NativeLibraries = NativeLibraries(),
    public val processEffects: ProcessEffects,
    public val environmentContract: EnvironmentContract = EnvironmentContract(),
    public val scopedEntrypoints: List<ScopedEntrypoint> = emptyList(),
    public val audit: Audit = Audit(),
) {
    init {
        if (schemaVersion != SCHEMA_VERSION) {
            throw invalidConfig("Unsupported sbob-jvm.yaml schemaVersion '$schemaVersion' (expected '$SCHEMA_VERSION')")
        }
    }

    /** Analyzed subject artifact identity and primary entrypoint. */
    public data class Subject(
        public val jarName: String,
        public val containerJarPath: String? = null,
        public val nativeBinaryPath: String? = null,
        public val unsealedArchiveSha256: String,
        public val canonicalContentSha256: String,
        public val entryClass: String,
        public val frameworkMetadata: Map<String, String> = emptyMap(),
        public val analysisJdk: AnalysisJdk,
    )

    /** JDK toolchain metadata used to compute module closure and bytecode analysis. */
    public data class AnalysisJdk(
        public val version: String,
        public val os: String,
        public val arch: String,
    )

    /** Runtime startup flags and packaging invariants verified before allowing execution. */
    public data class RuntimeInvariants(
        public val requiredRuntimeProperties: Map<String, String> = emptyMap(),
        public val runtimePropertiesResourcePaths: List<String> = emptyList(),
        public val forbidJvmAotAndAppCdsCache: Boolean = true,
        public val allowedPackagingLayouts: List<PackagingLayout> = listOf(PackagingLayout.FAT_JAR),
        public val requireReadOnlyAppRootMount: Boolean = true,
        public val landlockTsyncPolicy: LandlockTsyncPolicy = LandlockTsyncPolicy.REQUIRE_TSYNC_FOR_PATH_SCOPED_K1,
        public val requirePerfDataDisabled: Boolean = true,
        public val profilePolicy: ProfilePolicy = ProfilePolicy.CONFIG_ONLY,
        public val compiledActiveProfiles: List<String> = emptyList(),
        public val forbidExternalLoaderPath: Boolean = true,
        public val forbidFileLoggingOverride: Boolean = true,
        public val minClassfileMajor: Int? = null,
        public val maxClassfileMajor: Int? = null,
        public val requiresPreviewFeatures: Boolean = false,
        public val requiresNativeAccess: Boolean = false,
        public val forbidImplicitJvmEnvOptions: Boolean = false,
    )

    /** Static inventory of environment variables and system properties read by reachable bytecode. */
    @Serializable
    public data class EnvironmentContract(
        public val appEnvVars: List<String> = emptyList(),
        public val libraryEnvVars: List<String> = emptyList(),
        public val hasUnresolvedEnvLookup: Boolean = false,
        public val readsFullEnvironmentMap: Boolean = false,
        public val appSystemProperties: List<String> = emptyList(),
        public val librarySystemProperties: List<String> = emptyList(),
        public val hasUnresolvedSystemPropertyLookup: Boolean = false,
        public val readsFullSystemProperties: Boolean = false,
    ) {
        /** True when no environment variables, system properties, or map dumps were discovered. */
        public fun isEmpty(): Boolean =
            appEnvVars.isEmpty() &&
                libraryEnvVars.isEmpty() &&
                !hasUnresolvedEnvLookup &&
                !readsFullEnvironmentMap &&
                appSystemProperties.isEmpty() &&
                librarySystemProperties.isEmpty() &&
                !hasUnresolvedSystemPropertyLookup &&
                !readsFullSystemProperties
    }

    /** Closed class, loader, proxy, and hidden-class allowlists linked by SHA-256. */
    public data class ClassUniverse(
        public val loaderDigestPath: String = "META-INF/sbob/sbob-loader.sha256",
        public val loaderDigestSha256: String,
        public val allowlistPath: String = "META-INF/sbob/sbob-classes.allow",
        public val allowlistSha256: String,
        public val proxyAllowlistPath: String = "META-INF/sbob/sbob-proxies.allow",
        public val proxyAllowlistSha256: String,
        public val phase0PreInitClasses: List<String> = emptyList(),
        public val hiddenClassLambdaHosts: List<String> = emptyList(),
        public val allowedJdkHiddenClassCallers: List<String> = DEFAULT_HIDDEN_CLASS_CALLERS,
    )

    /** Minimal JDK module sets for bytecode imports and stripped `jlink` images. */
    public data class JdkModules(
        public val appJdkModules: List<String>,
        public val jlinkModules: List<String>,
    )

    /** Bundled JNI shared library digest allowlist and scratch unpack behavior. */
    public data class NativeLibraries(
        public val startupScratchUnpack: Boolean = false,
        public val bundledLoadAllowed: List<BundledLibrary> = emptyList(),
    )

    /** Single modeled native shared library allowed to load from the verified subject archive. */
    @Serializable
    public data class BundledLibrary(
        public val entryPath: String,
        public val sha256: String,
        public val jniSummaryCatalogId: String,
    )

    /** Whole-process, denied, and steady-state-droppable effect ceilings. */
    public data class ProcessEffects(
        public val required: List<JvmEffect>,
        public val absentAndDenied: List<JvmEffect>,
        public val steadyStatePostStartupDrop: List<JvmEffect>,
    ) {
        init {
            val requiredDeniedOverlap = required.intersect(absentAndDenied.toSet())
            if (requiredDeniedOverlap.isNotEmpty()) {
                throw invalidConfig("processEffects.required overlaps absentAndDenied: $requiredDeniedOverlap")
            }
            val deniedDropOverlap = absentAndDenied.intersect(steadyStatePostStartupDrop.toSet())
            if (deniedDropOverlap.isNotEmpty()) {
                throw invalidConfig("processEffects.absentAndDenied overlaps steadyStatePostStartupDrop: $deniedDropOverlap")
            }
        }

        /** Derives the active Landlock/Seccomp write profile from filesystem mutation reachability. */
        public val writeProfile: WriteProfile
            get() =
                if (JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE in absentAndDenied) {
                    WriteProfile.W0
                } else if (JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE in steadyStatePostStartupDrop) {
                    WriteProfile.W1
                } else {
                    WriteProfile.W2
                }
    }

    /** Per-handler capability enclave computed via bean-scoped local RTA. */
    public data class ScopedEntrypoint(
        public val id: String,
        public val triggerType: TriggerType,
        public val executionModel: ExecutionModel,
        public val handlerEffects: List<JvmEffect>,
        public val envelopeEffects: List<JvmEffect>,
        public val deniedEffects: List<JvmEffect>,
    ) {
        init {
            val handlerDeniedOverlap = handlerEffects.intersect(deniedEffects.toSet())
            if (handlerDeniedOverlap.isNotEmpty()) {
                throw invalidConfig("scopedEntrypoint '$id' handlerEffects overlaps deniedEffects: $handlerDeniedOverlap")
            }
            val envelopeDeniedOverlap = envelopeEffects.intersect(deniedEffects.toSet())
            if (envelopeDeniedOverlap.isNotEmpty()) {
                throw invalidConfig("scopedEntrypoint '$id' envelopeEffects overlaps deniedEffects: $envelopeDeniedOverlap")
            }
        }
    }

    /** Signed audit metadata for active escape waivers and optional evaluation date. */
    public data class Audit(
        public val appliedWaivers: List<AppliedWaiver> = emptyList(),
        public val referenceDateUtc: String? = null,
        public val boundedLibraryEscapes: List<String> = emptyList(),
        public val appliedLibrarySummaries: List<AppliedLibrarySummary> = emptyList(),
    )

    /** Summary of an applied build-time waiver committed inside `sbob-jvm.yaml`. */
    public data class AppliedWaiver(
        public val id: String,
        public val sha256: String,
        public val expiresOnUtc: String? = null,
        /** Sorted native method signatures covered by a class-wide or prefix waiver (empty for exact waivers). */
        public val coveredMethods: List<String> = emptyList(),
    )

    /** Audit record of a coordinate-matched library capability summary applied during static analysis. */
    public data class AppliedLibrarySummary(
        public val id: String,
        public val module: String,
        public val matchedJar: String,
        public val matchedVersion: String? = null,
        public val ceilingEffects: List<JvmEffect> = emptyList(),
        public val steadyStateEffects: List<JvmEffect> = emptyList(),
        public val cappedEffects: List<JvmEffect> = emptyList(),
        public val sha256: String,
    )

    /** Encodes this profile into deterministic YAML. */
    public fun toYaml(): String = SbobJvmProfileCodec.toYaml(this)

    public companion object {
        public const val SCHEMA_VERSION: String = "1.7.0"

        public val DEFAULT_HIDDEN_CLASS_CALLERS: List<String> = listOf(
            "java/lang/invoke/InnerClassLambdaMetafactory",
            "java/lang/invoke/InvokerBytecodeGenerator",
            "java/lang/invoke/BoundMethodHandle\$Factory",
            "java/lang/invoke/MethodHandleImpl\$BindCaller",
            "java/lang/invoke/MethodHandleProxies",
            "java/lang/invoke/StringConcatFactory",
            "java/lang/invoke/SwitchBootstraps",
            "jdk/internal/reflect/MethodHandleAccessorFactory",
        )

        /** Parses a `sbob-jvm.yaml` payload with fail-closed validation. */
        public fun fromYaml(yaml: String): SbobJvmProfile = SbobJvmProfileCodec.fromYaml(yaml)
    }
}

internal object SbobJvmProfileCodec {
    private val ROOT_KEYS =
        setOf(
            "schemaVersion",
            "runtimeKind",
            "subject",
            "runtimeInvariants",
            "classUniverse",
            "jdkModules",
            "nativeLibraries",
            "processEffects",
            "environmentContract",
            "scopedEntrypoints",
            "audit",
        )
    private val SUBJECT_KEYS =
        setOf(
            "jarName",
            "containerJarPath",
            "nativeBinaryPath",
            "unsealedArchiveSha256",
            "canonicalContentSha256",
            "entryClass",
            "frameworkMetadata",
            "analysisJdk",
        )
    private val ANALYSIS_JDK_KEYS = setOf("version", "os", "arch")
    private val INVARIANTS_KEYS =
        setOf(
            "requiredRuntimeProperties",
            "runtimePropertiesResourcePaths",
            "forbidJvmAotAndAppCdsCache",
            "allowedPackagingLayouts",
            "requireReadOnlyAppRootMount",
            "landlockTsyncPolicy",
            "requirePerfDataDisabled",
            "profilePolicy",
            "compiledActiveProfiles",
            "forbidExternalLoaderPath",
            "forbidFileLoggingOverride",
            "minClassfileMajor",
            "maxClassfileMajor",
            "requiresPreviewFeatures",
            "requiresNativeAccess",
            "forbidImplicitJvmEnvOptions",
        )
    private val ENV_KEYS =
        setOf(
            "appEnvVars",
            "libraryEnvVars",
            "hasUnresolvedEnvLookup",
            "readsFullEnvironmentMap",
            "appSystemProperties",
            "librarySystemProperties",
            "hasUnresolvedSystemPropertyLookup",
            "readsFullSystemProperties",
        )
    private val CLASS_UNIVERSE_KEYS =
        setOf(
            "loaderDigestPath",
            "loaderDigestSha256",
            "allowlistPath",
            "allowlistSha256",
            "proxyAllowlistPath",
            "proxyAllowlistSha256",
            "phase0PreInitClasses",
            "hiddenClassLambdaHosts",
            "allowedJdkHiddenClassCallers",
        )
    private val JDK_MODULES_KEYS = setOf("appJdkModules", "jlinkModules")
    private val NATIVE_LIBS_KEYS = setOf("startupScratchUnpack", "bundledLoadAllowed")
    private val BUNDLED_LIB_KEYS = setOf("entryPath", "sha256", "jniSummaryCatalogId")
    private val PROCESS_EFFECTS_KEYS = setOf("required", "absentAndDenied", "steadyStatePostStartupDrop")
    private val SCOPED_KEYS =
        setOf(
            "id",
            "triggerType",
            "executionModel",
            "handlerEffects",
            "envelopeEffects",
            "deniedEffects",
        )
    private val AUDIT_KEYS = setOf("appliedWaivers", "referenceDateUtc", "boundedLibraryEscapes", "appliedLibrarySummaries")
    private val APPLIED_WAIVER_KEYS = setOf("id", "sha256", "expiresOnUtc", "coveredMethods")
    private val APPLIED_SUMMARY_KEYS =
        setOf(
            "id",
            "module",
            "matchedJar",
            "matchedVersion",
            "ceilingEffects",
            "steadyStateEffects",
            "cappedEffects",
            "sha256",
        )

    fun toYaml(profile: SbobJvmProfile): String = YamlSupport.dumpYaml(encodeRoot(profile))

    fun fromYaml(yaml: String): SbobJvmProfile {
        val root = YamlSupport.loadRootMap(yaml, "sbob-jvm.yaml")
        root.requireAllowedKeys(ROOT_KEYS, "sbob-jvm.yaml")
        return SbobJvmProfile(
            schemaVersion = root.requireString("schemaVersion", "sbob-jvm.yaml"),
            runtimeKind = enumValue(root.requireString("runtimeKind", "sbob-jvm.yaml")),
            subject = decodeSubject(requireSection(root, "subject")),
            runtimeInvariants = decodeInvariants(root.optionalMap("runtimeInvariants")),
            classUniverse = decodeClassUniverse(requireSection(root, "classUniverse")),
            jdkModules = decodeJdkModules(requireSection(root, "jdkModules")),
            nativeLibraries = decodeNativeLibraries(root.optionalMap("nativeLibraries")),
            processEffects = decodeProcessEffects(requireSection(root, "processEffects")),
            environmentContract = decodeEnvironmentContract(root.optionalMap("environmentContract")),
            scopedEntrypoints = root.optionalMapList("scopedEntrypoints").map(::decodeScoped),
            audit = decodeAudit(root.optionalMap("audit")),
        )
    }

    private fun requireSection(
        root: Map<String, Any?>,
        key: String,
    ): Map<String, Any?> = root.optionalMap(key) ?: throw invalidConfig("Missing '$key' in sbob-jvm.yaml")

    private fun encodeRoot(profile: SbobJvmProfile): Map<String, Any?> {
        val out = linkedMapOf<String, Any?>()
        out["schemaVersion"] = profile.schemaVersion
        out["runtimeKind"] = profile.runtimeKind.name
        out["subject"] = encodeSubject(profile.subject)
        out["runtimeInvariants"] = encodeInvariants(profile.runtimeInvariants)
        out["classUniverse"] = encodeClassUniverse(profile.classUniverse)
        out["jdkModules"] = encodeJdkModules(profile.jdkModules)
        out["nativeLibraries"] = encodeNativeLibraries(profile.nativeLibraries)
        out["processEffects"] = encodeProcessEffects(profile.processEffects)
        if (!profile.environmentContract.isEmpty()) {
            out["environmentContract"] = encodeEnvironmentContract(profile.environmentContract)
        }
        out["scopedEntrypoints"] = profile.scopedEntrypoints.map(::encodeScoped)
        out["audit"] = encodeAudit(profile.audit)
        return out
    }

    private fun encodeSubject(subject: SbobJvmProfile.Subject): Map<String, Any?> {
        val out = linkedMapOf<String, Any?>()
        out["jarName"] = subject.jarName
        subject.containerJarPath?.let { out["containerJarPath"] = it }
        subject.nativeBinaryPath?.let { out["nativeBinaryPath"] = it }
        out["unsealedArchiveSha256"] = subject.unsealedArchiveSha256
        out["canonicalContentSha256"] = subject.canonicalContentSha256
        out["entryClass"] = subject.entryClass
        if (subject.frameworkMetadata.isNotEmpty()) {
            out["frameworkMetadata"] = subject.frameworkMetadata.toSortedMap()
        }
        out["analysisJdk"] = mapOf(
            "version" to subject.analysisJdk.version,
            "os" to subject.analysisJdk.os,
            "arch" to subject.analysisJdk.arch,
        )
        return out
    }

    private fun encodeInvariants(inv: SbobJvmProfile.RuntimeInvariants): Map<String, Any?> {
        val out = linkedMapOf<String, Any?>()
        if (inv.requiredRuntimeProperties.isNotEmpty()) {
            out["requiredRuntimeProperties"] = inv.requiredRuntimeProperties.toSortedMap()
        }
        if (inv.runtimePropertiesResourcePaths.isNotEmpty()) {
            out["runtimePropertiesResourcePaths"] = inv.runtimePropertiesResourcePaths
        }
        out["forbidJvmAotAndAppCdsCache"] = inv.forbidJvmAotAndAppCdsCache
        out["allowedPackagingLayouts"] = inv.allowedPackagingLayouts.map { it.name }
        out["requireReadOnlyAppRootMount"] = inv.requireReadOnlyAppRootMount
        out["landlockTsyncPolicy"] = inv.landlockTsyncPolicy.name
        out["requirePerfDataDisabled"] = inv.requirePerfDataDisabled
        out["profilePolicy"] = inv.profilePolicy.name
        out["compiledActiveProfiles"] = inv.compiledActiveProfiles
        out["forbidExternalLoaderPath"] = inv.forbidExternalLoaderPath
        out["forbidFileLoggingOverride"] = inv.forbidFileLoggingOverride
        inv.minClassfileMajor?.let { out["minClassfileMajor"] = it }
        inv.maxClassfileMajor?.let { out["maxClassfileMajor"] = it }
        if (inv.requiresPreviewFeatures) {
            out["requiresPreviewFeatures"] = true
        }
        if (inv.requiresNativeAccess) {
            out["requiresNativeAccess"] = true
        }
        if (inv.forbidImplicitJvmEnvOptions) {
            out["forbidImplicitJvmEnvOptions"] = true
        }
        return out
    }

    internal fun encodeEnvironmentContract(env: SbobJvmProfile.EnvironmentContract): Map<String, Any?> {
        val out = linkedMapOf<String, Any?>()
        if (env.appEnvVars.isNotEmpty()) out["appEnvVars"] = env.appEnvVars.sorted()
        if (env.libraryEnvVars.isNotEmpty()) out["libraryEnvVars"] = env.libraryEnvVars.sorted()
        if (env.hasUnresolvedEnvLookup) out["hasUnresolvedEnvLookup"] = true
        if (env.readsFullEnvironmentMap) out["readsFullEnvironmentMap"] = true
        if (env.appSystemProperties.isNotEmpty()) out["appSystemProperties"] = env.appSystemProperties.sorted()
        if (env.librarySystemProperties.isNotEmpty()) out["librarySystemProperties"] = env.librarySystemProperties.sorted()
        if (env.hasUnresolvedSystemPropertyLookup) out["hasUnresolvedSystemPropertyLookup"] = true
        if (env.readsFullSystemProperties) out["readsFullSystemProperties"] = true
        return out
    }

    internal fun decodeEnvironmentContract(map: Map<String, Any?>?): SbobJvmProfile.EnvironmentContract {
        if (map == null) {
            return SbobJvmProfile.EnvironmentContract()
        }
        map.requireAllowedKeys(ENV_KEYS, "environmentContract")
        return SbobJvmProfile.EnvironmentContract(
            appEnvVars = map.optionalStringList("appEnvVars"),
            libraryEnvVars = map.optionalStringList("libraryEnvVars"),
            hasUnresolvedEnvLookup = map.optionalBoolean("hasUnresolvedEnvLookup") ?: false,
            readsFullEnvironmentMap = map.optionalBoolean("readsFullEnvironmentMap") ?: false,
            appSystemProperties = map.optionalStringList("appSystemProperties"),
            librarySystemProperties = map.optionalStringList("librarySystemProperties"),
            hasUnresolvedSystemPropertyLookup = map.optionalBoolean("hasUnresolvedSystemPropertyLookup") ?: false,
            readsFullSystemProperties = map.optionalBoolean("readsFullSystemProperties") ?: false,
        )
    }

    internal fun encodeBundledLibraries(libs: List<SbobJvmProfile.BundledLibrary>): List<Map<String, Any?>> =
        libs.map { lib ->
            linkedMapOf(
                "entryPath" to lib.entryPath,
                "sha256" to lib.sha256,
                "jniSummaryCatalogId" to lib.jniSummaryCatalogId,
            )
        }

    internal fun decodeBundledLibraries(entries: List<Map<String, Any?>>): List<SbobJvmProfile.BundledLibrary> =
        entries.map { entry ->
            entry.requireAllowedKeys(BUNDLED_LIB_KEYS, "bundledLoadAllowed")
            SbobJvmProfile.BundledLibrary(
                entryPath = entry.requireString("entryPath", "bundledLoadAllowed"),
                sha256 = requireValidHash(entry.requireString("sha256", "bundledLoadAllowed"), "bundledLoadAllowed.sha256"),
                jniSummaryCatalogId = entry.requireString("jniSummaryCatalogId", "bundledLoadAllowed"),
            )
        }

    private fun encodeClassUniverse(universe: SbobJvmProfile.ClassUniverse): Map<String, Any?> =
        linkedMapOf(
            "loaderDigestPath" to universe.loaderDigestPath,
            "loaderDigestSha256" to universe.loaderDigestSha256,
            "allowlistPath" to universe.allowlistPath,
            "allowlistSha256" to universe.allowlistSha256,
            "proxyAllowlistPath" to universe.proxyAllowlistPath,
            "proxyAllowlistSha256" to universe.proxyAllowlistSha256,
            "phase0PreInitClasses" to universe.phase0PreInitClasses,
            "hiddenClassLambdaHosts" to universe.hiddenClassLambdaHosts,
            "allowedJdkHiddenClassCallers" to universe.allowedJdkHiddenClassCallers,
        )

    private fun encodeJdkModules(modules: SbobJvmProfile.JdkModules): Map<String, Any?> =
        linkedMapOf(
            "appJdkModules" to modules.appJdkModules,
            "jlinkModules" to modules.jlinkModules,
        )

    private fun encodeNativeLibraries(libs: SbobJvmProfile.NativeLibraries): Map<String, Any?> =
        linkedMapOf(
            "startupScratchUnpack" to libs.startupScratchUnpack,
            "bundledLoadAllowed" to encodeBundledLibraries(libs.bundledLoadAllowed),
        )

    private fun encodeProcessEffects(effects: SbobJvmProfile.ProcessEffects): Map<String, Any?> =
        linkedMapOf(
            "required" to effects.required.map { it.name },
            "absentAndDenied" to effects.absentAndDenied.map { it.name },
            "steadyStatePostStartupDrop" to effects.steadyStatePostStartupDrop.map { it.name },
        )

    private fun encodeScoped(scoped: SbobJvmProfile.ScopedEntrypoint): Map<String, Any?> =
        linkedMapOf(
            "id" to scoped.id,
            "triggerType" to scoped.triggerType.name,
            "executionModel" to scoped.executionModel.name,
            "handlerEffects" to scoped.handlerEffects.map { it.name },
            "envelopeEffects" to scoped.envelopeEffects.map { it.name },
            "deniedEffects" to scoped.deniedEffects.map { it.name },
        )

    private fun encodeAudit(audit: SbobJvmProfile.Audit): Map<String, Any?> {
        val out = linkedMapOf<String, Any?>()
        out["appliedWaivers"] = audit.appliedWaivers.map(::encodeAppliedWaiver)
        // Reproducibility contract: omit referenceDateUtc when appliedWaivers is empty unless explicitly set.
        if (audit.referenceDateUtc != null && (audit.appliedWaivers.isNotEmpty() || audit.referenceDateUtc.isNotEmpty())) {
            out["referenceDateUtc"] = audit.referenceDateUtc
        }
        if (audit.boundedLibraryEscapes.isNotEmpty()) {
            out["boundedLibraryEscapes"] = audit.boundedLibraryEscapes
        }
        if (audit.appliedLibrarySummaries.isNotEmpty()) {
            out["appliedLibrarySummaries"] = audit.appliedLibrarySummaries.map(::encodeAppliedLibrarySummary)
        }
        return out
    }

    private fun encodeAppliedLibrarySummary(summary: SbobJvmProfile.AppliedLibrarySummary): Map<String, Any?> {
        val out = linkedMapOf<String, Any?>("id" to summary.id, "module" to summary.module, "matchedJar" to summary.matchedJar)
        summary.matchedVersion?.let { out["matchedVersion"] = it }
        out["ceilingEffects"] = summary.ceilingEffects.map { it.name }
        out["steadyStateEffects"] = summary.steadyStateEffects.map { it.name }
        if (summary.cappedEffects.isNotEmpty()) {
            out["cappedEffects"] = summary.cappedEffects.map { it.name }
        }
        out["sha256"] = summary.sha256
        return out
    }

    private fun encodeAppliedWaiver(waiver: SbobJvmProfile.AppliedWaiver): Map<String, Any?> {
        val out = linkedMapOf<String, Any?>("id" to waiver.id, "sha256" to waiver.sha256)
        waiver.expiresOnUtc?.let { out["expiresOnUtc"] = it }
        if (waiver.coveredMethods.isNotEmpty()) {
            out["coveredMethods"] = waiver.coveredMethods.sorted()
        }
        return out
    }

    private fun decodeSubject(map: Map<String, Any?>): SbobJvmProfile.Subject {
        map.requireAllowedKeys(SUBJECT_KEYS, "subject")
        val jdkMap = map.optionalMap("analysisJdk")
            ?: throw invalidConfig("Missing 'analysisJdk' in sbob-jvm.yaml")
        jdkMap.requireAllowedKeys(ANALYSIS_JDK_KEYS, "analysisJdk")
        return SbobJvmProfile.Subject(
            jarName = map.requireString("jarName", "subject"),
            containerJarPath = map.optionalString("containerJarPath"),
            nativeBinaryPath = map.optionalString("nativeBinaryPath"),
            unsealedArchiveSha256 = requireValidHash(map.requireString("unsealedArchiveSha256", "subject"), "unsealedArchiveSha256"),
            canonicalContentSha256 = requireValidHash(map.requireString("canonicalContentSha256", "subject"), "canonicalContentSha256"),
            entryClass = map.requireString("entryClass", "subject"),
            frameworkMetadata = map.optionalStringMap("frameworkMetadata"),
            analysisJdk = SbobJvmProfile.AnalysisJdk(
                version = jdkMap.requireString("version", "analysisJdk"),
                os = jdkMap.requireString("os", "analysisJdk"),
                arch = jdkMap.requireString("arch", "analysisJdk"),
            ),
        )
    }

    private fun decodeInvariants(map: Map<String, Any?>?): SbobJvmProfile.RuntimeInvariants {
        if (map == null) {
            return SbobJvmProfile.RuntimeInvariants()
        }
        map.requireAllowedKeys(INVARIANTS_KEYS, "runtimeInvariants")
        val layouts =
            if ("allowedPackagingLayouts" in map && map["allowedPackagingLayouts"] != null) {
                map.optionalStringList("allowedPackagingLayouts").map { enumValue<PackagingLayout>(it) }
            } else {
                listOf(PackagingLayout.FAT_JAR)
            }
        val tsync = map.optionalString("landlockTsyncPolicy")?.let { enumValue<LandlockTsyncPolicy>(it) }
            ?: LandlockTsyncPolicy.REQUIRE_TSYNC_FOR_PATH_SCOPED_K1
        val policy = map.optionalString("profilePolicy")?.let { enumValue<ProfilePolicy>(it) }
            ?: ProfilePolicy.CONFIG_ONLY
        return SbobJvmProfile.RuntimeInvariants(
            requiredRuntimeProperties = map.optionalStringMap("requiredRuntimeProperties"),
            runtimePropertiesResourcePaths = map.optionalStringList("runtimePropertiesResourcePaths"),
            forbidJvmAotAndAppCdsCache = map.boolOr("forbidJvmAotAndAppCdsCache", true),
            allowedPackagingLayouts = layouts,
            requireReadOnlyAppRootMount = map.boolOr("requireReadOnlyAppRootMount", true),
            landlockTsyncPolicy = tsync,
            requirePerfDataDisabled = map.boolOr("requirePerfDataDisabled", true),
            profilePolicy = policy,
            compiledActiveProfiles = map.optionalStringList("compiledActiveProfiles"),
            forbidExternalLoaderPath = map.boolOr("forbidExternalLoaderPath", true),
            forbidFileLoggingOverride = map.boolOr("forbidFileLoggingOverride", true),
            minClassfileMajor = map.optionalInt("minClassfileMajor"),
            maxClassfileMajor = map.optionalInt("maxClassfileMajor"),
            requiresPreviewFeatures = map.boolOr("requiresPreviewFeatures", false),
            requiresNativeAccess = map.boolOr("requiresNativeAccess", false),
            forbidImplicitJvmEnvOptions = map.boolOr("forbidImplicitJvmEnvOptions", false),
        )
    }

    private fun Map<String, Any?>.boolOr(
        key: String,
        default: Boolean,
    ): Boolean = optionalBoolean(key) ?: default

    private fun decodeClassUniverse(map: Map<String, Any?>): SbobJvmProfile.ClassUniverse {
        map.requireAllowedKeys(CLASS_UNIVERSE_KEYS, "classUniverse")
        return SbobJvmProfile.ClassUniverse(
            loaderDigestPath = map.optionalString("loaderDigestPath") ?: "META-INF/sbob/sbob-loader.sha256",
            loaderDigestSha256 = requireValidHash(map.requireString("loaderDigestSha256", "classUniverse"), "loaderDigestSha256"),
            allowlistPath = map.optionalString("allowlistPath") ?: "META-INF/sbob/sbob-classes.allow",
            allowlistSha256 = requireValidHash(map.requireString("allowlistSha256", "classUniverse"), "allowlistSha256"),
            proxyAllowlistPath = map.optionalString("proxyAllowlistPath") ?: "META-INF/sbob/sbob-proxies.allow",
            proxyAllowlistSha256 = requireValidHash(map.requireString("proxyAllowlistSha256", "classUniverse"), "proxyAllowlistSha256"),
            phase0PreInitClasses = map.optionalStringList("phase0PreInitClasses"),
            hiddenClassLambdaHosts = map.optionalStringList("hiddenClassLambdaHosts"),
            allowedJdkHiddenClassCallers =
                if ("allowedJdkHiddenClassCallers" in map && map["allowedJdkHiddenClassCallers"] != null) {
                    map.optionalStringList("allowedJdkHiddenClassCallers")
                } else {
                    SbobJvmProfile.DEFAULT_HIDDEN_CLASS_CALLERS
                },
        )
    }

    private fun decodeJdkModules(map: Map<String, Any?>): SbobJvmProfile.JdkModules {
        map.requireAllowedKeys(JDK_MODULES_KEYS, "jdkModules")
        return SbobJvmProfile.JdkModules(
            appJdkModules = map.optionalStringList("appJdkModules"),
            jlinkModules = map.optionalStringList("jlinkModules"),
        )
    }

    private fun decodeNativeLibraries(map: Map<String, Any?>?): SbobJvmProfile.NativeLibraries {
        if (map == null) {
            return SbobJvmProfile.NativeLibraries()
        }
        map.requireAllowedKeys(NATIVE_LIBS_KEYS, "nativeLibraries")
        return SbobJvmProfile.NativeLibraries(
            startupScratchUnpack = map.optionalBoolean("startupScratchUnpack") ?: false,
            bundledLoadAllowed = decodeBundledLibraries(map.optionalMapList("bundledLoadAllowed")),
        )
    }

    private fun decodeProcessEffects(map: Map<String, Any?>): SbobJvmProfile.ProcessEffects {
        map.requireAllowedKeys(PROCESS_EFFECTS_KEYS, "processEffects")
        return SbobJvmProfile.ProcessEffects(
            required = map.requireStringList("required", "processEffects").map { enumValue<JvmEffect>(it) },
            absentAndDenied = map.requireStringList("absentAndDenied", "processEffects").map { enumValue<JvmEffect>(it) },
            steadyStatePostStartupDrop = map.optionalStringList("steadyStatePostStartupDrop").map { enumValue<JvmEffect>(it) },
        )
    }

    private fun decodeScoped(map: Map<String, Any?>): SbobJvmProfile.ScopedEntrypoint {
        map.requireAllowedKeys(SCOPED_KEYS, "scopedEntrypoints")
        return SbobJvmProfile.ScopedEntrypoint(
            id = map.requireString("id", "scopedEntrypoints"),
            triggerType = enumValue(map.requireString("triggerType", "scopedEntrypoints")),
            executionModel = enumValue(map.requireString("executionModel", "scopedEntrypoints")),
            handlerEffects = map.optionalStringList("handlerEffects").map { enumValue<JvmEffect>(it) },
            envelopeEffects = map.optionalStringList("envelopeEffects").map { enumValue<JvmEffect>(it) },
            deniedEffects = map.optionalStringList("deniedEffects").map { enumValue<JvmEffect>(it) },
        )
    }

    private fun decodeAudit(map: Map<String, Any?>?): SbobJvmProfile.Audit {
        if (map == null) {
            return SbobJvmProfile.Audit()
        }
        map.requireAllowedKeys(AUDIT_KEYS, "audit")
        val waivers = map.optionalMapList("appliedWaivers").map { entry ->
            entry.requireAllowedKeys(APPLIED_WAIVER_KEYS, "appliedWaivers")
            SbobJvmProfile.AppliedWaiver(
                id = entry.requireString("id", "appliedWaivers"),
                sha256 = requireValidHash(entry.requireString("sha256", "appliedWaivers"), "appliedWaivers.sha256"),
                expiresOnUtc = entry.optionalString("expiresOnUtc"),
                coveredMethods = entry.optionalStringList("coveredMethods"),
            )
        }
        val summaries = map.optionalMapList("appliedLibrarySummaries").map(::decodeAppliedLibrarySummary)
        return SbobJvmProfile.Audit(
            appliedWaivers = waivers,
            referenceDateUtc = map.optionalString("referenceDateUtc"),
            boundedLibraryEscapes = map.optionalStringList("boundedLibraryEscapes"),
            appliedLibrarySummaries = summaries,
        )
    }

    private fun decodeAppliedLibrarySummary(entry: Map<String, Any?>): SbobJvmProfile.AppliedLibrarySummary {
        entry.requireAllowedKeys(APPLIED_SUMMARY_KEYS, "appliedLibrarySummaries")
        return SbobJvmProfile.AppliedLibrarySummary(
            id = entry.requireString("id", "appliedLibrarySummaries"),
            module = entry.requireString("module", "appliedLibrarySummaries"),
            matchedJar = entry.requireString("matchedJar", "appliedLibrarySummaries"),
            matchedVersion = entry.optionalString("matchedVersion"),
            ceilingEffects = entry.optionalStringList("ceilingEffects").map { enumValue<JvmEffect>(it) },
            steadyStateEffects = entry.optionalStringList("steadyStateEffects").map { enumValue<JvmEffect>(it) },
            cappedEffects = entry.optionalStringList("cappedEffects").map { enumValue<JvmEffect>(it) },
            sha256 = requireValidHash(entry.requireString("sha256", "appliedLibrarySummaries"), "appliedLibrarySummaries.sha256"),
        )
    }

    private fun requireValidHash(
        value: String,
        field: String,
    ): String {
        if (!Sha256.isValidHex(value)) {
            throw invalidConfig("Invalid SHA-256 hex digest in '$field': expected 64 lowercase hex chars")
        }
        return value
    }

    private inline fun <reified E : Enum<E>> enumValue(raw: String): E {
        val typeName = E::class.simpleName ?: "enum"
        return enumValues<E>().firstOrNull { it.name == raw }
            ?: throw invalidConfig("Unsupported $typeName value '$raw'")
    }
}
