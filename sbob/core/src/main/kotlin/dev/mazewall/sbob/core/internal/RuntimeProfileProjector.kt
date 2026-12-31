package dev.mazewall.sbob.core.internal

import dev.mazewall.sbob.core.ClasspathUniverse
import dev.mazewall.sbob.core.FrameworkContribution
import dev.mazewall.sbob.core.GeneratorOptions
import dev.mazewall.sbob.core.GeneratorResult
import dev.mazewall.sbob.core.SnapshotUniverse
import dev.mazewall.sbob.schema.JvmEffect
import dev.mazewall.sbob.schema.RuntimeKind
import dev.mazewall.sbob.schema.RuntimeProfileCodec
import dev.mazewall.sbob.schema.RuntimeProfileDocument
import dev.mazewall.sbob.schema.SbobJvmProfile
import dev.mazewall.sbob.schema.Sha256
import java.nio.charset.StandardCharsets

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Projects validated static analysis results into deterministic SBoB v0.4.0 outputs
 * (`sbob.base.yaml`, `sbob-jvm.yaml`, allowlists, loader digests, and `sbob-seal.yaml`).
 */
internal object RuntimeProfileProjector {
    internal data class ProjectionExtras(
        val appliedLibrarySummaries: List<SbobJvmProfile.AppliedLibrarySummary> = emptyList(),
        val envAndRuntime: EnvAndRuntimeContractScanner.ScanResult? = null,
    )

    private data class CompanionDigests(
        val loaderDigestSha256: String,
        val allowlistSha256: String,
        val proxyAllowlistSha256: String,
    )

    fun project(
        universe: ClasspathUniverse,
        options: GeneratorOptions,
        contribution: FrameworkContribution,
        jdkIndex: JdkRuntimeIndex,
        appGraph: UniversalEntrypointExtractor.ExtractedApplicationGraph,
        outcome: RtaCallGraphEngine.AnalysisOutcome,
        audit: UnsoundnessGuard.VerifiedAudit,
        scopedEntrypoints: List<SbobJvmProfile.ScopedEntrypoint>,
        jdkModules: SbobJvmProfile.JdkModules,
        extras: ProjectionExtras = ProjectionExtras(),
    ): GeneratorResult {
        val classesAllow = ProfileProjectionShared.formatSortedLines(outcome.callGraph.reachableClasses)
        val proxiesAllow = ProfileProjectionShared.formatProxyTuples(outcome.callGraph.dynamicProxyTuples)
        val loaderSha256 = formatLoaderDigests(universe)

        val classesBytes = classesAllow.toByteArray(StandardCharsets.UTF_8)
        val proxiesBytes = proxiesAllow.toByteArray(StandardCharsets.UTF_8)
        val loaderBytes = loaderSha256.toByteArray(StandardCharsets.UTF_8)
        val digests =
            CompanionDigests(
                loaderDigestSha256 = Sha256.hex(loaderBytes),
                allowlistSha256 = Sha256.hex(classesBytes),
                proxyAllowlistSha256 = Sha256.hex(proxiesBytes),
            )

        val jvmProfile =
            buildJvmProfile(
                universe = universe,
                options = options,
                contribution = contribution,
                jdkIndex = jdkIndex,
                outcome = outcome,
                audit = audit,
                scopedEntrypoints = scopedEntrypoints,
                jdkModules = jdkModules,
                digests = digests,
                extras = extras,
            )
        val jvmBytes = jvmProfile.toYaml().toByteArray(StandardCharsets.UTF_8)
        val jvmProfileSha256 = Sha256.hex(jvmBytes)

        val baseProfile =
            buildBaseProfile(
                universe = universe,
                options = options,
                contribution = contribution,
                appGraph = appGraph,
                outcome = outcome,
                waiverCount = audit.appliedWaivers.size,
                jvmProfileSha256 = jvmProfileSha256,
            )
        val baseBytes = RuntimeProfileCodec.toYaml(baseProfile).toByteArray(StandardCharsets.UTF_8)

        val sealManifest =
            ProfileProjectionShared.buildSealManifest(
                jarName = universe.jarName,
                canonicalContentSha256 = universe.canonicalContentSha256,
                baseBytes = baseBytes,
                jvmBytes = jvmBytes,
                classesBytes = classesBytes,
                proxiesBytes = proxiesBytes,
                loaderBytes = loaderBytes,
            )

        return GeneratorResult(
            baseProfile = baseProfile,
            jvmProfile = jvmProfile,
            classesAllow = classesAllow,
            proxiesAllow = proxiesAllow,
            loaderSha256 = loaderSha256,
            sealManifest = sealManifest,
            canonicalContentSha256 = universe.canonicalContentSha256,
            unsealedArchiveSha256 = universe.unsealedArchiveSha256,
            callGraph = outcome.callGraph,
            processEffects = outcome.phaseAEffects,
            steadyStateEffects = outcome.phaseBEffects,
        )
    }

    private fun buildJvmProfile(
        universe: ClasspathUniverse,
        options: GeneratorOptions,
        contribution: FrameworkContribution,
        jdkIndex: JdkRuntimeIndex,
        outcome: RtaCallGraphEngine.AnalysisOutcome,
        audit: UnsoundnessGuard.VerifiedAudit,
        scopedEntrypoints: List<SbobJvmProfile.ScopedEntrypoint>,
        jdkModules: SbobJvmProfile.JdkModules,
        digests: CompanionDigests,
        extras: ProjectionExtras,
    ): SbobJvmProfile {
        val appliedLibrarySummaries = extras.appliedLibrarySummaries
        val envAndRuntime = extras.envAndRuntime
        val required = outcome.phaseAEffects.sortedBy { it.ordinal }
        val absent = JvmEffect.entries.filter { it !in outcome.phaseAEffects }
        val drops = outcome.phaseAEffects.filter { it !in outcome.phaseBEffects }.sortedBy { it.ordinal }

        val bundledLibs = selectBundledLibraries(universe, outcome.callGraph.reachableClasses)

        return SbobJvmProfile(
            runtimeKind = universe.runtimeKind,
            subject =
                SbobJvmProfile.Subject(
                    jarName = universe.jarName,
                    containerJarPath = options.containerJarPath,
                    nativeBinaryPath = options.nativeBinaryPath,
                    unsealedArchiveSha256 = universe.unsealedArchiveSha256,
                    canonicalContentSha256 = universe.canonicalContentSha256,
                    entryClass = contribution.entryClassInternal,
                    frameworkMetadata = contribution.frameworkMetadata,
                    analysisJdk =
                        SbobJvmProfile.AnalysisJdk(
                            version = jdkIndex.jdkVersion,
                            os = "linux",
                            arch = options.architectures.firstOrNull() ?: "amd64",
                        ),
                ),
            runtimeInvariants =
                SbobJvmProfile.RuntimeInvariants(
                    requiredRuntimeProperties = contribution.requiredRuntimeProperties,
                    runtimePropertiesResourcePaths = contribution.runtimePropertiesResourcePaths,
                    allowedPackagingLayouts = listOf(options.packagingLayout),
                    landlockTsyncPolicy = options.landlockTsyncPolicy,
                    profilePolicy = options.profilePolicy,
                    compiledActiveProfiles = options.compiledActiveProfiles.sorted(),
                    minClassfileMajor = envAndRuntime?.minClassfileMajor,
                    maxClassfileMajor = envAndRuntime?.maxClassfileMajor,
                    requiresPreviewFeatures = envAndRuntime?.requiresPreviewFeatures ?: false,
                    requiresNativeAccess = envAndRuntime?.requiresNativeAccess ?: false,
                ),
            classUniverse =
                SbobJvmProfile.ClassUniverse(
                    loaderDigestSha256 = digests.loaderDigestSha256,
                    allowlistSha256 = digests.allowlistSha256,
                    proxyAllowlistSha256 = digests.proxyAllowlistSha256,
                    phase0PreInitClasses = outcome.callGraph.phase0PreInitClasses.sorted(),
                    hiddenClassLambdaHosts = outcome.callGraph.lambdaHostClasses.sorted(),
                    allowedJdkHiddenClassCallers = jdkIndex.allowedJdkHiddenClassCallers,
                ),
            jdkModules = jdkModules,
            nativeLibraries =
                SbobJvmProfile.NativeLibraries(
                    startupScratchUnpack = bundledLibs.isNotEmpty(),
                    bundledLoadAllowed = bundledLibs,
                ),
            processEffects =
                SbobJvmProfile.ProcessEffects(
                    required = required,
                    absentAndDenied = absent,
                    steadyStatePostStartupDrop = drops,
                ),
            environmentContract = envAndRuntime?.environmentContract ?: SbobJvmProfile.EnvironmentContract(),
            scopedEntrypoints = scopedEntrypoints,
            audit =
                SbobJvmProfile.Audit(
                    appliedWaivers = audit.appliedWaivers,
                    referenceDateUtc = audit.effectiveReferenceDateUtc,
                    boundedLibraryEscapes = audit.boundedLibraryEscapes,
                    appliedLibrarySummaries = appliedLibrarySummaries,
                ),
        )
    }

    private fun buildBaseProfile(
        universe: ClasspathUniverse,
        options: GeneratorOptions,
        contribution: FrameworkContribution,
        appGraph: UniversalEntrypointExtractor.ExtractedApplicationGraph,
        outcome: RtaCallGraphEngine.AnalysisOutcome,
        waiverCount: Int,
        jvmProfileSha256: String,
    ): RuntimeProfileDocument {
        val endpoints =
            appGraph.httpEndpoints
                .filter { it.handlerMethod.owner in outcome.callGraph.reachableClasses }
                .groupBy { it.endpointPattern }
                .entries
                .sortedBy { it.key }
                .map { (pattern, list) ->
                    RuntimeProfileDocument.Endpoint(
                        endpoint = pattern,
                        methods = list.flatMap { it.methods }.distinct().sorted(),
                        direction = "inbound",
                    )
                }

        return ProfileProjectionShared.buildBaseProfile(
            ProfileProjectionShared.BaseProfileRequest(
                jarName = universe.jarName,
                canonicalContentSha256 = universe.canonicalContentSha256,
                options = options,
                provenance = if (universe.runtimeKind == RuntimeKind.GRAALVM_NATIVE) "graalvm-native-aot" else "static-aot-rta",
                waiverCount = waiverCount,
                jvmProfileSha256 = jvmProfileSha256,
                defaultProfileName = contribution.defaultProfileName,
                launcherMainClass = contribution.launcherMainClass,
                endpoints = endpoints,
                ioUringAbsent = JvmEffect.JVM_EFFECT_IO_URING !in outcome.phaseAEffects,
                forbiddenJvmArgs = contribution.forbiddenJvmArgs,
            ),
        )
    }

    private fun selectBundledLibraries(
        universe: ClasspathUniverse,
        reachableClasses: Set<String>,
    ): List<SbobJvmProfile.BundledLibrary> {
        val snapshot = universe as? SnapshotUniverse
        val jarsWithClasses =
            snapshot
                ?.classToLibraryJar
                ?.values
                ?.toSet()
                .orEmpty()
        val reachableJars =
            snapshot
                ?.classToLibraryJar
                ?.entries
                ?.filter { (cls, _) -> cls in reachableClasses }
                ?.map { (_, jar) -> jar }
                ?.toSet()
                .orEmpty()
        return universe.nativeLibraryEntries
            .filter { entry ->
                val jarPrefix = entry.entryPath.substringBefore("!/", missingDelimiterValue = "").substringAfterLast('/')
                jarPrefix.isEmpty() || jarPrefix !in jarsWithClasses || jarPrefix in reachableJars
            }.distinctBy { it.entryPath to it.sha256 }
            .sortedWith(compareBy({ it.entryPath }, { it.sha256 }))
            .map { entry ->
                SbobJvmProfile.BundledLibrary(
                    entryPath = entry.entryPath,
                    sha256 = entry.sha256,
                    jniSummaryCatalogId = JniLibraryCatalog.findMatchingCatalogId(entry.entryPath),
                )
            }
    }

    private fun formatLoaderDigests(universe: ClasspathUniverse): String {
        val lines =
            universe.loaderClassNames
                .map { validateInternalClassName(it, "loader class name") }
                .distinct()
                .sorted()
                .mapNotNull { internal ->
                    val bytes = universe.findClassBytes(internal) ?: return@mapNotNull null
                    "${Sha256.hex(bytes)}  $internal.class"
                }
        return if (lines.isEmpty()) "" else lines.joinToString("\n", postfix = "\n")
    }
}
