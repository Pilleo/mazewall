package io.mazewall.sbob.core.internal

import io.mazewall.sbob.core.ClasspathUniverse
import io.mazewall.sbob.core.GeneratorOptions
import io.mazewall.sbob.core.GeneratorResult
import io.mazewall.sbob.schema.JvmEffect
import io.mazewall.sbob.schema.RuntimeKind
import io.mazewall.sbob.schema.RuntimeProfileCodec
import io.mazewall.sbob.schema.RuntimeProfileDocument
import io.mazewall.sbob.schema.SbobJvmProfile
import io.mazewall.sbob.schema.SbobPatternRenderer
import io.mazewall.sbob.schema.SbobSealManifest
import io.mazewall.sbob.schema.Sha256
import java.nio.charset.StandardCharsets

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Projects validated static analysis results into deterministic SBoB v0.4.0 outputs
 * (`sbob.base.yaml`, `sbob-jvm.yaml`, allowlists, loader digests, and `sbob-seal.yaml`).
 */
internal object RuntimeProfileProjector {
    private data class CompanionDigests(
        val loaderDigestSha256: String,
        val allowlistSha256: String,
        val proxyAllowlistSha256: String,
    )

    fun project(
        universe: ClasspathUniverse,
        options: GeneratorOptions,
        contract: ContractValidator.ValidatedContract,
        jdkIndex: JdkRuntimeIndex,
        aotGraph: AotBeanGraphExtractor.ExtractedAotGraph,
        outcome: RtaCallGraphEngine.AnalysisOutcome,
        audit: UnsoundnessGuard.VerifiedAudit,
        scopedEntrypoints: List<SbobJvmProfile.ScopedEntrypoint>,
        jdkModules: SbobJvmProfile.JdkModules,
        appliedLibrarySummaries: List<SbobJvmProfile.AppliedLibrarySummary> = emptyList(),
    ): GeneratorResult {
        val classesAllow = formatSortedLines(outcome.callGraph.reachableClasses)
        val proxiesAllow = formatProxyTuples(outcome.callGraph.dynamicProxyTuples)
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
                contract = contract,
                jdkIndex = jdkIndex,
                outcome = outcome,
                audit = audit,
                scopedEntrypoints = scopedEntrypoints,
                jdkModules = jdkModules,
                digests = digests,
                appliedLibrarySummaries = appliedLibrarySummaries,
            )
        val jvmBytes = jvmProfile.toYaml().toByteArray(StandardCharsets.UTF_8)
        val jvmProfileSha256 = Sha256.hex(jvmBytes)

        val baseProfile =
            buildBaseProfile(
                universe = universe,
                options = options,
                contract = contract,
                aotGraph = aotGraph,
                outcome = outcome,
                waiverCount = audit.appliedWaivers.size,
                jvmProfileSha256 = jvmProfileSha256,
            )
        val baseBytes = RuntimeProfileCodec.toYaml(baseProfile).toByteArray(StandardCharsets.UTF_8)

        val sealManifest =
            SbobSealManifest(
                subject =
                    SbobSealManifest.Subject(
                        jarName = universe.jarName,
                        canonicalContentSha256 = universe.canonicalContentSha256,
                    ),
                artifacts =
                    listOf(
                        artifact(SbobSealManifest.PATH_BASE_YAML, baseBytes),
                        artifact(SbobSealManifest.PATH_JVM_YAML, jvmBytes),
                        artifact(SbobSealManifest.PATH_CLASSES_ALLOW, classesBytes),
                        artifact(SbobSealManifest.PATH_PROXIES_ALLOW, proxiesBytes),
                        artifact(SbobSealManifest.PATH_LOADER_SHA256, loaderBytes),
                    ),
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
        contract: ContractValidator.ValidatedContract,
        jdkIndex: JdkRuntimeIndex,
        outcome: RtaCallGraphEngine.AnalysisOutcome,
        audit: UnsoundnessGuard.VerifiedAudit,
        scopedEntrypoints: List<SbobJvmProfile.ScopedEntrypoint>,
        jdkModules: SbobJvmProfile.JdkModules,
        digests: CompanionDigests,
        appliedLibrarySummaries: List<SbobJvmProfile.AppliedLibrarySummary>,
    ): SbobJvmProfile {
        val required = outcome.phaseAEffects.sortedBy { it.ordinal }
        val absent = JvmEffect.entries.filter { it !in outcome.phaseAEffects }
        val drops = outcome.phaseAEffects.filter { it !in outcome.phaseBEffects }.sortedBy { it.ordinal }

        val bundledLibs = universe.nativeLibraryEntries.map { entry ->
            SbobJvmProfile.BundledLibrary(
                entryPath = entry.entryPath,
                sha256 = entry.sha256,
                jniSummaryCatalogId = JniLibraryCatalog.findMatchingCatalogId(entry.entryPath),
            )
        }

        return SbobJvmProfile(
            runtimeKind = universe.runtimeKind,
            subject =
                SbobJvmProfile.Subject(
                    jarName = universe.jarName,
                    containerJarPath = options.containerJarPath,
                    nativeBinaryPath = options.nativeBinaryPath,
                    unsealedArchiveSha256 = universe.unsealedArchiveSha256,
                    canonicalContentSha256 = universe.canonicalContentSha256,
                    springBootVersion = contract.springBootVersion,
                    startClass = contract.startClassInternal,
                    aotInitializer = contract.aotInitializerInternal,
                    analysisJdk =
                        SbobJvmProfile.AnalysisJdk(
                            version = jdkIndex.jdkVersion,
                            os = "linux",
                            arch = options.architectures.firstOrNull() ?: "amd64",
                        ),
                ),
            runtimeInvariants =
                SbobJvmProfile.RuntimeInvariants(
                    allowedPackagingLayouts = listOf(options.packagingLayout),
                    landlockTsyncPolicy = options.landlockTsyncPolicy,
                    profilePolicy = options.profilePolicy,
                    compiledActiveProfiles = options.compiledActiveProfiles.sorted(),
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
        contract: ContractValidator.ValidatedContract,
        aotGraph: AotBeanGraphExtractor.ExtractedAotGraph,
        outcome: RtaCallGraphEngine.AnalysisOutcome,
        waiverCount: Int,
        jvmProfileSha256: String,
    ): RuntimeProfileDocument {
        val name = options.profileName ?: sanitizeProfileName(universe.jarName)
        val annotations = linkedMapOf<String, String>()
        if (options.assertVendor) {
            annotations[RuntimeProfileDocument.ANNOTATION_MANAGED_BY] = "User"
        }
        annotations[RuntimeProfileDocument.ANNOTATION_SPEC_VERSION] = RuntimeProfileDocument.SBOB_SPEC_VERSION
        annotations[RuntimeProfileDocument.ANNOTATION_STATUS] = "completed"
        annotations[RuntimeProfileDocument.ANNOTATION_COMPLETION] = "partial"
        annotations[RuntimeProfileDocument.ANNOTATION_PROVENANCE] =
            if (universe.runtimeKind == RuntimeKind.GRAALVM_NATIVE) "graalvm-native-aot" else "static-aot-rta"
        annotations[RuntimeProfileDocument.ANNOTATION_WAIVER_COUNT] = waiverCount.toString()
        annotations[RuntimeProfileDocument.ANNOTATION_CANONICAL_JAR_SHA256] = universe.canonicalContentSha256
        annotations[RuntimeProfileDocument.ANNOTATION_JVM_PROFILE_SHA256] = jvmProfileSha256

        val endpoints =
            aotGraph.httpEndpoints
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

        return RuntimeProfileDocument(
            metadata =
                RuntimeProfileDocument.Metadata(
                    name = name,
                    labels =
                        linkedMapOf(
                            RuntimeProfileDocument.LABEL_SUBJECT_TYPE to RuntimeProfileDocument.SUBJECT_CONTAINER,
                            RuntimeProfileDocument.LABEL_FRAGMENT_CLASS to "base",
                        ),
                    annotations = annotations,
                ),
            spec =
                RuntimeProfileDocument.Spec(
                    architectures = options.architectures,
                    capabilities = emptyList(),
                    execs =
                        SbobPatternRenderer.renderExecs(
                            layout = options.packagingLayout,
                            jarName = universe.jarName,
                            containerJarPath = options.containerJarPath,
                            launcherMainClass = contract.launcherMainClass,
                            nativeBinaryPath = options.nativeBinaryPath,
                        ),
                    endpoints = endpoints,
                    subtract =
                        SbobPatternRenderer.defaultSubtract(
                            layout = options.packagingLayout,
                            ioUringAbsent = JvmEffect.JVM_EFFECT_IO_URING !in outcome.phaseAEffects,
                        ),
                ),
        )
    }

    private fun artifact(
        path: String,
        bytes: ByteArray,
    ): SbobSealManifest.ArtifactEntry =
        SbobSealManifest.ArtifactEntry(
            path = path,
            role = SbobSealManifest.ROLE_BY_PATH.getValue(path),
            sizeBytes = bytes.size.toLong(),
            sha256 = Sha256.hex(bytes),
        )

    private fun formatSortedLines(items: Collection<String>): String = if (items.isEmpty()) "" else items.sorted().joinToString("\n", postfix = "\n")

    private fun formatProxyTuples(tuples: Set<List<String>>): String {
        if (tuples.isEmpty()) {
            return ""
        }
        return tuples.map { it.joinToString(",") }.sorted().joinToString("\n", postfix = "\n")
    }

    private fun formatLoaderDigests(universe: ClasspathUniverse): String {
        val lines = universe.loaderClassNames.sorted().mapNotNull { internal ->
            val bytes = universe.findClassBytes(internal) ?: return@mapNotNull null
            "${Sha256.hex(bytes)}  $internal.class"
        }
        return if (lines.isEmpty()) "" else lines.joinToString("\n", postfix = "\n")
    }

    private fun sanitizeProfileName(jarName: String): String {
        val stripped = jarName.removeSuffix(".jar").lowercase()
        val clean = stripped.replace(Regex("[^a-z0-9-]"), "-").trim('-')
        return clean.ifEmpty { "spring-boot-app" }
    }
}
