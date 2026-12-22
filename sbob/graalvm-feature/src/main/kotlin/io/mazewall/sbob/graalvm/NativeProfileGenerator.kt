package io.mazewall.sbob.graalvm

import io.mazewall.sbob.core.ClasspathUniverse
import io.mazewall.sbob.core.GeneratorOptions
import io.mazewall.sbob.core.GeneratorResult
import io.mazewall.sbob.graalvm.internal.GraalBytecodeSinkLookup
import io.mazewall.sbob.schema.JvmEffect
import io.mazewall.sbob.schema.PackagingLayout
import io.mazewall.sbob.schema.RuntimeKind
import io.mazewall.sbob.schema.RuntimeProfileCodec
import io.mazewall.sbob.schema.RuntimeProfileDocument
import io.mazewall.sbob.schema.SbobJvmProfile
import io.mazewall.sbob.schema.SbobPatternRenderer
import io.mazewall.sbob.schema.SbobSealManifest
import io.mazewall.sbob.schema.Sha256
import java.nio.charset.StandardCharsets

// @ref: docs/architecture/proposal-sbob-graalvm-native.md

/**
 * Generates SBoB `0.4.0` companion profiles and seal manifests from a [PointsToGraphSnapshot].
 */
internal object NativeProfileGenerator {
    internal fun generateResult(
        classpathUniverse: ClasspathUniverse,
        snapshot: PointsToGraphSnapshot,
        options: GeneratorOptions = GeneratorOptions(packagingLayout = PackagingLayout.NATIVE_BINARY),
        jdkVersion: String = Runtime.version().feature().toString(),
    ): GeneratorResult {
        val evalDate = GraalBytecodeSinkLookup.validateWaiverDates(options.waivers, options.referenceDateUtc)
        val nativeOptions = options.copy(packagingLayout = PackagingLayout.NATIVE_BINARY)
        val startClass =
            classpathUniverse.mainAttributes["Start-Class"]?.replace('.', '/')
                ?: classpathUniverse.appClassNames.firstOrNull { it.endsWith("Application") }
                ?: "com/acme/NativeApplication"
        val aotInit = "${startClass}__ApplicationContextInitializer"
        val bootVersion = classpathUniverse.mainAttributes["Spring-Boot-Version"] ?: "4.2.0"

        val processEffects = snapshot.processEffects
        val steadyEffects = snapshot.steadyStateEffects
        val classesAllow = formatSortedLines(snapshot.reachableClasses)
        val proxiesAllow = if (snapshot.dynamicProxyTuples.isEmpty()) {
            ""
        } else {
            snapshot.dynamicProxyTuples
                .map { it.joinToString(",") }
                .sorted()
                .joinToString("\n", postfix = "\n")
        }
        val loaderSha = ""

        val classesBytes = classesAllow.toByteArray(StandardCharsets.UTF_8)
        val proxiesBytes = proxiesAllow.toByteArray(StandardCharsets.UTF_8)
        val loaderBytes = loaderSha.toByteArray(StandardCharsets.UTF_8)

        val appliedWaivers = snapshot.appliedWaivers
        val refDateOut = if (appliedWaivers.isNotEmpty() || nativeOptions.referenceDateUtc != null) evalDate.toString() else null

        val context =
            NativeProfileContext(
                classpathUniverse = classpathUniverse,
                options = nativeOptions,
                snapshot = snapshot,
                processEffects = processEffects,
                steadyEffects = steadyEffects,
                startClass = startClass,
                aotInit = aotInit,
                bootVersion = bootVersion,
                jdkVersion = jdkVersion,
                allowSha = Sha256.hex(classesBytes),
                proxySha = Sha256.hex(proxiesBytes),
                loaderSha = Sha256.hex(loaderBytes),
                appliedWaivers = appliedWaivers,
                referenceDateUtc = refDateOut,
            )
        val jvmProfile = buildNativeJvmProfile(context)
        val jvmBytes = jvmProfile.toYaml().toByteArray(StandardCharsets.UTF_8)
        val baseProfile =
            buildNativeBaseProfile(
                classpathUniverse = classpathUniverse,
                options = nativeOptions,
                processEffects = processEffects,
                waiverCount = appliedWaivers.size,
                jvmProfileSha256 = Sha256.hex(jvmBytes),
            )
        val baseBytes = RuntimeProfileCodec.toYaml(baseProfile).toByteArray(StandardCharsets.UTF_8)

        val seal =
            SbobSealManifest(
                subject = SbobSealManifest.Subject(classpathUniverse.jarName, classpathUniverse.canonicalContentSha256),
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
            loaderSha256 = loaderSha,
            sealManifest = seal,
            canonicalContentSha256 = classpathUniverse.canonicalContentSha256,
            unsealedArchiveSha256 = classpathUniverse.unsealedArchiveSha256,
            callGraph = snapshot,
            processEffects = processEffects,
            steadyStateEffects = steadyEffects,
        )
    }

    private data class NativeProfileContext(
        val classpathUniverse: ClasspathUniverse,
        val options: GeneratorOptions,
        val snapshot: PointsToGraphSnapshot,
        val processEffects: Set<JvmEffect>,
        val steadyEffects: Set<JvmEffect>,
        val startClass: String,
        val aotInit: String,
        val bootVersion: String,
        val jdkVersion: String,
        val allowSha: String,
        val proxySha: String,
        val loaderSha: String,
        val appliedWaivers: List<SbobJvmProfile.AppliedWaiver>,
        val referenceDateUtc: String?,
    )

    private fun buildNativeJvmProfile(ctx: NativeProfileContext): SbobJvmProfile {
        val drops = ctx.processEffects.filter { it !in ctx.steadyEffects }.sortedBy { it.ordinal }
        val absent = JvmEffect.entries.filter { it !in ctx.processEffects }
        return SbobJvmProfile(
            runtimeKind = RuntimeKind.GRAALVM_NATIVE,
            subject =
                SbobJvmProfile.Subject(
                    jarName = ctx.classpathUniverse.jarName,
                    nativeBinaryPath = ctx.options.nativeBinaryPath ?: "/app/${ctx.classpathUniverse.jarName}",
                    unsealedArchiveSha256 = ctx.classpathUniverse.unsealedArchiveSha256,
                    canonicalContentSha256 = ctx.classpathUniverse.canonicalContentSha256,
                    springBootVersion = ctx.bootVersion,
                    startClass = ctx.startClass,
                    aotInitializer = ctx.aotInit,
                    analysisJdk =
                        SbobJvmProfile.AnalysisJdk(
                            ctx.jdkVersion,
                            "linux",
                            ctx.options.architectures.firstOrNull() ?: "amd64",
                        ),
                ),
            runtimeInvariants =
                SbobJvmProfile.RuntimeInvariants(
                    allowedPackagingLayouts = listOf(PackagingLayout.NATIVE_BINARY),
                    landlockTsyncPolicy = ctx.options.landlockTsyncPolicy,
                    profilePolicy = ctx.options.profilePolicy,
                    compiledActiveProfiles = ctx.options.compiledActiveProfiles.sorted(),
                ),
            classUniverse =
                SbobJvmProfile.ClassUniverse(
                    loaderDigestSha256 = ctx.loaderSha,
                    allowlistSha256 = ctx.allowSha,
                    proxyAllowlistSha256 = ctx.proxySha,
                    phase0PreInitClasses = ctx.snapshot.phase0PreInitClasses.sorted(),
                    hiddenClassLambdaHosts = ctx.snapshot.lambdaHostClasses.sorted(),
                    allowedJdkHiddenClassCallers = emptyList(),
                ),
            jdkModules = SbobJvmProfile.JdkModules(listOf("java.base"), listOf("java.base")),
            nativeLibraries = SbobJvmProfile.NativeLibraries(startupScratchUnpack = false, bundledLoadAllowed = emptyList()),
            processEffects =
                SbobJvmProfile.ProcessEffects(
                    required = ctx.processEffects.sortedBy { it.ordinal },
                    absentAndDenied = absent,
                    steadyStatePostStartupDrop = drops,
                ),
            audit = SbobJvmProfile.Audit(appliedWaivers = ctx.appliedWaivers, referenceDateUtc = ctx.referenceDateUtc),
        )
    }

    private fun buildNativeBaseProfile(
        classpathUniverse: ClasspathUniverse,
        options: GeneratorOptions,
        processEffects: Set<JvmEffect>,
        waiverCount: Int,
        jvmProfileSha256: String,
    ): RuntimeProfileDocument {
        val annotations = linkedMapOf<String, String>()
        if (options.assertVendor) {
            annotations[RuntimeProfileDocument.ANNOTATION_MANAGED_BY] = "User"
        }
        annotations[RuntimeProfileDocument.ANNOTATION_SPEC_VERSION] = RuntimeProfileDocument.SBOB_SPEC_VERSION
        annotations[RuntimeProfileDocument.ANNOTATION_STATUS] = "completed"
        annotations[RuntimeProfileDocument.ANNOTATION_COMPLETION] = "partial"
        annotations[RuntimeProfileDocument.ANNOTATION_PROVENANCE] = "graalvm-native-aot"
        annotations[RuntimeProfileDocument.ANNOTATION_WAIVER_COUNT] = waiverCount.toString()
        annotations[RuntimeProfileDocument.ANNOTATION_CANONICAL_JAR_SHA256] = classpathUniverse.canonicalContentSha256
        annotations[RuntimeProfileDocument.ANNOTATION_JVM_PROFILE_SHA256] = jvmProfileSha256

        return RuntimeProfileDocument(
            metadata =
                RuntimeProfileDocument.Metadata(
                    name = options.profileName ?: sanitizeName(classpathUniverse.jarName),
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
                            layout = PackagingLayout.NATIVE_BINARY,
                            jarName = classpathUniverse.jarName,
                            nativeBinaryPath = options.nativeBinaryPath,
                        ),
                    subtract =
                        SbobPatternRenderer.defaultSubtract(
                            layout = PackagingLayout.NATIVE_BINARY,
                            ioUringAbsent = JvmEffect.JVM_EFFECT_IO_URING !in processEffects,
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

    private fun sanitizeName(raw: String): String {
        val clean = raw
            .removeSuffix(".jar")
            .lowercase()
            .replace(Regex("[^a-z0-9-]"), "-")
            .trim('-')
        return clean.ifEmpty { "spring-native-app" }
    }
}
