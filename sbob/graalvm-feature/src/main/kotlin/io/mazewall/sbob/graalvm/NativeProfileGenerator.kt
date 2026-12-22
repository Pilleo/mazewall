package io.mazewall.sbob.graalvm

import io.mazewall.sbob.core.ClasspathUniverse
import io.mazewall.sbob.core.GeneratorOptions
import io.mazewall.sbob.core.GeneratorResult
import io.mazewall.sbob.core.internal.ProfileProjectionShared
import io.mazewall.sbob.graalvm.internal.GraalBytecodeSinkLookup
import io.mazewall.sbob.schema.JvmEffect
import io.mazewall.sbob.schema.PackagingLayout
import io.mazewall.sbob.schema.RuntimeKind
import io.mazewall.sbob.schema.RuntimeProfileCodec
import io.mazewall.sbob.schema.RuntimeProfileDocument
import io.mazewall.sbob.schema.SbobJvmProfile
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
        val classesAllow = ProfileProjectionShared.formatSortedLines(snapshot.reachableClasses)
        val proxiesAllow = ProfileProjectionShared.formatProxyTuples(snapshot.dynamicProxyTuples)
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
            ProfileProjectionShared.buildSealManifest(
                jarName = classpathUniverse.jarName,
                canonicalContentSha256 = classpathUniverse.canonicalContentSha256,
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
    ): RuntimeProfileDocument =
        ProfileProjectionShared.buildBaseProfile(
            ProfileProjectionShared.BaseProfileRequest(
                jarName = classpathUniverse.jarName,
                canonicalContentSha256 = classpathUniverse.canonicalContentSha256,
                options = options,
                provenance = "graalvm-native-aot",
                waiverCount = waiverCount,
                jvmProfileSha256 = jvmProfileSha256,
                defaultProfileName = "spring-native-app",
                containerJarPath = null,
                ioUringAbsent = JvmEffect.JVM_EFFECT_IO_URING !in processEffects,
            ),
        )
}
