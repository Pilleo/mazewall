import dev.mazewall.build.configureJpmsModule
import java.math.BigDecimal

plugins {
    id("mazewall.quality-conventions")
    id("mazewall.publishing-conventions")
    id("mazewall.pitest-conventions")
    alias(libs.plugins.kotlinPluginSerialization)
}

base {
    archivesName.set("sbob-${project.name}")
}

publishing {
    publications {
        create<MavenPublication>("mavenJava") {
            artifactId = "sbob-${project.name}"
            from(components["java"])
        }
    }
}

kotlin {
    jvmToolchain(25)
    explicitApi()
    compilerOptions {
        optIn.set(emptyList())
    }
    @OptIn(org.jetbrains.kotlin.gradle.dsl.abi.ExperimentalAbiValidation::class)
    abiValidation {
        filters {
            exclude {
                byNames.add("dev.mazewall.sbob.core.internal.**")
            }
        }
    }
}

configureJpmsModule("dev.mazewall.sbob.core")

dependencies {
    api(project(":sbob:annotations"))
    api(project(":sbob:schema"))
    implementation(libs.snakeyaml.engine)
    implementation(libs.kotlinxSerialization)

    testImplementation(platform(libs.junit.bom))
    testImplementation(project(":test-support:shared"))
    testImplementation(libs.junit.jupiter)
    testImplementation(libs.junit.jupiter.params)
    testImplementation(libs.jazzer.junit) {
        exclude(group = "org.junit.jupiter")
        exclude(group = "org.junit.platform")
    }
    testRuntimeOnly(libs.junit.platform.launcher)
}

tasks.named<Test>("test") {
    jvmArgs("-XX:+EnableDynamicAgentLoading")
}

tasks.register<JavaExec>("generateJdkSinkCatalog") {
    group = "sbob"
    description = "Derives JDK public OS-boundary sinks from jdk-native-chokepoints.tsv against the target JDK jrt:/ image."
    classpath = sourceSets["main"].runtimeClasspath
    mainClass.set("dev.mazewall.sbob.core.internal.JdkSinkCatalogGeneratorMain")
    args(
        layout.buildDirectory
            .file("generated/jdk-sink-catalog.tsv")
            .get()
            .asFile.absolutePath,
        providers.gradleProperty("targetJdkHome").orElse("").get(),
    )
}

val coreVersion = project.version.toString()
val generatedVersionResourceDir = layout.buildDirectory.dir("generated/sbob-core-version")
val generateSbobCoreVersionProperties =
    tasks.register("generateSbobCoreVersionProperties") {
        val outputDir = generatedVersionResourceDir
        val versionValue = coreVersion
        inputs.property("version", versionValue)
        outputs.dir(outputDir)
        doLast {
            val target = outputDir.get().file("dev/mazewall/sbob/core/sbob-core-version.properties").asFile
            target.parentFile.mkdirs()
            target.writeText("version=$versionValue\n", Charsets.UTF_8)
        }
    }

tasks.named<org.gradle.language.jvm.tasks.ProcessResources>("processResources") {
    dependsOn(generateSbobCoreVersionProperties)
    from(generatedVersionResourceDir)
}

pitest {
    targetClasses.set(
        setOf(
            "dev.mazewall.sbob.core.internal.Elf64Support*",
            "dev.mazewall.sbob.core.internal.SyscallEffectMapper*",
            "dev.mazewall.sbob.core.internal.ProfileDocumentParser*",
            "dev.mazewall.sbob.core.internal.JvmEnricherDocumentParser*",
            "dev.mazewall.sbob.core.internal.KubescapeCrdDocumentParser*",
            "dev.mazewall.sbob.core.internal.BoundedYamlConfigLoader*",
            "dev.mazewall.sbob.core.internal.TraceFormatClassifier*",
            "dev.mazewall.sbob.core.internal.ZipHygieneScanner*",
            "dev.mazewall.sbob.core.internal.PosixTarReader*",
            "dev.mazewall.sbob.core.internal.OciImageReader*",
            "dev.mazewall.sbob.core.internal.OciPathResolver*",
            "dev.mazewall.sbob.core.internal.OciManifestSelector*",
            "dev.mazewall.sbob.core.internal.OciImageConfigParser*",
            "dev.mazewall.sbob.core.internal.XrayArtifactLoader*",
            "dev.mazewall.sbob.core.internal.NativeLibraryClassifier*",
            "dev.mazewall.sbob.core.internal.XrayZipFallbackReader*",
            "dev.mazewall.sbob.core.internal.XrayClassfileValidator*",
            "dev.mazewall.sbob.core.internal.XrayHtmlTemplateSupport*",
            "dev.mazewall.sbob.core.internal.XrayReportRenderer*",
            "dev.mazewall.sbob.core.internal.XrayReportJsonCodec*",
            "dev.mazewall.sbob.core.internal.XrayDiffRenderer*",
            "dev.mazewall.sbob.core.internal.XraySarifSupport*",
            "dev.mazewall.sbob.core.internal.XrayComparisonRenderer*",
            "dev.mazewall.sbob.core.internal.XrayUrlSinkClassifier*",
            "dev.mazewall.sbob.core.internal.XrayUrlEvidenceScan*",
            "dev.mazewall.sbob.core.internal.EnforcementReadinessAnalyzer*",
            "dev.mazewall.sbob.core.internal.XrayReadinessRendererSupport*",
            "dev.mazewall.sbob.core.XrayReportDiffer*",
            "dev.mazewall.sbob.core.SealVerifier*",
            "dev.mazewall.sbob.core.internal.ContractValidator*",
            "dev.mazewall.sbob.core.internal.UnsoundnessGuard*",
            "dev.mazewall.sbob.core.internal.ResilienceBytecodeScanner*",
            "dev.mazewall.sbob.core.internal.ResilienceInventoryBuilder*",
            "dev.mazewall.sbob.core.internal.ResilienceEventLogParser*",
            "dev.mazewall.sbob.core.internal.FrameMatchingSupport*",
            "dev.mazewall.sbob.core.ResilienceCoverageReconciler*",
        ),
    )
    targetTests.set(
        setOf(
            "dev.mazewall.sbob.core.NativeBinarySealTest",
            "dev.mazewall.sbob.core.NativeLibraryClassifierTest",
            "dev.mazewall.sbob.core.SteadyStateDropAndIoUringTest",
            "dev.mazewall.sbob.core.SbobCoreSoundnessRegressionTest",
            "dev.mazewall.sbob.core.SbobCoreSoundnessJvmSemanticsTest",
            "dev.mazewall.sbob.core.JvmEnricherReconcileParityTest",
            "dev.mazewall.sbob.core.MultiFormatReconcileParityTest",
            "dev.mazewall.sbob.core.KubescapeCrdDocumentParserTest",
            "dev.mazewall.sbob.core.BoundedYamlConfigLoaderTest",
            "dev.mazewall.sbob.core.SinkSiteManifestAndReconcilerTest",
            "dev.mazewall.sbob.core.SbobTamperRejectionTest",
            "dev.mazewall.sbob.core.EdgeCasesAndCoverageTest",
            "dev.mazewall.sbob.core.SealVerifierEdgeCasesTest",
            "dev.mazewall.sbob.core.SbobIoSurfaceAndEnvContractTest",
            "dev.mazewall.sbob.core.ClasspathDirAndObserveIngestTest",
            "dev.mazewall.sbob.core.ContractAndBytecodeVersionTest",
            "dev.mazewall.sbob.core.UnmodeledJniTest",
            "dev.mazewall.sbob.core.PosixTarAndOciImageReaderTest",
            "dev.mazewall.sbob.core.OciLayerDecompressorSpiTest",
            "dev.mazewall.sbob.core.XrayLoaderAndRendererPitestTest",
            "dev.mazewall.sbob.core.XrayDiffAndCodecPitestTest",
            "dev.mazewall.sbob.core.XrayProvenanceAndSarifPitestTest",
            "dev.mazewall.sbob.core.XrayReportSarifTest",
            "dev.mazewall.sbob.core.XrayPhase2ReachabilityAndSinksTest",
            "dev.mazewall.sbob.core.XrayAutoReachabilityTest",
            "dev.mazewall.sbob.core.XrayPolicyAndComparePitestTest",
            "dev.mazewall.sbob.core.XrayHtmlReportsTest",
            "dev.mazewall.sbob.core.DependencyXrayUrlSinkRegressionTest",
            "dev.mazewall.sbob.core.DependencyXrayUrlSinkRound3Test",
            "dev.mazewall.sbob.core.XrayMonolithScalabilityRegressionTest",
            "dev.mazewall.sbob.core.EnforcementReadinessAnalyzerTest",
            "dev.mazewall.sbob.core.internal.IntegrityHardeningRegressionTest",
            "dev.mazewall.sbob.core.internal.SyscallEffectMapperParityTest",
            "dev.mazewall.sbob.core.internal.UnsoundnessGuardPitestTest",
            "dev.mazewall.sbob.core.ResilienceInventoryTest",
            "dev.mazewall.sbob.core.ResilienceCoverageReconcilerTest",
        ),
    )
    timeoutConstInMillis.set(2000)
    timeoutFactor.set(BigDecimal.valueOf(1.25))
    coverageThreshold.set(91)
    mutationThreshold.set(70)
    testStrengthThreshold.set(75)
}
