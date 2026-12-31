import io.mazewall.build.configureJpmsModule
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
                byNames.add("io.mazewall.sbob.core.internal.**")
            }
        }
    }
}

configureJpmsModule("io.mazewall.sbob.core")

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
    mainClass.set("io.mazewall.sbob.core.internal.JdkSinkCatalogGeneratorMain")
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
            val target = outputDir.get().file("io/mazewall/sbob/core/sbob-core-version.properties").asFile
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
            "io.mazewall.sbob.core.internal.Elf64Support*",
            "io.mazewall.sbob.core.internal.SyscallEffectMapper*",
            "io.mazewall.sbob.core.internal.ProfileDocumentParser*",
            "io.mazewall.sbob.core.internal.JvmEnricherDocumentParser*",
            "io.mazewall.sbob.core.internal.KubescapeCrdDocumentParser*",
            "io.mazewall.sbob.core.internal.BoundedYamlConfigLoader*",
            "io.mazewall.sbob.core.internal.TraceFormatClassifier*",
            "io.mazewall.sbob.core.internal.ZipHygieneScanner*",
            "io.mazewall.sbob.core.internal.PosixTarReader*",
            "io.mazewall.sbob.core.internal.OciImageReader*",
            "io.mazewall.sbob.core.internal.OciPathResolver*",
            "io.mazewall.sbob.core.internal.OciManifestSelector*",
            "io.mazewall.sbob.core.internal.OciImageConfigParser*",
            "io.mazewall.sbob.core.internal.XrayArtifactLoader*",
            "io.mazewall.sbob.core.internal.NativeLibraryClassifier*",
            "io.mazewall.sbob.core.internal.XrayZipFallbackReader*",
            "io.mazewall.sbob.core.internal.XrayClassfileValidator*",
            "io.mazewall.sbob.core.internal.XrayHtmlTemplateSupport*",
            "io.mazewall.sbob.core.internal.XrayReportRenderer*",
            "io.mazewall.sbob.core.internal.XrayReportJsonCodec*",
            "io.mazewall.sbob.core.internal.XrayDiffRenderer*",
            "io.mazewall.sbob.core.internal.XraySarifSupport*",
            "io.mazewall.sbob.core.internal.XrayComparisonRenderer*",
            "io.mazewall.sbob.core.internal.XrayUrlSinkClassifier*",
            "io.mazewall.sbob.core.internal.XrayUrlEvidenceScan*",
            "io.mazewall.sbob.core.internal.EnforcementReadinessAnalyzer*",
            "io.mazewall.sbob.core.internal.XrayReadinessRendererSupport*",
            "io.mazewall.sbob.core.XrayReportDiffer*",
            "io.mazewall.sbob.core.SealVerifier*",
            "io.mazewall.sbob.core.internal.ContractValidator*",
            "io.mazewall.sbob.core.internal.UnsoundnessGuard*",
        ),
    )
    targetTests.set(
        setOf(
            "io.mazewall.sbob.core.NativeBinarySealTest",
            "io.mazewall.sbob.core.NativeLibraryClassifierTest",
            "io.mazewall.sbob.core.SteadyStateDropAndIoUringTest",
            "io.mazewall.sbob.core.SbobCoreSoundnessRegressionTest",
            "io.mazewall.sbob.core.SbobCoreSoundnessJvmSemanticsTest",
            "io.mazewall.sbob.core.JvmEnricherReconcileParityTest",
            "io.mazewall.sbob.core.MultiFormatReconcileParityTest",
            "io.mazewall.sbob.core.KubescapeCrdDocumentParserTest",
            "io.mazewall.sbob.core.BoundedYamlConfigLoaderTest",
            "io.mazewall.sbob.core.SinkSiteManifestAndReconcilerTest",
            "io.mazewall.sbob.core.SbobTamperRejectionTest",
            "io.mazewall.sbob.core.EdgeCasesAndCoverageTest",
            "io.mazewall.sbob.core.SealVerifierEdgeCasesTest",
            "io.mazewall.sbob.core.SbobIoSurfaceAndEnvContractTest",
            "io.mazewall.sbob.core.ClasspathDirAndObserveIngestTest",
            "io.mazewall.sbob.core.ContractAndBytecodeVersionTest",
            "io.mazewall.sbob.core.UnmodeledJniTest",
            "io.mazewall.sbob.core.PosixTarAndOciImageReaderTest",
            "io.mazewall.sbob.core.OciLayerDecompressorSpiTest",
            "io.mazewall.sbob.core.XrayLoaderAndRendererPitestTest",
            "io.mazewall.sbob.core.XrayDiffAndCodecPitestTest",
            "io.mazewall.sbob.core.XrayProvenanceAndSarifPitestTest",
            "io.mazewall.sbob.core.XrayReportSarifTest",
            "io.mazewall.sbob.core.XrayPhase2ReachabilityAndSinksTest",
            "io.mazewall.sbob.core.XrayAutoReachabilityTest",
            "io.mazewall.sbob.core.XrayPolicyAndComparePitestTest",
            "io.mazewall.sbob.core.XrayHtmlReportsTest",
            "io.mazewall.sbob.core.DependencyXrayUrlSinkRegressionTest",
            "io.mazewall.sbob.core.DependencyXrayUrlSinkRound3Test",
            "io.mazewall.sbob.core.EnforcementReadinessAnalyzerTest",
            "io.mazewall.sbob.core.internal.IntegrityHardeningRegressionTest",
            "io.mazewall.sbob.core.internal.SyscallEffectMapperParityTest",
            "io.mazewall.sbob.core.internal.UnsoundnessGuardPitestTest",
        ),
    )
    timeoutConstInMillis.set(2000)
    timeoutFactor.set(BigDecimal.valueOf(1.25))
    coverageThreshold.set(91)
    mutationThreshold.set(70)
    testStrengthThreshold.set(75)
}
