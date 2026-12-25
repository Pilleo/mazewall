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

afterEvaluate {
    tasks.withType<org.jetbrains.kotlin.gradle.tasks.KotlinCompile>().configureEach {
        val cleanArgs =
            compilerOptions.freeCompilerArgs
                .get()
                .toList()
                .filterNot { it.contains("MazewallInternal") }
        compilerOptions.freeCompilerArgs.set(cleanArgs)
        compilerOptions.optIn.set(emptyList())
    }
}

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

pitest {
    targetClasses.set(
        setOf(
            "io.mazewall.sbob.core.internal.Elf64Support*",
            "io.mazewall.sbob.core.internal.SyscallEffectMapper*",
            "io.mazewall.sbob.core.internal.CorridorCompilationAdvisor*",
            "io.mazewall.sbob.core.internal.RuntimeProfileProjector*",
            "io.mazewall.sbob.core.internal.ProfileDocumentParser*",
            "io.mazewall.sbob.core.internal.JvmEnricherDocumentParser*",
            "io.mazewall.sbob.core.internal.ZipHygieneScanner*",
            "io.mazewall.sbob.core.SealVerifier*",
        ),
    )
    targetTests.set(
        setOf(
            "io.mazewall.sbob.core.NativeBinarySealTest",
            "io.mazewall.sbob.core.SteadyStateDropAndIoUringTest",
            "io.mazewall.sbob.core.SbobCoreSoundnessRegressionTest",
            "io.mazewall.sbob.core.CorridorCompilationAdvisorTest",
            "io.mazewall.sbob.core.JvmEnricherReconcileParityTest",
            "io.mazewall.sbob.core.MultiFormatReconcileParityTest",
            "io.mazewall.sbob.core.SinkSiteManifestAndReconcilerTest",
            "io.mazewall.sbob.core.SbobTamperRejectionTest",
            "io.mazewall.sbob.core.EdgeCasesAndCoverageTest",
            "io.mazewall.sbob.core.SealVerifierEdgeCasesTest",
            "io.mazewall.sbob.core.StaticProxyTupleExtractorMatrixTest",
            "io.mazewall.sbob.core.ReachabilityMetadataParserMatrixTest",
            "io.mazewall.sbob.core.SbobIoSurfaceAndEnvContractTest",
            "io.mazewall.sbob.core.ClasspathDirAndObserveIngestTest",
        ),
    )
    timeoutConstInMillis.set(2000)
    timeoutFactor.set(BigDecimal.valueOf(1.25))
    coverageThreshold.set(92)
    mutationThreshold.set(67)
    testStrengthThreshold.set(72)
}
