import io.mazewall.build.configureJpmsModule
import java.math.BigDecimal

plugins {
    id("mazewall.quality-conventions")
    id("mazewall.publishing-conventions")
    id("mazewall.pitest-conventions")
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
    abiValidation()
}

configureJpmsModule("io.mazewall.sbob.runtime")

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
    api(project(":sbob:schema"))
    api(project(":sbob:core"))
    api(project(":enforcer"))

    testImplementation(platform(libs.junit.bom))
    testImplementation(libs.junit.jupiter)
    testImplementation(libs.junit.jupiter.params)
    testImplementation(project(":test-support:shared"))
    testRuntimeOnly(libs.junit.platform.launcher)
}

pitest {
    targetClasses.set(
        setOf(
            "io.mazewall.sbob.runtime.JvmRuntimeFlagValidator*",
            "io.mazewall.sbob.runtime.JvmFileWriterFlagMatcher*",
            "io.mazewall.sbob.runtime.NativeLibraryLoadGuard*",
            "io.mazewall.sbob.runtime.NativeLibraryGuardEvaluator*",
            "io.mazewall.sbob.runtime.NativeLibraryStager*",
            "io.mazewall.sbob.runtime.SbobPolicyCompiler*",
            "io.mazewall.sbob.runtime.BytecodeGuardEngine*",
            "io.mazewall.sbob.runtime.SbobObservationRecorder*",
            "io.mazewall.sbob.runtime.SbobKernelLockdown*",
            "io.mazewall.sbob.runtime.SbobParser*",
            "io.mazewall.sbob.runtime.SbobProjector*",
            "io.mazewall.sbob.runtime.SbobProjectionSections*",
            "io.mazewall.sbob.runtime.SbobPathPattern*",
        ),
    )
    targetTests.set(
        setOf(
            "io.mazewall.sbob.runtime.JvmRuntimeFlagValidatorTest",
            "io.mazewall.sbob.runtime.NativeLibraryLoadGuardTest",
            "io.mazewall.sbob.runtime.BytecodeGuardAndGateTest",
            "io.mazewall.sbob.runtime.PlainJarBytecodeGuardTest",
            "io.mazewall.sbob.runtime.SbobObservationRecorderTest",
            "io.mazewall.sbob.runtime.SbobKernelLockdownTest",
            "io.mazewall.sbob.runtime.SbobParserTest",
            "io.mazewall.sbob.runtime.SbobProjectorTest",
        ),
    )
    timeoutConstInMillis.set(2000)
    timeoutFactor.set(BigDecimal.valueOf(1.25))
    coverageThreshold.set(91)
    mutationThreshold.set(78)
    testStrengthThreshold.set(82)
}

tasks.named<Test>("test") {
    inputs
        .dir(rootProject.layout.projectDirectory.dir("profiler/jvm-enricher/internal/merge/testdata"))
        .withPropertyName("jvmEnricherSbobGoldenFixtures")
        .withPathSensitivity(PathSensitivity.RELATIVE)
}
