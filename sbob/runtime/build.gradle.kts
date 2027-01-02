import dev.mazewall.build.configureJpmsModule
import dev.mazewall.build.registerKernelSourceSet
import org.gradle.api.tasks.testing.Test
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
    abiValidation {
        filters {
            exclude {
                annotatedWith.add("dev.mazewall.platform.lifecycle.MazewallInternal")
            }
        }
    }
}

configureJpmsModule("dev.mazewall.sbob.runtime")
registerKernelSourceSet("integrationTest")

tasks.register<Test>("integrationTest") {
    group = "verification"
    description = "Privileged Linux kernel integration tests for SbobKernelLockdown Stage K1 and NativeLibraryStager."
    val integrationSourceSet = sourceSets.named("integrationTest")
    testClassesDirs = integrationSourceSet.get().output.classesDirs
    classpath = integrationSourceSet.get().runtimeClasspath
    useJUnitPlatform()
    jvmArgs("--enable-native-access=ALL-UNNAMED")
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
            "dev.mazewall.sbob.runtime.JvmRuntimeFlagValidator*",
            "dev.mazewall.sbob.runtime.JvmFileWriterFlagMatcher*",
            "dev.mazewall.sbob.runtime.NativeLibraryLoadGuard*",
            "dev.mazewall.sbob.runtime.NativeLibraryGuardEvaluator*",
            "dev.mazewall.sbob.runtime.NativeLibraryStager*",
            "dev.mazewall.sbob.runtime.SbobPolicyCompiler*",
            "dev.mazewall.sbob.runtime.BytecodeGuardEngine*",
            "dev.mazewall.sbob.runtime.SbobKernelLockdown*",
            "dev.mazewall.sbob.runtime.SbobParser*",
            "dev.mazewall.sbob.runtime.SbobPathPattern*",
            "dev.mazewall.sbob.runtime.ArchiveLayoutDetector*",
        ),
    )
    targetTests.set(
        setOf(
            "dev.mazewall.sbob.runtime.*",
        ),
    )
    timeoutConstInMillis.set(2000)
    timeoutFactor.set(BigDecimal.valueOf(1.25))
    coverageThreshold.set(88)
    mutationThreshold.set(77)
    testStrengthThreshold.set(83)
}
