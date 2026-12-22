import io.mazewall.build.BuildPolicy

plugins {
    id("mazewall.java-conventions")
    kotlin("jvm")
}

@OptIn(org.jetbrains.kotlin.gradle.ExperimentalKotlinGradlePluginApi::class)
fun configureReturnValueChecker(
    projectPath: String,
    extension: org.jetbrains.kotlin.gradle.dsl.KotlinJvmProjectExtension,
) {
    // Frozen opt-in Tier E module is maintained separately.
    if (projectPath == ":profiler-tier-e") {
        extension.returnValueCheckerMode.set(org.jetbrains.kotlin.gradle.dsl.ReturnValueCheckerMode.Disabled)
        extension.returnValueCheckerModeForTests.set(org.jetbrains.kotlin.gradle.dsl.ReturnValueCheckerMode.Disabled)
    } else {
        extension.returnValueCheckerMode.set(org.jetbrains.kotlin.gradle.dsl.ReturnValueCheckerMode.Full)
        extension.returnValueCheckerModeForTests.set(org.jetbrains.kotlin.gradle.dsl.ReturnValueCheckerMode.Disabled)
    }
}

kotlin {
    jvmToolchain(BuildPolicy.TOOLCHAIN_VERSION)
    configureReturnValueChecker(project.path, this)
}

tasks.withType<org.jetbrains.kotlin.gradle.tasks.KotlinCompile>().configureEach {
    compilerOptions {
        jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_25)
        freeCompilerArgs.add("-Xjdk-release=${BuildPolicy.RELEASE_VERSION}")
        if (project.path != ":detekt-rules") {
            freeCompilerArgs.add("-opt-in=io.mazewall.platform.lifecycle.MazewallInternal")
        }
        if (name == "compileKotlin") {
            allWarningsAsErrors.set(true)
        } else if (name == "compileTestKotlin" && project.path != ":profiler-tier-e") {
            freeCompilerArgs.add("-Xwarning-level=DEPRECATION:disabled")
            allWarningsAsErrors.set(true)
        }
    }
}

// Kotlin 2.4's checkKotlinAbi task declares inputs without outputs; treat it as up-to-date when inputs match.
tasks.matching { it.name == "checkKotlinAbi" }.configureEach {
    outputs.upToDateWhen { true }
}
