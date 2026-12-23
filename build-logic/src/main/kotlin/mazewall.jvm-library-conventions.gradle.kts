import io.mazewall.build.BuildPolicy

plugins {
    id("mazewall.java-conventions")
    kotlin("jvm")
}

kotlin {
    jvmToolchain(BuildPolicy.TOOLCHAIN_VERSION)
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
            // Frozen opt-in Tier E module is maintained separately.
            if (project.path != ":profiler-tier-e") {
                freeCompilerArgs.add("-Xreturn-value-checker=full")
            }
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
