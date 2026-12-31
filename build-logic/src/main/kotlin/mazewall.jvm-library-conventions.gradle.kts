import dev.mazewall.build.BuildPolicy

plugins {
    id("mazewall.java-conventions")
    kotlin("jvm")
}

kotlin {
    jvmToolchain(BuildPolicy.TOOLCHAIN_VERSION)
}

tasks.withType<org.jetbrains.kotlin.gradle.tasks.KotlinCompile>().configureEach {
    compilerOptions {
        jvmTarget.convention(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_25)
        freeCompilerArgs.addAll(jvmTarget.map { listOf("-Xjdk-release=${it.target}") })
        if (project.path != ":detekt-rules" && !project.path.startsWith(":sbob:")) {
            freeCompilerArgs.add("-opt-in=dev.mazewall.platform.lifecycle.MazewallInternal")
        }
        if (name == "compileKotlin") {
            allWarningsAsErrors.set(true)
            // Opt-in JVMTI-eBPF profiler module is maintained separately.
            if (project.path != ":profiler-jvmti-ebpf") {
                freeCompilerArgs.add("-Xreturn-value-checker=full")
            }
        } else if (name == "compileTestKotlin" && project.path != ":profiler-jvmti-ebpf") {
            freeCompilerArgs.add("-Xwarning-level=DEPRECATION:disabled")
            allWarningsAsErrors.set(true)
        }
    }
}

// Kotlin 2.4's checkKotlinAbi task declares inputs without outputs; treat it as up-to-date when inputs match.
tasks.matching { it.name == "checkKotlinAbi" }.configureEach {
    outputs.upToDateWhen { true }
}
