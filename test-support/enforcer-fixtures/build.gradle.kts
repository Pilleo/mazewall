import dev.mazewall.build.BuildPolicy

plugins {
    id("mazewall.test-support-conventions")
}

dependencies {
    api(project(":enforcer"))
    api(project(":platform"))
    api(project(":test-support:native-fixtures"))
    api(platform(libs.junit.bom))
    api(libs.junit.jupiter.api)
    implementation(libs.junit.platform.launcher)
    testRuntimeOnly(libs.junit.jupiter.engine)
}

val conformanceWorkload =
    sourceSets.create("conformanceWorkload") {
        java.srcDir("src/conformanceWorkload/java")
        compileClasspath = files()
        runtimeClasspath = files()
    }

val conformanceWorkloadNoDebug =
    sourceSets.create("conformanceWorkloadNoDebug") {
        java.srcDir("src/conformanceWorkloadNoDebug/java")
        compileClasspath = files()
        runtimeClasspath = files()
    }

conformanceWorkload.compileClasspath = conformanceWorkloadNoDebug.output

val conformanceRetransformAgent =
    sourceSets.create("conformanceRetransformAgent") {
        java.srcDir("src/conformanceRetransformAgent/java")
        compileClasspath = files()
        runtimeClasspath = files()
    }

val toolchainCompiler =
    javaToolchains.compilerFor {
        languageVersion.set(JavaLanguageVersion.of(BuildPolicy.TOOLCHAIN_VERSION))
    }

tasks.named<JavaCompile>(conformanceWorkload.compileJavaTaskName) {
    javaCompiler.set(toolchainCompiler)
    options.isDebug = true
    options.compilerArgs.add("-g")
}

tasks.named<JavaCompile>(conformanceWorkloadNoDebug.compileJavaTaskName) {
    javaCompiler.set(toolchainCompiler)
    options.isDebug = false
    options.compilerArgs.add("-g:none")
}

tasks.named<JavaCompile>(conformanceRetransformAgent.compileJavaTaskName) {
    javaCompiler.set(toolchainCompiler)
    options.isDebug = true
    options.compilerArgs.add("-g")
}

val conformanceWorkloadJar =
    tasks.register<Jar>("conformanceWorkloadJar") {
        archiveClassifier.set("conformance-workload")
        isPreserveFileTimestamps = false
        isReproducibleFileOrder = true
        from(conformanceWorkload.output)
        from(conformanceWorkloadNoDebug.output)
    }

val conformanceRetransformAgentJar =
    tasks.register<Jar>("conformanceRetransformAgentJar") {
        archiveClassifier.set("conformance-retransform-agent")
        isPreserveFileTimestamps = false
        isReproducibleFileOrder = true
        from(conformanceRetransformAgent.output)
        manifest {
            attributes(
                "Premain-Class" to "com.example.mazewall.conformance.CanonicalRetransformAgent",
                "Can-Retransform-Classes" to "true",
            )
        }
    }

val conformanceWorkloadElements =
    configurations.create("conformanceWorkloadElements") {
        isCanBeConsumed = true
        isCanBeResolved = false
        outgoing.artifact(conformanceWorkloadJar)
    }

val conformanceRetransformAgentElements =
    configurations.create("conformanceRetransformAgentElements") {
        isCanBeConsumed = true
        isCanBeResolved = false
        outgoing.artifact(conformanceRetransformAgentJar)
    }
