import dev.mazewall.build.BuildPolicy
import dev.mazewall.build.FocusedTestTasks
import dev.mazewall.build.configureJpmsModule
import dev.mazewall.build.registerKernelSourceSet

plugins {
    id("mazewall.quality-conventions")
    id("mazewall.publishing-conventions")
}

kotlin {
    jvmToolchain(25)
    explicitApi()
    @OptIn(org.jetbrains.kotlin.gradle.dsl.abi.ExperimentalAbiValidation::class)
    abiValidation {
        filters {
            exclude {
                annotatedWith.add("dev.mazewall.platform.lifecycle.MazewallInternal")
            }
        }
    }
}

configureJpmsModule("dev.mazewall.kernelhound.portals")

registerKernelSourceSet("freshJvmTest", extraSourceSets = listOf("test"))

val isCi =
    providers.environmentVariable("CI").orNull.equals("true", ignoreCase = true) ||
        providers.environmentVariable("GITHUB_ACTIONS").orNull.equals("true", ignoreCase = true)

fun Test.configureFreshJvmLane() {
    val suite = sourceSets["freshJvmTest"]
    group = "verification"
    description = "Kernel tests for :kernelhound-portals running in fresh JVM forks"
    testClassesDirs = suite.output.classesDirs
    classpath = suite.runtimeClasspath
    forkEvery = 1
    maxParallelForks =
        BuildPolicy.resolveFreshJvmForks(
            providers.gradleProperty("mazewall.freshJvm.maxParallelForks").orNull,
            isCi,
            Runtime.getRuntime().availableProcessors(),
            BuildPolicy.hostMemoryGiB(),
        )
    systemProperty("junit.jupiter.execution.timeout.thread.mode.default", "SAME_THREAD")
    systemProperty("junit.jupiter.execution.timeout.testable.method.default", "120s")
}

val freshJvmTest =
    tasks.register<Test>("freshJvmTest") {
        configureFreshJvmLane()
    }

if (FocusedTestTasks.requested(gradle.startParameter)) {
    tasks.register<Test>("freshJvmTestFocused") {
        configureFreshJvmLane()
    }
}

tasks.check {
    dependsOn(freshJvmTest)
}

dependencies {
    api(project(":kernelhound"))
    api(project(":portals:runtime"))
    api(project(":portals:testing"))
    implementation(project(":platform"))
    implementation(project(":enforcer"))
    compileOnly(libs.jetbrains.annotations)

    testImplementation(project(":test-support:shared"))
    testImplementation(project(":test-support:enforcer-fixtures"))
    testImplementation(kotlin("test"))
    testImplementation(libs.junit.jupiter.api)
    testImplementation(libs.junit.jupiter.params)
    testRuntimeOnly(libs.junit.jupiter.engine)
    testRuntimeOnly(libs.slf4j.nop)
}

publishing {
    publications {
        create<MavenPublication>("mavenJava") {
            from(components["java"])
        }
    }
}
