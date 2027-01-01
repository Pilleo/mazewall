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

configureJpmsModule("dev.mazewall.kernelhound")

registerKernelSourceSet("integrationTest", extraSourceSets = listOf("test"))
registerKernelSourceSet("freshJvmTest", extraSourceSets = listOf("test", "integrationTest"))

fun Test.configureTestingSuite(suiteName: String) {
    val suite = sourceSets[suiteName]
    group = "verification"
    testClassesDirs = suite.output.classesDirs
    classpath = suite.runtimeClasspath
    val stressIters = providers.systemProperty("mazewall.vtStressIterations").orNull
    val timeoutOverride = providers.systemProperty("mazewall.kernelhound.testTimeout").orNull
    systemProperty("junit.jupiter.execution.timeout.thread.mode.default", "SAME_THREAD")
    when {
        timeoutOverride != null -> systemProperty("junit.jupiter.execution.timeout.testable.method.default", timeoutOverride)
        stressIters != null -> systemProperty("junit.jupiter.execution.timeout.mode", "disabled")
        else -> systemProperty("junit.jupiter.execution.timeout.testable.method.default", "120s")
    }
}

fun Test.configureTestingBaselineLane() {
    configureTestingSuite("integrationTest")
    description = "Kernel tests that do not install on the JUnit worker JVM"
    forkEvery = 0
    maxParallelForks = 1
}

fun Test.configureTestingFreshJvmLane() {
    configureTestingSuite("freshJvmTest")
    description = "Kernel tests that install seccomp/USER_NOTIF on the worker JVM"
    forkEvery = 1
    providers.systemProperty("mazewall.vtStressIterations").orNull?.let {
        systemProperty("mazewall.vtStressIterations", it)
    }
    providers.systemProperty("mazewall.testing.allowBpfOnlyDaemonWithoutLandlock").orNull?.let {
        systemProperty("mazewall.testing.allowBpfOnlyDaemonWithoutLandlock", it)
    }
}

val integrationTest =
    tasks.register<Test>("integrationTest") {
        configureTestingBaselineLane()
    }

val freshJvmTest =
    tasks.register<Test>("freshJvmTest") {
        configureTestingFreshJvmLane()
        mustRunAfter(integrationTest)
    }

if (FocusedTestTasks.requested(gradle.startParameter)) {
    val integrationTestFocused =
        tasks.register<Test>("integrationTestFocused") {
            configureTestingBaselineLane()
        }
    tasks.register<Test>("freshJvmTestFocused") {
        configureTestingFreshJvmLane()
        mustRunAfter(integrationTestFocused)
    }
}

tasks.check {
    dependsOn(integrationTest, freshJvmTest)
}

dependencies {
    api(project(":platform"))
    api(project(":enforcer"))
    api(project(":profiler"))
    compileOnly(project(":sbob:core"))
    compileOnly(project(":sbob:schema"))
    compileOnly(libs.jetbrains.annotations)
    compileOnly(libs.junit.platform.launcher)
    compileOnly(libs.kotlinxCoroutines)
    compileOnly(project(":portals:testing"))

    testImplementation(project(":test-support:shared"))
    testImplementation(project(":test-support:native-fixtures"))
    testImplementation(project(":test-support:enforcer-fixtures"))
    testImplementation(project(":test-support:containers"))
    testImplementation(project(":portals:testing"))
    testImplementation(project(":sbob:core"))
    testImplementation(project(":sbob:schema"))
    testImplementation(kotlin("test"))
    testImplementation(libs.junit.jupiter.api)
    testImplementation(libs.junit.jupiter.params)
    testImplementation(libs.junit.platform.launcher)
    testImplementation(libs.kotlinxCoroutines)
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
