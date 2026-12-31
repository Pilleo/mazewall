import dev.mazewall.build.BuildPolicy
import dev.mazewall.build.KernelEnvironmentFingerprint
import org.gradle.api.logging.LogLevel
import org.gradle.api.specs.Specs
import org.gradle.api.tasks.PathSensitivity
import org.gradle.api.tasks.testing.TestDescriptor
import org.gradle.api.tasks.testing.TestListener
import org.gradle.api.tasks.testing.TestResult
import org.gradle.api.tasks.testing.logging.TestExceptionFormat
import org.gradle.api.tasks.testing.logging.TestLogEvent
import java.util.concurrent.ConcurrentHashMap

plugins {
    id("mazewall.base-conventions")
    `java-library`
}

java {
    toolchain.languageVersion.set(JavaLanguageVersion.of(BuildPolicy.TOOLCHAIN_VERSION))
}

tasks.withType<JavaCompile>().configureEach {
    options.release.convention(BuildPolicy.RELEASE_VERSION)
    val compilerArgs = mutableListOf("-Xlint:all,-processing,-serial,-path")
    if (name == "compileJava") {
        compilerArgs.add("-Werror")
    }
    options.compilerArgs.addAll(compilerArgs)
    if (name != "compileJava") {
        modularity.inferModulePath.set(false)
    }
}

tasks.withType<org.gradle.api.tasks.bundling.AbstractArchiveTask>().configureEach {
    isPreserveFileTimestamps = false
    isReproducibleFileOrder = true
}

val isCi =
    providers.environmentVariable("CI").orNull.equals("true", ignoreCase = true) ||
        providers.environmentVariable("GITHUB_ACTIONS").orNull.equals("true", ignoreCase = true)
val totalMemGiB = BuildPolicy.hostMemoryGiB()
val testHeap =
    providers.gradleProperty("mazewall.test.heap").orElse(BuildPolicy.adaptiveTestHeap(isCi, totalMemGiB)).get()
val testMinHeap = providers.gradleProperty("mazewall.test.minHeap").getOrElse(BuildPolicy.DEFAULT_TEST_MIN_HEAP)
val cpus = Runtime.getRuntime().availableProcessors()
val unitTestForks =
    providers
        .gradleProperty("mazewall.test.maxParallelForks")
        .orElse(
            BuildPolicy
                .adaptiveUnitTestForks(
                    isCi,
                    cpus,
                    totalMemGiB,
                ).toString(),
        ).get()
        .toInt()
val freshJvmForks =
    BuildPolicy.resolveFreshJvmForks(
        providers.gradleProperty("mazewall.freshJvm.maxParallelForks").orNull,
        isCi,
        cpus,
        totalMemGiB,
    )
val kernelTestGate =
    gradle.sharedServices.registerIfAbsent(
        "mazewallKernelTestGate",
        dev.mazewall.build.KernelTestConcurrencyService::class.java,
    ) {
        maxParallelUsages.set(BuildPolicy.adaptiveKernelTestSlots(cpus))
    }
val freshKernelProp =
    providers
        .gradleProperty("mazewall.freshKernelEvidence")
        .map { it.equals("true", ignoreCase = true) }
        .orElse(false)
        .get()
val freshKernelEnv =
    providers
        .environmentVariable("MAZEWALL_FRESH_KERNEL_EVIDENCE")
        .map { it == "1" || it.equals("true", ignoreCase = true) }
        .orElse(false)
        .get()
val forceFreshKernel = freshKernelProp || freshKernelEnv
val inContainer =
    providers
        .environmentVariable("MAZEWALL_IN_CONTAINER")
        .map { it.equals("true", ignoreCase = true) }
        .orElse(false)
        .get()
val kernelEnvironment = providers.of(KernelEnvironmentFingerprint::class.java) {}
val isVerbose = gradle.startParameter.logLevel in listOf(LogLevel.INFO, LogLevel.DEBUG)
val isJitpack = providers.environmentVariable("JITPACK").orNull == "true"

tasks.withType<Test>().configureEach {
    useJUnitPlatform()
    modularity.inferModulePath.set(false)
    providers.gradleProperty("mazewall.test.runtimeJdk").orNull?.let { targetJdk ->
        javaLauncher.set(
            javaToolchains.launcherFor {
                languageVersion.set(JavaLanguageVersion.of(targetJdk.toInt()))
            },
        )
    }
    if (isJitpack) {
        enabled = false
    }
    if (maxParallelForks == 1) {
        when {
            name == "test" -> maxParallelForks = unitTestForks
            name.startsWith("freshJvmTest") -> maxParallelForks = freshJvmForks
        }
    }
    minHeapSize = testMinHeap
    maxHeapSize = testHeap
    systemProperty("dev.mazewall.test", "true")
    systemProperty("mazewall.leakAudit", "true")
    systemProperty("mazewall.leakAudit.threads", "true")
    systemProperty("junit.jupiter.execution.timeout.default", "2 m")
    systemProperty("junit.jupiter.execution.timeout.thread.mode.default", "SEPARATE_THREAD")
    systemProperty("junit.platform.discovery.issue.severity.critical", "WARNING")
    if (isCi) {
        reports.html.required.set(false)
    }
    jvmArgs(
        "--enable-native-access=ALL-UNNAMED",
        "-Dfile.encoding=UTF-8",
        "-Dsun.jnu.encoding=UTF-8",
    )
    environment("LC_ALL", "C.UTF-8")
    environment("LANG", "C.UTF-8")

    if (name.startsWith("integrationTest") ||
        name.startsWith("freshJvmTest") ||
        name == "confinedIntegrationTest" ||
        name == "rootfulContainerTest"
    ) {
        usesService(kernelTestGate)
        jvmArgs("-XX:ErrorFile=build/test-results/$name/hs_err_pid%p.log")
        // Filter helper/inner classes out of JUnit Platform filenameScan() so forkEvery=1
        // does not spawn empty JVMs and maxParallelForks>1 does not skew round-robin parity.
        include("**/*Test.class", "**/*Tests.class", "**/*Spec.class")
        exclude("**/*\$*.class")
        inputs.property("kernelEnvironment", kernelEnvironment)
        if (inContainer) {
            inputs
                .files(
                    rootProject.fileTree(rootProject.layout.projectDirectory.dir("infra/dev")) {
                        include("podman-seccomp.json", "Containerfile")
                    },
                ).withPropertyName("containerRunnerConfig")
                .withPathSensitivity(PathSensitivity.RELATIVE)
            inputs
                .files(
                    rootProject.fileTree(rootProject.layout.projectDirectory.dir("scripts")) {
                        include("run_containerized_tests.sh", "setup_ci_podman.sh")
                    },
                ).withPropertyName("containerRunnerScripts")
                .withPathSensitivity(PathSensitivity.RELATIVE)
        }
        val alwaysUncachedKernel =
            name == "rootfulContainerTest" ||
                name.endsWith("Focused")
        if (alwaysUncachedKernel || forceFreshKernel) {
            outputs.doNotCacheIf("Kernel integration evidence requires live-kernel execution or is focused", Specs.SATISFIES_ALL)
        }
        if (forceFreshKernel) {
            outputs.upToDateWhen(Specs.SATISFIES_NONE)
        }
    }

    if (isVerbose || name == "presentationTest") {
        testLogging {
            events("passed", "skipped", "failed", "standardOut", "standardError")
            exceptionFormat = TestExceptionFormat.FULL
            showExceptions = true
            showCauses = true
            showStackTraces = true
        }
    } else {
        val failedTestsOutputs = ConcurrentHashMap<String, StringBuilder>()
        val inFlightTests = ConcurrentHashMap.newKeySet<String>()
        val maxCapturedOutputChars = 64 * 1024
        testLogging {
            events = setOf(TestLogEvent.FAILED)
            exceptionFormat = TestExceptionFormat.SHORT
            showExceptions = true
            showCauses = true
            showStackTraces = false
            showStandardStreams = false
        }
        addTestOutputListener { descriptor, event ->
            val testId = "${descriptor.className ?: "UnknownClass"}.${descriptor.name}"
            val buffer = failedTestsOutputs.getOrPut(testId) { StringBuilder() }
            synchronized(buffer) {
                val remaining = maxCapturedOutputChars - buffer.length
                if (remaining > 0) buffer.append(event.message.take(remaining))
            }
        }
        addTestListener(
            object : TestListener {
                override fun beforeSuite(suite: TestDescriptor) {}

                override fun afterSuite(
                    suite: TestDescriptor,
                    result: TestResult,
                ) {
                    if (suite.parent == null && result.resultType == TestResult.ResultType.FAILURE && inFlightTests.isNotEmpty()) {
                        println("\n========== TEST WORKER ABORTED WITH IN-FLIGHT TESTS ==========")
                        for (orphanId in inFlightTests.sorted()) {
                            println("Orphaned in-flight test: $orphanId")
                            val output = failedTestsOutputs.remove(orphanId)?.toString()
                            if (!output.isNullOrBlank()) {
                                println("Captured stdout/stderr:")
                                println(output)
                            }
                            println("--------------------------------------------------------------")
                        }
                        inFlightTests.clear()
                    }
                }

                override fun beforeTest(testDescriptor: TestDescriptor) {
                    inFlightTests.add("${testDescriptor.className ?: "UnknownClass"}.${testDescriptor.name}")
                }

                override fun afterTest(
                    testDescriptor: TestDescriptor,
                    result: TestResult,
                ) {
                    val testId = "${testDescriptor.className ?: "UnknownClass"}.${testDescriptor.name}"
                    inFlightTests.remove(testId)
                    if (result.resultType == TestResult.ResultType.FAILURE) {
                        println("\n========== TEST FAILED ==========")
                        println(testId)
                        println("=================================")
                        val failureMessage = result.exception?.message?.trim()
                        if (!failureMessage.isNullOrBlank()) {
                            println("Failure message:")
                            println(failureMessage.take(8 * 1024))
                            println("=================================")
                        }
                        val output = failedTestsOutputs[testId]?.toString()
                        if (!output.isNullOrBlank()) {
                            println("Captured stdout/stderr:")
                            println(output)
                            println("=================================\n")
                        }
                    }
                    failedTestsOutputs.remove(testId)
                }
            },
        )
    }
}
