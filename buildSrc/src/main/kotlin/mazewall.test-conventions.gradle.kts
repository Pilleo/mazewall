import io.mazewall.build.BuildPolicy

plugins {
    id("mazewall.jvm-library-conventions")
}

val isCi =
    providers.environmentVariable("CI").orNull.equals("true", ignoreCase = true) ||
        providers.environmentVariable("GITHUB_ACTIONS").orNull.equals("true", ignoreCase = true)
val totalMemGiB = BuildPolicy.hostMemoryGiB()
val testHeap =
    providers.gradleProperty("mazewall.test.heap").orElse(BuildPolicy.adaptiveTestHeap(isCi, totalMemGiB)).get()
val testMinHeap = providers.gradleProperty("mazewall.test.minHeap").getOrElse(BuildPolicy.DEFAULT_TEST_MIN_HEAP)
val unitTestForks =
    providers
        .gradleProperty("mazewall.test.maxParallelForks")
        .orElse(
            BuildPolicy
                .adaptiveUnitTestForks(
                    isCi,
                    Runtime.getRuntime().availableProcessors(),
                    totalMemGiB,
                ).toString(),
        ).get()
        .toInt()
val forceFreshKernel =
    providers
        .gradleProperty("mazewall.freshKernelEvidence")
        .map { it.equals("true", ignoreCase = true) }
        .orElse(false)
        .get() || isCi
val kernelEnvironment = providers.of(io.mazewall.build.KernelEnvironmentFingerprint::class.java) {}

tasks.withType<Test>().configureEach {
    useJUnitPlatform()
    maxParallelForks = if (name == "test") unitTestForks else 1
    minHeapSize = testMinHeap
    maxHeapSize = testHeap
    systemProperty("junit.jupiter.execution.timeout.default", "2 m")
    systemProperty("junit.jupiter.execution.timeout.thread.mode.default", "SEPARATE_THREAD")
    jvmArgs(
        "--enable-native-access=ALL-UNNAMED",
        "-Dfile.encoding=UTF-8",
        "-Dsun.jnu.encoding=UTF-8",
    )
    if (name.startsWith("integrationTest") ||
        name == "freshJvmTest" ||
        name == "confinedIntegrationTest" ||
        name == "rootfulContainerTest"
    ) {
        inputs.property("kernelEnvironment", kernelEnvironment)
        outputs.doNotCacheIf("Kernel integration evidence must reflect the live kernel or explicit local skip") { true }
        if (forceFreshKernel) {
            outputs.upToDateWhen { false }
        }
    }
}
