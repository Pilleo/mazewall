package dev.mazewall.build

import java.math.BigDecimal

data class ClassCoverageFloor(
    val includes: List<String>,
    val minimum: String,
)

object JacocoCoveragePolicy {
    val JACOCO_EXCLUDES =
        listOf(
            "**/dev/mazewall/enforcer/internal/supervisor/JVMValidationListener*",
            "**/dev/mazewall/enforcer/internal/supervisor/SupervisorSessionHandler*",
            "**/dev/mazewall/enforcer/internal/supervisor/SupervisorDaemonEngine*",
            "**/dev/mazewall/enforcer/internal/supervisor/SupervisorInstaller*",
            "**/dev/mazewall/enforcer/internal/supervisor/SupervisorDaemon.class",
            "**/dev/mazewall/enforcer/internal/supervisor/SupervisorDaemon\$*.class",
            "**/dev/mazewall/profiler/internal/engine/ProfilerDaemonEngine*",
            "**/dev/mazewall/profiler/internal/ProfilerTraceListener*",
            "**/dev/mazewall/profiler/internal/ProfilerDaemonManager*",
        )

    val UNIT_COVERAGE_FLOORS: Map<String, String> =
        mapOf(
            ":enforcer" to "0.82",
            ":profiler" to "0.83",
            ":kernelhound" to "0.81",
            ":platform" to "0.79",
            ":portals:runtime" to "0.63",
            ":portals:codegen" to "0.81",
            ":portals:worker" to "0.77",
            ":integrations:spring:mazewall-spring-boot" to "0.84",
            ":sbob:schema" to "0.89",
            ":sbob:core" to "0.86",
            ":sbob:graalvm-feature" to "0.89",
            ":sbob:cli" to "0.83",
            ":sbob:gradle-plugin" to "0.91",
            ":sbob:maven-plugin" to "0.85",
            ":sbob:runtime" to "0.85",
            ":sbob:agent" to "0.84",
            ":sbob:spring-boot" to "0.79",
        )

    val UNIT_BRANCH_FLOORS: Map<String, String> =
        mapOf(
            ":enforcer" to "0.64",
            ":profiler" to "0.70",
            ":kernelhound" to "0.68",
            ":platform" to "0.65",
            ":portals:runtime" to "0.54",
            ":portals:codegen" to "0.70",
            ":portals:worker" to "0.71",
            ":integrations:spring:mazewall-spring-boot" to "0.67",
            ":sbob:schema" to "0.72",
            ":sbob:core" to "0.68",
            ":sbob:graalvm-feature" to "0.73",
            ":sbob:cli" to "0.75",
            ":sbob:gradle-plugin" to "0.65",
            ":sbob:maven-plugin" to "0.70",
            ":sbob:runtime" to "0.73",
            ":sbob:agent" to "0.70",
            ":sbob:spring-boot" to "0.63",
        )

    // Only modules whose combined floor strictly exceeds UNIT_COVERAGE_FLOORS run
    // jacocoKernelCoverageVerification inside kernelCheck; equal floors are enforced by unitCheck.
    val COMBINED_COVERAGE_FLOORS: Map<String, String> =
        mapOf(
            ":portals:runtime" to "0.74",
        )

    val COMBINED_BRANCH_FLOORS: Map<String, String> =
        mapOf(
            ":portals:runtime" to "0.64",
        )

    val PLATFORM_KERNEL_CLASS_FLOORS =
        listOf(
            ClassCoverageFloor(
                includes = listOf("dev.mazewall.platform.engine.LinuxNative"),
                minimum = "0.78",
            ),
            ClassCoverageFloor(
                includes =
                    listOf(
                        "dev.mazewall.ffi.Layouts",
                        "dev.mazewall.ffi.LayoutValidator",
                        "dev.mazewall.ffi.memory.SegmentPool",
                        "dev.mazewall.ffi.memory.NativeArena",
                        "dev.mazewall.ffi.internal.RealNativeFileSystem",
                        "dev.mazewall.ffi.internal.RealNativeProcess",
                    ),
                minimum = "0.70",
            ),
        )

    fun isCoveredSubproject(
        projectPath: String,
        isRootProject: Boolean,
    ): Boolean = !isRootProject && !projectPath.startsWith(":demos:") && projectPath != ":detekt-rules"

    fun shouldEnableCoverage(
        explicitProperty: String?,
        isCiEnv: Boolean,
        isGithubActionsEnv: Boolean,
        requestedTaskNames: List<String>,
    ): Boolean {
        if (explicitProperty != null) {
            return explicitProperty.equals("true", ignoreCase = true)
        }
        val isCi = isCiEnv || isGithubActionsEnv
        return if (isCi) true else !FocusedTestTasks.allRequestedFocused(requestedTaskNames)
    }

    fun includesInstalledDistributionExec(projectName: String): Boolean = projectName == "profiler-jvmti-ebpf"

    fun enablesOwnedChildAgent(
        projectName: String,
        coverageEnabled: Boolean,
    ): Boolean = projectName == "enforcer" && coverageEnabled

    fun kernelExecIncludes(kernelLane: String): List<String> =
        buildList {
            add("integrationTest.exec")
            add("freshJvmTest.exec")
            add("rootfulContainerTest.exec")
            if (kernelLane != "BASELINE") {
                add("confinedIntegrationTest.exec")
            }
        }

    fun isKernelTestTask(
        taskName: String,
        kernelLane: String,
    ): Boolean =
        taskName == "integrationTest" ||
            taskName == "freshJvmTest" ||
            taskName == "rootfulContainerTest" ||
            (taskName == "confinedIntegrationTest" && kernelLane != "BASELINE")

    fun isCombinedCoverageTestTask(
        taskName: String,
        kernelLane: String,
    ): Boolean = isKernelTestTask(taskName, kernelLane) || taskName == "installedDistributionTest"

    fun isCheckLifecycleTestTask(
        taskName: String,
        kernelLane: String,
    ): Boolean =
        !taskName.endsWith("Focused") &&
            !(taskName == "confinedIntegrationTest" && kernelLane == "BASELINE") &&
            taskName != "isolatedLauncherQualification"

    fun shouldVerifyCombinedCoverageInKernelCheck(
        projectPath: String,
        kernelTestTaskNames: Collection<String>,
    ): Boolean = kernelTestTaskNames.isNotEmpty() && (projectPath in COMBINED_COVERAGE_FLOORS || projectPath in COMBINED_BRANCH_FLOORS)

    fun unitFloor(projectPath: String): BigDecimal? = UNIT_COVERAGE_FLOORS[projectPath]?.toBigDecimal()

    fun unitBranchFloor(projectPath: String): BigDecimal? = UNIT_BRANCH_FLOORS[projectPath]?.toBigDecimal()

    fun combinedFloor(projectPath: String): BigDecimal? = COMBINED_COVERAGE_FLOORS[projectPath]?.toBigDecimal()

    fun combinedBranchFloor(projectPath: String): BigDecimal? = COMBINED_BRANCH_FLOORS[projectPath]?.toBigDecimal()
}
