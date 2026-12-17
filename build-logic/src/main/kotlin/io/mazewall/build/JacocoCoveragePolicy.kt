package io.mazewall.build

import java.math.BigDecimal

data class ClassCoverageFloor(
    val includes: List<String>,
    val minimum: String,
)

object JacocoCoveragePolicy {
    val JACOCO_EXCLUDES =
        listOf(
            "**/io/mazewall/enforcer/JvmFloorWorkload*",
            "**/io/mazewall/enforcer/internal/supervisor/JVMValidationListener*",
            "**/io/mazewall/ffi/networking/SupervisorSeccompNotifInstaller*",
            "**/io/mazewall/enforcer/internal/supervisor/SupervisorSessionHandler*",
            "**/io/mazewall/enforcer/internal/supervisor/SupervisorDaemonEngine*",
            "**/io/mazewall/enforcer/internal/supervisor/SupervisorInstaller*",
            "**/io/mazewall/enforcer/internal/supervisor/SupervisorDaemon*",
            "**/io/mazewall/profiler/internal/engine/ProfilerDaemonEngine*",
            "**/io/mazewall/profiler/internal/engine/RealProfilerTransport*",
            "**/io/mazewall/profiler/internal/ProfilerTraceListener*",
            "**/io/mazewall/profiler/internal/ProfilerDaemonManager*",
            "**/io/mazewall/profiler/triage/DiagnosticTriageRunner*",
        )

    val UNIT_COVERAGE_FLOORS: Map<String, String> =
        mapOf(
            ":enforcer" to "0.82",
            ":profiler" to "0.70",
            ":platform" to "0.65",
            ":portals:runtime" to "0.60",
            ":portals:codegen" to "0.65",
            ":portals:worker" to "0.55",
            ":integrations:spring:mazewall-spring-boot" to "0.80",
            ":sbob:schema" to "0.80",
            ":sbob:core" to "0.75",
            ":sbob:graalvm-feature" to "0.75",
            ":sbob:cli" to "0.75",
            ":sbob:gradle-plugin" to "0.75",
            ":sbob:runtime" to "0.75",
            ":sbob:agent" to "0.75",
            ":sbob:spring-boot" to "0.75",
        )

    // Only modules whose combined floor strictly exceeds UNIT_COVERAGE_FLOORS run
    // jacocoKernelCoverageVerification inside kernelCheck; equal floors are enforced by unitCheck.
    val COMBINED_COVERAGE_FLOORS: Map<String, String> =
        mapOf(
            ":portals:runtime" to "0.70",
        )

    val PLATFORM_KERNEL_CLASS_FLOORS =
        listOf(
            ClassCoverageFloor(
                includes = listOf("io.mazewall.platform.engine.LinuxNative"),
                minimum = "0.78",
            ),
            ClassCoverageFloor(
                includes =
                    listOf(
                        "io.mazewall.ffi.Layouts",
                        "io.mazewall.ffi.LayoutValidator",
                        "io.mazewall.ffi.memory.SegmentPool",
                        "io.mazewall.ffi.memory.NativeArena",
                        "io.mazewall.ffi.internal.RealNativeFileSystem",
                        "io.mazewall.ffi.internal.RealNativeProcess",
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

    fun includesInstalledDistributionExec(projectName: String): Boolean = projectName == "profiler-tier-e"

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
            taskName != "isolatedLauncherQualification" &&
            taskName != "managedT4FixtureTest"

    fun shouldVerifyCombinedCoverageInKernelCheck(
        projectPath: String,
        kernelTestTaskNames: Collection<String>,
    ): Boolean = kernelTestTaskNames.isNotEmpty() && projectPath in COMBINED_COVERAGE_FLOORS

    fun unitFloor(projectPath: String): BigDecimal? = UNIT_COVERAGE_FLOORS[projectPath]?.toBigDecimal()

    fun combinedFloor(projectPath: String): BigDecimal? = COMBINED_COVERAGE_FLOORS[projectPath]?.toBigDecimal()
}
