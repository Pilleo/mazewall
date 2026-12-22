package io.mazewall.build

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.math.BigDecimal

class JacocoCoveragePolicyTest {
    @Test
    fun `subproject participation excludes root, demos, and detekt-rules`() {
        assertFalse(JacocoCoveragePolicy.isCoveredSubproject(":", isRootProject = true))
        assertFalse(JacocoCoveragePolicy.isCoveredSubproject(":demos:cli-demo", isRootProject = false))
        assertFalse(JacocoCoveragePolicy.isCoveredSubproject(":detekt-rules", isRootProject = false))
        assertTrue(JacocoCoveragePolicy.isCoveredSubproject(":enforcer", isRootProject = false))
        assertTrue(JacocoCoveragePolicy.isCoveredSubproject(":integrations:spring:mazewall-spring-boot", isRootProject = false))
    }

    @Test
    fun `coverage enablement honors explicit property, CI precedence, and local focused tasks`() {
        assertTrue(
            JacocoCoveragePolicy.shouldEnableCoverage(
                explicitProperty = "true",
                isCiEnv = false,
                isGithubActionsEnv = false,
                requestedTaskNames = listOf(":enforcer:integrationTestFocused"),
            ),
        )
        assertFalse(
            JacocoCoveragePolicy.shouldEnableCoverage(
                explicitProperty = "false",
                isCiEnv = true,
                isGithubActionsEnv = true,
                requestedTaskNames = listOf(":enforcer:test"),
            ),
        )
        assertTrue(
            JacocoCoveragePolicy.shouldEnableCoverage(
                explicitProperty = null,
                isCiEnv = true,
                isGithubActionsEnv = false,
                requestedTaskNames = listOf(":enforcer:integrationTestFocused"),
            ),
        )
        assertFalse(
            JacocoCoveragePolicy.shouldEnableCoverage(
                explicitProperty = null,
                isCiEnv = false,
                isGithubActionsEnv = false,
                requestedTaskNames = listOf(":enforcer:integrationTestFocused"),
            ),
        )
        assertTrue(
            JacocoCoveragePolicy.shouldEnableCoverage(
                explicitProperty = null,
                isCiEnv = false,
                isGithubActionsEnv = false,
                requestedTaskNames = listOf(":enforcer:test"),
            ),
        )
    }

    @Test
    fun `lane exec includes and test predicates handle BASELINE vs ALL`() {
        assertEquals(
            listOf("integrationTest.exec", "freshJvmTest.exec", "rootfulContainerTest.exec"),
            JacocoCoveragePolicy.kernelExecIncludes("BASELINE"),
        )
        assertEquals(
            listOf("integrationTest.exec", "freshJvmTest.exec", "rootfulContainerTest.exec", "confinedIntegrationTest.exec"),
            JacocoCoveragePolicy.kernelExecIncludes("ALL"),
        )
        assertTrue(JacocoCoveragePolicy.isKernelTestTask("confinedIntegrationTest", "ALL"))
        assertFalse(JacocoCoveragePolicy.isKernelTestTask("confinedIntegrationTest", "BASELINE"))
        assertTrue(JacocoCoveragePolicy.isCombinedCoverageTestTask("installedDistributionTest", "BASELINE"))
        assertFalse(JacocoCoveragePolicy.isCheckLifecycleTestTask("integrationTestFocused", "ALL"))
        assertFalse(JacocoCoveragePolicy.isCheckLifecycleTestTask("confinedIntegrationTest", "BASELINE"))
        assertTrue(JacocoCoveragePolicy.isCheckLifecycleTestTask("confinedIntegrationTest", "CONFINED"))
        assertFalse(JacocoCoveragePolicy.isCheckLifecycleTestTask("isolatedLauncherQualification", "ALL"))
        assertFalse(JacocoCoveragePolicy.isCheckLifecycleTestTask("managedT4FixtureTest", "ALL"))
    }

    @Test
    fun `combined floors strictly exceed unit floors and kernelCheck verification respects module inventory`() {
        for ((modulePath, combinedRaw) in JacocoCoveragePolicy.COMBINED_COVERAGE_FLOORS) {
            val unitFloor = JacocoCoveragePolicy.unitFloor(modulePath)
            assertTrue(unitFloor != null, "Combined floor module $modulePath must declare a unit floor")
            assertTrue(
                combinedRaw.toBigDecimal() > unitFloor!!,
                "Combined floor $combinedRaw for $modulePath must strictly exceed unit floor $unitFloor",
            )
        }
        assertTrue(JacocoCoveragePolicy.PLATFORM_KERNEL_CLASS_FLOORS.isNotEmpty())
        assertEquals(BigDecimal("0.82"), JacocoCoveragePolicy.unitFloor(":enforcer"))
        assertEquals(BigDecimal("0.64"), JacocoCoveragePolicy.unitBranchFloor(":enforcer"))
        assertEquals(BigDecimal("0.74"), JacocoCoveragePolicy.combinedFloor(":portals:runtime"))
        assertEquals(BigDecimal("0.64"), JacocoCoveragePolicy.combinedBranchFloor(":portals:runtime"))
        assertNull(JacocoCoveragePolicy.combinedFloor(":platform"))
        assertNull(JacocoCoveragePolicy.combinedBranchFloor(":platform"))
        assertEquals(JacocoCoveragePolicy.UNIT_COVERAGE_FLOORS.keys, JacocoCoveragePolicy.UNIT_BRANCH_FLOORS.keys)
        for ((modulePath, combinedRaw) in JacocoCoveragePolicy.COMBINED_BRANCH_FLOORS) {
            val unitBranch = JacocoCoveragePolicy.unitBranchFloor(modulePath)
            assertTrue(unitBranch != null, "Combined branch floor module $modulePath must declare a unit branch floor")
            assertTrue(
                combinedRaw.toBigDecimal() > unitBranch!!,
                "Combined branch floor $combinedRaw for $modulePath must strictly exceed unit branch floor $unitBranch",
            )
        }

        assertFalse(JacocoCoveragePolicy.shouldVerifyCombinedCoverageInKernelCheck(":portals:runtime", emptyList()))
        assertFalse(JacocoCoveragePolicy.shouldVerifyCombinedCoverageInKernelCheck(":platform", listOf("integrationTest")))
        assertTrue(JacocoCoveragePolicy.shouldVerifyCombinedCoverageInKernelCheck(":portals:runtime", listOf("integrationTest")))
        assertTrue(JacocoCoveragePolicy.includesInstalledDistributionExec("profiler-tier-e"))
        assertFalse(JacocoCoveragePolicy.includesInstalledDistributionExec("profiler"))
        assertFalse(JacocoCoveragePolicy.includesInstalledDistributionExec("enforcer"))
        assertTrue(JacocoCoveragePolicy.enablesOwnedChildAgent("enforcer", coverageEnabled = true))
        assertFalse(JacocoCoveragePolicy.enablesOwnedChildAgent("enforcer", coverageEnabled = false))
    }

    @Test
    fun `jacoco excludes target SupervisorDaemon without excluding SupervisorDaemonManager or stale classes`() {
        val excludes = JacocoCoveragePolicy.JACOCO_EXCLUDES
        assertTrue("**/io/mazewall/enforcer/internal/supervisor/SupervisorDaemon.class" in excludes)
        assertTrue("**/io/mazewall/enforcer/internal/supervisor/SupervisorDaemon\$*.class" in excludes)
        assertFalse("**/io/mazewall/enforcer/internal/supervisor/SupervisorDaemon*" in excludes)
        assertFalse(excludes.any { it.contains("RealProfilerTransport") })
        assertFalse(excludes.any { it.contains("DiagnosticTriageRunner") })
    }
}
