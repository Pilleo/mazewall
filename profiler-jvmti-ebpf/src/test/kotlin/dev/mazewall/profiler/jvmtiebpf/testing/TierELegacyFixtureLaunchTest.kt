package dev.mazewall.profiler.jvmtiebpf.testing

import dev.mazewall.profiler.jvmtiebpf.tools.TierELegacyFixtureLaunch
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class TierELegacyFixtureLaunchTest {
    @Test
    fun `unknown legacy boolean spelling cannot silently disable a fixture mode`() {
        for (name in listOf("TIER_E_SPLIT_DELAYED_ARTIFACT", "TIER_E_SPLIT_ALLOW_INCOMPLETE", "TIER_E_SPLIT_COVERAGE")) {
            assertThrows(IllegalArgumentException::class.java) {
                TierELegacyFixtureLaunch.translate(mapOf(name to "maybe"))
            }
        }
        for (name in listOf("TIER_E_COVERAGE_SEED", "TIER_E_SPLIT_FAULT_RING_DROP_SYSCALL", "TIER_E_SPLIT_WORKLOAD_CPU")) {
            assertThrows(IllegalArgumentException::class.java) {
                TierELegacyFixtureLaunch.translate(mapOf(name to "invalid"))
            }
        }
    }

    @Test
    fun `legacy coverage environment becomes a typed fixture request`() {
        val launch = TierELegacyFixtureLaunch.translate(
            mapOf(
                "TIER_E_SPLIT_COVERAGE" to "1",
                "TIER_E_SPLIT_MARKER_VERSION" to "v2",
                "TIER_E_SPLIT_RECOVERY_MODE" to "recover",
                "TIER_E_SPLIT_SOCKET_ACCESS" to "owner",
                "TIER_E_COVERAGE_SEED" to "23070",
                "TIER_E_SPLIT_WORKLOAD_CPU" to "2",
                "TIER_E_SPLIT_COLLECTOR_CPU" to "3",
            ),
        )
        assertEquals("v2", launch.configuration.scenario.markerVersion)
        assertEquals("owner-only", launch.configuration.scenario.socketAccess)
        assertEquals(23070, launch.seed)
        assertTrue(launch.pinCpus)
        assertEquals(2, launch.configuration.measurement.workloadCpu)
    }

    @Test
    fun `live snapshots and benchmark phases are explicit fixture inputs`() {
        val launch = TierELegacyFixtureLaunch.translate(
            mapOf(
                "TIER_E_SPLIT_BENCHMARK" to "1",
                "TIER_E_SPLIT_LIVE_DEFINITIONS" to "1",
                "TIER_E_SPLIT_ADMIT_LIVE_SNAPSHOTS" to "1",
                "TIER_E_SPLIT_BENCHMARK_PHASES" to "1",
                "TIER_E_SPLIT_WORKLOAD_PROFILE" to "class_churn",
            ),
        )
        assertTrue(launch.configuration.scenario.liveSnapshots)
        assertTrue(launch.benchmarkPhases)
        assertEquals("class_churn", launch.workloadProfile)
    }

    @Test
    fun `real guest reuse becomes an explicit v2 hybrid fixture while incomplete coverage stays explicit`() {
        assertThrows(IllegalArgumentException::class.java) {
            TierELegacyFixtureLaunch.translate(mapOf("TIER_E_SPLIT_REAL_PID_REUSE" to "1"))
        }
        val reuse = TierELegacyFixtureLaunch.translate(
            mapOf(
            "TIER_E_SPLIT_REAL_PID_REUSE" to "1",
                "TIER_E_SPLIT_MARKER_VERSION" to "v2",
            "TIER_E_SPLIT_RECOVERY_MODE" to "recover",
                "TIER_E_SPLIT_COVERAGE" to "0",
            ),
        )
        assertEquals("real-reuse", reuse.configuration.scenario.identityCase)
        val launch = TierELegacyFixtureLaunch.translate(mapOf("TIER_E_SPLIT_ALLOW_INCOMPLETE" to "1", "TIER_E_SPLIT_COVERAGE" to "1"))
        assertTrue(launch.configuration.scenario.allowIncomplete)
    }
}
