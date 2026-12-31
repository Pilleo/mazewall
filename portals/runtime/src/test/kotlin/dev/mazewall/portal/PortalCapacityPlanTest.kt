package dev.mazewall.portal

import org.junit.jupiter.api.Test
import java.nio.file.Path
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

class PortalCapacityPlanTest {
    @Test
    fun `counts all lazy groups once and admits exact process and memory budgets`() {
        val config = configuration(finiteProfile)
        val plan = config.capacityPlan()

        assertEquals(listOf("pool", "singleton"), plan.groups.map { it.isolationGroup })
        assertEquals(listOf(2, 1), plan.groups.map { it.workerProcesses })
        assertEquals(3L, plan.totalWorkerProcesses)
        assertEquals(384L * MIB, (plan.configuredWorkerMemory as PortalWorkerMemoryTotal.Limited).bytes)
        PortalRuntime.open(config, PortalRuntimeOptions(capacityBudget = PortalCapacityBudget(3, 384L * MIB))).use { runtime ->
            assertTrue(runtime.health().all { it.workerPids.isEmpty() })
        }
        assertFailsWith<IllegalArgumentException> { PortalRuntime.open(config, PortalRuntimeOptions(capacityBudget = PortalCapacityBudget(2))) }
        assertFailsWith<IllegalArgumentException> { PortalRuntime.open(config, PortalRuntimeOptions(capacityBudget = PortalCapacityBudget(3, 384L * MIB - 1))) }
    }

    @Test
    fun `unknown memory is explicit and fails a finite memory budget`() {
        val config = configuration(PortalWorkerProfile())
        val memory = config.capacityPlan().configuredWorkerMemory as PortalWorkerMemoryTotal.Unbounded

        assertEquals(listOf("pool", "singleton"), memory.groups)
        val failure = assertFailsWith<IllegalArgumentException> {
            PortalRuntime.open(config, PortalRuntimeOptions(capacityBudget = PortalCapacityBudget(3, Long.MAX_VALUE)))
        }
        assertTrue(failure.message.orEmpty().contains("singleton"))
        PortalRuntime.open(config, PortalRuntimeOptions(capacityBudget = PortalCapacityBudget(3))).close()
    }

    @Test
    fun `invalid budgets and overflowing configured totals fail closed`() {
        assertFailsWith<IllegalArgumentException> { PortalCapacityBudget(0) }
        assertFailsWith<IllegalArgumentException> { PortalCapacityBudget(1, 0) }
        for ((bytes, group) in listOf(Long.MAX_VALUE to "pool", Long.MAX_VALUE / 2 to "singleton")) {
            val oversized = PortalWorkerProfile(maxHeapBytes = 2L * MIB, memoryMaxBytes = bytes)
            val failure = assertFailsWith<IllegalArgumentException> { configuration(oversized).capacityPlan() }
            assertTrue(failure.message.orEmpty().contains(group))
        }
    }

    @Test
    fun `pure planning rejects conflicting groups and missing profiles`() {
        val base = configuration(finiteProfile)
        val conflicting = base.manifests +
            base.manifests.first().copy(
                serviceId = PortalServiceId("conflict"),
                policyProfile = "other",
            )
        assertFailsWith<IllegalArgumentException> { PortalRuntimeConfig(conflicting).capacityPlan() }
        assertFailsWith<PortalWorkerProfileUnavailableException> { PortalRuntimeConfig(base.manifests).capacityPlan() }
        val empty = PortalRuntimeConfig(emptyList()).capacityPlan()
        assertTrue(empty.groups.isEmpty())
        assertEquals(0L, empty.totalWorkerProcesses)
        assertEquals(0L, (empty.configuredWorkerMemory as PortalWorkerMemoryTotal.Limited).bytes)
    }

    private fun configuration(profile: PortalWorkerProfile): PortalRuntimeConfig =
        PortalRuntimeConfig(
            listOf(
                manifest("one", "pool", PortalInstanceMode.STATELESS),
                manifest("two", "pool", PortalInstanceMode.STATELESS),
                manifest("three", "singleton", PortalInstanceMode.STATEFUL_SINGLETON),
            ),
            workerProfiles = mapOf("restricted" to profile),
            cgroupRoot = Path.of("metadata-only-cgroup"),
            limits = PortalRuntimeLimits(workers = 2),
        )

    private fun manifest(
        service: String,
        group: String,
        mode: PortalInstanceMode,
    ): PortalServiceManifest =
        PortalServiceManifest(
            PortalServiceId(service),
            "fixture.Contract",
            "fixture.Guest",
            "fixture.Dispatcher",
            "schema",
            group,
            mode,
            "restricted",
            "metadata-only-artifact",
        )

    private companion object {
        const val MIB: Long = 1024L * 1024L
        val finiteProfile = PortalWorkerProfile(64L * MIB, 128L * MIB)
    }
}
