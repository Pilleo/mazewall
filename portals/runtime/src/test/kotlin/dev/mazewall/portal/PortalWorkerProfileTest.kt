package dev.mazewall.portal

import dev.mazewall.enforcer.api.*
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.lifecycle.*
import dev.mazewall.platform.process.*
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.syscall.*
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test
import java.nio.file.Files
import java.time.Duration
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

class PortalWorkerProfileTest {
    @Test
    fun `open file cap is positive and does not require cgroup delegation`() {
        val profile = PortalWorkerProfile(resources = PortalWorkerResourceLimits.of(maxOpenFiles = 128))

        assertTrue(!profile.requiresCgroup)
        assertEquals(128, profile.resources.maxOpenFiles)
        assertFailsWith<IllegalArgumentException> { PortalWorkerResourceLimits.of(maxOpenFiles = 0) }
    }

    @Test
    fun `block I O limits own devices and reject duplicates and unbounded entries`() {
        val device = PortalBlockIoLimit(8, 0, readBytesPerSecond = 4096)
        val source = mutableListOf(device)
        val profile = PortalWorkerProfile(resources = PortalWorkerResourceLimits.of(blockIo = source))
        source.clear()

        assertEquals(listOf(device), profile.copy(maxTasks = 20).resources.blockIo)
        assertTrue(profile.requiresCgroup)
        assertFailsWith<IllegalArgumentException> { PortalWorkerResourceLimits.of(blockIo = listOf(device, device.copy(writeBytesPerSecond = 4096))) }
        assertFailsWith<IllegalArgumentException> { PortalBlockIoLimit(8, 0) }
        assertFailsWith<IllegalArgumentException> { PortalBlockIoLimit(8, 0, readOperationsPerSecond = 0) }
        assertFailsWith<IllegalArgumentException> { PortalBlockIoLimit(4096, 0, readBytesPerSecond = 4096) }
    }

    @Test
    fun `task-only profile requires delegation and retains limit when copying existing fields`() {
        val profile = PortalWorkerProfile(maxTasks = 64)

        assertTrue(profile.requiresCgroup)
        assertEquals(64, profile.copy(cpuLimit = null).maxTasks)
        assertEquals(32, profile.copy(maxTasks = 32).maxTasks)
        assertEquals(null, PortalWorkerProfile().maxTasks)
    }

    @Test
    fun `task limit rejects zero and negative values`() {
        for (limit in listOf(0, -1)) {
            assertFailsWith<IllegalArgumentException> { PortalWorkerProfile(maxTasks = limit) }
        }
    }

    @Test
    fun `heap headroom comparison cannot overflow`() {
        assertFailsWith<IllegalArgumentException> {
            PortalWorkerProfile(maxHeapBytes = Long.MAX_VALUE, memoryMaxBytes = Long.MAX_VALUE)
        }
    }

    @Test
    fun `limited profile requires fixed JVM headroom`() {
        val failure = assertFailsWith<IllegalArgumentException> {
            PortalWorkerProfile(
                maxHeapBytes = 64L * MIB,
                memoryMaxBytes = 64L * MIB + 32L * MIB - 1,
            )
        }

        assertTrue(failure.message!!.contains("headroom"))
    }

    @Test
    fun `limited profile exposes JVM heap and cgroup requirements`() {
        val profile = PortalWorkerProfile(
            maxHeapBytes = 64L * MIB,
            memoryMaxBytes = 128L * MIB,
            cpuLimit = PortalCpuLimit(Duration.ofMillis(50), Duration.ofMillis(100)),
        )

        assertTrue(profile.requiresCgroup)
        assertEquals(64L * MIB, profile.maxHeapBytes)
    }

    @Test
    fun `heap-only profile succeeds without requiring cgroup delegation`() {
        val profile = PortalWorkerProfile(maxHeapBytes = 128L * MIB)

        assertTrue(!profile.requiresCgroup)
        assertEquals(128L * MIB, profile.maxHeapBytes)
        assertEquals(null, profile.memoryMaxBytes)
    }

    @Test
    fun `maxHeapBytes must be at least 2 MiB and 1024-byte aligned`() {
        assertEquals(2L * MIB, PortalWorkerProfile(maxHeapBytes = 2L * MIB).maxHeapBytes)
        for (invalid in listOf(-1024L, 0L, 1L, 2L * MIB - 1024L, 2L * MIB + 1L, 128L * MIB + 512L)) {
            assertFailsWith<IllegalArgumentException> { PortalWorkerProfile(maxHeapBytes = invalid) }
        }
    }

    @Test
    fun `memoryMaxBytes without maxHeapBytes fails at construction`() {
        assertFailsWith<IllegalArgumentException> { PortalWorkerProfile(memoryMaxBytes = 128L * MIB) }
    }

    @Test
    fun `runtime rejects an unresolved manifest profile before worker startup`() {
        val config = PortalRuntimeConfig(
            manifests = listOf(sampleManifest()),
            workerProfiles = emptyMap(),
        )

        val failure = assertFailsWith<PortalWorkerProfileUnavailableException> { PortalRuntime.open(config) }

        assertTrue(failure.message!!.contains("restricted"))
    }

    @Test
    fun `limited profile without delegated cgroup root is rejected before worker startup`() {
        val profile = PortalWorkerProfile(maxHeapBytes = 64L * MIB, memoryMaxBytes = 128L * MIB)
        val config = PortalRuntimeConfig(listOf(sampleManifest()), workerProfiles = mapOf("restricted" to profile))

        val failure = assertFailsWith<PortalCgroupUnavailableException> { PortalRuntime.open(config) }

        assertTrue(failure.message!!.contains("cgroup"))
    }

    @Test
    fun `unbounded profile opens without a cgroup root`() {
        val runtime = PortalRuntime.open(
            PortalRuntimeConfig(
                manifests = listOf(sampleManifest()),
                workerProfiles = mapOf("restricted" to PortalWorkerProfile()),
            ),
        )

        kotlin.test.assertEquals(1, runtime.health().size)
        runtime.close()
    }

    @Test
    fun `health exposes the resolved profile without starting a worker`() {
        val profile = PortalWorkerProfile()
        val runtime = PortalRuntime.open(
            PortalRuntimeConfig(
                manifests = listOf(sampleManifest()),
                workerProfiles = mapOf("restricted" to profile),
            ),
        )

        val health = runtime.health().single()

        assertEquals("restricted", health.policyProfile)
        assertEquals(profile, health.workerProfile)
        assertEquals(emptyList<Long>(), health.workerPids)
        assertEquals(PortalWorkerLifecycleState.NOT_STARTED, health.lastWorkerLifecycle.state)
        runtime.close()
    }

    @Test
    fun `started worker lifecycle requires a positive pid`() {
        assertFailsWith<IllegalArgumentException> { PortalWorkerLifecycle(PortalWorkerLifecycleState.STARTED) }
        assertFailsWith<IllegalArgumentException> { PortalWorkerLifecycle(PortalWorkerLifecycleState.STARTED, 0L) }
        assertEquals(7L, PortalWorkerLifecycle(PortalWorkerLifecycleState.STARTED, 7L).pid)
    }

    private fun sampleManifest(): PortalServiceManifest =
        PortalServiceManifest(
            serviceId = PortalServiceId("profile-test"),
            contractName = Runnable::class.java.name,
            implementationName = "fixture.ProfileTestImpl",
            dispatcherName = "fixture.ProfileTestDispatcher",
            schemaId = "profile-schema",
            isolationGroup = "profile-test",
            instanceMode = PortalInstanceMode.STATELESS,
            policyProfile = "restricted",
            workerArtifact = "not-resolved-before-validation",
        )

    private companion object {
        const val MIB: Long = 1024L * 1024L
    }
}
