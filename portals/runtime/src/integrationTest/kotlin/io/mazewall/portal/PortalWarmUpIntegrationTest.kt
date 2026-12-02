package io.mazewall.portal

import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Path
import java.util.concurrent.TimeUnit
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class PortalWarmUpIntegrationTest {
    @TempDir lateinit var directory: Path

    @Test
    fun `warm up validates all selectors and reuses the actual ready worker for bindings`() {
        val fixture = validatedReplyBrokerFixture(directory)
        val id = fixture.manifest.serviceId
        val worker = PortalRuntime.open(fixture.config).use { runtime ->
            assertTrue(runtime.warmUp(emptyList()).isEmpty())
            assertFailsWith<PortalIsolationException> { runtime.warmUp(listOf(id, PortalServiceId("missing"))) }
            val before = runtime.health().single()
            assertEquals(PortalWorkerLifecycleState.NOT_STARTED, before.lastWorkerLifecycle.state)

            val warmed = runtime.warmUp(listOf(id, id)).single()
            assertEquals(PortalWorkerLifecycleState.STARTED, warmed.lastWorkerLifecycle.state)
            val pid = warmed.workerPids.single()
            assertEquals(listOf(pid), runtime.warmUp().single().workerPids)
            val service = runtime.get(ValidatedReplyService::class.java, id)
            assertEquals("pid=$pid,calls=1,mode=warm-up", service.call("warm-up"))
            ProcessHandle.of(pid).orElseThrow()
        }
        worker.onExit().get(5, TimeUnit.SECONDS)
        assertFalse(worker.isAlive)
    }
}
