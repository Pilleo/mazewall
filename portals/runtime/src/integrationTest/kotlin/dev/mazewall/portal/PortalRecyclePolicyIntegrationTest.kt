package dev.mazewall.portal

import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Path
import java.time.Duration
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import kotlin.test.assertEquals
import kotlin.test.assertNotEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

class PortalRecyclePolicyIntegrationTest {
    @TempDir
    lateinit var directory: Path

    @Test
    fun `one-shot recycle with standby cushion serves five calls on five distinct pids without exhausting restart budget`() {
        val fixture = validatedReplyBrokerFixture(
            directory = directory,
            limits =
                PortalRuntimeLimits
                    .builder()
                    .workers(1)
                    .recyclePolicy(PortalRecyclePolicy.OneShot)
                    .standbyWorkers(2)
                    .build(),
        )
        PortalRuntime
            .open(
                fixture.config,
                PortalRuntimeOptions(restartBudget = PortalRestartBudget(maxRestarts = 1, window = Duration.ofMinutes(1))),
            ).use { runtime ->
            val service = runtime.get(ValidatedReplyService::class.java, fixture.manifest.serviceId)
            runtime.warmUp(listOf(fixture.manifest.serviceId.value))
            val pids = (1..5).map { idx -> parsePid(service.call("oneshot-$idx")) }
            assertEquals(5, pids.toSet().size, "expected 5 distinct worker PIDs under OneShot, got $pids")
            val health = runtime.health().single()
            assertEquals(PortalServiceHealthState.AVAILABLE, health.state)
            assertEquals(0L, health.crashCount)
            assertNull(health.lastCrash)
            assertTrue(health.workerPids.size <= 3, "expected at most 1 active + 2 standby workers, got ${health.workerPids}")
        }
    }

    @Test
    fun `max-calls recycle serves first two calls on one pid and third on a replacement pid`() {
        val fixture = validatedReplyBrokerFixture(
            directory = directory,
            limits = PortalRuntimeLimits
                .builder()
                .workers(1)
                .recyclePolicy(PortalRecyclePolicy.MaxCalls(2))
                .build(),
        )
        PortalRuntime.open(fixture.config).use { runtime ->
            val service = runtime.get(ValidatedReplyService::class.java, fixture.manifest.serviceId)
            val pid1 = parsePid(service.call("call-1"))
            val pid2 = parsePid(service.call("call-2"))
            val pid3 = parsePid(service.call("call-3"))
            assertEquals(pid1, pid2, "calls 1 and 2 must share the same worker under MaxCalls(2)")
            assertNotEquals(pid1, pid3, "call 3 must run on a recycled worker under MaxCalls(2)")
        }
    }

    @Test
    fun `max-uptime recycle replaces worker after uptime elapses`() {
        val fixture = validatedReplyBrokerFixture(
            directory = directory,
            limits = PortalRuntimeLimits
                .builder()
                .workers(1)
                .recyclePolicy(PortalRecyclePolicy.MaxUptime(Duration.ofMillis(150)))
                .build(),
        )
        PortalRuntime.open(fixture.config).use { runtime ->
            val service = runtime.get(ValidatedReplyService::class.java, fixture.manifest.serviceId)
            val pid1 = parsePid(service.call("before-expiry"))
            awaitMillis(200L)
            val pid2 = parsePid(service.call("after-expiry"))
            assertNotEquals(pid1, pid2, "worker must be recycled after MaxUptime elapses")
        }
    }

    @Test
    fun `tenant-lease isolates distinct tenants and recycles after idle expiry`() {
        val fixture = validatedReplyBrokerFixture(
            directory = directory,
            limits = PortalRuntimeLimits
                .builder()
                .workers(2)
                .recyclePolicy(PortalRecyclePolicy.TenantLease(Duration.ofMillis(300)))
                .build(),
        )
        PortalRuntime.open(fixture.config).use { runtime ->
            val service = runtime.get(ValidatedReplyService::class.java, fixture.manifest.serviceId)
            val tenantAPid1 = PortalTenantContext.withTenant("tenant-a") { parsePid(service.call("a-1")) }
            val tenantBPid1 = PortalTenantContext.withTenant("tenant-b") { parsePid(service.call("b-1")) }
            assertNotEquals(tenantAPid1, tenantBPid1, "distinct tenants must never share a worker PID")

            val tenantAPid2 = PortalTenantContext.withTenant("tenant-a") { parsePid(service.call("a-2")) }
            assertEquals(tenantAPid1, tenantAPid2, "same tenant within idle timeout should reuse its bound worker")

            awaitMillis(350L)
            val tenantAPidAfterExpiry = PortalTenantContext.withTenant("tenant-a") { parsePid(service.call("a-3")) }
            assertNotEquals(tenantAPid1, tenantAPidAfterExpiry, "tenant worker must recycle after idle timeout expires")
        }
    }

    private fun awaitMillis(millis: Long) {
        val latch = CountDownLatch(1)
        val elapsed = !latch.await(millis, TimeUnit.MILLISECONDS)
        assertTrue(elapsed)
    }

    private fun parsePid(response: String): Long =
        response
            .substringAfter("pid=")
            .substringBefore(",")
            .toLong()
}
