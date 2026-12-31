package dev.mazewall.portal

import dev.mazewall.enforcer.api.MazewallExperimental
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Path
import java.time.Duration
import java.util.Locale
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.locks.LockSupport
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.test.assertTrue

@OptIn(MazewallExperimental::class)
class PortalElasticScaleToZeroIntegrationTest {
    @TempDir
    lateinit var directory: Path

    @Test
    fun `scales from zero on demand reclaims idle workers and scales out on concurrent burst`() {
        val limits = PortalRuntimeLimits
            .builder()
            .workers(2)
            .minWorkers(0)
            .idleKeepAlive(Duration.ofMillis(200))
            .build()
        val fixture = validatedReplyBrokerFixture(directory = directory, limits = limits)
        PortalRuntime.open(fixture.config).use { runtime ->
            val service = runtime.get(ValidatedReplyService::class.java, fixture.manifest.serviceId)
            runtime.warmUp(listOf(fixture.manifest.serviceId.value))
            assertTrue(
                runtime
                .health()
                .single()
                .workerPids
                .isEmpty(),
                "expected zero live workers after warmUp with minWorkers=0",
            )

            val firstPid = parsePid(service.call("wake-from-zero"))
            val afterFirstCall = runtime.health().single()
            assertEquals(listOf(firstPid), afterFirstCall.workerPids, "expected exactly 1 live worker after first call")

            awaitCondition(timeoutMs = 5_000L, description = "idle worker reclamation back to zero") {
                runtime
                    .health()
                    .single()
                    .workerPids
                    .isEmpty()
            }
            val afterReap = runtime.health().single()
            assertEquals(0L, afterReap.crashCount, "scale-in must not increment crashCount")
            assertNull(afterReap.lastCrash, "scale-in must not record a crash report")
        }

        val workerClasspath = System.getProperty("dev.mazewall.portal.worker.classpath").orEmpty()
        assumeTrue(workerClasspath.isNotBlank(), "dev.mazewall.portal.worker.classpath is required")
        ProcessBroker(limits = limits, workerClasspath = workerClasspath).use { broker ->
            broker.start()
            assertTrue(broker.workerPids.isEmpty(), "expected zero live workers after start with minWorkers=0")

            val pool = Executors.newVirtualThreadPerTaskExecutor()
            try {
                val first = pool.submit<Unit> { broker.sleep(2_500) }
                val second = pool.submit<Unit> { broker.sleep(2_500) }
                awaitCondition(timeoutMs = 15_000L, description = "concurrent burst scale-out to 2 distinct workers") {
                    broker.workerPids.toSet().size == 2
                }
                first.get(30, TimeUnit.SECONDS)
                second.get(30, TimeUnit.SECONDS)
            } finally {
                pool.close()
            }
            awaitCondition(timeoutMs = 5_000L, description = "burst workers reclaimed back to zero") {
                broker.workerPids.isEmpty()
            }
        }
    }

    @Test
    fun `scale from zero works cleanly with sealed spawner`() {
        assumeTrue(System.getProperty("os.name").lowercase(Locale.ROOT).contains("linux"))
        val workerClasspath = System.getProperty("dev.mazewall.portal.worker.classpath").orEmpty()
        assumeTrue(workerClasspath.isNotBlank(), "dev.mazewall.portal.worker.classpath is required")
        val spawner = PortalSealedSpawner
            .builder()
            .registerGroup(
                PortalSealedWorkerGroup(
                    groupId = "elastic-sealed",
                    workerClasspath = workerClasspath,
                ),
            ).open()
        spawner.use {
            val limits = PortalRuntimeLimits
                .builder()
                .workers(1)
                .minWorkers(0)
                .idleKeepAlive(Duration.ofMillis(200))
                .build()
            val launchProfile = PortalLaunchProfile().withSealedSpawner(spawner)
            ProcessBroker(
                limits = limits,
                workerClasspath = workerClasspath,
                launchProfile = launchProfile,
            ).use { broker ->
                broker.start()
                assertTrue(broker.workerPids.isEmpty(), "expected zero live workers after start with sealed spawner and minWorkers=0")
                assertEquals("elastic-sealed", broker.echo("elastic-sealed"))
                assertEquals(1, broker.workerPids.size, "expected 1 live worker after echo call")
                awaitCondition(timeoutMs = 5_000L, description = "sealed spawner worker reclaimed back to zero") {
                    broker.workerPids.isEmpty()
                }
            }
        }
    }

    @Test
    fun `validates minWorkers idleKeepAlive and stateful singleton constraints`() {
        assertFailsWith<IllegalArgumentException> {
            PortalRuntimeLimits
                .builder()
                .workers(2)
                .minWorkers(-1)
                .build()
        }
        assertFailsWith<IllegalArgumentException> {
            PortalRuntimeLimits
                .builder()
                .workers(2)
                .minWorkers(3)
                .build()
        }
        assertFailsWith<IllegalArgumentException> {
            PortalRuntimeLimits
                .builder()
                .workers(2)
                .idleKeepAlive(Duration.ZERO)
                .build()
        }
        assertFailsWith<IllegalArgumentException> {
            PortalRuntimeLimits
                .builder()
                .workers(2)
                .idleKeepAlive(Duration.ofMillis(-1))
                .build()
        }
        val shrunk = PortalRuntimeLimits
            .builder()
            .workers(2)
            .minWorkers(2)
            .build()
            .copy(workers = 1)
        assertEquals(1, shrunk.workers)
        assertEquals(1, shrunk.minWorkers)
        assertFailsWith<IllegalArgumentException> {
            PortalRuntimeLimits
                .builder()
                .workers(1)
                .minWorkers(2)
                .build()
        }
        assertFailsWith<IllegalArgumentException> {
            ProcessBroker(
                limits = PortalRuntimeLimits
                    .builder()
                    .workers(1)
                    .minWorkers(0)
                    .build(),
                instanceMode = PortalInstanceMode.STATEFUL_SINGLETON,
            )
        }
        assertFailsWith<IllegalArgumentException> {
            ProcessBroker(
                limits = PortalRuntimeLimits
                    .builder()
                    .workers(2)
                    .minWorkers(1)
                    .build(),
                workerProfile = PortalWorkerProfile(maxConcurrencyPerWorker = 2),
            )
        }
    }

    private fun awaitCondition(
        timeoutMs: Long,
        description: String,
        condition: () -> Boolean,
    ) {
        val deadlineNanos = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeoutMs)
        while (System.nanoTime() - deadlineNanos < 0L) {
            if (condition()) return
            LockSupport.parkNanos(TimeUnit.MILLISECONDS.toNanos(25L))
        }
        assertTrue(condition(), "Timed out after ${timeoutMs}ms waiting for: $description")
    }

    private fun parsePid(response: String): Long =
        response
            .substringAfter("pid=")
            .substringBefore(",")
            .toLong()
}
