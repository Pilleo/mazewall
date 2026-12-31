package dev.mazewall.portal

import jdk.jfr.Recording
import jdk.jfr.consumer.RecordingFile
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path
import java.time.Duration
import java.util.concurrent.locks.LockSupport
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class PortalObservabilityIntegrationTest {
    @TempDir
    lateinit var directory: Path

    @Test
    fun `health counters and JFR events reflect live OneShot standby and scale-from-zero cycles`() {
        val jfrDump = directory.resolve("portal-observability.jfr")
        Recording().use { rec ->
            rec.enable("dev.mazewall.portal.WorkerSpawn")
            rec.enable("dev.mazewall.portal.WorkerRetire")
            rec.enable("dev.mazewall.portal.Rpc").withoutThreshold()
            rec.start()

            // Case 1: OneShot + standbyWorkers = 1
            val oneShotFixture =
                validatedReplyBrokerFixture(
                    directory = Files.createTempDirectory(directory, "oneshot-"),
                    limits =
                        PortalRuntimeLimits
                            .builder()
                            .workers(1)
                            .recyclePolicy(PortalRecyclePolicy.OneShot)
                            .standbyWorkers(1)
                            .build(),
                )
            PortalRuntime.open(oneShotFixture.config).use { runtime ->
                val service = runtime.get(ValidatedReplyService::class.java, oneShotFixture.manifest.serviceId)
                runtime.warmUp(listOf(oneShotFixture.manifest.serviceId.value))
                service.call("obs-1")
                awaitCondition(timeoutMs = 15_000L, description = "standby replenishment") {
                    runtime
                        .health()
                        .single()
                        .workerPids.size >= 2
                }
                service.call("obs-2")
                val health = runtime.health().single()
                assertTrue(
                    (health.deterministicRecycleCounts[PortalRecycleReason.ONE_SHOT] ?: 0L) >= 1L,
                    "expected ONE_SHOT recycle count >= 1, got ${health.deterministicRecycleCounts}",
                )
                assertTrue(
                    health.standbyHitCount >= 1L,
                    "expected standbyHitCount >= 1, got ${health.standbyHitCount}",
                )
            }

            // Case 2: Elastic scale-from-zero + idle scale-in
            val elasticFixture =
                validatedReplyBrokerFixture(
                    directory = Files.createTempDirectory(directory, "elastic-"),
                    limits =
                        PortalRuntimeLimits
                            .builder()
                            .workers(1)
                            .minWorkers(0)
                            .idleKeepAlive(Duration.ofMillis(200))
                            .build(),
                )
            PortalRuntime.open(elasticFixture.config).use { runtime ->
                val service = runtime.get(ValidatedReplyService::class.java, elasticFixture.manifest.serviceId)
                runtime.warmUp(listOf(elasticFixture.manifest.serviceId.value))
                service.call("wake-obs")
                awaitCondition(timeoutMs = 15_000L, description = "idle scale-in back to zero") {
                    runtime
                        .health()
                        .single()
                        .workerPids
                        .isEmpty()
                }
                val health = runtime.health().single()
                assertTrue(
                    health.scaleFromZeroSpawnCount >= 1L,
                    "expected scaleFromZeroSpawnCount >= 1, got ${health.scaleFromZeroSpawnCount}",
                )
                assertTrue(
                    (health.deterministicRecycleCounts[PortalRecycleReason.IDLE_SCALE_IN] ?: 0L) >= 1L,
                    "expected IDLE_SCALE_IN recycle count >= 1, got ${health.deterministicRecycleCounts}",
                )
            }

            rec.stop()
            rec.dump(jfrDump)
        }

        val events = RecordingFile.readAllEvents(jfrDump)
        val spawns = events.filter { it.eventType.name == "dev.mazewall.portal.WorkerSpawn" }
        val retires = events.filter { it.eventType.name == "dev.mazewall.portal.WorkerRetire" }
        val rpcs = events.filter { it.eventType.name == "dev.mazewall.portal.Rpc" }

        assertTrue(spawns.isNotEmpty(), "expected WorkerSpawn JFR events")
        assertTrue(spawns.any { it.getBoolean("scaleFromZero") }, "expected at least one scaleFromZero=true WorkerSpawn event")
        assertTrue(retires.isNotEmpty(), "expected WorkerRetire JFR events")
        assertTrue(rpcs.any { it.getString("status") == "OK" }, "expected OK Rpc JFR events")
        val spawnGroups = spawns.map { it.getString("isolationGroup") }.toSet()
        assertTrue(
            rpcs.all { it.getString("isolationGroup") in spawnGroups },
            "expected Rpc JFR isolationGroup in $spawnGroups, got ${rpcs.map { it.getString("isolationGroup") }.toSet()}",
        )
        assertEquals(0, rpcs.count { it.getString("isolationGroup").isBlank() })
    }

    private fun awaitCondition(
        timeoutMs: Long,
        description: String,
        predicate: () -> Boolean,
    ) {
        val deadlineNanos = System.nanoTime() + Duration.ofMillis(timeoutMs).toNanos()
        while (System.nanoTime() < deadlineNanos) {
            if (predicate()) return
            LockSupport.parkNanos(Duration.ofMillis(20).toNanos())
        }
        assertTrue(predicate(), "Timed out waiting for $description")
    }
}
