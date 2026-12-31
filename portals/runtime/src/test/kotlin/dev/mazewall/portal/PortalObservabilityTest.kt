package dev.mazewall.portal

import dev.mazewall.portal.internal.PortalJfrBridge
import dev.mazewall.portal.internal.PortalLifecycleCounters
import jdk.jfr.Recording
import jdk.jfr.consumer.RecordingFile
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Path
import java.util.concurrent.TimeUnit
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue

class PortalObservabilityTest {
    @Test
    fun `PortalServiceHealth validates lifecycle counters defensively and preserves existing semantics`() {
        val mutableCounts = mutableMapOf(PortalRecycleReason.ONE_SHOT to 3L, PortalRecycleReason.IDLE_SCALE_IN to 1L)
        val base =
            PortalServiceHealth(
                isolationGroup = "obs-group",
                instanceMode = PortalInstanceMode.STATELESS,
                state = PortalServiceHealthState.AVAILABLE,
            )
        assertEquals(0L, base.standbyHitCount)
        assertEquals(0L, base.standbyMissCount)
        assertEquals(0L, base.scaleFromZeroSpawnCount)
        assertTrue(base.deterministicRecycleCounts.isEmpty())

        val updated =
            base.withMetrics(
                PortalHealthMetrics(
                    standbyHitCount = 5L,
                    standbyMissCount = 2L,
                    scaleFromZeroSpawnCount = 4L,
                    deterministicRecycleCounts = mutableCounts,
                    protocolViolationCount = 2L,
                ),
            )
        mutableCounts[PortalRecycleReason.MAX_CALLS] = 99L

        assertEquals(5L, updated.standbyHitCount)
        assertEquals(2L, updated.standbyMissCount)
        assertEquals(4L, updated.scaleFromZeroSpawnCount)
        assertEquals(2L, updated.protocolViolationCount)
        assertEquals(
            mapOf(PortalRecycleReason.ONE_SHOT to 3L, PortalRecycleReason.IDLE_SCALE_IN to 1L),
            updated.deterministicRecycleCounts,
        )
        assertNotEquals(base, updated)
        assertEquals(updated, updated.copy())
        assertEquals(5L, updated.copy(isolationGroup = "other").standbyHitCount)
        assertTrue(updated.toString().contains("standbyHitCount=5"))
        assertTrue(updated.toString().contains("scaleFromZeroSpawnCount=4"))
        assertTrue(updated.toString().contains("protocolViolationCount=2"))

        assertFailsWith<IllegalArgumentException> { base.withMetrics(PortalHealthMetrics(standbyHitCount = -1L)) }
        assertFailsWith<IllegalArgumentException> { base.withMetrics(PortalHealthMetrics(standbyMissCount = -1L)) }
        assertFailsWith<IllegalArgumentException> { base.withMetrics(PortalHealthMetrics(scaleFromZeroSpawnCount = -1L)) }
        assertFailsWith<IllegalArgumentException> { base.withMetrics(PortalHealthMetrics(protocolViolationCount = -1L)) }
        assertFailsWith<IllegalArgumentException> {
            base.withMetrics(PortalHealthMetrics(deterministicRecycleCounts = mapOf(PortalRecycleReason.MAX_UPTIME to -1L)))
        }
    }

    @Test
    fun `PortalLifecycleCounters tracks all counter categories immutably`() {
        val counters = PortalLifecycleCounters()
        counters.recordStandbyHit()
        counters.recordStandbyHit()
        counters.recordStandbyMiss()
        counters.recordScaleFromZeroSpawn()
        PortalRecycleReason.entries.forEach(counters::recordDeterministicRecycle)
        counters.recordDeterministicRecycle(PortalRecycleReason.ONE_SHOT)

        val snap = counters.snapshot()
        assertEquals(2L, snap.standbyHitCount)
        assertEquals(1L, snap.standbyMissCount)
        assertEquals(1L, snap.scaleFromZeroSpawnCount)
        assertEquals(2L, snap.deterministicRecycleCounts[PortalRecycleReason.ONE_SHOT])
        assertEquals(1L, snap.deterministicRecycleCounts[PortalRecycleReason.MAX_CALLS])
        assertEquals(1L, snap.deterministicRecycleCounts[PortalRecycleReason.MAX_UPTIME])
        assertEquals(1L, snap.deterministicRecycleCounts[PortalRecycleReason.TENANT_IDLE])
        assertEquals(1L, snap.deterministicRecycleCounts[PortalRecycleReason.TENANT_EVICTION])
        assertEquals(1L, snap.deterministicRecycleCounts[PortalRecycleReason.IDLE_SCALE_IN])
    }

    @Test
    fun `PortalJfrBridge emits WorkerSpawn WorkerRetire and threshold-gated Rpc events`(
        @TempDir tempDir: Path,
    ) {
        assertTrue(PortalJfrBridge.isJfrAvailable())
        val dumpAll = tempDir.resolve("all-events.jfr")
        Recording().use { rec ->
            rec.enable("dev.mazewall.portal.WorkerSpawn")
            rec.enable("dev.mazewall.portal.WorkerRetire")
            rec.enable("dev.mazewall.portal.Rpc").withoutThreshold()
            rec.start()
            PortalJfrBridge.sink.recordSpawn("grp-jfr", 4242L, 12_345L, scaleFromZero = true)
            PortalJfrBridge.sink.recordRetire("grp-jfr", 4242L, "WORKER_FAILURE", crashed = true, oomKilled = true, exitCode = 137)
            val token = PortalJfrBridge.sink.beginRpc()
            PortalJfrBridge.sink.endRpc(token, "grp-jfr", 9, "OK")
            rec.stop()
            rec.dump(dumpAll)
        }
        val events = RecordingFile.readAllEvents(dumpAll)
        val spawn = events.single { it.eventType.name == "dev.mazewall.portal.WorkerSpawn" }
        assertEquals("grp-jfr", spawn.getString("isolationGroup"))
        assertEquals(4242L, spawn.getLong("pid"))
        assertEquals(12_345L, spawn.getLong("durationNanos"))
        assertTrue(spawn.getBoolean("scaleFromZero"))

        val retire = events.single { it.eventType.name == "dev.mazewall.portal.WorkerRetire" }
        assertEquals("grp-jfr", retire.getString("isolationGroup"))
        assertEquals(4242L, retire.getLong("pid"))
        assertEquals("WORKER_FAILURE", retire.getString("reason"))
        assertTrue(retire.getBoolean("crashed"))
        assertTrue(retire.getBoolean("oomKilled"))
        assertEquals(137, retire.getInt("exitCode"))

        val rpc = events.single { it.eventType.name == "dev.mazewall.portal.Rpc" }
        assertEquals("grp-jfr", rpc.getString("isolationGroup"))
        assertEquals(9, rpc.getInt("methodId"))
        assertEquals("OK", rpc.getString("status"))

        val dumpDefaultThreshold = tempDir.resolve("threshold-events.jfr")
        Recording().use { rec ->
            rec.enable("dev.mazewall.portal.Rpc")
            rec.start()
            val fastToken = PortalJfrBridge.sink.beginRpc()
            PortalJfrBridge.sink.endRpc(fastToken, "grp-jfr", 9, "OK")
            rec.stop()
            rec.dump(dumpDefaultThreshold)
        }
        val thresholdEvents = RecordingFile.readAllEvents(dumpDefaultThreshold)
        assertTrue(
            thresholdEvents.none { it.eventType.name == "dev.mazewall.portal.Rpc" },
            "sub-10ms RPC must be filtered by default @Threshold(\"10 ms\")",
        )
    }

    @Test
    fun `PortalJfrBridge falls back to no-op cleanly when jdk_jfr module is absent`() {
        val javaBin = Path.of(System.getProperty("java.home"), "bin", "java").toString()
        val cp = System.getProperty("java.class.path")
        val process =
            ProcessBuilder(
                javaBin,
                "--limit-modules",
                "java.base,java.logging,jdk.net",
                "-cp",
                cp,
                "dev.mazewall.portal.PortalJfrAbsentProbeKt",
            ).redirectErrorStream(true)
                .start()
        val output = process.inputStream.bufferedReader().readText()
        assertTrue(process.waitFor(15, TimeUnit.SECONDS), "probe JVM timed out:\n$output")
        assertEquals(0, process.exitValue(), "probe JVM failed:\n$output")
        assertTrue(output.contains("JFR_ABSENT_FALLBACK_OK"), "missing marker in:\n$output")
    }
}
