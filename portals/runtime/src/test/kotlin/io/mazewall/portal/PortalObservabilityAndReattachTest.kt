package io.mazewall.portal

import io.mazewall.portal.internal.LogRateLimitDecision
import io.mazewall.portal.internal.PortalAuditMonitor
import io.mazewall.portal.internal.PortalWorkerLogProtocol
import io.mazewall.portal.internal.PortalWorkerOutput
import io.mazewall.portal.internal.WorkerLogRateLimiter
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.io.ByteArrayInputStream
import java.nio.file.Path
import java.util.UUID
import java.util.concurrent.CopyOnWriteArrayList

class PortalObservabilityAndReattachTest {
    @Test
    fun `stripAnsiAndControl removes ANSI escapes and replaces control chars`() {
        val raw = "\u001B[31mWARN\u001B[0m\tbad\u0007line\r"
        assertEquals("WARN?bad?line?", PortalWorkerLogProtocol.stripAnsiAndControl(raw))
    }

    @Test
    fun `parseFlatLogJson parses valid closed flat JSON and rejects malformed or extra keys`() {
        val parsed = PortalWorkerLogProtocol.parseFlatLogJson("""{"lvl":"WARN","log":"svc.db","msg":"slow \"query\""}""")
        assertNotNull(parsed)
        assertEquals(System.Logger.Level.WARNING, parsed!!.level)
        assertEquals("svc.db", parsed.loggerName)
        assertEquals("""slow "query"""", parsed.message)

        assertNull(PortalWorkerLogProtocol.parseFlatLogJson("""{"lvl":"WARN","log":"a","msg":"b","pid":999}"""))
        assertNull(PortalWorkerLogProtocol.parseFlatLogJson("""{"lvl":"BOGUS","log":"a","msg":"b"}"""))
        assertNull(PortalWorkerLogProtocol.parseFlatLogJson("""{"lvl":"INFO","log":"a","msg":{}}"""))
        assertNull(PortalWorkerLogProtocol.parseFlatLogJson("""{"lvl":"INFO","log":"a","msg":"b"} trailing"""))
    }

    @Test
    fun `WorkerLogRateLimiter drops excess lines and aggregates dropped counter`() {
        var now = 0L
        val limiter = WorkerLogRateLimiter(linesPerSecond = 2, bytesPerSecond = 1024, clockNanos = { now })

        assertEquals(LogRateLimitDecision.Emit(0L), limiter.tryAcquire(16))
        assertEquals(LogRateLimitDecision.Emit(0L), limiter.tryAcquire(16))
        assertEquals(LogRateLimitDecision.Drop, limiter.tryAcquire(16))
        assertEquals(LogRateLimitDecision.Drop, limiter.tryAcquire(16))
        assertEquals(2L, limiter.droppedCount())

        now = 1_000_000_000L
        assertEquals(LogRateLimitDecision.Emit(2L), limiter.tryAcquire(16))
        assertEquals(0L, limiter.droppedCount())
    }

    @Test
    fun `PortalWorkerOutput streams broker-stamped entries and skips READY and dev reattach markers`() {
        val stream =
            listOf(
                "MAZEWALL_PORTAL_WORKER_READY",
                "MAZEWALL_PORTAL_DEV_REATTACH=/tmp/dev.sock:0123456789abcdef0123456789abcdef",
                """{"lvl":"WARN","log":"worker.test","msg":"\u001B[32mhello\u001B[0m"}""",
                "plain stderr line",
            ).joinToString("\n", postfix = "\n")
                .encodeToByteArray()

        val received = CopyOnWriteArrayList<PortalWorkerLogEntry>()
        val output =
            PortalWorkerOutput(
                input = ByteArrayInputStream(stream),
                logSink = PortalWorkerLogSink { received.add(it) },
                group = "alpha",
                workerPid = 4242L,
                generation = "gen-1",
            )
        output.thread.join(5_000L)

        assertTrue(output.readinessObserved)
        assertEquals(2, received.size)
        assertEquals("alpha", received[0].group)
        assertEquals(4242L, received[0].workerPid)
        assertEquals("gen-1", received[0].generation)
        assertEquals(System.Logger.Level.WARNING, received[0].level)
        assertEquals("worker.test", received[0].loggerName)
        assertEquals("hello", received[0].message)
        assertEquals(System.Logger.Level.INFO, received[1].level)
        assertEquals("plain stderr line", received[1].message)
    }

    @Test
    fun `PortalDenialSource includes SECCOMP and monitor records it`() {
        val reader = PortalDenialReader(enabled = true)
        val monitor = PortalAuditMonitor(PortalDenialObservation(Path.of("/tmp/audit.sock")), reader)
        val id = UUID.randomUUID()
        monitor.watch(id, pid = 123L, group = "g1", canary = Path.of("/tmp/audit-$id"), startCollector = false)
        monitor.verified(id)
        val denial =
            WorkerPolicyDenial(
                source = PortalDenialSource.SECCOMP,
                sourceEventId = "12.010:9",
                observedAt = java.time.Instant.ofEpochMilli(12_010L),
                workerInstanceId = id,
                isolationGroup = "g1",
                operation = "seccomp.syscall=59,arch=c000003e,code=0x50001,ip=0x7f00",
            )
        monitor.observed(denial)
        val batch = reader.read(reader.cursor())
        val observed = batch.records.filterIsInstance<PortalDenialRecord.Observed>().single()
        assertEquals(PortalDenialSource.SECCOMP, observed.denial.source)
        assertEquals(denial.operation, observed.denial.operation)
    }

    @Test
    fun `PortalDevReattach is restricted to CrossPlatformDevOnly and refused when kernel containment is required`() {
        val nonce = "0123456789abcdef0123456789abcdef"
        val marker = "${PortalDevReattach.MARKER_PREFIX}/tmp/reattach.sock:$nonce"

        val parsed =
            PortalDevReattach.parseMarker(
                line = marker,
                containmentPolicy = PortalContainmentPolicy.CrossPlatformDevOnly,
                env = { null },
            )
        assertNotNull(parsed)
        assertEquals(Path.of("/tmp/reattach.sock"), parsed!!.socketPath)
        assertEquals(nonce, parsed.nonce)

        assertThrows(PortalIsolationException::class.java) {
            PortalDevReattach.parseMarker(
                line = marker,
                containmentPolicy = PortalContainmentPolicy.LinuxKernelStrict,
                env = { null },
            )
        }
        assertThrows(PortalIsolationException::class.java) {
            PortalDevReattach.parseMarker(
                line = marker,
                containmentPolicy = PortalContainmentPolicy.CrossPlatformDevOnly,
                env = { if (it == PortalContainmentPolicy.REQUIRE_KERNEL_CONTAINMENT_ENV) "true" else null },
            )
        }
        assertEquals(Long.MAX_VALUE, PortalDevReattach.effectiveTimeoutMs(5_000L, devReattachActive = true))
        assertEquals(5_000L, PortalDevReattach.effectiveTimeoutMs(5_000L, devReattachActive = false))
    }
}
