package dev.mazewall.portal

import dev.mazewall.portal.internal.PortalAuditMonitor
import dev.mazewall.portal.internal.PortalAuditSession
import org.junit.jupiter.api.Test
import java.nio.file.Path
import java.util.UUID
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs

class PortalAuditMonitorTest {
    @Test
    fun `provisional replacement worker does not drop active coverage for published serving workers`() {
        val reader = PortalDenialReader(enabled = true)
        val cursor = reader.cursor()
        val config = PortalDenialObservation(Path.of("/tmp/mazewall-audit.sock"), "audit", required = true)
        val monitor = PortalAuditMonitor(config, reader)

        val workerA = UUID.randomUUID()
        val workerB = UUID.randomUUID()
        var sessionA: PortalAuditSession? = null
        var sessionB: PortalAuditSession? = null
        try {
            sessionA = monitor.watch(workerA, 100L, "g", Path.of("/tmp/canary-a"), startCollector = false)
            assertIs<PortalDenialCoverage.Unavailable>(reader.coverage)

            monitor.verified(workerA)
            monitor.publish(workerA)
            assertIs<PortalDenialCoverage.Active>(reader.coverage)
            monitor.requireCoverage(workerA)

            // Watching an unverified replacement worker keeps pool coverage active for workerA.
            sessionB = monitor.watch(workerB, 101L, "g", Path.of("/tmp/canary-b"), startCollector = false)
            assertIs<PortalDenialCoverage.Active>(reader.coverage)
            monitor.requireCoverage(workerA)
            assertFailsWith<PortalCallException> { monitor.requireCoverage(workerB) }

            // Losing workerA triggers a gap and drops coverage to Unavailable(COLLECTOR_LOST).
            monitor.lost(workerA)
            val unavailable = assertIs<PortalDenialCoverage.Unavailable>(reader.coverage)
            assertEquals(PortalDenialCoverageFailure.COLLECTOR_LOST, unavailable.reason)
            assertEquals(1, reader.read(cursor).records.count { it is PortalDenialRecord.Gap })
        } finally {
            sessionB?.retire()
            sessionA?.retire()
        }
    }

    @Test
    fun `failed collect on unbound missing socket does not drop active coverage for verified worker`() {
        val reader = PortalDenialReader(enabled = true)
        val cursor = reader.cursor()
        val missingSocket = Path.of("/tmp/mazewall-missing-audit-${UUID.randomUUID()}.sock")
        val config = PortalDenialObservation(missingSocket, "audit", required = true)
        val monitor = PortalAuditMonitor(config, reader)

        val workerA = UUID.randomUUID()
        var sessionA: PortalAuditSession? = null
        try {
            sessionA = monitor.watch(workerA, 100L, "g", Path.of("/tmp/canary-a"), startCollector = false)
            monitor.verified(workerA)
            monitor.publish(workerA)
            assertIs<PortalDenialCoverage.Active>(reader.coverage)

            // Synchronous single connect attempt to the missing socket fails with ENOENT without dropping active coverage.
            sessionA.collectSingleAttempt(registered = false) {}

            assertIs<PortalDenialCoverage.Active>(reader.coverage)
            monitor.requireCoverage(workerA)
            assertEquals(0, reader.read(cursor).records.count { it is PortalDenialRecord.Gap })
        } finally {
            sessionA?.retire()
        }
    }
}
