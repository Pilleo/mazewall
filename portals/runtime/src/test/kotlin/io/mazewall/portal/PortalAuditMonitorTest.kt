package io.mazewall.portal

import io.mazewall.portal.internal.PortalAuditMonitor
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
        monitor.watch(workerA, 100L, "g", Path.of("/tmp/canary-a"))
        assertIs<PortalDenialCoverage.Unavailable>(reader.coverage)

        monitor.verified(workerA)
        monitor.publish(workerA)
        assertIs<PortalDenialCoverage.Active>(reader.coverage)
        monitor.requireCoverage(workerA)

        // Watching an unverified replacement worker keeps pool coverage active for workerA.
        monitor.watch(workerB, 101L, "g", Path.of("/tmp/canary-b"))
        assertIs<PortalDenialCoverage.Active>(reader.coverage)
        monitor.requireCoverage(workerA)
        assertFailsWith<PortalCallException> { monitor.requireCoverage(workerB) }

        // Losing workerA triggers a gap and drops coverage to Unavailable(COLLECTOR_LOST).
        monitor.lost(workerA)
        val unavailable = assertIs<PortalDenialCoverage.Unavailable>(reader.coverage)
        assertEquals(PortalDenialCoverageFailure.COLLECTOR_LOST, unavailable.reason)
        assertEquals(1, reader.read(cursor).records.count { it is PortalDenialRecord.Gap })
    }
}
