package dev.mazewall.portal

import org.junit.jupiter.api.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

class PortalDenialReaderTest {
    @Test
    fun `overflow only advances the lagging reader and fits read limit`() {
        val records = PortalDenialReader(true, 2)
        val start = records.cursor()
        val active = PortalDenialRecord.CoverageChanged(PortalDenialCoverage.Active(PortalDenialSource.LANDLOCK))
        val loss = PortalDenialRecord.Gap(PortalDenialGapReason.SOURCE_LOSS)
        val unavailable = PortalDenialRecord.CoverageChanged(PortalDenialCoverage.Unavailable(PortalDenialCoverageFailure.COLLECTOR_LOST))
        records.publish(active)
        val current = records.read(start).next
        records.publish(loss)
        records.publish(unavailable)

        val overflow = records.read(start, limit = 1)
        assertEquals(listOf(PortalDenialRecord.Gap(PortalDenialGapReason.READER_OVERFLOW)), overflow.records)
        assertEquals(listOf(loss, unavailable), records.read(overflow.next).records)
        assertEquals(listOf(loss, unavailable), records.read(current).records)
    }

    @Test
    fun `disabled reader is empty and rejects cursors from other runtimes`() {
        val disabled = PortalDenialReader(false)
        assertEquals(PortalDenialCoverage.Disabled, disabled.coverage)
        assertEquals(emptyList(), disabled.read(disabled.cursor()).records)
        assertFailsWith<IllegalArgumentException> { disabled.read(PortalDenialReader(false).cursor()) }
    }
}
