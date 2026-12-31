package dev.mazewall.portal

import dev.mazewall.platform.fd.retireAfter
import dev.mazewall.portal.internal.PortalCallAdmission
import dev.mazewall.portal.internal.PortalRequestByteBudget
import dev.mazewall.portal.spi.PortalFrame
import org.junit.jupiter.api.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

class PortalRuntimeLimitsTest {
    @Test
    fun `group reservations share a finite runtime ceiling and resize without early release`() {
        val budget = PortalRequestByteBudget(PortalSubmissionLimits(maxRetainedRequestBytes = 8, maxRuntimeRequestBytes = 10))
        val first = budget.group()
        val second = budget.group()
        val active = first.reserve(8)
        assertEquals(PortalInvocationEvidence.NOT_STARTED, assertFailsWith<PortalCallException> { first.reserve(1) }.evidence)
        assertEquals(PortalInvocationEvidence.NOT_STARTED, assertFailsWith<PortalCallException> { second.reserve(3) }.evidence)
        active.shrinkTo(2)
        second.reserve(8).retireAfter {
            assertFailsWith<PortalCallException> { first.reserve(1) }
        }
        active.retire()
        active.retire()
        first.reserve(8).retire()
    }

    @Test
    fun `finite admission remains held until its lease ends`() {
        val limits = PortalRuntimeLimits(workers = 1, maxAdmissions = 1, maxRequestBytes = 16, maxResponseBytes = 16, maxCapabilities = 1)
        val admission = PortalCallAdmission(limits)
        val active = admission.enter(8, 0)
        val rejected = assertFailsWith<PortalCallException> { admission.enter(8, 0) }
        assertEquals(PortalInvocationEvidence.NOT_STARTED, rejected.evidence)
        active.close()
        active.close()
        admission.enter(8, 0).close()
    }

    @Test
    fun `oversized request or capability count rejects before admission and transport`() {
        val admission = PortalCallAdmission(PortalRuntimeLimits(maxRequestBytes = 8, maxCapabilities = 1))
        assertEquals(PortalInvocationEvidence.NOT_STARTED, assertFailsWith<PortalCallException> { admission.enter(9, 0) }.evidence)
        assertEquals(PortalInvocationEvidence.NOT_STARTED, assertFailsWith<PortalCallException> { admission.enter(8, 2) }.evidence)
        admission.enter(8, 1).close()
    }

    @Test
    fun `invalid capacity deadlines and protocol caps cannot create a runtime contract`() {
        assertFailsWith<IllegalArgumentException> { PortalRuntimeLimits(workers = 0) }
        assertFailsWith<IllegalArgumentException> { PortalRuntimeLimits(maxAdmissions = 0) }
        assertFailsWith<IllegalArgumentException> { PortalRuntimeLimits(callTimeout = java.time.Duration.ZERO) }
        assertFailsWith<IllegalArgumentException> { PortalRuntimeLimits(maxResponseBytes = PortalFrame.MAX_PAYLOAD + 1) }
        assertFailsWith<IllegalArgumentException> { PortalRuntimeLimits(maxCapabilities = PortalFrame.MAX_FDS + 1) }
    }
}
