package io.mazewall.portal

import io.mazewall.portal.spi.PortalFrame
import io.mazewall.portal.spi.PortalKind
import io.mazewall.portal.spi.PortalParentAuthorization
import io.mazewall.portal.spi.PortalParentGate
import io.mazewall.portal.spi.PortalParentGatePhase
import io.mazewall.portal.wire.PortalMethod
import org.junit.jupiter.api.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

class PortalParentAuthorizationTest {
    @Test
    fun `permit requires exact session child and control frame before startup may proceed`() {
        val expected = PortalParentAuthorization("0123456789abcdef0123456789abcdef", 42)
        val frame = expected.frame()
        assertEquals(expected, PortalParentAuthorization.accept(frame, expected.session, 42))
        assertEquals(expected, PortalParentAuthorization.acceptAcknowledgement(expected.acknowledgement(), expected.session, 42))
        assertFailsWith<IllegalArgumentException> { PortalParentAuthorization.acceptAcknowledgement(frame, expected.session, 42) }
        assertFailsWith<IllegalArgumentException> { PortalParentAuthorization.accept(frame, "fedcba9876543210fedcba9876543210", 42) }
        assertFailsWith<IllegalArgumentException> { PortalParentAuthorization.accept(frame, expected.session, 43) }
        assertFailsWith<IllegalArgumentException> { PortalParentAuthorization.accept(PortalFrame(PortalKind.Request, 1, PortalMethod.Echo, frame.payload, 0), expected.session, 42) }
    }

    @Test
    fun `permit and acknowledgement bind the exact launch and measured resources`() {
        val expected = PortalParentAuthorization("0123456789abcdef0123456789abcdef", 42, "a".repeat(64), "b".repeat(64))
        val wrongLaunch = expected.copy(launch = "c".repeat(64))
        val wrongResources = expected.copy(resources = "none")
        val acceptPermit = { permit: PortalParentAuthorization ->
            PortalParentAuthorization.accept(permit.frame(), expected.session, expected.childPid, expected.launch, expected.resources)
        }
        val acceptAcknowledgement = { permit: PortalParentAuthorization ->
            PortalParentAuthorization.acceptAcknowledgement(
                permit.acknowledgement(),
                expected.session,
                expected.childPid,
                expected.launch,
                expected.resources,
            )
        }

        assertEquals(expected, acceptPermit(expected))
        assertEquals(expected, acceptAcknowledgement(expected))
        for (mismatch in listOf(wrongLaunch, wrongResources)) {
            assertFailsWith<IllegalArgumentException> { acceptPermit(mismatch) }
            assertFailsWith<IllegalArgumentException> { acceptAcknowledgement(mismatch) }
        }
    }

    @Test
    fun `authorization cannot be repeated or resurrected after rejection`() {
        assertEquals(PortalParentGatePhase.AUTHORIZED, PortalParentGate.evaluate(PortalParentGatePhase.WAITING, true))
        assertEquals(PortalParentGatePhase.REJECTED, PortalParentGate.evaluate(PortalParentGatePhase.WAITING, false))
        assertEquals(PortalParentGatePhase.REJECTED, PortalParentGate.evaluate(PortalParentGatePhase.REJECTED, true))
        assertFailsWith<IllegalStateException> { PortalParentGate.evaluate(PortalParentGatePhase.AUTHORIZED, true) }
    }

    @Test
    fun `custom transport bounds round-trip and reject acknowledgement mismatch or non-canonical defaults`() {
        val custom =
            PortalParentAuthorization(
                session = "0123456789abcdef0123456789abcdef",
                childPid = 42,
                launch = "a".repeat(64),
                resources = "b".repeat(64),
                maxRequestBytes = 4096,
                maxResponseBytes = 2048,
                maxCapabilities = 2,
            )
        val accepted = PortalParentAuthorization.accept(custom.frame(), custom.session, 42, custom.launch, custom.resources)
        assertEquals(custom, accepted)
        assertEquals(
            custom,
            PortalParentAuthorization.acceptAcknowledgement(
                custom.acknowledgement(),
                custom.session,
                42,
                custom.launch,
                custom.resources,
                expectedMaxRequestBytes = 4096,
                expectedMaxResponseBytes = 2048,
                expectedMaxCapabilities = 2,
            ),
        )
        assertFailsWith<IllegalArgumentException> {
            PortalParentAuthorization.acceptAcknowledgement(
                custom.acknowledgement(),
                custom.session,
                42,
                custom.launch,
                custom.resources,
                expectedMaxRequestBytes = 4096,
                expectedMaxResponseBytes = 1024,
                expectedMaxCapabilities = 2,
            )
        }
        val nonCanonical =
            "format=2\nsession=${custom.session}\nchildPid=42\nlaunch=${custom.launch}\nresources=${custom.resources}\n" +
                "maxRequestBytes=${PortalFrame.MAX_PAYLOAD}\nmaxResponseBytes=${PortalFrame.MAX_PAYLOAD}\nmaxCapabilities=${PortalFrame.MAX_FDS}\n"
        val badFrame = PortalFrame(PortalKind.Request, 0, PortalParentAuthorization.METHOD, nonCanonical.toByteArray(Charsets.US_ASCII), 0)
        assertFailsWith<IllegalArgumentException> {
            PortalParentAuthorization.accept(badFrame, custom.session, 42, custom.launch, custom.resources)
        }
    }
}
