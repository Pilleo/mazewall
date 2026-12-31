package dev.mazewall.portal

import dev.mazewall.portal.spi.PortalFrame
import dev.mazewall.portal.spi.PortalIsolatedLaunchIdentity
import dev.mazewall.portal.spi.PortalKind
import dev.mazewall.portal.spi.PortalParentAuthorization
import dev.mazewall.portal.spi.PortalParentGate
import dev.mazewall.portal.spi.PortalParentGatePhase
import dev.mazewall.portal.wire.PortalMethod
import org.junit.jupiter.api.Test
import java.util.UUID
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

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

    @Test
    fun `C-3 callback bounds round-trip alone or with transport bounds and worst-case format 3 fits in MAX_CONTROL_BYTES`() {
        val cbLimits =
            PortalCallbackLimits(
                maxCallbacksPerCall = 12,
                maxCallbackRequestBytes = 16_384,
                maxCallbackResponseBytes = 32_768,
            )
        // Callback-only optional suffix block (default transport bounds omitted)
        val callbackOnly =
            PortalParentAuthorization(
                session = "0123456789abcdef0123456789abcdef",
                childPid = 42,
                launch = "a".repeat(64),
                resources = "b".repeat(64),
                maxCallbacksPerCall = cbLimits.maxCallbacksPerCall,
                maxCallbackRequestBytes = cbLimits.maxCallbackRequestBytes,
                maxCallbackResponseBytes = cbLimits.maxCallbackResponseBytes,
            )
        assertEquals(
            callbackOnly,
            PortalParentAuthorization.accept(
                callbackOnly.frame(),
                callbackOnly.session,
                42,
                callbackOnly.launch,
                callbackOnly.resources,
                expectedCallbackLimits = cbLimits,
            ),
        )
        assertEquals(
            callbackOnly,
            PortalParentAuthorization.acceptAcknowledgement(
                callbackOnly.acknowledgement(),
                callbackOnly.session,
                42,
                callbackOnly.launch,
                callbackOnly.resources,
                expectedCallbackLimits = cbLimits,
            ),
        )
        assertFailsWith<IllegalArgumentException> {
            PortalParentAuthorization.acceptAcknowledgement(
                callbackOnly.acknowledgement(),
                callbackOnly.session,
                42,
                callbackOnly.launch,
                callbackOnly.resources,
                expectedCallbackLimits = PortalCallbackLimits.disabled(),
            )
        }

        // Reject non-canonical default callback block
        val nonCanonicalCb =
            "format=2\nsession=${callbackOnly.session}\nchildPid=42\nlaunch=${callbackOnly.launch}\nresources=${callbackOnly.resources}\n" +
                "maxCallbacksPerCall=${PortalCallbackLimits.DEFAULT_MAX_CALLBACKS_PER_CALL}\n" +
                "maxCallbackRequestBytes=${PortalCallbackLimits.DEFAULT_MAX_CALLBACK_REQUEST_BYTES}\n" +
                "maxCallbackResponseBytes=${PortalCallbackLimits.DEFAULT_MAX_CALLBACK_RESPONSE_BYTES}\n"
        val badCbFrame = PortalFrame(PortalKind.Request, 0, PortalParentAuthorization.METHOD, nonCanonicalCb.toByteArray(Charsets.US_ASCII), 0)
        assertFailsWith<IllegalArgumentException> {
            PortalParentAuthorization.accept(badCbFrame, callbackOnly.session, 42, callbackOnly.launch, callbackOnly.resources)
        }

        // Worst-case format=3 (isolated launch + max-length transport + max-length callback bounds) MUST stay <= MAX_CONTROL_BYTES (640)
        val isolatedId = UUID.fromString("ffffffff-ffff-ffff-ffff-ffffffffffff")
        val maxIsolated =
            PortalParentAuthorization(
                session = "0123456789abcdef0123456789abcdef",
                childPid = Int.MAX_VALUE.toLong(),
                launch = "a".repeat(64),
                resources = "b".repeat(64),
                isolatedLaunch = PortalIsolatedLaunchIdentity(isolatedId, Int.MAX_VALUE.toLong()),
                maxRequestBytes = PortalFrame.MAX_PAYLOAD - 1,
                maxResponseBytes = PortalFrame.MAX_PAYLOAD - 1,
                maxCapabilities = 7,
                maxCallbacksPerCall = PortalCallbackLimits.MAX_ALLOWED_CALLBACKS_PER_CALL,
                maxCallbackRequestBytes = PortalFrame.MAX_PAYLOAD - 1,
                maxCallbackResponseBytes = PortalFrame.MAX_PAYLOAD - 1,
            )
        val maxControlBytes = 640
        val recordBytes = maxIsolated.frame().payload.copyToByteArray()
        assertTrue(
            recordBytes.size <= maxControlBytes,
            "worst-case format=3 authorization (${recordBytes.size} bytes) exceeds MAX_CONTROL_BYTES ($maxControlBytes)",
        )
        assertEquals(
            maxIsolated,
            PortalParentAuthorization.acceptIsolated(
                maxIsolated.frame(),
                maxIsolated.session,
                maxIsolated.childPid,
                maxIsolated.launch,
                maxIsolated.resources,
                isolatedId,
            ),
        )
    }
}
