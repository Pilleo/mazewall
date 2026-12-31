package dev.mazewall.portal

import dev.mazewall.portal.spi.PortalChannel
import dev.mazewall.portal.spi.PortalIsolatedLaunchIdentity
import dev.mazewall.portal.spi.PortalParentAuthorization
import dev.mazewall.portal.spi.PortalWorkerGeneration
import dev.mazewall.portal.spi.PortalWorkerReady
import org.junit.jupiter.api.Test
import java.util.UUID
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

class PortalIsolatedLaunchHandshakeTest {
    private val session = "1".repeat(32)
    private val launchContract = "2".repeat(64)
    private val resources = "3".repeat(64)
    private val identity = PortalIsolatedLaunchIdentity(UUID.fromString("12345678-1234-1234-1234-123456789abc"), 4321)
    private val permit = PortalParentAuthorization(session, 1, launchContract, resources, identity)
    private val generation = PortalWorkerGeneration("a".repeat(64), "b".repeat(64), "c".repeat(64))
    private val ready = PortalWorkerReady(session, 1, generation, launchContract, resources, identity)

    @Test
    fun `isolated permit and acknowledgement require the exact launch and both PID views`() {
        assertEquals(permit, PortalParentAuthorization.accept(permit.frame(), session, 1, launchContract, resources, identity))
        assertEquals(permit, PortalParentAuthorization.acceptAcknowledgement(permit.acknowledgement(), session, 1, launchContract, resources, identity))
        val differentLaunch = identity.copy(launchId = UUID(0, 1))
        val differentBrokerPid = identity.copy(brokerVisiblePid = 4322)
        for (differentIdentity in listOf(differentLaunch, differentBrokerPid, null)) {
            assertFailsWith<IllegalArgumentException> {
                PortalParentAuthorization.accept(permit.frame(), session, 1, launchContract, resources, differentIdentity)
            }
            assertFailsWith<IllegalArgumentException> {
                PortalParentAuthorization.acceptAcknowledgement(permit.acknowledgement(), session, 1, launchContract, resources, differentIdentity)
            }
        }
        assertFailsWith<IllegalArgumentException> {
            PortalParentAuthorization.accept(permit.frame(), session, identity.brokerVisiblePid, launchContract, resources, identity)
        }
        assertEquals(
            permit,
            PortalParentAuthorization.acceptIsolated(
                permit.frame(),
                session,
                1,
                launchContract,
                resources,
                identity.launchId,
            ),
        )
        assertFailsWith<IllegalArgumentException> {
            PortalParentAuthorization.acceptIsolated(
                permit.frame(),
                session,
                1,
                launchContract,
                resources,
                UUID(0, 1),
            )
        }
    }

    @Test
    fun `isolated ready cannot be replayed across launches with the same local PID or replaced by legacy ready`() {
        assertEquals(ready, PortalWorkerReady.accept(ready.frame(), ready))
        val differentLaunch = ready.copy(isolatedLaunch = identity.copy(launchId = UUID(0, 1)))
        assertFailsWith<IllegalArgumentException> { PortalWorkerReady.accept(ready.frame(), differentLaunch) }
        val legacy = ready.copy(isolatedLaunch = null)
        assertFailsWith<IllegalArgumentException> { PortalWorkerReady.accept(legacy.frame(), ready) }
        assertFailsWith<IllegalArgumentException> { PortalWorkerReady.accept(ready.frame(), legacy) }
        val largest = ready.copy(childPid = Long.MAX_VALUE, isolatedLaunch = identity.copy(brokerVisiblePid = Long.MAX_VALUE))
        assertTrue(largest.frame().payload.size <= PortalChannel.MAX_CONTROL_BYTES)
        assertEquals(largest, PortalWorkerReady.accept(largest.frame(), largest))
    }

    @Test
    fun `direct launcher retains its format two permit`() {
        val direct = permit.copy(isolatedLaunch = null)
        assertEquals(
            "format=2\nsession=$session\nchildPid=1\nlaunch=$launchContract\nresources=$resources\n",
            direct
                .frame()
                .payload
                .copyToByteArray()
                .toString(Charsets.US_ASCII),
        )
        assertFailsWith<IllegalArgumentException> {
            PortalParentAuthorization.accept(direct.frame(), session, 1, launchContract, resources, identity)
        }
    }
}
