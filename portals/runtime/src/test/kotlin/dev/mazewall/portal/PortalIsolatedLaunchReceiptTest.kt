package dev.mazewall.portal

import dev.mazewall.portal.internal.PortalIsolatedLaunchReceipt
import dev.mazewall.portal.internal.PortalIsolatedLaunchRequest
import dev.mazewall.portal.internal.PortalIsolatedResourceContract
import dev.mazewall.portal.spi.PortalIsolatedLaunchIdentity
import dev.mazewall.portal.spi.PortalWorkerGeneration
import org.junit.jupiter.api.Test
import java.util.UUID
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

class PortalIsolatedLaunchReceiptTest {
    private val request =
        PortalIsolatedLaunchRequest(
            profile = "portal-compute",
            workerArtifact = "digest-worker",
            isolationGroup = "digest",
            session = "1".repeat(32),
            startupTimeoutMs = 5_000,
            launchContract = "2".repeat(64),
            resourceContract = PortalIsolatedResourceContract.from(PortalWorkerProfile()).identity,
            generation = PortalWorkerGeneration("a".repeat(64), "b".repeat(64), "c".repeat(64)),
        )
    private val receipt =
        PortalIsolatedLaunchReceipt(
            launchId = UUID.fromString("12345678-1234-1234-1234-123456789abc"),
            brokerVisiblePid = 4321,
            workerPid = 1,
            generation = request.generation,
            requestDigest = request.digest(),
        )

    @Test
    fun `receipt binds both PID views and the exact request`() {
        val expected =
            """
            format=2
            launchId=12345678-1234-1234-1234-123456789abc
            brokerVisiblePid=4321
            workerPid=1
            inputs=${request.generation.inputs}
            manifests=${request.generation.manifests}
            runtime=${request.generation.runtime}
            request=${request.digest()}

            """.trimIndent()
        assertEquals(expected, receipt.encode().toString(Charsets.US_ASCII))
        assertEquals(receipt, PortalIsolatedLaunchReceipt.decode(expected.toByteArray(Charsets.US_ASCII), request))
        assertEquals(
            PortalIsolatedLaunchIdentity(receipt.launchId, receipt.brokerVisiblePid),
            receipt.identity,
        )
    }

    @Test
    fun `receipt from another request or noncanonical PID rejects`() {
        val canonical = receipt.encode().toString(Charsets.US_ASCII)
        val otherRequest = request.copy(session = "3".repeat(32))
        assertFailsWith<IllegalArgumentException> {
            PortalIsolatedLaunchReceipt.decode(receipt.encode(), otherRequest)
        }
        listOf(
            canonical.replace("brokerVisiblePid=4321", "brokerVisiblePid=04321"),
            canonical.replace("workerPid=1", "workerPid=0"),
            canonical.replace("request=${request.digest()}", "request=${"0".repeat(64)}"),
            canonical + "command=/bin/sh\n",
        ).forEach { invalid ->
            assertFailsWith<IllegalArgumentException>(invalid) {
                PortalIsolatedLaunchReceipt.decode(invalid.toByteArray(Charsets.US_ASCII), request)
            }
        }
    }
}
