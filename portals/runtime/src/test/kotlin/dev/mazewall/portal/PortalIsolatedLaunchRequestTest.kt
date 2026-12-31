package dev.mazewall.portal

import dev.mazewall.portal.internal.PortalIsolatedLaunchRequest
import dev.mazewall.portal.internal.PortalIsolatedResourceContract
import dev.mazewall.portal.spi.PortalWorkerGeneration
import org.junit.jupiter.api.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

class PortalIsolatedLaunchRequestTest {
    private val resourceContract = PortalIsolatedResourceContract.from(PortalWorkerProfile()).identity
    private val request =
        PortalIsolatedLaunchRequest(
            profile = "portal-compute",
            workerArtifact = "digest-worker",
            isolationGroup = "digest",
            session = "1".repeat(32),
            startupTimeoutMs = 12_345,
            launchContract = "2".repeat(64),
            resourceContract = resourceContract,
            generation = PortalWorkerGeneration("a".repeat(64), "b".repeat(64), "c".repeat(64)),
        )

    @Test
    fun `canonical request carries only registered launch selectors and measured identities`() {
        val expected =
            """
            format=3
            profile=portal-compute
            workerArtifact=digest-worker
            isolationGroup=digest
            session=11111111111111111111111111111111
            startupTimeoutMs=12345
            launch=2222222222222222222222222222222222222222222222222222222222222222
            resources=$resourceContract
            inputs=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
            manifests=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
            runtime=cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc

            """.trimIndent()
        assertEquals(expected, request.encode().toString(Charsets.US_ASCII))
        assertEquals(request, PortalIsolatedLaunchRequest.decode(expected.toByteArray(Charsets.US_ASCII)))
    }

    @Test
    fun `free form command material and noncanonical requests reject`() {
        val canonical = request.encode().toString(Charsets.US_ASCII)
        listOf(
            canonical + "command=/bin/sh\n",
            canonical.replace("profile=portal-compute", "profile=../portal-compute"),
            canonical.replace("workerArtifact=digest-worker", "workerArtifact=/tmp/worker.jar"),
            canonical.replace("isolationGroup=digest", "isolationGroup=digest worker"),
            canonical.replace("format=3", "format=2"),
            canonical.replace("startupTimeoutMs=12345", "startupTimeoutMs=0"),
            canonical.replace("startupTimeoutMs=12345", "startupTimeoutMs=-1"),
            canonical.replace("startupTimeoutMs=12345", "startupTimeoutMs=600001"),
            canonical.replace("session=11111111111111111111111111111111", "session=1111111111111111111111111111111"),
            canonical.replace("launch=2222222222222222222222222222222222222222222222222222222222222222", "launch=222222222222222222222222222222222222222222222222222222222222222"),
            canonical.replace("resources=$resourceContract", "resources=${"0".repeat(63)}"),
            canonical.replace("inputs=", "unknown="),
            canonical.removeSuffix("\n"),
        ).forEach { invalid ->
            assertFailsWith<IllegalArgumentException>(invalid) {
                PortalIsolatedLaunchRequest.decode(invalid.toByteArray(Charsets.US_ASCII))
            }
        }
    }
}
