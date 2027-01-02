@file:OptIn(MazewallExperimental::class)

package demo

import dev.mazewall.enforcer.api.MazewallExperimental
import dev.mazewall.kernelhound.api.BarrierTimeoutException
import dev.mazewall.kernelhound.api.BridgeAssertionError
import dev.mazewall.kernelhound.api.DescendantPolicy
import dev.mazewall.kernelhound.api.DiskPolicy
import dev.mazewall.kernelhound.api.FaultNotTriggeredException
import dev.mazewall.kernelhound.api.MazewallAssertionError
import dev.mazewall.kernelhound.api.NetworkPolicy
import dev.mazewall.kernelhound.api.ProfilerAssertionError
import dev.mazewall.kernelhound.api.SbobAssertionError
import dev.mazewall.kernelhound.portals.api.PortalKernelHound
import dev.mazewall.kernelhound.sbob.api.SbobEscapeAssertionError
import dev.mazewall.kernelhound.sbob.api.SbobKernelHound
import dev.mazewall.portal.testing.PortalLoopbackHarness
import dev.mazewall.sbob.core.SinkSiteManifest
import dev.mazewall.sbob.core.SinkSiteReconciliationReport
import dev.mazewall.sbob.schema.JvmEffect
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class SbobAndPortalKernelTestingExampleTest {
    @Test
    fun `sample SinkSiteManifest round-trips cleanly and SbobKernelHound compiles fail-closed spec`() {
        val manifest = buildSampleSinkSiteManifest()
        assertEquals(1, manifest.primaryDenominatorSites.size)
        val decoded = SinkSiteManifest.fromJson(manifest.toJson())
        assertEquals(manifest, decoded)

        val spec = SbobKernelHound.specFromAllowedEffects(setOf(JvmEffect.JVM_EFFECT_FS_READ))
        assertTrue(spec.diskPolicy is DiskPolicy.ReadOnly)
        assertEquals(DescendantPolicy.ForbidExec, spec.descendantPolicy)
        val net = spec.networkPolicy as NetworkPolicy.Restricted
        assertTrue(net.forbidExternalTcp)
        assertTrue(net.forbidDns)
        assertFalse(spec.allowIoUring)
        assertFalse(spec.diskPolicy.allowFileBackedMmap)
    }

    @Test
    fun `PortalLoopbackHarness workerBoundarySpec pins granted descriptor identity without installing seccomp`(
        @TempDir tempDir: Path,
    ) {
        val input = tempDir.resolve("doc.txt")
        Files.writeString(input, "portal-unit-payload", StandardCharsets.UTF_8)
        PortalLoopbackHarness.open(DocumentParserContract::class.java, DocumentParserWorker()).use { harness ->
            harness.openReadOnly(input).use { grant ->
                val spec = PortalKernelHound.workerBoundarySpec(grantedCapabilities = listOf(grant))
                assertEquals(NetworkPolicy.denyAll(), spec.networkPolicy)
                val disk = spec.diskPolicy as DiskPolicy.Forbidden
                assertTrue(spec.forbidFdLeaks)
                assertFalse(spec.allowIoUring)
                assertFalse(disk.allowFileBackedMmap)
                assertEquals(1, disk.allowedGrantedDescriptors.size)
                assertEquals("portal-unit-payload", harness.service.parseClean(grant))
            }
        }
    }

    @Test
    fun `ProfilerAssertionError supports exhaustive when and SbobEscapeAssertionError extends BridgeAssertionError`() {
        val report =
            SinkSiteReconciliationReport(
                jarName = "cli-demo-sbob.jar",
                canonicalContentSha256 = "d".repeat(64),
                primaryTotalCount = 1,
                primaryObservedCount = 1,
                primaryInferredOnlyCount = 0,
                primaryUnexercisedCount = 0,
                siteBindings = emptyList(),
                unexercisedPrimarySites = emptyList(),
                observations = emptyList(),
                outOfModelEscapes = emptyList(),
            )
        val escapeError = SbobEscapeAssertionError("escape", report)
        assertEquals<Class<*>>(BridgeAssertionError::class.java, escapeError.javaClass.superclass)
        assertEquals(report, escapeError.report)
        assertEquals("sbob", classifyError(SbobAssertionError("sbob")))
    }

    private fun classifyError(error: ProfilerAssertionError): String =
        when (error) {
            is SbobAssertionError -> "sbob"
            is MazewallAssertionError -> "mazewall"
            is BarrierTimeoutException -> "barrier-timeout"
            is FaultNotTriggeredException -> "fault-not-triggered"
            is BridgeAssertionError -> "bridge"
        }
}
