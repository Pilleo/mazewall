@file:OptIn(MazewallExperimental::class)

package demo

import dev.mazewall.enforcer.api.MazewallExperimental
import dev.mazewall.portal.testing.PortalLoopbackHarness
import dev.mazewall.sbob.core.SinkSiteManifest
import dev.mazewall.sbob.core.SinkSiteReconciliationReport
import dev.mazewall.sbob.schema.JvmEffect
import dev.mazewall.testing.api.BarrierTimeoutException
import dev.mazewall.testing.api.FaultNotTriggeredException
import dev.mazewall.testing.api.MazewallAssertionError
import dev.mazewall.testing.api.PortalTestProfiler
import dev.mazewall.testing.api.ProfilerAssertionError
import dev.mazewall.testing.api.SbobAssertionError
import dev.mazewall.testing.api.SbobEscapeAssertionError
import dev.mazewall.testing.api.SbobTestProfiler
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
    fun `sample SinkSiteManifest round-trips cleanly and SbobTestProfiler compiles fail-closed spec`() {
        val manifest = buildSampleSinkSiteManifest()
        assertEquals(1, manifest.primaryDenominatorSites.size)
        val decoded = SinkSiteManifest.fromJson(manifest.toJson())
        assertEquals(manifest, decoded)

        val spec = SbobTestProfiler.specFromAllowedEffects(setOf(JvmEffect.JVM_EFFECT_FS_READ))
        assertTrue(spec.forbidDiskWritesOnly)
        assertTrue(spec.forbidProcessExec)
        assertTrue(spec.forbidExternalNetwork)
        assertTrue(spec.forbidDnsLookups)
        assertFalse(spec.allowIoUring)
        assertFalse(spec.allowFileBackedMmap)
    }

    @Test
    fun `PortalLoopbackHarness workerBoundarySpec pins granted descriptor identity without installing seccomp`(
        @TempDir tempDir: Path,
    ) {
        val input = tempDir.resolve("doc.txt")
        Files.writeString(input, "portal-unit-payload", StandardCharsets.UTF_8)
        PortalLoopbackHarness.open(DocumentParserContract::class.java, DocumentParserWorker()).use { harness ->
            harness.openReadOnly(input).use { grant ->
                val spec = PortalTestProfiler.workerBoundarySpec(grantedCapabilities = listOf(grant))
                assertTrue(spec.forbidExternalNetwork)
                assertTrue(spec.forbidDnsLookups)
                assertTrue(spec.forbidDiskIo)
                assertTrue(spec.forbidFdLeaks)
                assertFalse(spec.allowIoUring)
                assertFalse(spec.allowFileBackedMmap)
                assertEquals(1, spec.allowedGrantedDescriptors.size)
                assertEquals("portal-unit-payload", harness.service.parseClean(grant))
            }
        }
    }

    @Test
    fun `ProfilerAssertionError supports exhaustive when including SbobEscapeAssertionError`() {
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
        assertEquals("sbob-escape", classifyError(SbobEscapeAssertionError("escape", report)))
        assertEquals("sbob", classifyError(SbobAssertionError("sbob")))
    }

    private fun classifyError(error: ProfilerAssertionError): String =
        when (error) {
            is SbobAssertionError -> "sbob"
            is SbobEscapeAssertionError -> "sbob-escape"
            is MazewallAssertionError -> "mazewall"
            is BarrierTimeoutException -> "barrier-timeout"
            is FaultNotTriggeredException -> "fault-not-triggered"
        }
}
