@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.kernelhound.sbob

import dev.mazewall.kernelhound.api.BridgeAssertionError
import dev.mazewall.kernelhound.api.DescendantPolicy
import dev.mazewall.kernelhound.api.DiskPolicy
import dev.mazewall.kernelhound.api.NetworkPolicy
import dev.mazewall.kernelhound.api.ProfilerAssertionError
import dev.mazewall.kernelhound.sbob.api.SbobEscapeAssertionError
import dev.mazewall.kernelhound.sbob.api.SbobKernelHound
import dev.mazewall.sbob.core.SinkSiteReconciliationReport
import dev.mazewall.sbob.schema.JvmEffect
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class KernelHoundSbobIsolationTest {
    @Test
    fun `SbobEscapeAssertionError extends BridgeAssertionError and ProfilerAssertionError`() {
        val report =
            SinkSiteReconciliationReport(
                jarName = "sample.jar",
                canonicalContentSha256 = "a".repeat(64),
                primaryTotalCount = 0,
                primaryObservedCount = 0,
                primaryInferredOnlyCount = 0,
                primaryUnexercisedCount = 0,
                siteBindings = emptyList(),
                unexercisedPrimarySites = emptyList(),
                observations = emptyList(),
                outOfModelEscapes = emptyList(),
            )
        val err = SbobEscapeAssertionError("escape", report)
        assertTrue(BridgeAssertionError::class.java.isAssignableFrom(err.javaClass))
        assertTrue(ProfilerAssertionError::class.java.isAssignableFrom(err.javaClass))
        assertEquals(report, err.report)
    }

    @Test
    fun `SbobKernelHound compiles closed Policy ADTs fail-closed`() {
        val spec = SbobKernelHound.specFromAllowedEffects(setOf(JvmEffect.JVM_EFFECT_FS_READ))
        assertTrue(spec.diskPolicy is DiskPolicy.ReadOnly)
        assertEquals(DescendantPolicy.ForbidExec, spec.descendantPolicy)
        val net = spec.networkPolicy as NetworkPolicy.Restricted
        assertTrue(net.forbidExternalTcp)
        assertTrue(net.forbidDns)
        assertTrue(net.forbidDatagrams)
        assertTrue(net.forbidUnixSockets)
        assertTrue(net.forbidBindListen)
        assertTrue(net.forbidAccept)
        assertTrue(spec.forbidNativeLibraryLoads)
        assertFalse(spec.allowIoUring)
    }
}
