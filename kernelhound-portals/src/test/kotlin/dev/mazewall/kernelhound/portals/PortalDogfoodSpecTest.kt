@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.kernelhound.portals

import dev.mazewall.kernelhound.api.DescendantPolicy
import dev.mazewall.kernelhound.api.DiskPolicy
import dev.mazewall.kernelhound.api.IoBoundarySpec
import dev.mazewall.kernelhound.api.NetworkPolicy
import dev.mazewall.kernelhound.portals.api.PortalKernelHound
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.time.Duration

class PortalDogfoodSpecTest {
    @Test
    fun `audit 3 Portals v5 two-domain specs isolate worker and host callback domains with forbidFdLeaks`() {
        val catalogPrefix = "/tmp/mazewall-dogfood-portal-catalog"
        val workerSpec =
            PortalKernelHound.workerBoundarySpec(grantedCapabilities = emptyList()) { builder ->
                builder.forbidFdLeaks(true).orphanWindow(Duration.ZERO)
            }
        val hostSpec =
            IoBoundarySpec
                .builder()
                .scopeName("dogfood-portal-host-callback")
                .diskPolicy(
                    DiskPolicy.Forbidden(
                        allowedReadOnlyPathPrefixes = setOf(catalogPrefix),
                        ignoreClasspathJars = true,
                        allowFileBackedMmap = false,
                    ),
                ).networkPolicy(
                    NetworkPolicy
                        .builder()
                        .forbidExternalTcp()
                        .forbidDns()
                        .build(),
                ).descendantPolicy(DescendantPolicy.ForbidExec)
                .forbidFdLeaks(true)
                .allowIoUring(false)
                .orphanWindow(Duration.ZERO)
                .build()

        val workerDisk = workerSpec.diskPolicy as DiskPolicy.Forbidden
        assertEquals(NetworkPolicy.denyAll(), workerSpec.networkPolicy)
        assertTrue(workerSpec.forbidFdLeaks)
        assertFalse(workerSpec.allowIoUring)
        assertFalse(workerDisk.allowFileBackedMmap)
        assertEquals(Duration.ZERO, workerSpec.orphanWindow)

        val hostDisk = hostSpec.diskPolicy as DiskPolicy.Forbidden
        val hostNet = hostSpec.networkPolicy as NetworkPolicy.Restricted
        assertTrue(hostNet.forbidExternalTcp)
        assertTrue(hostNet.forbidDns)
        assertEquals(DescendantPolicy.ForbidExec, hostSpec.descendantPolicy)
        assertTrue(hostSpec.forbidFdLeaks)
        assertFalse(hostSpec.allowIoUring)
        assertFalse(hostDisk.allowFileBackedMmap)
        assertEquals(setOf(catalogPrefix), hostDisk.allowedReadOnlyPathPrefixes)
        assertTrue(hostDisk.allowedReadWritePathPrefixes.isEmpty())
    }
}
