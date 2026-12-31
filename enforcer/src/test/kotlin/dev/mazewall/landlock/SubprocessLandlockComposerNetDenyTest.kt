@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.landlock

import dev.mazewall.enforcer.api.ProcessDegradedPolicy
import dev.mazewall.enforcer.api.ProcessNetworkPolicy
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Test

internal class SubprocessLandlockComposerNetDenyTest {
    @Test
    fun `denyAll and preConnectedProxy set non-zero TCP net mask with zero port grants on ABI 4+`() {
        val expectedMask = Landlock.LANDLOCK_ACCESS_NET_BIND_TCP or Landlock.LANDLOCK_ACCESS_NET_CONNECT_TCP

        val denyAllPorts =
            SubprocessLandlockComposer.resolveAllowedTcpPorts(
                networkPolicy = ProcessNetworkPolicy.DenyAll,
                abi = 4,
                degradedPolicy = ProcessDegradedPolicy.STRICT,
            )
        assertEquals(emptySet<Int>(), denyAllPorts)
        assertEquals(expectedMask, SubprocessLandlockComposer.netAccessMask(denyAllPorts))

        val proxyPorts =
            SubprocessLandlockComposer.resolveAllowedTcpPorts(
                networkPolicy = ProcessNetworkPolicy.PreConnectedProxy.SocketPair,
                abi = 5,
                degradedPolicy = ProcessDegradedPolicy.STRICT,
            )
        assertEquals(emptySet<Int>(), proxyPorts)
        assertEquals(expectedMask, SubprocessLandlockComposer.netAccessMask(proxyPorts))
    }

    @Test
    fun `denyAll and preConnectedProxy omit TCP net mask below ABI 4 and unrestricted stays null`() {
        assertNull(
            SubprocessLandlockComposer.resolveAllowedTcpPorts(
                networkPolicy = ProcessNetworkPolicy.DenyAll,
                abi = 3,
                degradedPolicy = ProcessDegradedPolicy.STRICT,
            ),
        )
        assertNull(
            SubprocessLandlockComposer.resolveAllowedTcpPorts(
                networkPolicy = ProcessNetworkPolicy.PreConnectedProxy.SocketPair,
                abi = 3,
                degradedPolicy = ProcessDegradedPolicy.STRICT,
            ),
        )
        assertEquals(0L, SubprocessLandlockComposer.netAccessMask(null))
        assertNull(
            SubprocessLandlockComposer.resolveAllowedTcpPorts(
                networkPolicy = ProcessNetworkPolicy.Unrestricted,
                abi = 6,
                degradedPolicy = ProcessDegradedPolicy.STRICT,
            ),
        )
    }
}
