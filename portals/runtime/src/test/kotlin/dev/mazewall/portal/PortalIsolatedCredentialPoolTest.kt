package dev.mazewall.portal

import dev.mazewall.platform.fd.retireAfter
import dev.mazewall.portal.internal.PortalIsolatedCredentialPool
import dev.mazewall.portal.internal.PortalIsolatedLauncherCapacityException
import dev.mazewall.portal.internal.PortalIsolatedWorkerCredentials
import org.junit.jupiter.api.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

class PortalIsolatedCredentialPoolTest {
    @Test
    fun `leases only unused unassigned identities and reuses after verified retirement`() {
        val occupied = mutableSetOf(61_298L to 71_298L)
        val pool =
            PortalIsolatedCredentialPool(
                uidStart = 61_297,
                gidStart = 71_297,
                count = 3,
                available = { uid, gid -> uid to gid !in occupied },
            )

        val first = pool.acquire()
        val second = pool.acquire()
        assertEquals(PortalIsolatedWorkerCredentials(61_297, 71_297), first.credentials)
        assertEquals(PortalIsolatedWorkerCredentials(61_299, 71_299), second.credentials)
        assertFailsWith<PortalIsolatedLauncherCapacityException> { pool.acquire() }

        occupied += first.credentials.uid to first.credentials.gid
        first.retire()
        assertFailsWith<PortalIsolatedLauncherCapacityException> { pool.acquire() }
        occupied -= first.credentials.uid to first.credentials.gid
        assertEquals(first.credentials, pool.acquire().retireAfter { it.credentials })
        second.retire()
    }

    @Test
    fun `lease cannot be released twice`() {
        val pool = PortalIsolatedCredentialPool(61_297, 71_297, 1) { _, _ -> true }
        val lease = pool.acquire()
        lease.retire()
        assertFailsWith<IllegalStateException> { lease.retire() }
    }
}
