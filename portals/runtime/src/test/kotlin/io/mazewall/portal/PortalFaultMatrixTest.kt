package io.mazewall.portal

import io.mazewall.core.FaultMatrix
import io.mazewall.platform.fd.ResourceRetirement
import io.mazewall.portal.internal.PortalBrokerOwnership
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class PortalFaultMatrixTest {
    @Test
    fun `PortalBrokerOwnership acquire rolls back owned handle across every fault and fatal Error`() {
        val report =
            FaultMatrix.verifyRollback { control ->
                val owner = PortalBrokerOwnership<AutoCloseable>(5_000L)
                var closed = false
                val handle =
                    owner.acquire(
                        key = "fault-matrix-group",
                        factory = {
                            control.checkpoint("acquire-broker")
                            AutoCloseable {
                                closed = true
                            }
                        },
                        start = {
                            control.checkpoint("start-broker")
                        },
                    )
                AutoCloseable {
                    ResourceRetirement.runWithCleanup(
                        action = { owner.retire() },
                        cleanup = {
                            if (!closed) {
                                handle.close()
                            }
                        },
                    )
                }
            }
        assertEquals(listOf("acquire-broker", "start-broker"), report.discoveredCheckpoints)
        assertTrue(report.executedFaultRuns >= 4)
    }
}
