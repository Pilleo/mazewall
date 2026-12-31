package dev.mazewall.platform.seccomp.daemon

import dev.mazewall.core.FaultMatrix
import dev.mazewall.enforcer.api.MockNativeEngine
import dev.mazewall.platform.engine.LinuxNative
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class PlatformFaultMatrixTest {
    @Test
    fun `EventFdCompletionWakeup rolls back arena and fd across every allocation fault and fatal Error`() {
        var nextFd = 61_000
        val report =
            FaultMatrix.verifyRollback { control ->
                val engine =
                    MockNativeEngine().apply {
                        syscallResult = LinuxNative.SyscallResult.Success((nextFd++).toLong())
                    }
                control.checkpoint("eventfd")
                EventFdCompletionWakeup
                    .create(engine) { arena ->
                    control.checkpoint("alloc-buffer")
                    arena.allocate(8L)
                }.let { wakeup -> AutoCloseable(wakeup::retire) }
            }
        assertEquals(listOf("eventfd", "alloc-buffer", "alloc-buffer"), report.discoveredCheckpoints)
        assertTrue(report.executedFaultRuns >= 6)
    }
}
