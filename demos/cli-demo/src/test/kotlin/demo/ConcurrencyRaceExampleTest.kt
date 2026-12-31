@file:OptIn(MazewallExperimental::class)

package demo

import dev.mazewall.enforcer.api.MazewallExperimental
import dev.mazewall.kernelhound.api.BarrierReleaseOrder
import dev.mazewall.kernelhound.api.ContentionBudgetSpec
import dev.mazewall.kernelhound.api.IoBoundarySpec
import dev.mazewall.kernelhound.api.NonBlockingSpec
import dev.mazewall.kernelhound.api.OnUnsupportedPlatform
import dev.mazewall.kernelhound.api.SyscallBarrier
import dev.mazewall.kernelhound.api.SyscallMatchers
import org.junit.jupiter.api.Test
import java.time.Duration
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class ConcurrencyRaceExampleTest {
    @Test
    fun `KernelHound specs and SyscallBarrier builders construct cleanly without installing seccomp`() {
        val ioSpec =
            IoBoundarySpec
                .builder()
                .scopeName("demo-io")
                .dbPorts(setOf(5432))
                .forbidExternalNetwork(true)
                .forbidOrphanedAsyncIo(true)
                .orphanWindow(Duration.ofMillis(50L))
                .build()
        assertEquals("demo-io", ioSpec.scopeName)
        assertTrue(5432 in ioSpec.dbPorts)

        val nbSpec =
            NonBlockingSpec
                .builder()
                .scopeName("demo-nb")
                .ignoreClasspathJars(true)
                .build()
        assertEquals("demo-nb", nbSpec.scopeName)
        assertTrue(nbSpec.ignoreClasspathJars)

        val barrier =
            SyscallBarrier
                .builder()
                .parties(2)
                .timeout(Duration.ofSeconds(3))
                .releaseOrder(BarrierReleaseOrder.FIFO_STAGGERED)
                .staggerDelay(Duration.ofMillis(10L))
                .onUnsupportedPlatform(OnUnsupportedPlatform.SKIP_ALWAYS)
                .matcher(SyscallMatchers.socketWriteContaining(5432, "UPDATE wallet"))
                .build()
        assertEquals(2, barrier.parties)
        assertEquals(BarrierReleaseOrder.FIFO_STAGGERED, barrier.releaseOrder)

        val contention =
            ContentionBudgetSpec
                .builder()
                .scopeName("demo-contention")
                .workers(4)
                .warmupIterations(2)
                .measuredIterations(1)
                .maxFutexWaits(2L)
                .build()
        assertEquals(4, contention.workers)
        assertEquals(2L, contention.maxFutexWaits)
    }
}
