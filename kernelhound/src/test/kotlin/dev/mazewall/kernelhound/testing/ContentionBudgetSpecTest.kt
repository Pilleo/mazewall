@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.kernelhound.testing

import dev.mazewall.kernelhound.api.ContentionBudgetResult
import dev.mazewall.kernelhound.api.ContentionBudgetSpec
import dev.mazewall.kernelhound.api.OnUnsupportedPlatform
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Test

class ContentionBudgetSpecTest {
    @Test
    fun `validates builder invariants and exposes immutable defaults`() {
        val spec =
            ContentionBudgetSpec
                .builder()
                .scopeName("hot-cache")
                .workers(8)
                .warmupIterations(2)
                .measuredIterations(3)
                .maxFutexWaits(4L)
                .onUnsupportedPlatform(OnUnsupportedPlatform.SKIP_ALWAYS)
                .build()
        assertEquals("hot-cache", spec.scopeName)
        assertEquals(8, spec.workers)
        assertEquals(2, spec.warmupIterations)
        assertEquals(3, spec.measuredIterations)
        assertEquals(4L, spec.maxFutexWaits)
        assertEquals(OnUnsupportedPlatform.SKIP_ALWAYS, spec.onUnsupportedPlatform)

        assertThrows(IllegalArgumentException::class.java) { ContentionBudgetSpec.builder().scopeName("  ") }
        assertThrows(IllegalArgumentException::class.java) { ContentionBudgetSpec.builder().workers(0) }
        assertThrows(IllegalArgumentException::class.java) { ContentionBudgetSpec.builder().warmupIterations(-1) }
        assertThrows(IllegalArgumentException::class.java) { ContentionBudgetSpec.builder().measuredIterations(0) }
        assertThrows(IllegalArgumentException::class.java) { ContentionBudgetSpec.builder().maxFutexWaits(-1L) }
    }

    @Test
    fun `ContentionBudgetResult copies worker map defensively and clamps estimatedOffCpuNanos`() {
        val mutable = mutableMapOf(101 to 3L, 102 to 2L)
        val result = ContentionBudgetResult(futexWaitCount = 5L, perWorkerFutexWaits = mutable, totalWallTimeNanos = 100L, totalCpuTimeNanos = 150L)
        mutable[103] = 99L
        assertEquals(mapOf(101 to 3L, 102 to 2L), result.perWorkerFutexWaits)
        assertEquals(0L, result.estimatedOffCpuNanos)
        assertThrows(UnsupportedOperationException::class.java) {
            @Suppress("UNCHECKED_CAST")
            (result.perWorkerFutexWaits as MutableMap<Int, Long>)[104] = 1L
        }

        val created =
            ContentionBudgetSpec
                .builder()
                .maxFutexWaits(2L)
                .scopeName("created-spec")
                .build()
        assertEquals("created-spec", created.scopeName)
        assertEquals(4, created.workers)
        assertEquals(2, created.warmupIterations)
        assertEquals(1, created.measuredIterations)
        assertEquals(2L, created.maxFutexWaits)
        val positiveOffCpu = ContentionBudgetResult(0L, emptyMap(), totalWallTimeNanos = 250L, totalCpuTimeNanos = 100L)
        assertEquals(150L, positiveOffCpu.estimatedOffCpuNanos)
    }
}
