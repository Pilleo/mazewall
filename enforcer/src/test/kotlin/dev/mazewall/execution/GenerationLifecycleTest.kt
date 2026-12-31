package dev.mazewall.enforcer.internal.execution

import org.junit.jupiter.api.Test
import kotlin.test.assertEquals
import kotlin.test.assertSame

class GenerationLifecycleTest {
    @Test
    fun `every phase and event transitions to its exact successor`() {
        val original = IllegalStateException("original")
        val subsequent = IllegalStateException("subsequent")
        val prepared = GenerationEvent.Prepared
        val drain = GenerationEvent.Drain
        val failSubsequent = GenerationEvent.Failed(subsequent)
        val retired = GenerationEvent.Retired

        val preparing = GenerationPhase.Preparing
        val ready = GenerationPhase.Ready
        val draining = GenerationPhase.Draining
        val failed = GenerationPhase.Failed(original)
        val closedClean = GenerationPhase.Closed(null)
        val closedFailed = GenerationPhase.Closed(original)

        val expected = listOf(
            Triple(preparing, prepared, ready),
            Triple(ready, prepared, ready),
            Triple(draining, prepared, draining),
            Triple(failed, prepared, failed),
            Triple(closedClean, prepared, closedClean),
            Triple(preparing, drain, draining),
            Triple(ready, drain, draining),
            Triple(draining, drain, draining),
            Triple(failed, drain, failed),
            Triple(closedClean, drain, closedClean),
            Triple(preparing, failSubsequent, GenerationPhase.Failed(subsequent)),
            Triple(ready, failSubsequent, GenerationPhase.Failed(subsequent)),
            Triple(draining, failSubsequent, GenerationPhase.Failed(subsequent)),
            Triple(failed, failSubsequent, failed),
            Triple(closedClean, failSubsequent, GenerationPhase.Closed(subsequent)),
            Triple(closedFailed, failSubsequent, closedFailed),
            Triple(preparing, retired, closedClean),
            Triple(ready, retired, closedClean),
            Triple(draining, retired, closedClean),
            Triple(failed, retired, closedFailed),
            Triple(closedClean, retired, closedClean),
            Triple(closedFailed, retired, closedFailed),
        )
        for ((phase, event, successor) in expected) {
            assertEquals(successor, GenerationLifecycle.evaluate(phase, event), "Transition failed for $phase + $event")
        }
        assertSame(original, GenerationLifecycle.evaluate(failed, retired).failure)
    }

    @Test
    fun `only cleanup-successful retired generations are releasable`() {
        val clean = DomainDrainSnapshot(true, 0, 0, null)
        val live = DomainDrainSnapshot(false, 1, 0, null)
        val failed = DomainDrainSnapshot(true, 0, 0, IllegalStateException("cleanup"))
        assertEquals(setOf(7L), DrainLifecycle.releasableGenerations(listOf(7L to clean, 8L to live, 9L to failed)))
    }
}
