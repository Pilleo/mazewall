package io.mazewall.enforcer.internal.execution

import org.junit.jupiter.api.Test
import kotlin.test.assertEquals

class GenerationLifecycleTest {
    @Test
    fun `every phase and event transitions to its exact successor`() {
        val expected = mapOf(
            (GenerationPhase.PREPARING to GenerationEvent.PREPARED) to GenerationPhase.READY,
            (GenerationPhase.READY to GenerationEvent.PREPARED) to GenerationPhase.READY,
            (GenerationPhase.DRAINING to GenerationEvent.PREPARED) to GenerationPhase.DRAINING,
            (GenerationPhase.FAILED to GenerationEvent.PREPARED) to GenerationPhase.FAILED,
            (GenerationPhase.CLOSED to GenerationEvent.PREPARED) to GenerationPhase.CLOSED,
            (GenerationPhase.PREPARING to GenerationEvent.DRAIN) to GenerationPhase.DRAINING,
            (GenerationPhase.READY to GenerationEvent.DRAIN) to GenerationPhase.DRAINING,
            (GenerationPhase.DRAINING to GenerationEvent.DRAIN) to GenerationPhase.DRAINING,
            (GenerationPhase.FAILED to GenerationEvent.DRAIN) to GenerationPhase.FAILED,
            (GenerationPhase.CLOSED to GenerationEvent.DRAIN) to GenerationPhase.CLOSED,
            (GenerationPhase.PREPARING to GenerationEvent.FAILED) to GenerationPhase.FAILED,
            (GenerationPhase.READY to GenerationEvent.FAILED) to GenerationPhase.FAILED,
            (GenerationPhase.DRAINING to GenerationEvent.FAILED) to GenerationPhase.FAILED,
            (GenerationPhase.FAILED to GenerationEvent.FAILED) to GenerationPhase.FAILED,
            (GenerationPhase.CLOSED to GenerationEvent.FAILED) to GenerationPhase.CLOSED,
            (GenerationPhase.PREPARING to GenerationEvent.RETIRED) to GenerationPhase.CLOSED,
            (GenerationPhase.READY to GenerationEvent.RETIRED) to GenerationPhase.CLOSED,
            (GenerationPhase.DRAINING to GenerationEvent.RETIRED) to GenerationPhase.CLOSED,
            (GenerationPhase.FAILED to GenerationEvent.RETIRED) to GenerationPhase.CLOSED,
            (GenerationPhase.CLOSED to GenerationEvent.RETIRED) to GenerationPhase.CLOSED,
        )
        assertEquals(GenerationPhase.entries.size * GenerationEvent.entries.size, expected.size)
        for ((input, successor) in expected) {
            val (phase, event) = input
            assertEquals(successor, GenerationLifecycle.evaluate(phase, event), "Transition failed for $phase + $event")
        }
    }

    @Test
    fun `only cleanup-successful retired generations are releasable`() {
        val clean = DomainDrainSnapshot(true, 0, 0, null)
        val live = DomainDrainSnapshot(false, 1, 0, null)
        val failed = DomainDrainSnapshot(true, 0, 0, IllegalStateException("cleanup"))
        assertEquals(setOf(7L), DrainLifecycle.releasableGenerations(listOf(7L to clean, 8L to live, 9L to failed)))
    }
}
