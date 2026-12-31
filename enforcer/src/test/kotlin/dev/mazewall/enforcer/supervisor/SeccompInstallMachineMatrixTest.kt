package dev.mazewall.enforcer.internal.supervisor

import dev.mazewall.ffi.enforcer.networking.SeccompInstallEffect
import dev.mazewall.ffi.enforcer.networking.SeccompInstallEvent
import dev.mazewall.ffi.enforcer.networking.SeccompInstallMachine
import dev.mazewall.ffi.enforcer.networking.SeccompInstallStage
import dev.mazewall.ffi.enforcer.networking.SeccompInstallState
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.MethodSource
import java.util.stream.Stream
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertSame

internal class SeccompInstallMachineMatrixTest {
    data class TransitionCase(
        val label: String,
        val initialState: SeccompInstallState,
        val event: SeccompInstallEvent,
    ) {
        override fun toString(): String = label
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("allStateEventCombinations")
    fun `exhaustive 8x5 seccomp install state-event transition matrix`(case: TransitionCase) {
        val transition = SeccompInstallMachine.evaluate(case.initialState, case.event)
        val initialStage = case.initialState.stage
        val next = transition.state

        when (val event = case.event) {
            is SeccompInstallEvent.Failed -> {
                val failed = assertIs<SeccompInstallState.Failed>(next)
                assertEquals(initialStage, failed.stage)
                val expectedCause =
                    if (case.initialState is SeccompInstallState.Failed) case.initialState.cause else event.cause
                assertSame(expectedCause, failed.cause)
                assertEquals(SeccompInstallEffect.Release, transition.effect)
            }
            is SeccompInstallEvent.Advanced -> {
                val expectedStage = maxOf(initialStage, event.stage)
                assertEquals(expectedStage, next.stage)
                when (case.initialState) {
                    is SeccompInstallState.Pending -> {
                        assertIs<SeccompInstallState.Pending>(next)
                        val expectedEffect =
                            if (expectedStage == SeccompInstallStage.Ready) {
                                SeccompInstallEffect.Release
                            } else {
                                SeccompInstallEffect.Wait
                            }
                        assertEquals(expectedEffect, transition.effect)
                    }
                    is SeccompInstallState.Failed -> {
                        val failed = assertIs<SeccompInstallState.Failed>(next)
                        assertSame(case.initialState.cause, failed.cause)
                        assertEquals(SeccompInstallEffect.Release, transition.effect)
                    }
                }
            }
        }
    }

    companion object {
        @JvmStatic
        fun allStateEventCombinations(): Stream<TransitionCase> {
            val existingFailure = IllegalStateException("initial failure")
            val newFailure = IllegalStateException("late failure")
            val states =
                SeccompInstallStage.entries.flatMap { stage ->
                    listOf(
                        "Pending($stage)" to SeccompInstallState.Pending(stage),
                        "Failed($stage)" to SeccompInstallState.Failed(stage, existingFailure),
                    )
                }
            val events =
                SeccompInstallStage.entries.map { stage ->
                    "Advanced($stage)" to SeccompInstallEvent.Advanced(stage)
                } + listOf("Failed" to SeccompInstallEvent.Failed(newFailure))

            return states.stream().flatMap { (stateLabel, state) ->
                events.stream().map { (eventLabel, event) ->
                    TransitionCase("$stateLabel x $eventLabel", state, event)
                }
            }
        }
    }
}
