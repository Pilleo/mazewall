package dev.mazewall.enforcer.internal.execution

import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.Arguments
import org.junit.jupiter.params.provider.MethodSource
import kotlin.test.assertEquals

class ExecutionTransitionGuardTest {
    @ParameterizedTest(
        name = "ownedWorker={0}, sameDomain={1}, activeInvocation={2}, unknownThreadScope={3} -> {4}",
    )
    @MethodSource("allTransitionCombinations")
    fun `host dispatch and exact active inline are the only accepted transitions across all 16 combinations`(
        ownedWorker: Boolean,
        sameDomain: Boolean,
        activeInvocation: Boolean,
        unknownThreadScope: Boolean,
        expectedName: String,
    ) {
        val expected =
            when (expectedName) {
                "Dispatch" -> ExecutionTransition.Dispatch
                "InlineCurrentWorker" -> ExecutionTransition.InlineCurrentWorker
                "Reject" -> ExecutionTransition.Reject
                else -> error("Unknown expected transition: $expectedName")
            }
        assertEquals(
            expected,
            ExecutionTransitionGuard.evaluate(ownedWorker, sameDomain, activeInvocation, unknownThreadScope),
        )
    }

    companion object {
        @JvmStatic
        fun allTransitionCombinations(): List<Arguments> {
            val booleans = listOf(false, true)
            return buildList {
                for (ownedWorker in booleans) {
                    for (sameDomain in booleans) {
                        for (activeInvocation in booleans) {
                            for (unknownThreadScope in booleans) {
                                val expected =
                                    when {
                                        !ownedWorker && !unknownThreadScope -> "Dispatch"
                                        ownedWorker && sameDomain && activeInvocation -> "InlineCurrentWorker"
                                        else -> "Reject"
                                    }
                                add(Arguments.of(ownedWorker, sameDomain, activeInvocation, unknownThreadScope, expected))
                            }
                        }
                    }
                }
            }
        }
    }
}
