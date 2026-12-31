package dev.mazewall.enforcer.internal.execution

import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.Arguments
import org.junit.jupiter.params.provider.MethodSource
import java.util.stream.Stream
import kotlin.test.assertEquals
import kotlin.test.assertSame
import kotlin.test.assertTrue

class InvocationSettlementMatrixTest {
    enum class FaultKind {
        NONE,
        ORDINARY,
        FATAL,
    }

    @ParameterizedTest(name = "obs={0}, body={1}, restore={2}")
    @MethodSource("outcomeMatrix")
    fun `resolve folds observed, body, and restoration faults with Error promotion and quarantine`(
        observed: FaultKind,
        body: FaultKind,
        restore: FaultKind,
    ) {
        val obsEx = observed.toThrowable("observed")
        val bodyEx = body.toThrowable("body")
        val restoreEx = restore.toThrowable("restore")

        val decision = InvocationSettlement.resolve(
            bodyFailure = bodyEx,
            restorationFailure = restoreEx,
            observedFailure = obsEx,
        )

        val present = listOfNotNull(obsEx, bodyEx, restoreEx)
        val expectedPrimary = present.firstOrNull { it is Error } ?: present.firstOrNull()
        val expectedQuarantine = restoreEx != null || expectedPrimary is Error

        assertEquals(expectedQuarantine, decision.quarantine)
        if (expectedPrimary == null) {
            assertEquals(null, decision.failure)
        } else {
            assertSame(expectedPrimary, decision.failure)
            val others = present.filter { it !== expectedPrimary }
            for (other in others) {
                assertTrue(
                    expectedPrimary.suppressed.any { it === other } ||
                        expectedPrimary.suppressed.any { sup -> sup.suppressed.any { it === other } },
                    "Expected $other to be retained as suppressed under $expectedPrimary",
                )
            }
        }
    }

    @ParameterizedTest(name = "application={0}, obs={1}")
    @MethodSource("applicationMatrix")
    fun `resolve always quarantines when application fails`(
        application: FaultKind,
        observed: FaultKind,
    ) {
        val appEx = checkNotNull(application.toThrowable("apply"))
        val obsEx = observed.toThrowable("observed")

        val decision = InvocationSettlement.resolve(
            observedFailure = obsEx,
            applicationFailure = appEx,
        )

        assertTrue(decision.quarantine)
        val expectedPrimary = if (appEx is Error && obsEx !is Error) appEx else (obsEx ?: appEx)
        assertSame(expectedPrimary, decision.failure)
    }

    private fun FaultKind.toThrowable(label: String): Throwable? =
        when (this) {
            FaultKind.NONE -> null
            FaultKind.ORDINARY -> IllegalStateException(label)
            FaultKind.FATAL -> LinkageError(label)
        }

    companion object {
        @JvmStatic
        fun outcomeMatrix(): Stream<Arguments> =
            FaultKind.entries
                .flatMap { obs ->
                    FaultKind.entries.flatMap { body ->
                        FaultKind.entries.map { restore ->
                            Arguments.of(obs, body, restore)
                        }
                    }
                }.stream()

        @JvmStatic
        fun applicationMatrix(): Stream<Arguments> =
            listOf(FaultKind.ORDINARY, FaultKind.FATAL)
                .flatMap { app ->
                    FaultKind.entries.map { obs ->
                        Arguments.of(app, obs)
                    }
                }.stream()
    }
}
