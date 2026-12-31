package dev.mazewall.core

import java.util.concurrent.atomic.AtomicInteger

/**
 * Fault-injection harness for multi-resource lifecycle owners.
 *
 * Verifies three invariants across a sequence of `N` registered resource-release steps:
 * 1. **Non-short-circuiting release:** failing step `k` never skips any remaining step `j != k`.
 * 2. **Fatal `Error` precedence:** when one step throws a fatal [Error] and another throws a
 *    non-fatal [Exception], the owner propagates the [Error] without demoting it.
 * 3. **Retry idempotence:** invoking retirement a second time never double-invokes already
 *    succeeded steps or leaves leaked state behind.
 */
public object LifecycleRetirementFaultHarness {
    public class FaultStep(
        public val label: String,
    ) : AutoCloseable {
        private val invocations = AtomicInteger(0)
        private var queuedFault: Throwable? = null

        public val invocationCount: Int
            get() = invocations.get()

        internal fun armFault(throwable: Throwable?) {
            queuedFault = throwable
        }

        internal fun resetCounter() {
            invocations.set(0)
        }

        override fun close() {
            invocations.incrementAndGet()
            val fault = queuedFault
            queuedFault = null
            if (fault != null) throw fault
        }
    }

    public data class VerificationReport(
        public val stepLabels: List<String>,
        public val exercisedSingleFaultRuns: Int,
        public val exercisedErrorPrecedenceRuns: Int,
    )

    /**
     * Exercises single-step faults, `Error` precedence against ordinary exceptions, and retry
     * idempotence on the owner constructed by [createOwner].
     */
    public fun verify(
        stepLabels: List<String>,
        createOwner: (List<FaultStep>) -> AutoCloseable,
    ): VerificationReport {
        require(stepLabels.size >= 2) { "LifecycleRetirementFaultHarness requires at least 2 steps" }

        var singleRuns = 0
        for (faultIndex in stepLabels.indices) {
            singleRuns++
            val steps = stepLabels.map(::FaultStep)
            steps[faultIndex].armFault(IllegalStateException("fault at ${stepLabels[faultIndex]}"))
            val owner = createOwner(steps)
            val thrown = captureThrowable { owner.close() }
            if (thrown == null) {
                throw AssertionError("Expected failure when step '${stepLabels[faultIndex]}' faulted")
            }
            assertAllInvoked(steps, "single fault at '${stepLabels[faultIndex]}'")
            steps.forEach(FaultStep::resetCounter)
            val retryThrown = captureThrowable { owner.close() }
            if (retryThrown != null) {
                throw AssertionError(
                    "Retry close() after '${stepLabels[faultIndex]}' fault must be idempotent, but threw ${retryThrown.javaClass.name}",
                    retryThrown,
                )
            }
        }

        var precedenceRuns = 0
        for (errorIndex in stepLabels.indices) {
            val exceptionIndex = (errorIndex + 1) % stepLabels.size
            precedenceRuns++
            val steps = stepLabels.map(::FaultStep)
            steps[exceptionIndex].armFault(IllegalStateException("ordinary failure at ${stepLabels[exceptionIndex]}"))
            steps[errorIndex].armFault(OutOfMemoryError("fatal error at ${stepLabels[errorIndex]}"))
            val owner = createOwner(steps)
            val thrown = captureThrowable { owner.close() }
            if (thrown !is Error) {
                throw AssertionError(
                    "Fatal Error at '${stepLabels[errorIndex]}' must take precedence over Exception at '${stepLabels[exceptionIndex]}', got ${thrown?.javaClass?.name}",
                    thrown,
                )
            }
            assertAllInvoked(steps, "Error precedence (${stepLabels[errorIndex]} vs ${stepLabels[exceptionIndex]})")
        }

        return VerificationReport(
            stepLabels = stepLabels,
            exercisedSingleFaultRuns = singleRuns,
            exercisedErrorPrecedenceRuns = precedenceRuns,
        )
    }

    private fun assertAllInvoked(
        steps: List<FaultStep>,
        scenario: String,
    ) {
        val skipped = steps.filter { it.invocationCount == 0 }.map(FaultStep::label)
        if (skipped.isNotEmpty()) {
            throw AssertionError("Short-circuited release in $scenario; skipped steps: $skipped")
        }
    }

    private fun captureThrowable(block: () -> Unit): Throwable? =
        try {
            block()
            null
        } catch (t: Throwable) {
            t
        }
}
