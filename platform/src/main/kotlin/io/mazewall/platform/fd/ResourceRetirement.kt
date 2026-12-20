package io.mazewall.platform.fd

import io.mazewall.platform.lifecycle.MazewallInternal

/** Local cleanup fold: attempt every independent release, then propagate failures, fatal first. */
@MazewallInternal
public class ResourceRetirement {
    @MazewallInternal
    public companion object {
        /**
         * Preserve the startup failure unless rollback discovers a fatal failure.
         */
        public fun <T> runWithRollback(
            action: () -> T,
            rollback: () -> Unit,
        ): T = runWithFailureRollback(action) { rollback() }

        /**
         * Preserve the startup failure unless rollback discovers a fatal failure, passing the primary failure to [rollback].
         *
         * SUPPRESSION-RATIONALE: [cleanup-boundary] Capture primary failure so rollback always executes
         * and merges fatal Error precedence via CleanupFailures.
         */
        @Suppress("TooGenericExceptionCaught")
        public fun <T> runWithFailureRollback(
            action: () -> T,
            rollback: ResourceRetirement.(Throwable) -> Unit,
        ): T {
            return try {
                action()
            } catch (startupFailure: Throwable) {
                val cleanup = ResourceRetirement()
                cleanup.record(startupFailure)
                cleanup.attempt { cleanup.rollback(startupFailure) }
                throw checkNotNull(cleanup.finishFailure())
            }
        }

        /**
         * Always run independent cleanup steps after [action] returns or throws, preserving fatal failures and interruption.
         *
         * SUPPRESSION-RATIONALE: [cleanup-boundary] Capture primary action failure (including Error)
         * so independent releases run and merge via CleanupFailures.
         */
        @Suppress("TooGenericExceptionCaught")
        public fun <T> runWithCleanup(
            action: () -> T,
            cleanup: ResourceRetirement.() -> Unit,
        ): T {
            val result =
                try {
                    action()
                } catch (actionFailure: Throwable) {
                    val retirement = ResourceRetirement()
                    retirement.record(actionFailure)
                    retirement.attempt { retirement.cleanup() }
                    throw checkNotNull(retirement.finishFailure())
                }
            val retirement = ResourceRetirement()
            retirement.attempt { retirement.cleanup() }
            retirement.finish()
            return result
        }
    }

    private var interrupted = Thread.interrupted()
    public var failure: Throwable? = null
        private set

    // SUPPRESSION-RATIONALE: [cleanup-boundary] Folds every retirement step failure so fatal Errors override non-fatal cleanup failures.
    @Suppress("TooGenericExceptionCaught")
    public fun attempt(action: () -> Unit) {
        try {
            action()
        } catch (expectedCleanupFailure: Throwable) {
            record(expectedCleanupFailure)
        }
    }

    public fun record(next: Throwable) {
        if (next is InterruptedException) {
            interrupted = true
            Thread.interrupted()
        }
        failure = CleanupFailures.merge(failure, next)
    }

    public fun finish() {
        finishFailure()?.let { throw it }
    }

    public fun finishFailure(): Throwable? {
        if (interrupted) {
            interrupted = false
            Thread.currentThread().interrupt()
        }
        return failure
    }
}
