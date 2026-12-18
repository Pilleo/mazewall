package io.mazewall.platform.fd

/** Local cleanup fold: attempt every independent release, then propagate failures, fatal first. */
internal class ResourceRetirement {
    companion object {
        /**
         * Preserve the startup failure unless rollback discovers a fatal failure.
         *
         * SUPPRESSION-RATIONALE: [cleanup-boundary] Capture primary failure so rollback always executes
         * and merges fatal Error precedence via CleanupFailures.
         */
        @Suppress("TooGenericExceptionCaught")
        fun <T> runWithRollback(
            action: () -> T,
            rollback: () -> Unit,
        ): T {
            return try {
                action()
            } catch (startupFailure: Throwable) {
                val cleanup = ResourceRetirement()
                cleanup.record(startupFailure)
                cleanup.attempt(rollback)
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
        fun <T> runWithCleanup(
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
    private var failure: Throwable? = null

    // SUPPRESSION-RATIONALE: [cleanup-boundary] Folds every retirement step failure so fatal Errors override non-fatal cleanup failures.
    @Suppress("TooGenericExceptionCaught")
    fun attempt(action: () -> Unit) {
        try {
            action()
        } catch (expectedCleanupFailure: Throwable) {
            record(expectedCleanupFailure)
        }
    }

    private fun record(next: Throwable) {
        if (next is InterruptedException) {
            interrupted = true
            Thread.interrupted()
        }
        failure = CleanupFailures.merge(failure, next)
    }

    fun finish() {
        finishFailure()?.let { throw it }
    }

    private fun finishFailure(): Throwable? {
        if (interrupted) Thread.currentThread().interrupt()
        return failure
    }
}
