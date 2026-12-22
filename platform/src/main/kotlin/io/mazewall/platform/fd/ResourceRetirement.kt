package io.mazewall.platform.fd

import io.mazewall.platform.lifecycle.MazewallInternal
import java.io.Closeable
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Rollback-safe builder scope for linear, pre-commit multi-step startup factories.
 *
 * Do NOT force onto retryable or multi-owner lifecycles (see `.agents/CODE_QUALITY.md`).
 */
@MazewallInternal
public class RollbackScope internal constructor() {
    private val cleanups = ArrayList<() -> Unit>()

    /** Registers [resource] for LIFO close on rollback (or [closeAll]) and returns it. */
    public fun <T : AutoCloseable> bind(resource: T): T {
        cleanups.add(resource::close)
        return resource
    }

    /** Registers an arbitrary cleanup action for LIFO execution on rollback (or [closeAll]). */
    public fun bindCleanup(cleanup: () -> Unit) {
        cleanups.add(cleanup)
    }

    /** Runs every registered cleanup in reverse LIFO order, merging failures fatal-first. */
    public fun closeAll() {
        val retirement = ResourceRetirement()
        for (index in cleanups.lastIndex downTo 0) {
            retirement.attempt(cleanups[index])
        }
        retirement.finish()
    }

    /** Returns an idempotent [Closeable] that invokes [closeAll] at most once. */
    public fun asCloseable(): Closeable {
        val closed = AtomicBoolean(false)
        return Closeable {
            if (closed.compareAndSet(false, true)) {
                closeAll()
            }
        }
    }
}

/** Local cleanup fold: attempt every independent release, then propagate failures, fatal first. */
@MazewallInternal
public class ResourceRetirement {
    @MazewallInternal
    public companion object {
        /**
         * Configures [resource] and returns it; if [configure] throws, closes [resource]
         * and merges any cleanup failure fatal-first via [CleanupFailures].
         */
        public fun <T : AutoCloseable> applyOrClose(
            resource: T,
            configure: (T) -> Unit,
        ): T =
            runWithRollback(
                action = {
                    configure(resource)
                    resource
                },
                rollback = { resource.close() },
            )

        /**
         * Executes [block] inside a [RollbackScope]. If [block] throws any [Throwable], all
         * bound resources are closed in reverse LIFO order and merged fatal-first.
         * If [block] succeeds, rollback is disarmed and the return value is preserved.
         */
        public fun <T> transaction(block: RollbackScope.() -> T): T {
            val scope = RollbackScope()
            return runWithFailureRollback(
                action = { scope.block() },
                rollback = { attempt { scope.closeAll() } },
            )
        }

        /** Closes every non-null resource independently, preserving fatal-first failure precedence. */
        public fun closeAll(vararg resources: AutoCloseable?) {
            val retirement = ResourceRetirement()
            for (resource in resources) {
                if (resource != null) {
                    retirement.attempt(resource::close)
                }
            }
            retirement.finish()
        }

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

        /**
         * Closes [resource] in an inline `finally` boundary, merging failures fatal-first against [primary].
         *
         * SUPPRESSION-RATIONALE: [cleanup-boundary] Preserves primary failure and promotes fatal close Error via CleanupFailures.merge.
         */
        @PublishedApi
        @Suppress("TooGenericExceptionCaught")
        internal fun closeMerging(
            resource: AutoCloseable,
            primary: Throwable?,
        ) {
            val closeFailure =
                try {
                    resource.close()
                    null
                } catch (caught: Throwable) {
                    caught
                }
            if (closeFailure != null) {
                if (primary != null) {
                    val merged = CleanupFailures.merge(primary, closeFailure)
                    if (merged !== primary) throw merged
                } else {
                    throw closeFailure
                }
            }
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
