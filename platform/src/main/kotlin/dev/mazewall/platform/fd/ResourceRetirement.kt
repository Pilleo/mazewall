package dev.mazewall.platform.fd

import dev.mazewall.platform.engine.NativeFileSystem
import dev.mazewall.platform.lifecycle.MazewallInternal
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

    /** Registers [resource] for LIFO retirement on rollback (or [closeAll]) and returns it. */
    public fun <T : Retireable> bindRetireable(resource: T): T {
        cleanups.add(resource::retire)
        return resource
    }

    /** Registers an owned [FileDescriptor] for LIFO close via [fs] if it is still live for I/O. */
    public fun <R : FileDescriptorRole> bindFd(
        fd: FileDescriptor<R, FdState.Open, FdOwnership.Owned>,
        fs: NativeFileSystem,
    ): FileDescriptor<R, FdState.Open, FdOwnership.Owned> {
        cleanups.add {
            if (fd.isLiveForIo()) {
                val result = fs.close(fd)
                fd.markClosed()
                result.getOrThrow("close bound descriptor")
            }
        }
        return fd
    }

    /** Registers an arbitrary cleanup action for LIFO execution on rollback (or [closeAll]). */
    public fun bindCleanup(cleanup: () -> Unit) {
        cleanups.add(cleanup)
    }

    /** Runs every registered cleanup in reverse LIFO order, merging failures fatal-first. */
    public fun closeAll() {
        rollbackMerging(primary = null)
    }

    internal fun rollbackMerging(primary: Throwable?) {
        val retirement = ResourceRetirement()
        if (primary != null) {
            retirement.record(primary)
        }
        for (index in cleanups.lastIndex downTo 0) {
            retirement.attempt(cleanups[index])
        }
        val merged = retirement.finishFailure()
        if (merged != null && merged !== primary) {
            throw merged
        }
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
         * Configures [resource] and returns it; if [configure] throws, retires [resource]
         * and merges any cleanup failure fatal-first via [CleanupFailures].
         */
        public fun <T : Retireable> applyOrRetire(
            resource: T,
            configure: (T) -> Unit,
        ): T =
            runWithRollback(
                action = {
                    configure(resource)
                    resource
                },
                rollback = { resource.retire() },
            )

        /**
         * Executes [block] inside a [RollbackScope]. If [block] does not complete normally, all
         * bound resources are closed in reverse LIFO order and merged fatal-first.
         * Intentionally non-inline to forbid non-local returns and avoid copying catch bytecode into callers.
         *
         * SUPPRESSION-RATIONALE: [cleanup-boundary] Capture primary failure so rollback always executes
         * and merges fatal Error precedence via CleanupFailures.
         */
        @Suppress("TooGenericExceptionCaught")
        public fun <T> transaction(block: RollbackScope.() -> T): T {
            val scope = RollbackScope()
            var committed = false
            var primary: Throwable? = null
            try {
                val result = scope.block()
                committed = true
                return result
            } catch (failure: Throwable) {
                primary = failure
                throw failure
            } finally {
                if (!committed) {
                    scope.rollbackMerging(primary)
                }
            }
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

        /** Retires every non-null resource independently, preserving fatal-first failure precedence. */
        public fun retireAll(vararg resources: Retireable?) {
            val retirement = ResourceRetirement()
            for (resource in resources) {
                if (resource != null) {
                    retirement.attempt(resource::retire)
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

        /**
         * Retires [resource] in an inline `finally` boundary, merging failures fatal-first against [primary].
         *
         * SUPPRESSION-RATIONALE: [cleanup-boundary] Preserves primary failure and promotes fatal retire Error via CleanupFailures.merge.
         */
        @PublishedApi
        @Suppress("TooGenericExceptionCaught")
        internal fun retireMerging(
            resource: Retireable,
            primary: Throwable?,
        ) {
            val retireFailure =
                try {
                    resource.retire()
                    null
                } catch (caught: Throwable) {
                    caught
                }
            if (retireFailure != null) {
                if (primary != null) {
                    val merged = CleanupFailures.merge(primary, retireFailure)
                    if (merged !== primary) throw merged
                } else {
                    throw retireFailure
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
