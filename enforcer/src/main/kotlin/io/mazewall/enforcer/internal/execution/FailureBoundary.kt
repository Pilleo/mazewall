package io.mazewall.enforcer.internal.execution

import io.mazewall.platform.fd.CleanupFailures

/**
 * Non-inline failure capture and folding boundary for execution state machines.
 *
 * Unlike `ResourceRetirement`, this helper never clears or restores `Thread.interrupted()`.
 * Keep methods non-inline so bytecode ArchUnit audits centralize generic catches here.
 */
internal object FailureBoundary {
    @Suppress("TooGenericExceptionCaught") // SUPPRESSION-RATIONALE: [cleanup-boundary] Retain every Throwable (incl. Error) without mutating thread interrupt state.
    fun captureThrowable(action: () -> Unit): Throwable? =
        try {
            action()
            null
        } catch (failure: Throwable) {
            failure
        }

    @Suppress("TooGenericExceptionCaught") // SUPPRESSION-RATIONALE: [cleanup-boundary] Fold every Throwable fatal-first without mutating thread interrupt state.
    fun foldFailure(
        prior: Throwable?,
        action: () -> Unit,
    ): Throwable? =
        try {
            action()
            prior
        } catch (failure: Throwable) {
            CleanupFailures.merge(prior, failure)
        }

    @Suppress("TooGenericExceptionCaught") // SUPPRESSION-RATIONALE: [host-boundary] Route every Throwable through explicit boundary handling without swallowing Error.
    fun <T> runCatchingAll(
        action: () -> T,
        onFailure: (Throwable) -> T,
    ): T =
        try {
            action()
        } catch (failure: Throwable) {
            onFailure(failure)
        }
}
