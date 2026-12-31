package dev.mazewall.platform.fd

import dev.mazewall.platform.lifecycle.MazewallInternal

/**
 * Non-inline failure capture and folding boundary for Mazewall modules.
 *
 * Unlike [ResourceRetirement], this helper never clears or restores `Thread.interrupted()`.
 * Keep methods non-inline so bytecode ArchUnit audits centralize generic catches here.
 */
@MazewallInternal
public object FailureBoundary {
    @Suppress("TooGenericExceptionCaught") // SUPPRESSION-RATIONALE: [cleanup-boundary] Retain every Throwable (incl. Error) without mutating thread interrupt state.
    public fun captureThrowable(action: () -> Unit): Throwable? =
        try {
            action()
            null
        } catch (failure: Throwable) {
            failure
        }

    @Suppress("TooGenericExceptionCaught") // SUPPRESSION-RATIONALE: [cleanup-boundary] Fold every Throwable fatal-first without mutating thread interrupt state.
    public fun foldFailure(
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
    public fun <T> runCatchingAll(
        action: () -> T,
        onFailure: (Throwable) -> T,
    ): T =
        try {
            action()
        } catch (failure: Throwable) {
            onFailure(failure)
        }

    @Suppress("TooGenericExceptionCaught") // SUPPRESSION-RATIONALE: [host-boundary] Capture non-fatal Exception while letting JVM Error propagate unwrapped.
    public fun captureNonFatal(action: () -> Unit): Exception? =
        try {
            action()
            null
        } catch (failure: Exception) {
            failure
        }

    @Suppress("TooGenericExceptionCaught") // SUPPRESSION-RATIONALE: [host-boundary] Route non-fatal Exception through explicit boundary handling while letting JVM Error propagate unwrapped.
    public fun <T> runCatchingNonFatal(
        action: () -> T,
        onFailure: (Exception) -> T,
    ): T =
        try {
            action()
        } catch (failure: Exception) {
            onFailure(failure)
        }
}
