package dev.mazewall.kernelhound.internal.testing

// @ref: docs/architecture/proposal-testing-profiler.md

/**
 * Pure, closed decision model for `RuntimeScopeCoordinator` ownership checks,
 * mode updates, and strict FIFO head-waiter handoff.
 */
internal sealed interface ScopeAcquireDecision {
    data object Granted : ScopeAcquireDecision

    data object Reentrant : ScopeAcquireDecision

    data object EnqueueWaiter : ScopeAcquireDecision
}

internal sealed interface ScopeReleaseDecision {
    data object KeptOwned : ScopeReleaseDecision

    data object ReleasedIdle : ScopeReleaseDecision

    data object HandoffToHeadWaiter : ScopeReleaseDecision
}

internal sealed interface ScopeModeUpdateDecision {
    data object UpdateTopFrame : ScopeModeUpdateDecision

    data class Rejected(
        val reason: String,
    ) : ScopeModeUpdateDecision
}

internal sealed interface ScopeLifecycle {
    data object Active : ScopeLifecycle

    data object Closing : ScopeLifecycle

    data object Closed : ScopeLifecycle
}

internal object ScopeCoordinatorMachine {
    fun evaluateAcquire(
        ownerThreadId: Long?,
        currentThreadId: Long,
        hasWaiters: Boolean,
    ): ScopeAcquireDecision =
        when {
            ownerThreadId == null && !hasWaiters -> ScopeAcquireDecision.Granted
            ownerThreadId == currentThreadId -> ScopeAcquireDecision.Reentrant
            else -> ScopeAcquireDecision.EnqueueWaiter
        }

    fun evaluateRelease(
        stackEmpty: Boolean,
        ownerMatchesCurrent: Boolean,
        hasWaiters: Boolean,
    ): ScopeReleaseDecision =
        when {
            !stackEmpty || !ownerMatchesCurrent -> ScopeReleaseDecision.KeptOwned
            hasWaiters -> ScopeReleaseDecision.HandoffToHeadWaiter
            else -> ScopeReleaseDecision.ReleasedIdle
        }

    fun evaluateUpdateMode(
        ownerThreadName: String?,
        ownerMatchesCurrent: Boolean,
        currentThreadName: String,
        hasTopFrame: Boolean,
    ): ScopeModeUpdateDecision =
        when {
            !ownerMatchesCurrent ->
                ScopeModeUpdateDecision.Rejected(
                    "Cannot call updateCurrentScopeMode() without owning RuntimeScopeCoordinator " +
                        "(current='$currentThreadName', owner='${ownerThreadName ?: "none"}').",
                )
            !hasTopFrame ->
                ScopeModeUpdateDecision.Rejected(
                    "Cannot call updateCurrentScopeMode() with no active scope frame (current='$currentThreadName').",
                )
            else -> ScopeModeUpdateDecision.UpdateTopFrame
        }
}
