package io.mazewall.enforcer.internal.execution

import io.mazewall.landlock.PreparedLandlock
import java.util.concurrent.FutureTask

internal sealed interface LegacyStep {
    data object NotAttempted : LegacyStep

    data object InFlight : LegacyStep

    data object Complete : LegacyStep

    data object Unknown : LegacyStep
}

internal sealed interface LegacyWaiter {
    data object Waiting : LegacyWaiter

    data object Delivered : LegacyWaiter

    data object Abandoned : LegacyWaiter
}

internal sealed interface LegacySweepState {
    val epoch: Long
    val taskOrNull: FutureTask<Unit>? get() = null

    data class Idle(
        override val epoch: Long = 0L,
    ) : LegacySweepState

    data class Scheduled(
        override val taskOrNull: FutureTask<Unit>,
        override val epoch: Long,
    ) : LegacySweepState
}

internal data class LegacyLifecycleState(
    val waiter: LegacyWaiter = LegacyWaiter.Waiting,
    val started: Boolean = false,
    val rollbackRequested: Boolean = false,
    val pendingDomain: OwnedDomain? = null,
    val reservedGeneration: Long = 0L,
)

internal data class LegacyRulesetState(
    val landlock: PreparedLandlock? = null,
    val hasRuleset: Boolean = false,
    val rulesetStep: LegacyStep = LegacyStep.NotAttempted,
    val resourcesStep: LegacyStep = LegacyStep.NotAttempted,
    val initialCleanup: Boolean = true,
)

internal data class LegacyFailureState(
    val failure: Throwable? = null,
    val rawCleanupFailure: Throwable? = null,
    val rawProofFailure: Throwable? = null,
    val rawMetadataFailure: Throwable? = null,
    val historyBlocked: Boolean = false,
    val cleanupFailed: Boolean = false,
) {
    fun isReadyForCleanup(): Boolean = !historyBlocked && rawCleanupFailure == null && rawProofFailure == null && rawMetadataFailure == null

    fun withStageFailure(
        problem: Throwable?,
        metadata: Boolean,
    ): LegacyFailureState {
        if (problem == null) return if (metadata) copy(historyBlocked = true) else this
        return if (metadata) {
            copy(rawMetadataFailure = problem, historyBlocked = true)
        } else {
            copy(rawCleanupFailure = problem, cleanupFailed = true)
        }
    }

    fun clearTransientIfUnblocked(): LegacyFailureState? = if (historyBlocked) null else copy(rawCleanupFailure = null, rawProofFailure = null)
}
