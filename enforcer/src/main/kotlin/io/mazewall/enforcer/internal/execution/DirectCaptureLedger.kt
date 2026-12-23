package io.mazewall.enforcer.internal.execution

import io.mazewall.enforcer.api.execution.PreparedOperationResources
import io.mazewall.enforcer.api.execution.PreparedResolutionRetirement
import java.util.concurrent.CountDownLatch

internal sealed interface ValidationBarrier {
    val count: Int get() = 0

    data object Idle : ValidationBarrier

    data class Active(
        override val count: Int,
        val quiescent: CountDownLatch,
    ) : ValidationBarrier

    fun enter(): ValidationBarrier =
        when (this) {
            Idle -> Active(1, CountDownLatch(1))
            is Active -> Active(count + 1, quiescent)
        }

    fun exit(): ValidationBarrier =
        when (this) {
            Idle -> Idle
            is Active -> {
                if (count <= 1) {
                    quiescent.countDown()
                    Idle
                } else {
                    Active(count - 1, quiescent)
                }
            }
        }

    fun latchOrNull(): CountDownLatch? = (this as? Active)?.quiescent
}

internal data class DirectCaptureLedger(
    val history: Throwable? = null,
    val deliveredResolveError: Error? = null,
    val deliveredCleanupError: Error? = null,
    val retainedCleanupFailure: Throwable? = null,
    val retainedPreviousHistory: Throwable? = null,
)

internal class ClaimActor(
    val thread: Thread,
    val permit: DirectClaimPermit,
)

internal fun matchesValidatedClaim(
    validated: ClaimActor,
    permit: DirectClaimPermit,
): Boolean = validated.thread === Thread.currentThread() && validated.permit === permit

internal fun retirementSnapshotFrom(
    observedPhase: DirectResolutionCapture.Phase,
    saved: Throwable?,
): PreparedResolutionRetirement =
    when (observedPhase) {
        is DirectResolutionCapture.Phase.Claimed -> PreparedResolutionRetirement.Transferred(saved)
        is DirectResolutionCapture.Phase.Retiring -> if (observedPhase.claim != null) PreparedResolutionRetirement.Transferred(saved) else PreparedResolutionRetirement.Pending(saved)
        is DirectResolutionCapture.Phase.Complete -> if (observedPhase.transferred) PreparedResolutionRetirement.Transferred(saved) else PreparedResolutionRetirement.Complete(saved)
        is DirectResolutionCapture.Phase.Unknown -> if (observedPhase.transferred) PreparedResolutionRetirement.Transferred(saved) else PreparedResolutionRetirement.Unknown(checkNotNull(saved))
        DirectResolutionCapture.Phase.New,
        is DirectResolutionCapture.Phase.Resolving,
        DirectResolutionCapture.Phase.RetainedSlots,
        is DirectResolutionCapture.Phase.Retained,
        -> PreparedResolutionRetirement.Pending(saved)
    }

internal fun validationCaptureFor(
    current: DirectResolutionCapture.Phase,
    result: PreparedOperationResources,
): DirectResolutionCapture.Captured? =
    when (current) {
        is DirectResolutionCapture.Phase.Retained -> if (!current.retirementRequested && current.associated === result) current.captured else null
        is DirectResolutionCapture.Phase.Claimed -> if (!current.retirementReserved && current.associated === result) current.captured else null
        DirectResolutionCapture.Phase.New,
        is DirectResolutionCapture.Phase.Resolving,
        DirectResolutionCapture.Phase.RetainedSlots,
        is DirectResolutionCapture.Phase.Retiring,
        is DirectResolutionCapture.Phase.Complete,
        is DirectResolutionCapture.Phase.Unknown,
        -> null
    }

internal fun reserveRetainedRetirement(
    current: DirectResolutionCapture.Phase.Retained,
    validators: Int,
    history: Throwable?,
    enterRetiring: () -> Unit,
): DirectResolutionCapture.Retirement.Pending? =
    if (validators != 0) {
        current.retirementRequested = true
        DirectResolutionCapture.Retirement.Pending(history)
    } else {
        enterRetiring()
        null
    }
