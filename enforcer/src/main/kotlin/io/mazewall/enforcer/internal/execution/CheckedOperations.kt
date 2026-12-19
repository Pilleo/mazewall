package io.mazewall.enforcer.internal.execution

import io.mazewall.enforcer.api.execution.ManagedRuntime
import io.mazewall.enforcer.internal.supervisor.SupervisorContext
import io.mazewall.ffi.enforcer.internal.CheckedBootstrapAssociation
import io.mazewall.ffi.enforcer.internal.CheckedBootstrapRequest
import io.mazewall.ffi.enforcer.internal.TrustedHelperAdmission
import io.mazewall.platform.engine.InstallationOwner
import io.mazewall.platform.engine.LiveFailure
import io.mazewall.platform.engine.LiveFailureReason
import io.mazewall.platform.engine.LiveFailureStatus
import io.mazewall.platform.engine.LiveSetup
import io.mazewall.platform.engine.NativeStackContexts
import io.mazewall.platform.engine.WorkerCapacity

internal sealed interface CheckedAttachPhase {
    data object Awaiting : CheckedAttachPhase

    data class RawRetained(
        val rawOwner: InstallationOwner,
    ) : CheckedAttachPhase

    data object ReducerAttached : CheckedAttachPhase
}

internal sealed interface CheckedOperations {
    fun helperAdmission(): TrustedHelperAdmission?

    fun helperContext(): SupervisorContext?

    fun reserve(
        preparation: ScopingPreparation,
        request: CheckedBootstrapRequest,
        capacity: WorkerCapacity,
        beforeClaim: () -> Unit,
        afterClaim: () -> Unit,
    ): LiveSetup<InstallationOwner>

    fun abandon(
        preparation: ScopingPreparation,
        cause: Throwable?,
        beforeNotification: () -> Unit,
    )
}

internal class CheckedOperationsImpl(
    private val owner: ManagedRuntime,
    private val shared: ManagedRuntime.RuntimeState,
    private val association: CheckedBootstrapAssociation,
    private val permit: RuntimeOperationsPermit,
) : CheckedOperations {
    init {
        check(owner.matchesOriginalState(shared, null, permit))
    }

    override fun helperAdmission(): TrustedHelperAdmission? = association.helperAdmission

    override fun helperContext(): SupervisorContext? = association.helperContext

    override fun reserve(
        preparation: ScopingPreparation,
        request: CheckedBootstrapRequest,
        capacity: WorkerCapacity,
        beforeClaim: () -> Unit,
        afterClaim: () -> Unit,
    ): LiveSetup<InstallationOwner> = reserveCheckedScopingFlow(shared, association, preparation, request, capacity, beforeClaim, afterClaim, ::reserveCheckedOwner)

    @Suppress("TooGenericExceptionCaught") // An ambiguous Reserve is retained and never replayed.
    private fun reserveCheckedOwner(
        preparation: ScopingPreparation,
        contexts: NativeStackContexts,
        capacity: WorkerCapacity,
    ): LiveSetup<InstallationOwner> {
        val result = try {
            contexts.reserve(capacity)
        } catch (failure: InterruptedException) {
            synchronized(shared.lock) {
                if (shared.checkedRawFailure == null) shared.checkedRawFailure = failure
                shared.checkedUnknown = true
            }
            Thread.currentThread().interrupt()
            throw failure
        } catch (failure: Throwable) {
            synchronized(shared.lock) {
                if (shared.checkedRawFailure == null) shared.checkedRawFailure = failure
                shared.checkedUnknown = true
            }
            throw failure
        }
        if (result is LiveSetup.Ready) {
            validatePublishedOwner(preparation, result.value, contexts)
        }
        return result
    }

    @Suppress("TooGenericExceptionCaught") // Preserve the exact post-publication attachment failure.
    private fun validatePublishedOwner(
        preparation: ScopingPreparation,
        owner: InstallationOwner,
        contexts: NativeStackContexts,
    ) {
        synchronized(shared.lock) {
            shared.checkedAttachPhase = CheckedAttachPhase.RawRetained(owner)
            try {
                check(shared.checkedPreparation === preparation && shared.scopingPreparation === preparation && shared.checkedProducer === Thread.currentThread())
                check(shared.checkedClaimed && !shared.checkedUnknown && owner.capability === contexts)
            } catch (failure: Throwable) {
                if (shared.checkedAttachmentFailure == null) shared.checkedAttachmentFailure = failure
                shared.checkedUnknown = true
                throw failure
            }
        }
    }

    @Suppress("TooGenericExceptionCaught") // Preserve the original failure and keep uncertain construction counted.
    override fun abandon(
        preparation: ScopingPreparation,
        cause: Throwable?,
        beforeNotification: () -> Unit,
    ) {
        val proceed = synchronized(shared.lock) {
            if (!prepareCheckedAbandonGuards(shared, preparation, cause)) return@synchronized false
            try {
                val effects = transitionScoping(shared.scopingPreparation, preparation, ScopingPreparation.Event.ConstructionFailed(cause))
                check(effects.size == 1 && effects[0] === ScopingPreparation.Effect.Notify)
                shared.preparations--
                true
            } catch (failure: Throwable) {
                shared.checkedAttachmentFailure = shared.checkedAttachmentFailure ?: failure
                throw failure
            }
        }
        if (!proceed) return
        try {
            beforeNotification()
            check(preparation.constructionFinished.complete(Unit))
            synchronized(shared.lock) { shared.checkedUnknown = false }
        } catch (failure: Throwable) {
            synchronized(shared.lock) { if (shared.checkedNotificationFailure == null) shared.checkedNotificationFailure = failure }
            throw failure
        }
    }
}

private fun reserveCheckedScopingFlow(
    shared: ManagedRuntime.RuntimeState,
    association: CheckedBootstrapAssociation,
    preparation: ScopingPreparation,
    request: CheckedBootstrapRequest,
    capacity: WorkerCapacity,
    beforeClaim: () -> Unit,
    afterClaim: () -> Unit,
    reserveOwner: (ScopingPreparation, NativeStackContexts, WorkerCapacity) -> LiveSetup<InstallationOwner>,
): LiveSetup<InstallationOwner> {
    if (!synchronized(shared.lock) { mayStartChecked(shared, preparation) }) return checkedShutdownRefusal()
    return when (val checked = association.revalidate(request, preparation.environment.native)) {
        is LiveSetup.Refused -> checked
        is LiveSetup.Ready -> {
            beforeClaim()
            val claimed = synchronized(shared.lock) {
                if (mayStartChecked(shared, preparation) && checkedAwaiting(shared)) {
                    shared.checkedClaimed = true
                    true
                } else {
                    false
                }
            }
            if (!claimed) return checkedShutdownRefusal()
            afterClaim()
            if (synchronized(shared.lock) { stillOwnsChecked(shared, preparation) }) {
                reserveOwner(preparation, checked.value, capacity)
            } else {
                checkedShutdownRefusal()
            }
        }
    }
}

private fun matchesCheckedActor(
    shared: ManagedRuntime.RuntimeState,
    preparation: ScopingPreparation,
): Boolean =
    shared.checkedPreparation === preparation &&
        shared.scopingPreparation === preparation &&
        preparation.state is ScopingPreparation.State.Constructing &&
        shared.checkedProducer === Thread.currentThread()

private fun checkedAwaiting(shared: ManagedRuntime.RuntimeState): Boolean = !shared.checkedUnknown && shared.checkedRawOwner == null && shared.checkedAttachPhase === CheckedAttachPhase.Awaiting

private fun mayStartChecked(
    shared: ManagedRuntime.RuntimeState,
    preparation: ScopingPreparation,
): Boolean = shared.phase == ManagedRuntimePhase.Open && matchesCheckedActor(shared, preparation) && !shared.checkedClaimed && !shared.checkedUnknown

private fun stillOwnsChecked(
    shared: ManagedRuntime.RuntimeState,
    preparation: ScopingPreparation,
): Boolean = matchesCheckedActor(shared, preparation) && shared.preparations > 0 && shared.checkedClaimed && checkedAwaiting(shared)

private fun checkedShutdownRefusal(): LiveSetup.Refused = LiveSetup.Refused(LiveFailure(LiveFailureStatus.Stale, LiveFailureReason.Shutdown))

private fun prepareCheckedAbandonGuards(
    shared: ManagedRuntime.RuntimeState,
    preparation: ScopingPreparation,
    cause: Throwable?,
): Boolean {
    check(shared.checkedPreparation === preparation && shared.scopingPreparation === preparation && shared.checkedProducer === Thread.currentThread())
    if (shared.checkedRawFailure == null) shared.checkedRawFailure = cause
    val retainedRaw = shared.checkedRawOwner != null || shared.checkedAttachPhase is CheckedAttachPhase.RawRetained
    if (retainedRaw) {
        shared.checkedUnknown = true
        return false
    }
    val settledOrUnknown = shared.checkedUnknown || (preparation.state is ScopingPreparation.State.PreparedSettled && preparation.constructionFinished.isDone)
    if (settledOrUnknown) return false
    shared.checkedUnknown = true
    return true
}
