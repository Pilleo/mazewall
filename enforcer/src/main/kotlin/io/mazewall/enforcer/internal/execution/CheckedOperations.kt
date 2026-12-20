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

internal data class CheckedBootstrapOrigin(
    val preparation: ScopingPreparation,
    val producer: Thread,
)

internal class RuntimeScopingState {
    var preparation: ScopingPreparation? = null
    var checkedOrigin: CheckedBootstrapOrigin? = null
    var checkedClaimed = false

    @Volatile var checkedAttachPhase: CheckedAttachPhase = CheckedAttachPhase.Awaiting

    val checkedRawOwner: InstallationOwner?
        get() = (checkedAttachPhase as? CheckedAttachPhase.RawRetained)?.rawOwner

    @Volatile var checkedRawFailure: Throwable? = null

    @Volatile var checkedAttachmentFailure: Throwable? = null

    @Volatile var checkedNotificationFailure: Throwable? = null
    var checkedUnknown = false
}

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

    @Suppress("TooGenericExceptionCaught") // SUPPRESSION-RATIONALE: [cleanup-boundary] Record native reserve failure (incl. IE/Error) as checkedUnknown before rethrowing.
    private fun reserveCheckedOwner(
        preparation: ScopingPreparation,
        contexts: NativeStackContexts,
        capacity: WorkerCapacity,
    ): LiveSetup<InstallationOwner> {
        val result = try {
            contexts.reserve(capacity)
        } catch (failure: InterruptedException) {
            synchronized(shared.lock) {
                if (shared.scoping.checkedRawFailure == null) shared.scoping.checkedRawFailure = failure
                shared.scoping.checkedUnknown = true
            }
            Thread.currentThread().interrupt()
            throw failure
        } catch (failure: Throwable) {
            synchronized(shared.lock) {
                if (shared.scoping.checkedRawFailure == null) shared.scoping.checkedRawFailure = failure
                shared.scoping.checkedUnknown = true
            }
            throw failure
        }
        if (result is LiveSetup.Ready) {
            validatePublishedOwner(preparation, result.value, contexts)
        }
        return result
    }

    private fun validatePublishedOwner(
        preparation: ScopingPreparation,
        owner: InstallationOwner,
        contexts: NativeStackContexts,
    ) {
        synchronized(shared.lock) {
            val scoping = shared.scoping
            scoping.checkedAttachPhase = CheckedAttachPhase.RawRetained(owner)
            val origin = scoping.checkedOrigin
            val originMatches =
                origin != null &&
                    origin.preparation === preparation &&
                    scoping.preparation === preparation &&
                    origin.producer === Thread.currentThread()
            val ownerMatches = scoping.checkedClaimed && !scoping.checkedUnknown && owner.capability === contexts
            if (!originMatches || !ownerMatches) {
                val failure = IllegalStateException("Published checked scoping owner failed validation")
                if (scoping.checkedAttachmentFailure == null) scoping.checkedAttachmentFailure = failure
                scoping.checkedUnknown = true
                throw failure
            }
        }
    }

    @Suppress("TooGenericExceptionCaught") // SUPPRESSION-RATIONALE: [cleanup-boundary] Record transition/notification failures (incl. Error) while keeping checkedUnknown.
    override fun abandon(
        preparation: ScopingPreparation,
        cause: Throwable?,
        beforeNotification: () -> Unit,
    ) {
        val proceed = synchronized(shared.lock) {
            if (!prepareCheckedAbandonGuards(shared, preparation, cause)) return@synchronized false
            try {
                val effects = transitionScoping(shared.scoping.preparation, preparation, ScopingPreparation.Event.ConstructionFailed(cause))
                check(effects.size == 1 && effects[0] === ScopingPreparation.Effect.Notify)
                shared.preparations--
                true
            } catch (failure: Throwable) {
                shared.scoping.checkedAttachmentFailure = shared.scoping.checkedAttachmentFailure ?: failure
                throw failure
            }
        }
        if (!proceed) return
        try {
            beforeNotification()
            check(preparation.constructionFinished.complete(Unit))
            synchronized(shared.lock) { shared.scoping.checkedUnknown = false }
        } catch (failure: Throwable) {
            synchronized(shared.lock) { if (shared.scoping.checkedNotificationFailure == null) shared.scoping.checkedNotificationFailure = failure }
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
                    shared.scoping.checkedClaimed = true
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
): Boolean {
    val scoping = shared.scoping
    val origin = scoping.checkedOrigin
    return origin != null &&
        origin.preparation === preparation &&
        scoping.preparation === preparation &&
        preparation.state is ScopingPreparation.State.Constructing &&
        origin.producer === Thread.currentThread()
}

private fun checkedAwaiting(shared: ManagedRuntime.RuntimeState): Boolean =
    !shared.scoping.checkedUnknown && shared.scoping.checkedRawOwner == null && shared.scoping.checkedAttachPhase === CheckedAttachPhase.Awaiting

private fun mayStartChecked(
    shared: ManagedRuntime.RuntimeState,
    preparation: ScopingPreparation,
): Boolean = shared.phase == ManagedRuntimePhase.Open && matchesCheckedActor(shared, preparation) && !shared.scoping.checkedClaimed && !shared.scoping.checkedUnknown

private fun stillOwnsChecked(
    shared: ManagedRuntime.RuntimeState,
    preparation: ScopingPreparation,
): Boolean = matchesCheckedActor(shared, preparation) && shared.preparations > 0 && shared.scoping.checkedClaimed && checkedAwaiting(shared)

private fun checkedShutdownRefusal(): LiveSetup.Refused = LiveSetup.Refused(LiveFailure(LiveFailureStatus.Stale, LiveFailureReason.Shutdown))

private fun prepareCheckedAbandonGuards(
    shared: ManagedRuntime.RuntimeState,
    preparation: ScopingPreparation,
    cause: Throwable?,
): Boolean {
    val scoping = shared.scoping
    val origin = scoping.checkedOrigin
    check(origin != null && origin.preparation === preparation && scoping.preparation === preparation && origin.producer === Thread.currentThread())
    if (scoping.checkedRawFailure == null) scoping.checkedRawFailure = cause
    val retainedRaw = scoping.checkedRawOwner != null || scoping.checkedAttachPhase is CheckedAttachPhase.RawRetained
    if (retainedRaw) {
        scoping.checkedUnknown = true
        return false
    }
    val settledOrUnknown = scoping.checkedUnknown || (preparation.state is ScopingPreparation.State.PreparedSettled && preparation.constructionFinished.isDone)
    if (settledOrUnknown) return false
    scoping.checkedUnknown = true
    return true
}
