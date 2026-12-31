package dev.mazewall.portal.internal
import java.util.UUID

internal sealed interface PortalIsolatedLauncherSessionState {
    data object AwaitingRequest : PortalIsolatedLauncherSessionState

    data class Preparing(
        val requestDigest: String,
    ) : PortalIsolatedLauncherSessionState

    data class Prepared(
        val launchId: UUID,
    ) : PortalIsolatedLauncherSessionState

    data class HandedOff(
        val launchId: UUID,
    ) : PortalIsolatedLauncherSessionState

    data object Retiring : PortalIsolatedLauncherSessionState

    data object Retired : PortalIsolatedLauncherSessionState
}

internal sealed interface PortalIsolatedLauncherSessionEvent {
    data class RequestAuthenticated(
        val requestDigest: String,
    ) : PortalIsolatedLauncherSessionEvent

    data class WorkerPrepared(
        val launchId: UUID,
    ) : PortalIsolatedLauncherSessionEvent

    data object HandoffDelivered : PortalIsolatedLauncherSessionEvent

    data object ControlClosed : PortalIsolatedLauncherSessionEvent

    data object WorkerRetired : PortalIsolatedLauncherSessionEvent

    data class Failed(
        val reason: String,
    ) : PortalIsolatedLauncherSessionEvent
}

internal enum class PortalIsolatedLauncherSessionEffect {
    PrepareWorker,
    DeliverHandoff,
    AwaitControlClose,
    RetireWorker,
    ReleaseCredential,
}

internal sealed interface PortalIsolatedLauncherSessionTransition {
    data class Advanced(
        val state: PortalIsolatedLauncherSessionState,
        val effects: List<PortalIsolatedLauncherSessionEffect>,
    ) : PortalIsolatedLauncherSessionTransition

    data class ProtocolViolation(
        val reason: String,
    ) : PortalIsolatedLauncherSessionTransition
}

internal fun PortalIsolatedLauncherSessionTransition.requireAdvanced(): PortalIsolatedLauncherSessionTransition.Advanced =
    when (this) {
        is PortalIsolatedLauncherSessionTransition.Advanced -> this
        is PortalIsolatedLauncherSessionTransition.ProtocolViolation -> error(reason)
    }

internal object PortalIsolatedLauncherSessionMachine {
    fun evaluate(
        state: PortalIsolatedLauncherSessionState,
        event: PortalIsolatedLauncherSessionEvent,
    ): PortalIsolatedLauncherSessionTransition =
        when (state) {
            PortalIsolatedLauncherSessionState.AwaitingRequest -> awaitingRequest(event)
            is PortalIsolatedLauncherSessionState.Preparing -> preparing(state, event)
            is PortalIsolatedLauncherSessionState.Prepared -> prepared(state, event)
            is PortalIsolatedLauncherSessionState.HandedOff -> handedOff(state, event)
            PortalIsolatedLauncherSessionState.Retiring -> retiring(event)
            PortalIsolatedLauncherSessionState.Retired -> violation(state, event)
        }

    private fun awaitingRequest(event: PortalIsolatedLauncherSessionEvent): PortalIsolatedLauncherSessionTransition =
        when (event) {
            is PortalIsolatedLauncherSessionEvent.RequestAuthenticated ->
                advanced(
                    PortalIsolatedLauncherSessionState.Preparing(event.requestDigest),
                    PortalIsolatedLauncherSessionEffect.PrepareWorker,
                )
            is PortalIsolatedLauncherSessionEvent.Failed -> retiring()
            is PortalIsolatedLauncherSessionEvent.WorkerPrepared,
            PortalIsolatedLauncherSessionEvent.HandoffDelivered,
            PortalIsolatedLauncherSessionEvent.ControlClosed,
            PortalIsolatedLauncherSessionEvent.WorkerRetired,
            -> violation(PortalIsolatedLauncherSessionState.AwaitingRequest, event)
        }

    private fun preparing(
        state: PortalIsolatedLauncherSessionState.Preparing,
        event: PortalIsolatedLauncherSessionEvent,
    ): PortalIsolatedLauncherSessionTransition =
        when (event) {
            is PortalIsolatedLauncherSessionEvent.WorkerPrepared ->
                advanced(
                    PortalIsolatedLauncherSessionState.Prepared(event.launchId),
                    PortalIsolatedLauncherSessionEffect.DeliverHandoff,
                )
            PortalIsolatedLauncherSessionEvent.ControlClosed,
            is PortalIsolatedLauncherSessionEvent.Failed,
            -> retiring()
            is PortalIsolatedLauncherSessionEvent.RequestAuthenticated,
            PortalIsolatedLauncherSessionEvent.HandoffDelivered,
            PortalIsolatedLauncherSessionEvent.WorkerRetired,
            -> violation(state, event)
        }

    private fun prepared(
        state: PortalIsolatedLauncherSessionState.Prepared,
        event: PortalIsolatedLauncherSessionEvent,
    ): PortalIsolatedLauncherSessionTransition =
        when (event) {
            PortalIsolatedLauncherSessionEvent.HandoffDelivered ->
                advanced(
                    PortalIsolatedLauncherSessionState.HandedOff(state.launchId),
                    PortalIsolatedLauncherSessionEffect.AwaitControlClose,
                )
            PortalIsolatedLauncherSessionEvent.ControlClosed,
            is PortalIsolatedLauncherSessionEvent.Failed,
            -> retiring()
            is PortalIsolatedLauncherSessionEvent.RequestAuthenticated,
            is PortalIsolatedLauncherSessionEvent.WorkerPrepared,
            PortalIsolatedLauncherSessionEvent.WorkerRetired,
            -> violation(state, event)
        }

    private fun handedOff(
        state: PortalIsolatedLauncherSessionState.HandedOff,
        event: PortalIsolatedLauncherSessionEvent,
    ): PortalIsolatedLauncherSessionTransition =
        when (event) {
            PortalIsolatedLauncherSessionEvent.ControlClosed,
            is PortalIsolatedLauncherSessionEvent.Failed,
            -> retiring()
            is PortalIsolatedLauncherSessionEvent.RequestAuthenticated,
            is PortalIsolatedLauncherSessionEvent.WorkerPrepared,
            PortalIsolatedLauncherSessionEvent.HandoffDelivered,
            PortalIsolatedLauncherSessionEvent.WorkerRetired,
            -> violation(state, event)
        }

    private fun retiring(event: PortalIsolatedLauncherSessionEvent): PortalIsolatedLauncherSessionTransition =
        when (event) {
            PortalIsolatedLauncherSessionEvent.WorkerRetired ->
                advanced(
                    PortalIsolatedLauncherSessionState.Retired,
                    PortalIsolatedLauncherSessionEffect.ReleaseCredential,
                )
            is PortalIsolatedLauncherSessionEvent.RequestAuthenticated,
            is PortalIsolatedLauncherSessionEvent.WorkerPrepared,
            PortalIsolatedLauncherSessionEvent.HandoffDelivered,
            PortalIsolatedLauncherSessionEvent.ControlClosed,
            is PortalIsolatedLauncherSessionEvent.Failed,
            -> violation(PortalIsolatedLauncherSessionState.Retiring, event)
        }

    private fun advanced(
        state: PortalIsolatedLauncherSessionState,
        effect: PortalIsolatedLauncherSessionEffect,
    ): PortalIsolatedLauncherSessionTransition = PortalIsolatedLauncherSessionTransition.Advanced(state, listOf(effect))

    private fun retiring(): PortalIsolatedLauncherSessionTransition = advanced(PortalIsolatedLauncherSessionState.Retiring, PortalIsolatedLauncherSessionEffect.RetireWorker)

    private fun violation(
        state: PortalIsolatedLauncherSessionState,
        event: PortalIsolatedLauncherSessionEvent,
    ): PortalIsolatedLauncherSessionTransition = PortalIsolatedLauncherSessionTransition.ProtocolViolation("invalid isolated launcher transition: $state + $event")
}
