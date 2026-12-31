package dev.mazewall.portal

import dev.mazewall.portal.internal.PortalIsolatedLauncherSessionEffect
import dev.mazewall.portal.internal.PortalIsolatedLauncherSessionEvent
import dev.mazewall.portal.internal.PortalIsolatedLauncherSessionMachine
import dev.mazewall.portal.internal.PortalIsolatedLauncherSessionState
import dev.mazewall.portal.internal.requireAdvanced
import org.junit.jupiter.api.Test
import java.util.UUID
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

class PortalIsolatedLauncherSessionMachineTest {
    @Test
    fun `authenticated request has one handoff and one retirement path`() {
        val digest = "a".repeat(64)
        val launchId = UUID.fromString("12345678-1234-1234-1234-123456789abc")
        var state: PortalIsolatedLauncherSessionState = PortalIsolatedLauncherSessionState.AwaitingRequest

        state = advance(state, PortalIsolatedLauncherSessionEvent.RequestAuthenticated(digest), PortalIsolatedLauncherSessionEffect.PrepareWorker)
        state = advance(state, PortalIsolatedLauncherSessionEvent.WorkerPrepared(launchId), PortalIsolatedLauncherSessionEffect.DeliverHandoff)
        state = advance(state, PortalIsolatedLauncherSessionEvent.HandoffDelivered, PortalIsolatedLauncherSessionEffect.AwaitControlClose)
        state = advance(state, PortalIsolatedLauncherSessionEvent.ControlClosed, PortalIsolatedLauncherSessionEffect.RetireWorker)
        state = advance(state, PortalIsolatedLauncherSessionEvent.WorkerRetired, PortalIsolatedLauncherSessionEffect.ReleaseCredential)
        assertEquals(PortalIsolatedLauncherSessionState.Retired, state)

        assertFailsWith<IllegalStateException> {
            PortalIsolatedLauncherSessionMachine.evaluate(state, PortalIsolatedLauncherSessionEvent.ControlClosed).requireAdvanced()
        }
    }

    @Test
    fun `failure before or after handoff always retains retirement ownership`() {
        val digest = "a".repeat(64)
        val prepared =
            PortalIsolatedLauncherSessionMachine
                .evaluate(PortalIsolatedLauncherSessionState.AwaitingRequest, PortalIsolatedLauncherSessionEvent.RequestAuthenticated(digest))
                .requireAdvanced()
                .state
        val failed =
            PortalIsolatedLauncherSessionMachine
                .evaluate(prepared, PortalIsolatedLauncherSessionEvent.Failed("launch rejected"))
                .requireAdvanced()
        assertEquals(PortalIsolatedLauncherSessionState.Retiring, failed.state)
        assertEquals(listOf(PortalIsolatedLauncherSessionEffect.RetireWorker), failed.effects)
    }

    private fun advance(
        state: PortalIsolatedLauncherSessionState,
        event: PortalIsolatedLauncherSessionEvent,
        effect: PortalIsolatedLauncherSessionEffect,
    ): PortalIsolatedLauncherSessionState =
        PortalIsolatedLauncherSessionMachine
            .evaluate(state, event)
            .requireAdvanced()
            .also {
            assertEquals(listOf(effect), it.effects)
        }.state
}
