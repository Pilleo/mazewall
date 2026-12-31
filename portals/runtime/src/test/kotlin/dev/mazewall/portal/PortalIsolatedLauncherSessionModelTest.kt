package dev.mazewall.portal

import dev.mazewall.core.StateMachineModelChecker
import dev.mazewall.portal.internal.PortalIsolatedLauncherSessionEffect
import dev.mazewall.portal.internal.PortalIsolatedLauncherSessionEvent
import dev.mazewall.portal.internal.PortalIsolatedLauncherSessionMachine
import dev.mazewall.portal.internal.PortalIsolatedLauncherSessionState
import dev.mazewall.portal.internal.PortalIsolatedLauncherSessionTransition
import org.junit.jupiter.api.Test
import java.util.UUID
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * Exhaustive BFS verification directly over the production [PortalIsolatedLauncherSessionMachine]
 * proving every reachable state (including post-failure paths) can reach [PortalIsolatedLauncherSessionState.Retired]
 * and releases the worker credential lease along the terminal transition.
 */
class PortalIsolatedLauncherSessionModelTest {
    @Test
    fun `exhaustive BFS proves every reachable session state can reach Retired cleanly`() {
        val id = UUID.fromString("00000000-0000-0000-0000-000000000001")
        val allEvents =
            listOf(
                PortalIsolatedLauncherSessionEvent.RequestAuthenticated("digest"),
                PortalIsolatedLauncherSessionEvent.WorkerPrepared(id),
                PortalIsolatedLauncherSessionEvent.HandoffDelivered,
                PortalIsolatedLauncherSessionEvent.ControlClosed,
                PortalIsolatedLauncherSessionEvent.WorkerRetired,
                PortalIsolatedLauncherSessionEvent.Failed("fault"),
            )
        var sawCredentialRelease = false
        val initial: PortalIsolatedLauncherSessionState = PortalIsolatedLauncherSessionState.AwaitingRequest
        val report =
            StateMachineModelChecker.verify(
                initialState = initial,
                eventsFor = { allEvents },
                step = { state, event ->
                    when (val transition = PortalIsolatedLauncherSessionMachine.evaluate(state, event)) {
                        is PortalIsolatedLauncherSessionTransition.Advanced -> {
                            if (PortalIsolatedLauncherSessionEffect.ReleaseCredential in transition.effects) {
                                sawCredentialRelease = true
                                assertEquals(PortalIsolatedLauncherSessionState.Retired, transition.state)
                            }
                            transition.state
                        }
                        is PortalIsolatedLauncherSessionTransition.ProtocolViolation -> null
                    }
                },
                isTerminal = { it == PortalIsolatedLauncherSessionState.Retired },
            )
        assertTrue(report.visitedCount >= 6, "Expected all 6 session states to be explored, got ${report.visitedCount}")
        assertEquals(1, report.terminalCount)
        assertTrue(sawCredentialRelease, "Expected terminal transition to emit ReleaseCredential")
    }
}
