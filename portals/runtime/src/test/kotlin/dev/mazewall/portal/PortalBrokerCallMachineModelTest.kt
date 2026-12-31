package dev.mazewall.portal

import dev.mazewall.core.StateMachineModelChecker
import dev.mazewall.portal.internal.PortalBrokerCallEffect
import dev.mazewall.portal.internal.PortalBrokerCallEvent
import dev.mazewall.portal.internal.PortalBrokerCallMachine
import dev.mazewall.portal.internal.PortalBrokerCallState
import dev.mazewall.portal.spi.PortalFrame
import dev.mazewall.portal.spi.PortalKind
import dev.mazewall.portal.wire.PortalMethod
import org.junit.jupiter.api.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class PortalBrokerCallMachineModelTest {
    @Test
    fun `exhaustive BFS proves every broker call state reaches Completed or Failed and releases worker`() {
        val req = PortalFrame(PortalKind.Request, 1, PortalMethod.Echo, ByteArray(0), 0)
        val okReply = PortalFrame(PortalKind.Response, 1, PortalMethod.Echo, ByteArray(0), 0)
        val errReply = PortalFrame(PortalKind.Error, 1, PortalMethod.Echo, ByteArray(0), 0)
        val events =
            listOf(
                PortalBrokerCallEvent.RequestSent(req),
                PortalBrokerCallEvent.ReplyReceived(okReply),
                PortalBrokerCallEvent.ReplyReceived(errReply),
                PortalBrokerCallEvent.CallbackHostAborted,
                PortalBrokerCallEvent.ReplyValidated,
                PortalBrokerCallEvent.ReplyValidationFailed("bad"),
                PortalBrokerCallEvent.TransportFailed,
            )
        var sawRelease = false
        var sawRecycle = false
        var sawAbortAck = false
        val initial: PortalBrokerCallState = PortalBrokerCallState.Idle
        val report =
            StateMachineModelChecker.verify(
                initialState = initial,
                eventsFor = { events },
                step = { state, event ->
                    val transition = PortalBrokerCallMachine.evaluate(state, event)
                    if (transition.effect is PortalBrokerCallEffect.ReleaseWorker) sawRelease = true
                    if (transition.effect is PortalBrokerCallEffect.RecycleWorker) sawRecycle = true
                    if (transition.effect is PortalBrokerCallEffect.CallbackAbortAcknowledged) sawAbortAck = true
                    transition.state
                },
                isTerminal = { it == PortalBrokerCallState.Completed || it == PortalBrokerCallState.Failed },
            )
        assertTrue(report.visitedCount >= 6, "Expected all 6 broker call states, got ${report.visitedCount}")
        assertEquals(2, report.terminalCount)
        assertTrue(sawRelease)
        assertTrue(sawRecycle)
        assertTrue(sawAbortAck)
    }
}
