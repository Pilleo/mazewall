package dev.mazewall.portal

import dev.mazewall.core.StateMachineModelChecker
import dev.mazewall.portal.internal.PortalBrokerCallEvent
import dev.mazewall.portal.internal.PortalBrokerCallMachine
import dev.mazewall.portal.internal.PortalBrokerCallState
import dev.mazewall.portal.spi.PortalFrame
import dev.mazewall.portal.spi.PortalKind
import dev.mazewall.portal.spi.ProcessBrokerLifecycle
import dev.mazewall.portal.spi.ProcessBrokerLifecycleEvent
import dev.mazewall.portal.spi.ProcessBrokerLifecycleMachine
import dev.mazewall.portal.wire.PortalMethod
import org.junit.jupiter.api.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class BrokerAndCallProductModelTest {
    private data class CallSlot(
        val state: PortalBrokerCallState,
        val workerLeased: Boolean,
    )

    private sealed interface SyncEvent {
        data object DispatchCall : SyncEvent

        data object BrokerCloseDuringCall : SyncEvent

        data object WorkerLostDuringCall : SyncEvent
    }

    @Test
    fun `product BFS proves ProcessBrokerLifecycle and PortalBrokerCall release every leased worker on close`() {
        val req = PortalFrame(PortalKind.Request, 1, PortalMethod.Echo, ByteArray(0), 0)
        val okReply = PortalFrame(PortalKind.Response, 1, PortalMethod.Echo, ByteArray(0), 0)
        val report =
            StateMachineModelChecker.verifyProduct(
                initialLeft = ProcessBrokerLifecycle.New as ProcessBrokerLifecycle,
                initialRight = CallSlot(PortalBrokerCallState.Idle, workerLeased = false),
                leftEvents = ::brokerEvents,
                rightEvents = { _, call -> callEvents(call, okReply) },
                syncEvents = ::syncEvents,
                stepLeft = { broker, _, event -> ProcessBrokerLifecycleMachine.evaluate(broker, event).state },
                stepRight = { _, call, event ->
                    val next = PortalBrokerCallMachine.evaluate(call.state, event).state
                    val released = next == PortalBrokerCallState.Completed || next == PortalBrokerCallState.Failed
                    CallSlot(next, workerLeased = call.workerLeased && !released)
                },
                stepSync = { broker, call, sync -> stepSync(broker, call, sync, req) },
                isTerminal = { broker, call -> broker == ProcessBrokerLifecycle.Closed && !call.workerLeased },
                jointInvariant = ::assertJointInvariant,
                maxStates = 1_000,
            )
        assertTrue(report.visitedCount >= 10, "Expected rich broker×call state space, got ${report.visitedCount}")
        assertEquals(3, report.terminalCount)
    }

    private fun brokerEvents(
        broker: ProcessBrokerLifecycle,
        call: CallSlot,
    ): List<ProcessBrokerLifecycleEvent> =
        when (broker) {
            ProcessBrokerLifecycle.New -> listOf(ProcessBrokerLifecycleEvent.StartRequested, ProcessBrokerLifecycleEvent.CloseRequested)
            ProcessBrokerLifecycle.Starting ->
                listOf(
                    ProcessBrokerLifecycleEvent.StartupSucceeded,
                    ProcessBrokerLifecycleEvent.StartupFailed("boom"),
                    ProcessBrokerLifecycleEvent.CloseRequested,
                )
            ProcessBrokerLifecycle.Running ->
                if (!call.workerLeased) {
                    listOf(ProcessBrokerLifecycleEvent.CloseRequested, ProcessBrokerLifecycleEvent.WorkerLost("eof"))
                } else {
                    emptyList()
                }
            ProcessBrokerLifecycle.Closing ->
                if (!call.workerLeased) listOf(ProcessBrokerLifecycleEvent.CleanupSucceeded) else emptyList()
            is ProcessBrokerLifecycle.Failed -> listOf(ProcessBrokerLifecycleEvent.CloseRequested)
            ProcessBrokerLifecycle.Closed -> emptyList()
        }

    private fun callEvents(
        call: CallSlot,
        okReply: PortalFrame,
    ): List<PortalBrokerCallEvent> =
        when (call.state) {
            PortalBrokerCallState.Idle -> emptyList()
            is PortalBrokerCallState.AwaitingReply ->
                listOf(PortalBrokerCallEvent.ReplyReceived(okReply), PortalBrokerCallEvent.TransportFailed)
            is PortalBrokerCallState.AwaitingCallbackAbortAck ->
                listOf(PortalBrokerCallEvent.TransportFailed)
            is PortalBrokerCallState.ValidatingReply ->
                listOf(
                    PortalBrokerCallEvent.ReplyValidated,
                    PortalBrokerCallEvent.ReplyValidationFailed("bad"),
                    PortalBrokerCallEvent.TransportFailed,
                )
            PortalBrokerCallState.Completed,
            PortalBrokerCallState.Failed,
            -> emptyList()
        }

    private fun syncEvents(
        broker: ProcessBrokerLifecycle,
        call: CallSlot,
    ): List<SyncEvent> =
        buildList {
            if (broker == ProcessBrokerLifecycle.Running && call.state == PortalBrokerCallState.Idle) {
                add(SyncEvent.DispatchCall)
            }
            if (broker == ProcessBrokerLifecycle.Running && call.workerLeased) {
                add(SyncEvent.BrokerCloseDuringCall)
                add(SyncEvent.WorkerLostDuringCall)
            }
        }

    private fun stepSync(
        broker: ProcessBrokerLifecycle,
        call: CallSlot,
        sync: SyncEvent,
        req: PortalFrame,
    ): StateMachineModelChecker.ProductState<ProcessBrokerLifecycle, CallSlot> =
        when (sync) {
            SyncEvent.DispatchCall ->
                StateMachineModelChecker.ProductState(
                    broker,
                    CallSlot(PortalBrokerCallMachine.evaluate(call.state, PortalBrokerCallEvent.RequestSent(req)).state, workerLeased = true),
                )
            SyncEvent.BrokerCloseDuringCall ->
                StateMachineModelChecker.ProductState(
                    ProcessBrokerLifecycleMachine.evaluate(broker, ProcessBrokerLifecycleEvent.CloseRequested).state,
                    CallSlot(PortalBrokerCallMachine.evaluate(call.state, PortalBrokerCallEvent.TransportFailed).state, workerLeased = false),
                )
            SyncEvent.WorkerLostDuringCall ->
                StateMachineModelChecker.ProductState(
                    ProcessBrokerLifecycleMachine.evaluate(broker, ProcessBrokerLifecycleEvent.WorkerLost("eof")).state,
                    CallSlot(PortalBrokerCallMachine.evaluate(call.state, PortalBrokerCallEvent.TransportFailed).state, workerLeased = false),
                )
        }

    private fun assertJointInvariant(
        broker: ProcessBrokerLifecycle,
        call: CallSlot,
    ) {
        if (broker == ProcessBrokerLifecycle.Closed) {
            assertFalse(call.workerLeased, "Worker remained leased after broker Closed")
        }
        if (broker == ProcessBrokerLifecycle.New || broker == ProcessBrokerLifecycle.Starting || broker == ProcessBrokerLifecycle.Closing) {
            assertFalse(call.workerLeased, "Worker leased in non-running broker state $broker")
        }
    }
}
