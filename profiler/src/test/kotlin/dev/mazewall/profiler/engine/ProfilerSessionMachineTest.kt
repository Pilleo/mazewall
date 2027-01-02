package dev.mazewall.profiler.internal.engine
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.lifecycle.TestFileDescriptors
import dev.mazewall.platform.lifecycle.Tid
import dev.mazewall.platform.syscall.*
import dev.mazewall.profiler.*
import dev.mazewall.profiler.api.*
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.MethodSource
import java.util.stream.Stream

internal class ProfilerSessionMachineTest {
    @org.junit.jupiter.api.Test
    fun `terminal states reject new protocol input`() {
        val transition = ProfilerSessionMachine.evaluate(ProfilerState.Terminated(), ProfilerSessionEvent.AckSucceeded())
        assertEquals(SessionDirective.Terminate(protocolViolation = true), transition.directive)
    }

    companion object {
        private val socket = TestFileDescriptors
            .replace<FileDescriptorRole.UnixSocket>(3)
        private val listener = TestFileDescriptors
            .replace<FileDescriptorRole.SeccompNotif>(4)
        private val active = ProfilerState.ActiveSession(socket, listener)
        private val event = SyscallEvent<SyscallEventState.Resolved>(
            tid = Tid(1),
            syscallName = "openat",
            args = arrayListOf(0L),
            paths = emptyList(),
        )
        private val notified = ProfilerState.Notified(socket, listener, 9L, event)
        private val waiting = ProfilerState.WaitingForAck(socket, listener, 9L)

        data class SessionTestCase(
            val name: String,
            val initialState: ProfilerState,
            val event: ProfilerSessionEvent,
            val expectedStateType: Class<out ProfilerState>,
            val expectedDirective: SessionDirective = SessionDirective.Continue,
        ) {
            override fun toString(): String = name
        }

        data class ProtocolViolationCase(
            val initialState: ProfilerState,
            val event: ProfilerSessionEvent,
        ) {
            override fun toString(): String = "${initialState::class.simpleName} rejects ${event::class.simpleName}"
        }

        @JvmStatic
        fun sessionTransitions(): Stream<SessionTestCase> =
            Stream.of(
            SessionTestCase(
                name = "active notification becomes notified",
                initialState = active,
                event = ProfilerSessionEvent.NotificationReceived(9L, event),
                expectedStateType = ProfilerState.Notified::class.java,
            ),
            SessionTestCase(
                name = "active noise notification is explicitly passed through",
                initialState = active,
                event = ProfilerSessionEvent.NoisePathBypassed,
                expectedStateType = ProfilerState.ActiveSession::class.java,
                expectedDirective = SessionDirective.BypassNoise,
            ),
            SessionTestCase(
                name = "notified event delivered becomes waiting for ack",
                initialState = notified,
                event = ProfilerSessionEvent.EventDelivered,
                expectedStateType = ProfilerState.WaitingForAck::class.java,
            ),
            SessionTestCase(
                name = "ack from waiting returns to active session",
                initialState = waiting,
                event = ProfilerSessionEvent.AckSucceeded(),
                expectedStateType = ProfilerState.ActiveSession::class.java,
            ),
            SessionTestCase(
                name = "handshake failure from waiting terminates session",
                initialState = waiting,
                event = ProfilerSessionEvent.HandshakeFailed,
                expectedStateType = ProfilerState.Terminated::class.java,
                expectedDirective = SessionDirective.Terminate(protocolViolation = false),
            ),
            SessionTestCase(
                name = "handshake failure from notified terminates session",
                initialState = notified,
                event = ProfilerSessionEvent.HandshakeFailed,
                expectedStateType = ProfilerState.Terminated::class.java,
                expectedDirective = SessionDirective.Terminate(protocolViolation = false),
            ),
            SessionTestCase(
                name = "transport failure terminates an active session",
                initialState = active,
                event = ProfilerSessionEvent.TransportFailed,
                expectedStateType = ProfilerState.Terminated::class.java,
                expectedDirective = SessionDirective.Terminate(protocolViolation = false),
            ),
            SessionTestCase(
                name = "pass-through request keeps the notification waiting",
                initialState = waiting,
                event = ProfilerSessionEvent.PassThroughRequested,
                expectedStateType = ProfilerState.WaitingForAck::class.java,
            ),
            SessionTestCase(
                name = "ACK commits pending pass-through",
                initialState = waiting.copy(passThroughRequested = true),
                event = ProfilerSessionEvent.AckSucceeded(),
                expectedStateType = ProfilerState.PassThrough::class.java,
                expectedDirective = SessionDirective.EnterPassThrough,
            ),
            SessionTestCase(
                name = "handshake failure terminates pending pass-through",
                initialState = waiting.copy(passThroughRequested = true),
                event = ProfilerSessionEvent.HandshakeFailed,
                expectedStateType = ProfilerState.Terminated::class.java,
                expectedDirective = SessionDirective.Terminate(protocolViolation = false),
            ),
            SessionTestCase(
                name = "ACK with shutdown takes precedence over pending pass-through",
                initialState = waiting.copy(passThroughRequested = true),
                event = ProfilerSessionEvent.AckSucceeded(ProfilerAckOutcome.Action.Shutdown),
                expectedStateType = ProfilerState.ActiveSession::class.java,
            ),
        )

        @JvmStatic
        fun illegalSessionEvents(): Stream<ProtocolViolationCase> {
            val states = listOf(
                ProfilerState.Connected(socket),
                ProfilerState.HandshakeAck(socket, listener),
                active,
                notified,
                waiting,
                ProfilerState.PassThrough(socket, listener),
            )
            val events = listOf(
                ProfilerSessionEvent.NotificationReceived(9L, event),
                ProfilerSessionEvent.EventDelivered,
                ProfilerSessionEvent.AckSucceeded(),
                ProfilerSessionEvent.HandshakeFailed,
                ProfilerSessionEvent.PassThroughRequested,
                ProfilerSessionEvent.NoisePathBypassed,
                ProfilerSessionEvent.PostTerminalObserved,
            )
            val handled = setOf(
                ProfilerState.ActiveSession::class to ProfilerSessionEvent.NotificationReceived::class,
                ProfilerState.ActiveSession::class to ProfilerSessionEvent.NoisePathBypassed::class,
                ProfilerState.Notified::class to ProfilerSessionEvent.EventDelivered::class,
                ProfilerState.Notified::class to ProfilerSessionEvent.HandshakeFailed::class,
                ProfilerState.Notified::class to ProfilerSessionEvent.NoisePathBypassed::class,
                ProfilerState.WaitingForAck::class to ProfilerSessionEvent.AckSucceeded::class,
                ProfilerState.WaitingForAck::class to ProfilerSessionEvent.HandshakeFailed::class,
                ProfilerState.WaitingForAck::class to ProfilerSessionEvent.PassThroughRequested::class,
                ProfilerState.WaitingForAck::class to ProfilerSessionEvent.NoisePathBypassed::class,
            )
            return states
                .flatMap { state ->
                events
                    .filter { event -> (state::class to event::class) !in handled }
                    .map { event -> ProtocolViolationCase(state, event) }
            }.stream()
        }

        @JvmStatic
        fun terminalStates(): Stream<ProfilerState.Terminated> = Stream.of(ProfilerState.Terminated(socket, listener))
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("sessionTransitions")
    fun `verify profiler session transition matrix`(testCase: SessionTestCase) {
        val transition = ProfilerSessionMachine.evaluate(testCase.initialState, testCase.event)
        assertTrue(
            testCase.expectedStateType.isInstance(transition.state),
            "Expected ${testCase.expectedStateType.simpleName} but got ${transition.state.javaClass.simpleName}",
        )
        assertEquals(testCase.expectedDirective, transition.directive)
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("illegalSessionEvents")
    fun `verify non-applicable profiler events terminate as protocol violations`(testCase: ProtocolViolationCase) {
        val transition = ProfilerSessionMachine.evaluate(testCase.initialState, testCase.event)
        assertTrue(transition.state is ProfilerState.Terminated)
        assertEquals(SessionDirective.Terminate(protocolViolation = true), transition.directive)
    }

    @ParameterizedTest
    @MethodSource("terminalStates")
    fun `post terminal observation is explicitly benign`(state: ProfilerState.Terminated) {
        val transition = ProfilerSessionMachine.evaluate(state, ProfilerSessionEvent.PostTerminalObserved)
        assertEquals(state, transition.state)
        assertEquals(SessionDirective.Continue, transition.directive)
    }

    @org.junit.jupiter.api.Test
    fun `notification work phase transitions cover happy path wait and retire`() {
        val preparing = ProfilerSessionMachine.evaluateWork(NotificationWorkPhase.Idle, NotificationWorkEvent.BeginPrepare)
        assertEquals(NotificationWorkPhase.Preparing, preparing.phase)

        val waiting = ProfilerSessionMachine.evaluateWork(preparing.phase, NotificationWorkEvent.WaitForControlSocket)
        assertEquals(NotificationWorkPhase.WaitingForControlSocket, waiting.phase)

        val awaiting = ProfilerSessionMachine.evaluateWork(waiting.phase, NotificationWorkEvent.BeginAckWait)
        assertEquals(NotificationWorkPhase.AwaitingAck(sentRecorded = false), awaiting.phase)
        assertTrue(awaiting.decrementWaiterCount)

        val sent = ProfilerSessionMachine.evaluateWork(awaiting.phase, NotificationWorkEvent.AckSentRecorded)
        assertEquals(NotificationWorkPhase.AwaitingAck(sentRecorded = true), sent.phase)

        val completed = ProfilerSessionMachine.evaluateWork(sent.phase, NotificationWorkEvent.Complete)
        assertEquals(NotificationWorkPhase.Completed, completed.phase)
        assertEquals(false, completed.decrementWaiterCount)

        val retiredFromPreparing = ProfilerSessionMachine.evaluateWork(NotificationWorkPhase.Preparing, NotificationWorkEvent.Retire)
        assertEquals(NotificationWorkPhase.Completed, retiredFromPreparing.phase)
        assertTrue(retiredFromPreparing.terminateSession)
        assertTrue(retiredFromPreparing.retirePreparationJob)
        assertEquals(false, retiredFromPreparing.decrementWaiterCount)

        val retiredFromWaiting = ProfilerSessionMachine.evaluateWork(NotificationWorkPhase.WaitingForControlSocket, NotificationWorkEvent.Retire)
        assertEquals(NotificationWorkPhase.Completed, retiredFromWaiting.phase)
        assertTrue(retiredFromWaiting.terminateSession)
        assertTrue(retiredFromWaiting.decrementWaiterCount)
        assertEquals(false, retiredFromWaiting.retirePreparationJob)

        val retiredFromCompleted = ProfilerSessionMachine.evaluateWork(NotificationWorkPhase.Completed, NotificationWorkEvent.Retire)
        assertEquals(NotificationWorkPhase.Completed, retiredFromCompleted.phase)
        assertEquals(false, retiredFromCompleted.terminateSession)
    }

    @org.junit.jupiter.api.Test
    fun `notification work phase rejects illegal transitions`() {
        org.junit.jupiter.api.assertThrows<IllegalStateException> {
            ProfilerSessionMachine.evaluateWork(NotificationWorkPhase.Completed, NotificationWorkEvent.BeginPrepare)
        }
        org.junit.jupiter.api.assertThrows<IllegalStateException> {
            ProfilerSessionMachine.evaluateWork(NotificationWorkPhase.WaitingForControlSocket, NotificationWorkEvent.WaitForControlSocket)
        }
        org.junit.jupiter.api.assertThrows<IllegalStateException> {
            ProfilerSessionMachine.evaluateWork(NotificationWorkPhase.AwaitingAck(), NotificationWorkEvent.BeginAckWait)
        }
        org.junit.jupiter.api.assertThrows<IllegalStateException> {
            ProfilerSessionMachine.evaluateWork(NotificationWorkPhase.Idle, NotificationWorkEvent.AckSentRecorded)
        }
    }
}
