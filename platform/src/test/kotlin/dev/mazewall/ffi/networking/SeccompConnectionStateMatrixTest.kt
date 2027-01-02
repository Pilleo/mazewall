package dev.mazewall.ffi.networking

import dev.mazewall.platform.daemon.UnixListenDaemonEffect
import dev.mazewall.platform.daemon.UnixListenDaemonEvent
import dev.mazewall.platform.daemon.UnixListenDaemonMachine
import dev.mazewall.platform.daemon.UnixListenDaemonOutcome
import dev.mazewall.platform.daemon.UnixListenDaemonState
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.lifecycle.TestFileDescriptors
import io.kotest.property.Arb
import io.kotest.property.arbitrary.element
import io.kotest.property.arbitrary.list
import io.kotest.property.checkAll
import kotlinx.coroutines.runBlocking
import org.junit.jupiter.api.Test
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.Arguments
import org.junit.jupiter.params.provider.MethodSource
import java.util.stream.Stream
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class SeccompConnectionStateMatrixTest {
    @ParameterizedTest(name = "SeccompConnection[{0} x {1}]")
    @MethodSource("seccompMatrix")
    fun `SeccompConnectionMachine evaluates full state x event matrix`(
        stateName: String,
        eventName: String,
    ) {
        val state = seccompState(stateName)
        val listener = TestFileDescriptors.replace<FileDescriptorRole.SeccompNotif>(20)
        val event = seccompEvent(eventName, listener)
        val transition = SeccompConnectionMachine.evaluate(state, event)

        when (stateName to eventName) {
            "Accepted" to "ListenerReceived" -> {
                assertIs<SeccompConnection.FdAttached>(transition.connection)
                assertIs<SeccompConnectionOutcome.Advanced>(transition.outcome)
                assertEquals(listOf(SeccompConnectionEffect.RegisterListener(listener)), transition.effects)
            }
            "Accepted" to "PollIdle" -> {
                assertEquals(state, transition.connection)
                assertIs<SeccompConnectionOutcome.IdlePoll>(transition.outcome)
                assertTrue(transition.effects.isEmpty())
            }
            "Accepted" to "RecvFailed",
            "Accepted" to "PollFailed",
            "FdAttached" to "AckFailed",
            -> {
                assertNull(transition.connection)
                assertIs<SeccompConnectionOutcome.Terminated>(transition.outcome)
                assertTrue(transition.effects.isEmpty())
            }
            "FdAttached" to "AckSucceeded" -> {
                assertIs<SeccompConnection.Active>(transition.connection)
                assertIs<SeccompConnectionOutcome.Advanced>(transition.outcome)
                assertEquals(listOf(SeccompConnectionEffect.LogAck), transition.effects)
            }
            "Active" to "SessionFinished" -> {
                assertNull(transition.connection)
                assertIs<SeccompConnectionOutcome.Terminated>(transition.outcome)
                assertEquals(listOf(SeccompConnectionEffect.FinalizeSession), transition.effects)
            }
            else -> {
                assertNull(transition.connection)
                assertIs<SeccompConnectionOutcome.ProtocolViolation>(transition.outcome)
                if (eventName == "ListenerReceived") {
                    assertEquals(listOf(SeccompConnectionEffect.CloseRejectedListener(listener)), transition.effects)
                } else {
                    assertTrue(transition.effects.isEmpty())
                }
            }
        }
    }

    @ParameterizedTest(name = "UnixListenDaemon[{0} x {1}]")
    @MethodSource("daemonMatrix")
    fun `UnixListenDaemonMachine evaluates full state x event matrix`(
        stateName: String,
        eventName: String,
    ) {
        val server = TestFileDescriptors.replace<FileDescriptorRole.UnixSocket>(10)
        val extra = TestFileDescriptors.replace<FileDescriptorRole.UnixSocket>(11)
        val state = daemonState(stateName, server)
        val event = daemonEvent(eventName, extra)
        val transition = UnixListenDaemonMachine.evaluate(state, event)

        when (stateName) {
            "Terminated" -> {
                assertEquals(UnixListenDaemonState.Terminated, transition.state)
                assertIs<UnixListenDaemonOutcome.PostTerminalObservation>(transition.outcome)
                if (eventName == "Bound") {
                    assertEquals(listOf(UnixListenDaemonEffect.CloseServer(extra)), transition.effects)
                } else {
                    assertTrue(transition.effects.isEmpty())
                }
            }
            else -> {
                if (transition.outcome is UnixListenDaemonOutcome.ProtocolViolation) {
                    assertEquals(UnixListenDaemonState.Terminated, transition.state)
                    assertTrue(transition.effects.contains(UnixListenDaemonEffect.ClearConnectionTables))
                    if (eventName == "Bound") {
                        assertTrue(transition.effects.contains(UnixListenDaemonEffect.CloseServer(extra)))
                    }
                }
                if (transition.outcome is UnixListenDaemonOutcome.Terminated) {
                    assertEquals(UnixListenDaemonState.Terminated, transition.state)
                    assertTrue(transition.effects.contains(UnixListenDaemonEffect.CloseTrackedConnections))
                }
                assertNotNull(transition.state)
            }
        }
    }

    @Test
    fun `SeccompConnectionMachine never leaks listener descriptors on arbitrary event sequences`() {
        runBlocking<Unit> {
            val eventNames = listOf(
                "ListenerReceived",
                "RecvFailed",
                "PollIdle",
                "PollFailed",
                "AckSucceeded",
                "AckFailed",
                "SessionFinished",
            )
            checkAll(200, Arb.list(Arb.element(eventNames), 1..16)) { sequence ->
                var current: SeccompConnection? = SeccompConnection.Accepted(TestFileDescriptors.replace(1))
                for ((idx, name) in sequence.withIndex()) {
                    val state = current ?: break
                    val listener = TestFileDescriptors.replace<FileDescriptorRole.SeccompNotif>(100 + idx)
                    val transition = SeccompConnectionMachine.evaluate(state, seccompEvent(name, listener))
                    if (name == "ListenerReceived") {
                        val registered = transition.effects.any { it is SeccompConnectionEffect.RegisterListener }
                        val rejected = transition.effects.any { it is SeccompConnectionEffect.CloseRejectedListener }
                        assertTrue(registered xor rejected, "Listener must be either registered or explicitly closed")
                    }
                    current = transition.connection
                }
            }
        }
    }

    @Test
    fun `UnixListenDaemonMachine remains terminal after reaching Terminated`() {
        runBlocking<Unit> {
            val eventNames = listOf("Bound", "ReadyAnnounced", "ShutdownRequested", "AcceptLoopFinished")
            checkAll(200, Arb.list(Arb.element(eventNames), 1..20)) { sequence ->
                var state: UnixListenDaemonState = UnixListenDaemonState.Uninitialized
                var sawTerminal = false
                for ((idx, name) in sequence.withIndex()) {
                    val fd = TestFileDescriptors.replace<FileDescriptorRole.UnixSocket>(200 + idx)
                    val transition = UnixListenDaemonMachine.evaluate(state, daemonEvent(name, fd))
                    if (sawTerminal) {
                        assertEquals(UnixListenDaemonState.Terminated, transition.state)
                        assertIs<UnixListenDaemonOutcome.PostTerminalObservation>(transition.outcome)
                    }
                    if (transition.state === UnixListenDaemonState.Terminated) {
                        sawTerminal = true
                    }
                    state = transition.state
                }
            }
        }
    }

    companion object {
        private fun seccompState(name: String): SeccompConnection {
            val sock = TestFileDescriptors.replace<FileDescriptorRole.UnixSocket>(1)
            val listener = TestFileDescriptors.replace<FileDescriptorRole.SeccompNotif>(2)
            return when (name) {
                "Accepted" -> SeccompConnection.Accepted(sock)
                "FdAttached" -> SeccompConnection.FdAttached(sock, listener)
                "Active" -> SeccompConnection.Active(sock, listener)
                else -> error("Unknown state: $name")
            }
        }

        private fun seccompEvent(
            name: String,
            listener: dev.mazewall.platform.fd.FileDescriptor<
                FileDescriptorRole.SeccompNotif,
                dev.mazewall.platform.fd.FdState.Open,
                dev.mazewall.platform.fd.FdOwnership.Owned,
            >,
        ): SeccompConnectionEvent =
            when (name) {
                "ListenerReceived" -> SeccompConnectionEvent.ListenerReceived(listener)
                "RecvFailed" -> SeccompConnectionEvent.RecvFailed
                "PollIdle" -> SeccompConnectionEvent.PollIdle
                "PollFailed" -> SeccompConnectionEvent.PollFailed
                "AckSucceeded" -> SeccompConnectionEvent.AckSucceeded
                "AckFailed" -> SeccompConnectionEvent.AckFailed
                "SessionFinished" -> SeccompConnectionEvent.SessionFinished
                else -> error("Unknown event: $name")
            }

        private fun daemonState(
            name: String,
            server: dev.mazewall.platform.fd.FileDescriptor<
                FileDescriptorRole.UnixSocket,
                dev.mazewall.platform.fd.FdState.Open,
                dev.mazewall.platform.fd.FdOwnership.Owned,
            >,
        ): UnixListenDaemonState =
            when (name) {
                "Uninitialized" -> UnixListenDaemonState.Uninitialized
                "Listening" -> UnixListenDaemonState.Listening(server, "/tmp/test.sock")
                "Active" -> UnixListenDaemonState.Active(server, "/tmp/test.sock")
                "ShuttingDown" -> UnixListenDaemonState.ShuttingDown
                "Terminated" -> UnixListenDaemonState.Terminated
                else -> error("Unknown daemon state: $name")
            }

        private fun daemonEvent(
            name: String,
            fd: dev.mazewall.platform.fd.FileDescriptor<
                FileDescriptorRole.UnixSocket,
                dev.mazewall.platform.fd.FdState.Open,
                dev.mazewall.platform.fd.FdOwnership.Owned,
            >,
        ): UnixListenDaemonEvent =
            when (name) {
                "Bound" -> UnixListenDaemonEvent.Bound(fd, "/tmp/new.sock")
                "ReadyAnnounced" -> UnixListenDaemonEvent.ReadyAnnounced
                "ShutdownRequested" -> UnixListenDaemonEvent.ShutdownRequested("test")
                "AcceptLoopFinished" -> UnixListenDaemonEvent.AcceptLoopFinished(fd)
                else -> error("Unknown daemon event: $name")
            }

        @JvmStatic
        fun seccompMatrix(): Stream<Arguments> {
            val states = listOf("Accepted", "FdAttached", "Active")
            val events = listOf(
                "ListenerReceived",
                "RecvFailed",
                "PollIdle",
                "PollFailed",
                "AckSucceeded",
                "AckFailed",
                "SessionFinished",
            )
            return states.flatMap { s -> events.map { e -> Arguments.of(s, e) } }.stream()
        }

        @JvmStatic
        fun daemonMatrix(): Stream<Arguments> {
            val states = listOf("Uninitialized", "Listening", "Active", "ShuttingDown", "Terminated")
            val events = listOf("Bound", "ReadyAnnounced", "ShutdownRequested", "AcceptLoopFinished")
            return states.flatMap { s -> events.map { e -> Arguments.of(s, e) } }.stream()
        }
    }
}
