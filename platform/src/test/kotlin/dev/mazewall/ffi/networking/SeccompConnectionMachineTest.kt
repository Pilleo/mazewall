package dev.mazewall.ffi.networking

import dev.mazewall.*
import dev.mazewall.enforcer.api.*
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.lifecycle.*
import dev.mazewall.platform.lifecycle.TestFileDescriptors
import dev.mazewall.platform.process.*
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.syscall.*
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.MethodSource
import java.util.stream.Stream

internal class SeccompConnectionMachineTest {
    companion object {
        private val socket = TestFileDescriptors
            .replace<FileDescriptorRole.UnixSocket>(10)
        private val listener = TestFileDescriptors
            .replace<FileDescriptorRole.SeccompNotif>(20)
        private val accepted = SeccompConnection.Accepted(socket)
        private val attached = accepted.attachFd(listener)
        private val active = attached.handshakeComplete()

        data class ConnectionTestCase(
            val name: String,
            val initialConnection: SeccompConnection,
            val event: SeccompConnectionEvent,
            val expectedConnection: SeccompConnection?,
            val expectedEffectTypes: List<Class<out SeccompConnectionEffect>> = emptyList(),
            val expectedOutcome: Class<out SeccompConnectionOutcome> = SeccompConnectionOutcome.ProtocolViolation::class.java,
            val connectionValidator: (SeccompConnection?) -> Unit = {},
        ) {
            override fun toString(): String = name
        }

        @JvmStatic
        fun connectionTransitions(): Stream<ConnectionTestCase> = (validAndTerminalCases() + protocolViolationCases()).stream()

        private fun validAndTerminalCases(): List<ConnectionTestCase> =
            listOf(
            ConnectionTestCase(
                name = "accepted plus listener becomes fd-attached",
                initialConnection = accepted,
                event = SeccompConnectionEvent.ListenerReceived(listener),
                expectedConnection = attached,
                expectedEffectTypes = listOf(SeccompConnectionEffect.RegisterListener::class.java),
                expectedOutcome = SeccompConnectionOutcome.Advanced::class.java,
                connectionValidator = { conn ->
                    assertTrue(conn is SeccompConnection.FdAttached)
                    assertEquals(listener, (conn as SeccompConnection.FdAttached).listenerFd)
                },
            ),
            ConnectionTestCase(
                name = "accepted poll idle stays accepted",
                initialConnection = accepted,
                event = SeccompConnectionEvent.PollIdle,
                expectedConnection = accepted,
                expectedEffectTypes = emptyList(),
                expectedOutcome = SeccompConnectionOutcome.IdlePoll::class.java,
            ),
            ConnectionTestCase(
                name = "accepted poll failed ends the connection",
                initialConnection = accepted,
                event = SeccompConnectionEvent.PollFailed,
                expectedConnection = null,
                expectedEffectTypes = emptyList(),
                expectedOutcome = SeccompConnectionOutcome.Terminated::class.java,
            ),
            ConnectionTestCase(
                name = "accepted recv failure ends the connection",
                initialConnection = accepted,
                event = SeccompConnectionEvent.RecvFailed,
                expectedConnection = null,
                expectedEffectTypes = emptyList(),
                expectedOutcome = SeccompConnectionOutcome.Terminated::class.java,
            ),
            ConnectionTestCase(
                name = "fd-attached ack success becomes active",
                initialConnection = attached,
                event = SeccompConnectionEvent.AckSucceeded,
                expectedConnection = active,
                expectedEffectTypes = listOf(SeccompConnectionEffect.LogAck::class.java),
                expectedOutcome = SeccompConnectionOutcome.Advanced::class.java,
                connectionValidator = { conn ->
                    assertTrue(conn is SeccompConnection.Active)
                },
            ),
            ConnectionTestCase(
                name = "fd-attached ack failure ends the connection",
                initialConnection = attached,
                event = SeccompConnectionEvent.AckFailed,
                expectedConnection = null,
                expectedEffectTypes = emptyList(),
                expectedOutcome = SeccompConnectionOutcome.Terminated::class.java,
            ),
            ConnectionTestCase(
                name = "active session finished ends the connection",
                initialConnection = active,
                event = SeccompConnectionEvent.SessionFinished,
                expectedConnection = null,
                expectedEffectTypes = listOf(SeccompConnectionEffect.FinalizeSession::class.java),
                expectedOutcome = SeccompConnectionOutcome.Terminated::class.java,
            ),
        )

        private fun protocolViolationCases(): List<ConnectionTestCase> =
            listOf(
            ConnectionTestCase(
                name = "ack on accepted is a protocol violation",
                initialConnection = accepted,
                event = SeccompConnectionEvent.AckSucceeded,
                expectedConnection = null,
                expectedEffectTypes = emptyList(),
            ),
            ConnectionTestCase(
                name = "listener received on active is a protocol violation and closes the surplus descriptor",
                initialConnection = active,
                event = SeccompConnectionEvent.ListenerReceived(listener),
                expectedConnection = null,
                expectedEffectTypes = listOf(SeccompConnectionEffect.CloseRejectedListener::class.java),
            ),
            ConnectionTestCase(
                name = "ack failure before listener attachment is a protocol violation",
                initialConnection = accepted,
                event = SeccompConnectionEvent.AckFailed,
                expectedConnection = null,
            ),
            ConnectionTestCase(
                name = "session completion before listener attachment is a protocol violation",
                initialConnection = accepted,
                event = SeccompConnectionEvent.SessionFinished,
                expectedConnection = null,
            ),
            ConnectionTestCase(
                name = "second listener received after attachment is a protocol violation",
                initialConnection = attached,
                event = SeccompConnectionEvent.ListenerReceived(listener),
                expectedConnection = null,
                expectedEffectTypes = listOf(SeccompConnectionEffect.CloseRejectedListener::class.java),
            ),
            ConnectionTestCase(
                name = "receive failure after attachment is a protocol violation",
                initialConnection = attached,
                event = SeccompConnectionEvent.RecvFailed,
                expectedConnection = null,
            ),
            ConnectionTestCase(
                name = "poll idle after attachment is a protocol violation",
                initialConnection = attached,
                event = SeccompConnectionEvent.PollIdle,
                expectedConnection = null,
            ),
            ConnectionTestCase(
                name = "poll failure after attachment is a protocol violation",
                initialConnection = attached,
                event = SeccompConnectionEvent.PollFailed,
                expectedConnection = null,
            ),
            ConnectionTestCase(
                name = "session completion before acknowledgement is a protocol violation",
                initialConnection = attached,
                event = SeccompConnectionEvent.SessionFinished,
                expectedConnection = null,
            ),
            ConnectionTestCase(
                name = "receive failure while active is a protocol violation",
                initialConnection = active,
                event = SeccompConnectionEvent.RecvFailed,
                expectedConnection = null,
            ),
            ConnectionTestCase(
                name = "poll idle while active is a protocol violation",
                initialConnection = active,
                event = SeccompConnectionEvent.PollIdle,
                expectedConnection = null,
            ),
            ConnectionTestCase(
                name = "poll failure while active is a protocol violation",
                initialConnection = active,
                event = SeccompConnectionEvent.PollFailed,
                expectedConnection = null,
            ),
            ConnectionTestCase(
                name = "duplicate acknowledgement while active is a protocol violation",
                initialConnection = active,
                event = SeccompConnectionEvent.AckSucceeded,
                expectedConnection = null,
            ),
            ConnectionTestCase(
                name = "failed acknowledgement while active is a protocol violation",
                initialConnection = active,
                event = SeccompConnectionEvent.AckFailed,
                expectedConnection = null,
            ),
        )
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("connectionTransitions")
    fun `verify seccomp connection transition matrix`(testCase: ConnectionTestCase) {
        val t = SeccompConnectionMachine.evaluate(testCase.initialConnection, testCase.event)
        assertEquals(testCase.expectedConnection, t.connection)
        assertTrue(
            testCase.expectedOutcome.isInstance(t.outcome),
            "Expected ${testCase.expectedOutcome.simpleName} but got ${t.outcome}",
        )
        for (expectedEffect in testCase.expectedEffectTypes) {
            assertTrue(
                t.effects.any { expectedEffect.isInstance(it) },
                "Expected effect ${expectedEffect.simpleName} in ${t.effects}",
            )
        }
        if (testCase.expectedEffectTypes.isEmpty()) {
            assertTrue(t.effects.isEmpty(), "Expected no effects but got ${t.effects}")
        }
        testCase.connectionValidator(t.connection)
    }
}
