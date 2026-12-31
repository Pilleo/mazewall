package dev.mazewall.ffi.networking

import dev.mazewall.core.StateMachineModelChecker
import dev.mazewall.platform.fd.FdEpoch
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.lifecycle.TestFileDescriptors
import org.junit.jupiter.api.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class SeccompConnectionMachineModelTest {
    private data class ConnectionNode(
        val connection: SeccompConnection?,
    )

    @Test
    fun `exhaustive BFS proves every seccomp connection state can terminate without leaking listener fd`() {
        val sock = TestFileDescriptors.adopt(998_100, FileDescriptorRole.UnixSocket)
        val listener = TestFileDescriptors.adopt(998_101, FileDescriptorRole.SeccompNotif)
        try {
            val events =
                listOf(
                    SeccompConnectionEvent.ListenerReceived(listener),
                    SeccompConnectionEvent.RecvFailed,
                    SeccompConnectionEvent.PollIdle,
                    SeccompConnectionEvent.PollFailed,
                    SeccompConnectionEvent.AckSucceeded,
                    SeccompConnectionEvent.AckFailed,
                    SeccompConnectionEvent.SessionFinished,
                )
            val report =
                StateMachineModelChecker.verify(
                    initialState = ConnectionNode(SeccompConnection.Accepted(sock)),
                    eventsFor = { node -> if (node.connection == null) emptyList() else events },
                    step = { node, event ->
                        val state = node.connection ?: return@verify null
                        val transition = SeccompConnectionMachine.evaluate(state, event)
                        // Any listener received out of order must be explicitly closed.
                        if (event is SeccompConnectionEvent.ListenerReceived && state !is SeccompConnection.Accepted) {
                            assertTrue(
                                transition.effects.any { it is SeccompConnectionEffect.CloseRejectedListener },
                                "Out-of-order ListenerReceived in $state must emit CloseRejectedListener",
                            )
                        }
                        ConnectionNode(transition.connection)
                    },
                    isTerminal = { it.connection == null },
                )
            assertEquals(4, report.visitedCount)
            assertEquals(1, report.terminalCount)
        } finally {
            FdEpoch.retire(sock.value, sock.generation)
            FdEpoch.retire(listener.value, listener.generation)
        }
    }
}
