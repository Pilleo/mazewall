package dev.mazewall.platform.daemon

import dev.mazewall.core.StateMachineModelChecker
import dev.mazewall.platform.fd.FdEpoch
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.lifecycle.TestFileDescriptors
import org.junit.jupiter.api.Test
import kotlin.test.assertEquals

class UnixListenDaemonMachineModelTest {
    @Test
    fun `exhaustive BFS proves every daemon state can reach Terminated`() {
        val server = TestFileDescriptors.adopt(998_102, FileDescriptorRole.UnixSocket)
        try {
            val events =
                listOf(
                    UnixListenDaemonEvent.Bound(server, "/tmp/test.sock"),
                    UnixListenDaemonEvent.ReadyAnnounced,
                    UnixListenDaemonEvent.ShutdownRequested("test"),
                    UnixListenDaemonEvent.AcceptLoopFinished(server),
                )
            val initial: UnixListenDaemonState = UnixListenDaemonState.Uninitialized
            val report =
                StateMachineModelChecker.verify(
                    initialState = initial,
                    eventsFor = { events },
                    step = { state, event -> UnixListenDaemonMachine.evaluate(state, event).state },
                    isTerminal = { it == UnixListenDaemonState.Terminated },
                )
            assertEquals(5, report.visitedCount)
            assertEquals(1, report.terminalCount)
        } finally {
            FdEpoch.retire(server.value, server.generation)
        }
    }
}
