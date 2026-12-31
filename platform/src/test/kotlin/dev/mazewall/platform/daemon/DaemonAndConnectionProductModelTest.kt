package dev.mazewall.platform.daemon

import dev.mazewall.core.StateMachineModelChecker
import dev.mazewall.ffi.networking.SeccompConnection
import dev.mazewall.ffi.networking.SeccompConnectionEffect
import dev.mazewall.ffi.networking.SeccompConnectionEvent
import dev.mazewall.ffi.networking.SeccompConnectionMachine
import dev.mazewall.platform.fd.FdEpoch
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.lifecycle.TestFileDescriptors
import org.junit.jupiter.api.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class DaemonAndConnectionProductModelTest {
    private data class DaemonSlot(
        val state: UnixListenDaemonState,
        val serverOpen: Boolean,
        val workersStopped: Boolean,
    )

    private data class ConnectionSlot(
        val connection: SeccompConnection?,
        val clientOpen: Boolean,
        val listenerOpen: Boolean,
    )

    private sealed interface SyncEvent {
        data object AcceptClient : SyncEvent

        data object ShutdownWhileConnected : SyncEvent

        data object FinishAcceptLoop : SyncEvent
    }

    @Test
    fun `product BFS proves daemon and connection lifecycle retire every descriptor exact-once`() {
        val serverFd = TestFileDescriptors.adopt(998_200, FileDescriptorRole.UnixSocket)
        val clientFd = TestFileDescriptors.adopt(998_201, FileDescriptorRole.UnixSocket)
        val listenerFd = TestFileDescriptors.adopt(998_202, FileDescriptorRole.SeccompNotif)
        try {
            val report =
                StateMachineModelChecker.verifyProduct(
                    initialLeft = DaemonSlot(UnixListenDaemonState.Uninitialized, serverOpen = false, workersStopped = false),
                    initialRight = ConnectionSlot(null, clientOpen = false, listenerOpen = false),
                    leftEvents = { daemon, _ -> daemonEvents(daemon.state, serverFd) },
                    rightEvents = { _, conn -> connectionEvents(conn.connection, listenerFd) },
                    syncEvents = { daemon, conn -> syncEvents(daemon, conn) },
                    stepLeft = { daemon, _, event -> stepDaemon(daemon, event) },
                    stepRight = { _, conn, event -> stepConnection(conn, event) },
                    stepSync = { daemon, conn, event -> stepSync(daemon, conn, event, serverFd, clientFd) },
                    isTerminal = { daemon, conn ->
                        daemon.state == UnixListenDaemonState.Terminated && conn.connection == null && !daemon.serverOpen && !conn.clientOpen && !conn.listenerOpen
                    },
                    jointInvariant = { daemon, conn ->
                        if (daemon.state == UnixListenDaemonState.Terminated) {
                            assertFalse(daemon.serverOpen, "Server FD remained open after daemon Terminated")
                            assertFalse(conn.clientOpen, "Client FD remained open after daemon Terminated")
                            assertFalse(conn.listenerOpen, "Listener FD remained open after daemon Terminated")
                            assertEquals(null, conn.connection, "Connection remained active after daemon Terminated")
                        }
                        if (conn.connection == null) {
                            assertFalse(conn.clientOpen, "Client FD leaked after connection ended")
                            assertFalse(conn.listenerOpen, "Listener FD leaked after connection ended")
                        }
                    },
                    maxStates = 1_000,
                )
            assertTrue(report.visitedCount >= 10, "Expected meaningful product state space, got ${report.visitedCount}")
            assertEquals(1, report.terminalCount)
        } finally {
            FdEpoch.retire(serverFd.value, serverFd.generation)
            FdEpoch.retire(clientFd.value, clientFd.generation)
            FdEpoch.retire(listenerFd.value, listenerFd.generation)
        }
    }

    private fun daemonEvents(
        state: UnixListenDaemonState,
        serverFd: dev.mazewall.platform.fd.FileDescriptor<FileDescriptorRole.UnixSocket, dev.mazewall.platform.fd.FdState.Open, dev.mazewall.platform.fd.FdOwnership.Owned>,
    ): List<UnixListenDaemonEvent> =
        when (state) {
            is UnixListenDaemonState.Uninitialized -> listOf(UnixListenDaemonEvent.Bound(serverFd, "/tmp/sim.sock"))
            is UnixListenDaemonState.Listening -> listOf(UnixListenDaemonEvent.ReadyAnnounced)
            is UnixListenDaemonState.Active -> emptyList()
            is UnixListenDaemonState.ShuttingDown -> emptyList()
            is UnixListenDaemonState.Terminated -> emptyList()
        }

    private fun connectionEvents(
        connection: SeccompConnection?,
        listenerFd: dev.mazewall.platform.fd.FileDescriptor<FileDescriptorRole.SeccompNotif, dev.mazewall.platform.fd.FdState.Open, dev.mazewall.platform.fd.FdOwnership.Owned>,
    ): List<SeccompConnectionEvent> {
        connection ?: return emptyList()
        return listOf(
            SeccompConnectionEvent.ListenerReceived(listenerFd),
            SeccompConnectionEvent.RecvFailed,
            SeccompConnectionEvent.PollIdle,
            SeccompConnectionEvent.PollFailed,
            SeccompConnectionEvent.AckSucceeded,
            SeccompConnectionEvent.AckFailed,
            SeccompConnectionEvent.SessionFinished,
        )
    }

    private fun syncEvents(
        daemon: DaemonSlot,
        conn: ConnectionSlot,
    ): List<SyncEvent> =
        buildList {
            if (daemon.state is UnixListenDaemonState.Active && conn.connection == null) add(SyncEvent.AcceptClient)
            if (daemon.state is UnixListenDaemonState.Listening || daemon.state is UnixListenDaemonState.Active) {
                add(SyncEvent.ShutdownWhileConnected)
            }
            if (daemon.state != UnixListenDaemonState.Terminated) add(SyncEvent.FinishAcceptLoop)
        }

    private fun stepDaemon(
        slot: DaemonSlot,
        event: UnixListenDaemonEvent,
    ): DaemonSlot {
        val transition = UnixListenDaemonMachine.evaluate(slot.state, event)
        var serverOpen = slot.serverOpen
        var workersStopped = slot.workersStopped
        if (event is UnixListenDaemonEvent.Bound && transition.state is UnixListenDaemonState.Listening) {
            serverOpen = true
        }
        transition.effects.forEach { effect ->
            when (effect) {
                is UnixListenDaemonEffect.CloseServer -> serverOpen = false
                UnixListenDaemonEffect.StopConnectionWorkers -> workersStopped = true
                else -> Unit
            }
        }
        return DaemonSlot(transition.state, serverOpen, workersStopped)
    }

    private fun stepConnection(
        slot: ConnectionSlot,
        event: SeccompConnectionEvent,
    ): ConnectionSlot? {
        val current = slot.connection ?: return null
        val transition = SeccompConnectionMachine.evaluate(current, event)
        var listenerOpen = slot.listenerOpen
        if (event is SeccompConnectionEvent.ListenerReceived) {
            if (current is SeccompConnection.Accepted) {
                listenerOpen = true
            } else {
                assertTrue(
                    transition.effects.any { it is SeccompConnectionEffect.CloseRejectedListener },
                    "Out-of-order ListenerReceived in $current must emit CloseRejectedListener",
                )
            }
        }
        return if (transition.connection == null) {
            ConnectionSlot(null, clientOpen = false, listenerOpen = false)
        } else {
            ConnectionSlot(transition.connection, clientOpen = slot.clientOpen, listenerOpen = listenerOpen)
        }
    }

    private fun stepSync(
        daemon: DaemonSlot,
        conn: ConnectionSlot,
        event: SyncEvent,
        serverFd: dev.mazewall.platform.fd.FileDescriptor<FileDescriptorRole.UnixSocket, dev.mazewall.platform.fd.FdState.Open, dev.mazewall.platform.fd.FdOwnership.Owned>,
        clientFd: dev.mazewall.platform.fd.FileDescriptor<FileDescriptorRole.UnixSocket, dev.mazewall.platform.fd.FdState.Open, dev.mazewall.platform.fd.FdOwnership.Owned>,
    ): StateMachineModelChecker.ProductState<DaemonSlot, ConnectionSlot> =
        when (event) {
            SyncEvent.AcceptClient ->
                StateMachineModelChecker.ProductState(
                    daemon,
                    ConnectionSlot(SeccompConnection.Accepted(clientFd), clientOpen = true, listenerOpen = false),
                )
            SyncEvent.ShutdownWhileConnected ->
                StateMachineModelChecker.ProductState(
                    stepDaemon(daemon, UnixListenDaemonEvent.ShutdownRequested("sync-shutdown")),
                    conn,
                )
            SyncEvent.FinishAcceptLoop -> {
                val finishFd = if (daemon.serverOpen) serverFd else null
                val nextDaemon = stepDaemon(daemon, UnixListenDaemonEvent.AcceptLoopFinished(finishFd))
                val nextConn =
                    if (nextDaemon.state == UnixListenDaemonState.Terminated) {
                        ConnectionSlot(null, clientOpen = false, listenerOpen = false)
                    } else {
                        conn
                    }
                StateMachineModelChecker.ProductState(nextDaemon, nextConn)
            }
        }
}
