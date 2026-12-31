package dev.mazewall.profiler.internal.engine

import dev.mazewall.core.StateMachineModelChecker
import dev.mazewall.ffi.networking.SeccompConnection
import dev.mazewall.ffi.networking.SeccompConnectionEvent
import dev.mazewall.platform.fd.FdEpoch
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.lifecycle.TestFileDescriptors
import dev.mazewall.platform.lifecycle.Tid
import dev.mazewall.profiler.api.PathResolution
import dev.mazewall.profiler.api.SyscallEvent
import dev.mazewall.profiler.api.SyscallEventState
import dev.mazewall.profiler.internal.decoder.ConnectResolution
import org.junit.jupiter.api.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class ProfilerAndConnectionProductModelTest {
    private sealed interface SyncEvent {
        data object SessionHandshakeComplete : SyncEvent

        data object SessionTerminated : SyncEvent
    }

    @Test
    fun `product BFS proves SeccompConnection and ProfilerSession handle pass-through and terminate cleanly`() {
        val sock = TestFileDescriptors.adopt(998_300, FileDescriptorRole.UnixSocket)
        val listener = TestFileDescriptors.adopt(998_301, FileDescriptorRole.SeccompNotif)
        val sampleEvent =
            SyscallEvent.fromEvidence<SyscallEventState.Resolved>(
                tid = Tid(42),
                syscallName = "OPENAT",
                args = emptyList(),
                pathResolution = PathResolution.NotApplicable,
                connectResolution = ConnectResolution.NotApplicable,
            )
        try {
            val report =
                StateMachineModelChecker.verifyProduct(
                    initialLeft = SeccompConnection.Accepted(sock) as SeccompConnection?,
                    initialRight = ProfilerState.Connected(sock) as ProfilerState,
                    leftEvents = { conn, _ ->
                        when (conn) {
                            is SeccompConnection.Accepted -> listOf(SeccompConnectionEvent.ListenerReceived(listener))
                            is SeccompConnection.FdAttached -> emptyList()
                            is SeccompConnection.Active -> emptyList()
                            null -> emptyList()
                        }
                    },
                    rightEvents = { conn, prof ->
                        if (conn !is SeccompConnection.Active) emptyList() else profilerEvents(prof, sampleEvent)
                    },
                    syncEvents = { conn, prof ->
                        buildList {
                            if (conn is SeccompConnection.FdAttached && prof is ProfilerState.Connected) {
                                add(SyncEvent.SessionHandshakeComplete)
                            }
                            if (conn is SeccompConnection.Active && (prof is ProfilerState.Terminated || prof is ProfilerState.PassThrough)) {
                                add(SyncEvent.SessionTerminated)
                            }
                        }
                    },
                    stepLeft = { conn, _, event ->
                        conn?.let {
                            dev.mazewall.ffi.networking.SeccompConnectionMachine
                            .evaluate(it, event)
                            .connection
                        }
                    },
                    stepRight = { _, prof, event ->
                        val transition = ProfilerSessionMachine.evaluate(prof, event)
                        if (prof is ProfilerState.WaitingForAck && prof.passThroughRequested && event is ProfilerSessionEvent.AckSucceeded) {
                            assertEquals(SessionDirective.EnterPassThrough, transition.directive)
                            assertTrue(transition.state is ProfilerState.PassThrough)
                        }
                        transition.state
                    },
                    stepSync = { conn, prof, sync ->
                        when (sync) {
                            SyncEvent.SessionHandshakeComplete -> {
                                val nextConn = dev.mazewall.ffi.networking.SeccompConnectionMachine
                                    .evaluate(checkNotNull(conn), SeccompConnectionEvent.AckSucceeded)
                                    .connection
                                StateMachineModelChecker.ProductState(nextConn, ProfilerState.ActiveSession(sock, listener))
                            }
                            SyncEvent.SessionTerminated ->
                                StateMachineModelChecker.ProductState(null, ProfilerState.Terminated(sock, listener))
                        }
                    },
                    isTerminal = { conn, prof -> conn == null && prof is ProfilerState.Terminated },
                    jointInvariant = { conn, prof ->
                        if (conn == null) {
                            assertTrue(prof is ProfilerState.Terminated, "Profiler remained active after connection ended: $prof")
                        }
                    },
                    maxStates = 1_000,
                )
            assertTrue(report.visitedCount >= 6, "Expected meaningful profiler×connection state space, got ${report.visitedCount}")
            assertEquals(1, report.terminalCount)
        } finally {
            FdEpoch.retire(sock.value, sock.generation)
            FdEpoch.retire(listener.value, listener.generation)
        }
    }

    private fun profilerEvents(
        state: ProfilerState,
        sampleEvent: SyscallEvent<SyscallEventState.Resolved>,
    ): List<ProfilerSessionEvent> =
        when (state) {
            is ProfilerState.ActiveSession ->
                listOf(
                    ProfilerSessionEvent.NotificationReceived(1L, sampleEvent),
                    ProfilerSessionEvent.NoisePathBypassed,
                    ProfilerSessionEvent.TransportFailed,
                )
            is ProfilerState.Notified ->
                listOf(
                    ProfilerSessionEvent.EventDelivered,
                    ProfilerSessionEvent.HandshakeFailed,
                    ProfilerSessionEvent.TransportFailed,
                )
            is ProfilerState.WaitingForAck ->
                buildList {
                    add(ProfilerSessionEvent.AckSucceeded())
                    if (!state.passThroughRequested) add(ProfilerSessionEvent.PassThroughRequested)
                    add(ProfilerSessionEvent.HandshakeFailed)
                    add(ProfilerSessionEvent.TransportFailed)
                }
            is ProfilerState.PassThrough,
            is ProfilerState.Terminated,
            is ProfilerState.Connected,
            is ProfilerState.HandshakeAck,
            -> emptyList()
        }
}
