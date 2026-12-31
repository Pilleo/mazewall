package dev.mazewall.platform.daemon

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
import org.junit.jupiter.api.Assertions.assertSame
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.MethodSource
import java.util.concurrent.atomic.AtomicReference
import java.util.stream.Stream

internal class UnixListenDaemonMachineTest {
    companion object {
        private val server = TestFileDescriptors
            .replace<FileDescriptorRole.UnixSocket>(20)
        private val listening = UnixListenDaemonState.Listening(server, "/tmp/mw.sock")
        private val active = UnixListenDaemonState.Active(server, "/tmp/mw.sock")

        data class TransitionTestCase(
            val name: String,
            val initialState: UnixListenDaemonState,
            val event: UnixListenDaemonEvent,
            val expectedState: UnixListenDaemonState,
            val expectedEffectTypes: List<Class<out UnixListenDaemonEffect>> = emptyList(),
            val effectValidator: (List<UnixListenDaemonEffect>) -> Unit = {},
        ) {
            override fun toString(): String = name
        }

        @JvmStatic
        fun daemonTransitions(): Stream<TransitionTestCase> = (lifecycleTransitions() + violationAndLateTransitions()).stream()

        private fun lifecycleTransitions(): List<TransitionTestCase> =
            listOf(
            TransitionTestCase(
                name = "uninitialized binds to listening",
                initialState = UnixListenDaemonState.Uninitialized,
                event = UnixListenDaemonEvent.Bound(server, "/tmp/mw.sock"),
                expectedState = listening,
                expectedEffectTypes = listOf(UnixListenDaemonEffect.LogListening::class.java),
            ),
            TransitionTestCase(
                name = "listening announces ready to become active",
                initialState = listening,
                event = UnixListenDaemonEvent.ReadyAnnounced,
                expectedState = active,
                expectedEffectTypes = listOf(UnixListenDaemonEffect.PublishReady::class.java),
            ),
            TransitionTestCase(
                name = "active shutdown request becomes shutting down",
                initialState = active,
                event = UnixListenDaemonEvent.ShutdownRequested("test"),
                expectedState = UnixListenDaemonState.ShuttingDown,
                expectedEffectTypes = listOf(UnixListenDaemonEffect.LogShutdown::class.java),
                effectValidator = { effects ->
                    assertEquals("test", effects.filterIsInstance<UnixListenDaemonEffect.LogShutdown>().single().source)
                },
            ),
            TransitionTestCase(
                name = "second shutdown request is a no-op",
                initialState = UnixListenDaemonState.ShuttingDown,
                event = UnixListenDaemonEvent.ShutdownRequested("again"),
                expectedState = UnixListenDaemonState.ShuttingDown,
                expectedEffectTypes = emptyList(),
            ),
            TransitionTestCase(
                name = "accept loop finished from shutting down still closes the event server fd",
                initialState = UnixListenDaemonState.ShuttingDown,
                event = UnixListenDaemonEvent.AcceptLoopFinished(server),
                expectedState = UnixListenDaemonState.Terminated,
                expectedEffectTypes = listOf(UnixListenDaemonEffect.CloseServer::class.java),
                effectValidator = { effects ->
                    assertTrue(effects.any { it is UnixListenDaemonEffect.CloseServer && it.serverFd == server })
                },
            ),
            TransitionTestCase(
                name = "accept loop finished from active terminates and closes the server",
                initialState = active,
                event = UnixListenDaemonEvent.AcceptLoopFinished(server),
                expectedState = UnixListenDaemonState.Terminated,
                expectedEffectTypes = listOf(
                    UnixListenDaemonEffect.CloseServer::class.java,
                    UnixListenDaemonEffect.StopConnectionWorkers::class.java,
                    UnixListenDaemonEffect.AwaitConnectionWorkers::class.java,
                    UnixListenDaemonEffect.CloseTrackedConnections::class.java,
                    UnixListenDaemonEffect.ClearConnectionTables::class.java,
                ),
            ),
            TransitionTestCase(
                name = "accept loop finished from listening falls back to the state server fd",
                initialState = listening,
                event = UnixListenDaemonEvent.AcceptLoopFinished(),
                expectedState = UnixListenDaemonState.Terminated,
                expectedEffectTypes = listOf(UnixListenDaemonEffect.CloseServer::class.java),
                effectValidator = { effects ->
                    assertEquals(server, effects.filterIsInstance<UnixListenDaemonEffect.CloseServer>().single().serverFd)
                },
            ),
            TransitionTestCase(
                name = "accept loop finished from active falls back to the state server fd",
                initialState = active,
                event = UnixListenDaemonEvent.AcceptLoopFinished(),
                expectedState = UnixListenDaemonState.Terminated,
                expectedEffectTypes = listOf(UnixListenDaemonEffect.CloseServer::class.java),
                effectValidator = { effects ->
                    assertEquals(server, effects.filterIsInstance<UnixListenDaemonEffect.CloseServer>().single().serverFd)
                },
            ),
            TransitionTestCase(
                name = "terminated closes a late bind descriptor",
                initialState = UnixListenDaemonState.Terminated,
                event = UnixListenDaemonEvent.Bound(server, "/tmp/mw.sock"),
                expectedState = UnixListenDaemonState.Terminated,
                expectedEffectTypes = listOf(UnixListenDaemonEffect.CloseServer::class.java),
            ),
            TransitionTestCase(
                name = "terminated ignores ready",
                initialState = UnixListenDaemonState.Terminated,
                event = UnixListenDaemonEvent.ReadyAnnounced,
                expectedState = UnixListenDaemonState.Terminated,
                expectedEffectTypes = emptyList(),
            ),
        )

        private fun violationAndLateTransitions(): List<TransitionTestCase> =
            listOf(
            TransitionTestCase(
                name = "uninitialized readiness is a protocol violation that terminates",
                initialState = UnixListenDaemonState.Uninitialized,
                event = UnixListenDaemonEvent.ReadyAnnounced,
                expectedState = UnixListenDaemonState.Terminated,
                expectedEffectTypes = listOf(
                    UnixListenDaemonEffect.StopConnectionWorkers::class.java,
                    UnixListenDaemonEffect.AwaitConnectionWorkers::class.java,
                    UnixListenDaemonEffect.CloseTrackedConnections::class.java,
                    UnixListenDaemonEffect.ClearConnectionTables::class.java,
                ),
            ),
            TransitionTestCase(
                name = "uninitialized shutdown still reaches shutting down",
                initialState = UnixListenDaemonState.Uninitialized,
                event = UnixListenDaemonEvent.ShutdownRequested("early"),
                expectedState = UnixListenDaemonState.ShuttingDown,
                expectedEffectTypes = listOf(UnixListenDaemonEffect.LogShutdown::class.java),
            ),
            TransitionTestCase(
                name = "uninitialized accept loop completion terminates without a closeable fd",
                initialState = UnixListenDaemonState.Uninitialized,
                event = UnixListenDaemonEvent.AcceptLoopFinished(),
                expectedState = UnixListenDaemonState.Terminated,
                expectedEffectTypes = listOf(
                    UnixListenDaemonEffect.StopConnectionWorkers::class.java,
                    UnixListenDaemonEffect.AwaitConnectionWorkers::class.java,
                    UnixListenDaemonEffect.CloseTrackedConnections::class.java,
                    UnixListenDaemonEffect.ClearConnectionTables::class.java,
                ),
            ),
            TransitionTestCase(
                name = "listening shutdown request becomes shutting down",
                initialState = listening,
                event = UnixListenDaemonEvent.ShutdownRequested("before-ready"),
                expectedState = UnixListenDaemonState.ShuttingDown,
                expectedEffectTypes = listOf(UnixListenDaemonEffect.LogShutdown::class.java),
            ),
            TransitionTestCase(
                name = "listening duplicate bind terminates and closes the server",
                initialState = listening,
                event = UnixListenDaemonEvent.Bound(server, "/tmp/mw.sock"),
                expectedState = UnixListenDaemonState.Terminated,
                expectedEffectTypes = listOf(UnixListenDaemonEffect.CloseServer::class.java),
            ),
            TransitionTestCase(
                name = "active ignores a duplicate ready announcement",
                initialState = active,
                event = UnixListenDaemonEvent.ReadyAnnounced,
                expectedState = active,
            ),
            TransitionTestCase(
                name = "active duplicate bind terminates and closes the server",
                initialState = active,
                event = UnixListenDaemonEvent.Bound(server, "/tmp/mw.sock"),
                expectedState = UnixListenDaemonState.Terminated,
                expectedEffectTypes = listOf(UnixListenDaemonEffect.CloseServer::class.java),
            ),
            TransitionTestCase(
                name = "shutting down ignores a ready announcement",
                initialState = UnixListenDaemonState.ShuttingDown,
                event = UnixListenDaemonEvent.ReadyAnnounced,
                expectedState = UnixListenDaemonState.ShuttingDown,
            ),
            TransitionTestCase(
                name = "shutting down duplicate bind terminates and closes the delivered server",
                initialState = UnixListenDaemonState.ShuttingDown,
                event = UnixListenDaemonEvent.Bound(server, "/tmp/mw.sock"),
                expectedState = UnixListenDaemonState.Terminated,
                expectedEffectTypes = listOf(UnixListenDaemonEffect.CloseServer::class.java),
            ),
            TransitionTestCase(
                name = "terminated ignores shutdown requests",
                initialState = UnixListenDaemonState.Terminated,
                event = UnixListenDaemonEvent.ShutdownRequested("late"),
                expectedState = UnixListenDaemonState.Terminated,
            ),
            TransitionTestCase(
                name = "terminated ignores accept-loop completion",
                initialState = UnixListenDaemonState.Terminated,
                event = UnixListenDaemonEvent.AcceptLoopFinished(server),
                expectedState = UnixListenDaemonState.Terminated,
            ),
        )
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("daemonTransitions")
    fun `verify daemon transition matrix`(testCase: TransitionTestCase) {
        val t = UnixListenDaemonMachine.evaluate(testCase.initialState, testCase.event)
        assertEquals(testCase.expectedState, t.state)
        for (expectedEffect in testCase.expectedEffectTypes) {
            assertTrue(
                t.effects.any { expectedEffect.isInstance(it) },
                "Expected effect of type ${expectedEffect.simpleName} but got ${t.effects}",
            )
        }
        if (testCase.expectedEffectTypes.isEmpty()) {
            assertTrue(t.effects.isEmpty(), "Expected no effects but got ${t.effects}")
        }
        testCase.effectValidator(t.effects)
    }

    @Test
    fun `apply cas-installs the next state then runs effects`() {
        val ref = AtomicReference<UnixListenDaemonState>(UnixListenDaemonState.Uninitialized)
        val seen = mutableListOf<UnixListenDaemonEffect>()
        UnixListenDaemonMachine.apply(ref, UnixListenDaemonEvent.Bound(server, "/tmp/mw.sock")) {
            seen.addAll(it)
        }
        assertEquals(listening, ref.get())
        assertTrue(seen.single() is UnixListenDaemonEffect.LogListening)
        UnixListenDaemonMachine.apply(ref, UnixListenDaemonEvent.ReadyAnnounced) { seen.addAll(it) }
        assertEquals(active, ref.get())
    }

    @Test
    fun `apply same-state skip does not replace the reference`() {
        val shutting = UnixListenDaemonState.ShuttingDown
        val ref = AtomicReference<UnixListenDaemonState>(shutting)
        UnixListenDaemonMachine.apply(ref, UnixListenDaemonEvent.ShutdownRequested("again")) { }
        assertSame(shutting, ref.get())
    }

    @Test
    fun `retained, invalid, and terminal observations have distinct outcomes`() {
        val duplicateReady = UnixListenDaemonMachine.evaluate(active, UnixListenDaemonEvent.ReadyAnnounced)
        val invalidReady = UnixListenDaemonMachine.evaluate(UnixListenDaemonState.Uninitialized, UnixListenDaemonEvent.ReadyAnnounced)
        val lateReady = UnixListenDaemonMachine.evaluate(UnixListenDaemonState.Terminated, UnixListenDaemonEvent.ReadyAnnounced)

        assertTrue(duplicateReady.outcome is UnixListenDaemonOutcome.BenignObservation)
        assertTrue(invalidReady.outcome is UnixListenDaemonOutcome.ProtocolViolation)
        assertTrue(lateReady.outcome is UnixListenDaemonOutcome.PostTerminalObservation)
    }
}
