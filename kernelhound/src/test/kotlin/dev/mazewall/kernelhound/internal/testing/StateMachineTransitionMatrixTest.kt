package dev.mazewall.kernelhound.internal.testing

import dev.mazewall.kernelhound.api.BarrierReleaseOrder
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertInstanceOf
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class StateMachineTransitionMatrixTest {
    @Test
    fun `SessionLifecycleMachine enforces single-flight startup and shutdown matrix`() {
        val idle = SessionLifecycleState.Idle
        assertTrue(SessionLifecycleMachine.isUsable(idle))
        assertFalse(SessionLifecycleMachine.isTerminal(idle))
        assertFalse(SessionLifecycleMachine.hasHadSession(idle))

        // Idle -> Starting
        val launch = SessionLifecycleMachine.onStartRequested(idle, threadId = 10L, nextAttemptId = 1L)
        assertEquals(SessionStartDecision.Launch(1L), launch.decision)
        val starting = assertInstanceOf(SessionLifecycleState.Starting::class.java, launch.state)
        assertTrue(SessionLifecycleMachine.isUsable(starting))
        assertTrue(SessionLifecycleMachine.hasHadSession(starting))

        // Reentrant startup on same thread rejected
        val reentrant = SessionLifecycleMachine.onStartRequested(starting, threadId = 10L, nextAttemptId = 2L)
        assertInstanceOf(SessionStartDecision.Rejected::class.java, reentrant.decision)
        assertEquals(starting, reentrant.state)

        // Concurrent startup on different thread joins
        val join = SessionLifecycleMachine.onStartRequested(starting, threadId = 20L, nextAttemptId = 2L)
        assertEquals(SessionStartDecision.Join(1L), join.decision)
        assertEquals(starting, join.state)

        // Startup failure for matching attempt resets to Idle; mismatched attempt is ignored
        assertEquals(starting, SessionLifecycleMachine.onStartupFailed(starting, attemptId = 99L))
        assertEquals(SessionLifecycleState.Idle, SessionLifecycleMachine.onStartupFailed(starting, attemptId = 1L))

        // Shutdown while starting on different thread waits for in-flight startup
        val shutdownDuringStart = SessionLifecycleMachine.onShutdownRequested(starting, threadId = 30L, onlyIfStarted = true)
        assertEquals(
            SessionShutdownDecision.Begin(hadSession = true, awaitInFlightStartup = true),
            shutdownDuringStart.decision,
        )
        val shuttingDown = assertInstanceOf(SessionLifecycleState.ShuttingDown::class.java, shutdownDuringStart.state)
        assertFalse(SessionLifecycleMachine.isUsable(shuttingDown))
        assertTrue(SessionLifecycleMachine.isTerminal(shuttingDown))

        // Self-thread shutdown during ShuttingDown is a no-op (prevents deadlock)
        assertEquals(
            SessionShutdownDecision.SelfThreadNoOp,
            SessionLifecycleMachine.onShutdownRequested(shuttingDown, threadId = 30L, onlyIfStarted = false).decision,
        )
        // Other thread awaits in-progress shutdown
        assertEquals(
            SessionShutdownDecision.AwaitInProgress,
            SessionLifecycleMachine.onShutdownRequested(shuttingDown, threadId = 40L, onlyIfStarted = false).decision,
        )

        // Late startup success after shutdown must discard
        val lateCommit = SessionLifecycleMachine.onStartupSucceeded(shuttingDown, attemptId = 1L)
        assertEquals(SessionStartupCompleteDecision.Discard, lateCommit.decision)
        assertEquals(shuttingDown, lateCommit.state)

        // Shutdown completed transitions to Shutdown
        val done = SessionLifecycleMachine.onShutdownCompleted(shuttingDown)
        assertEquals(SessionLifecycleState.Shutdown(hadSession = true), done)
        assertEquals(
            SessionShutdownDecision.AlreadyShutdown,
            SessionLifecycleMachine.onShutdownRequested(done, threadId = 50L, onlyIfStarted = false).decision,
        )
        assertInstanceOf(
            SessionStartDecision.Rejected::class.java,
            SessionLifecycleMachine.onStartRequested(done, threadId = 50L, nextAttemptId = 2L).decision,
        )

        // Happy path: Starting -> Running -> ShuttingDown -> Shutdown
        val committed = SessionLifecycleMachine.onStartupSucceeded(starting, attemptId = 1L)
        assertEquals(SessionStartupCompleteDecision.Commit, committed.decision)
        val running = assertInstanceOf(SessionLifecycleState.Running::class.java, committed.state)
        assertEquals(
            SessionStartDecision.UseExisting,
            SessionLifecycleMachine.onStartRequested(running, threadId = 60L, nextAttemptId = 2L).decision,
        )
        assertEquals(
            SessionShutdownDecision.Begin(hadSession = true, awaitInFlightStartup = false),
            SessionLifecycleMachine.onShutdownRequested(running, threadId = 60L, onlyIfStarted = false).decision,
        )

        // Shutdown if not started stays Idle; unconditional shutdown moves to Shutdown(false)
        assertEquals(
            SessionLifecycleState.Idle,
            SessionLifecycleMachine.onShutdownRequested(idle, threadId = 70L, onlyIfStarted = true).state,
        )
        assertEquals(
            SessionLifecycleState.Shutdown(hadSession = false),
            SessionLifecycleMachine.onShutdownRequested(idle, threadId = 70L, onlyIfStarted = false).state,
        )
    }

    @Test
    fun `TsyncHandshakeMachine forbids split-brain snapshots and enforces phase matrix`() {
        assertThrows(IllegalArgumentException::class.java) {
            TsyncHandshakeSnapshot(TsyncPreStep1Phase.Prewarming, TsyncHandshakeCommand.ABORT)
        }
        assertThrows(IllegalArgumentException::class.java) {
            TsyncHandshakeSnapshot(TsyncPreStep1Phase.Aborted, TsyncHandshakeCommand.WAIT)
        }

        val initial = TsyncHandshakeSnapshot.Initial
        assertTrue(initial.isWaitingForSnapshot)
        assertFalse(initial.canProceedToStep1)

        // Cannot snapshot before prewarm finishes
        assertInstanceOf(TsyncTransitionResult.Invalid::class.java, TsyncHandshakeMachine.markSnapshotTaken(initial))
        // Cannot transition back to WAIT
        assertInstanceOf(
            TsyncTransitionResult.Invalid::class.java,
            TsyncHandshakeMachine.transitionCommand(initial, TsyncHandshakeCommand.WAIT),
        )

        val prewarmDone =
            (TsyncHandshakeMachine.markPrewarmDone(initial) as TsyncTransitionResult.Updated).snapshot
        assertEquals(TsyncPreStep1Phase.PrewarmDone, prewarmDone.phase)
        assertInstanceOf(TsyncTransitionResult.Invalid::class.java, TsyncHandshakeMachine.markPrewarmDone(prewarmDone))

        val snapTaken =
            (TsyncHandshakeMachine.markSnapshotTaken(prewarmDone) as TsyncTransitionResult.Updated).snapshot
        assertTrue(snapTaken.canProceedToStep1)
        assertFalse(snapTaken.isWaitingForSnapshot)
        assertInstanceOf(TsyncTransitionResult.Invalid::class.java, TsyncHandshakeMachine.markSnapshotTaken(snapTaken))

        // Proceed then abort returns applied=false (never aborts after PROCEED)
        val proceed = TsyncHandshakeMachine.transitionCommand(snapTaken, TsyncHandshakeCommand.PROCEED) as TsyncTransitionResult.Updated
        assertTrue(proceed.applied)
        val abortAfterProceed = TsyncHandshakeMachine.transitionCommand(proceed.snapshot, TsyncHandshakeCommand.ABORT) as TsyncTransitionResult.Updated
        assertFalse(abortAfterProceed.applied)
        assertEquals(TsyncHandshakeCommand.PROCEED, abortAfterProceed.snapshot.command)

        // Abort atomically sets both phase=Aborted and command=ABORT
        val aborted = TsyncHandshakeMachine.transitionCommand(initial, TsyncHandshakeCommand.ABORT) as TsyncTransitionResult.Updated
        assertTrue(aborted.applied)
        assertTrue(aborted.snapshot.isAborted)
        assertEquals(TsyncPreStep1Phase.Aborted, aborted.snapshot.phase)
        assertEquals(TsyncHandshakeCommand.ABORT, aborted.snapshot.command)
        assertInstanceOf(
            TsyncTransitionResult.Invalid::class.java,
            TsyncHandshakeMachine.transitionCommand(aborted.snapshot, TsyncHandshakeCommand.PROCEED),
        )
        assertFalse((TsyncHandshakeMachine.markPrewarmDone(aborted.snapshot) as TsyncTransitionResult.Updated).applied)
        assertFalse((TsyncHandshakeMachine.markSnapshotTaken(aborted.snapshot) as TsyncTransitionResult.Updated).applied)
    }

    @Test
    fun `SupervisorReactorMachine enforces mode, holdBarrier, and enqueue invariants`() {
        val active = SupervisorReactorMachine.onSetMode(SupervisorReactorMachine.initialPhase(), ruleMask = 7, forwardFutex = true)
        assertEquals(7, SupervisorReactorMachine.ruleMaskOf(active))
        assertTrue(SupervisorReactorMachine.forwardFutexOf(active))
        assertFalse(SupervisorReactorMachine.isPassThrough(active))
        assertTrue(SupervisorReactorMachine.isSocketOpen(active))

        val passThrough = SupervisorReactorMachine.onEnterPassThrough(active)
        assertTrue(SupervisorReactorMachine.isPassThrough(passThrough))
        assertEquals(0, SupervisorReactorMachine.ruleMaskOf(passThrough))
        assertFalse(SupervisorReactorMachine.forwardFutexOf(passThrough))
        assertTrue(SupervisorReactorMachine.isSocketOpen(passThrough))
        assertEquals(passThrough, SupervisorReactorMachine.onSetMode(passThrough, ruleMask = 3, forwardFutex = true))

        val disconnected = SupervisorReactorMachine.onClientDisconnected()
        assertTrue(SupervisorReactorMachine.isPassThrough(disconnected))
        assertFalse(SupervisorReactorMachine.isSocketOpen(disconnected))
        assertEquals(disconnected, SupervisorReactorMachine.onEnterPassThrough(disconnected))

        assertEquals(SupervisorHoldBarrierOutcome.Held, SupervisorReactorMachine.evaluateHoldBarrier(wasInFlight = true))
        assertEquals(SupervisorHoldBarrierOutcome.NotInFlight, SupervisorReactorMachine.evaluateHoldBarrier(wasInFlight = false))
        assertEquals(SupervisorEnqueueOutcome.Enqueued, SupervisorReactorMachine.evaluateEnqueue(socketOpen = true))
        assertEquals(SupervisorEnqueueOutcome.RejectedSocketClosed, SupervisorReactorMachine.evaluateEnqueue(socketOpen = false))
    }

    @Test
    fun `InspectorBridgeMachine starts Idle and preserves terminal failure`() {
        val idle = InspectorBridgeMachine.initialState()
        assertEquals(InspectorLoopState.Idle, idle)
        assertFalse(InspectorBridgeMachine.isRunning(idle))
        assertFalse(InspectorBridgeMachine.isStopped(idle))
        assertTrue(InspectorBridgeMachine.isActiveOrStarting(idle))
        assertNull(InspectorBridgeMachine.terminalFailureOrNull(idle))

        val starting = InspectorBridgeMachine.onStartRequested(idle)
        assertEquals(InspectorLoopState.Starting, starting)
        assertFalse(InspectorBridgeMachine.isRunning(starting))

        val running = InspectorBridgeMachine.onLoopEntered(starting)
        assertTrue(InspectorBridgeMachine.isRunning(running))

        val stopped = InspectorBridgeMachine.onStopRequested(running)
        assertTrue(InspectorBridgeMachine.isStopped(stopped))
        assertNotNull(InspectorBridgeMachine.terminalFailureOrNull(stopped))
        // Cannot re-enter Running after Stopped
        assertEquals(stopped, InspectorBridgeMachine.onLoopEntered(stopped))

        val boom = IllegalStateException("boom")
        val failed = InspectorBridgeMachine.onFailed(running, boom)
        assertTrue(InspectorBridgeMachine.isStopped(failed))
        assertEquals(boom, InspectorBridgeMachine.terminalFailureOrNull(failed))
        // First failure wins
        assertEquals(boom, InspectorBridgeMachine.terminalFailureOrNull(InspectorBridgeMachine.onFailed(failed, RuntimeException("second"))))
    }

    @Test
    fun `ScopeCoordinatorMachine checks ownership and FIFO handoff`() {
        assertEquals(
            ScopeAcquireDecision.Granted,
            ScopeCoordinatorMachine.evaluateAcquire(ownerThreadId = null, currentThreadId = 1L, hasWaiters = false),
        )
        assertEquals(
            ScopeAcquireDecision.EnqueueWaiter,
            ScopeCoordinatorMachine.evaluateAcquire(ownerThreadId = null, currentThreadId = 1L, hasWaiters = true),
        )
        assertEquals(
            ScopeAcquireDecision.Reentrant,
            ScopeCoordinatorMachine.evaluateAcquire(ownerThreadId = 1L, currentThreadId = 1L, hasWaiters = true),
        )
        assertEquals(
            ScopeAcquireDecision.EnqueueWaiter,
            ScopeCoordinatorMachine.evaluateAcquire(ownerThreadId = 2L, currentThreadId = 1L, hasWaiters = false),
        )

        assertEquals(
            ScopeReleaseDecision.KeptOwned,
            ScopeCoordinatorMachine.evaluateRelease(stackEmpty = false, ownerMatchesCurrent = true, hasWaiters = true),
        )
        assertEquals(
            ScopeReleaseDecision.KeptOwned,
            ScopeCoordinatorMachine.evaluateRelease(stackEmpty = true, ownerMatchesCurrent = false, hasWaiters = true),
        )
        assertEquals(
            ScopeReleaseDecision.HandoffToHeadWaiter,
            ScopeCoordinatorMachine.evaluateRelease(stackEmpty = true, ownerMatchesCurrent = true, hasWaiters = true),
        )
        assertEquals(
            ScopeReleaseDecision.ReleasedIdle,
            ScopeCoordinatorMachine.evaluateRelease(stackEmpty = true, ownerMatchesCurrent = true, hasWaiters = false),
        )

        assertEquals(
            ScopeModeUpdateDecision.UpdateTopFrame,
            ScopeCoordinatorMachine.evaluateUpdateMode("t1", ownerMatchesCurrent = true, "t1", hasTopFrame = true),
        )
        assertInstanceOf(
            ScopeModeUpdateDecision.Rejected::class.java,
            ScopeCoordinatorMachine.evaluateUpdateMode("t2", ownerMatchesCurrent = false, "t1", hasTopFrame = true),
        )
        assertInstanceOf(
            ScopeModeUpdateDecision.Rejected::class.java,
            ScopeCoordinatorMachine.evaluateUpdateMode("t1", ownerMatchesCurrent = true, "t1", hasTopFrame = false),
        )
    }

    @Test
    fun `SyscallBarrierMachine tracks WatchdogReleased and preserves FIFO order`() {
        val telemetry = BarrierTelemetry(committedCount = 1)
        val timedOut = SyscallBarrierMachine.onTimeout(BarrierPhaseState.Waiting, arrived = 1, elapsedMillis = 50L, telemetry = telemetry)
        assertInstanceOf(BarrierPhaseState.TimedOut::class.java, timedOut)
        assertTrue(SyscallBarrierMachine.isReleased(timedOut))

        val held = BarrierPhaseState.ArrivedHeld(emptyList())
        assertFalse(SyscallBarrierMachine.isReleased(held))
        val watchdogReleased = SyscallBarrierMachine.onTimeout(held, arrived = 2, elapsedMillis = 100L, telemetry = telemetry)
        assertInstanceOf(BarrierPhaseState.WatchdogReleased::class.java, watchdogReleased)
        assertTrue(SyscallBarrierMachine.isReleased(watchdogReleased))
        // Terminal WatchdogReleased is preserved across drainAllRemaining
        assertEquals(watchdogReleased, SyscallBarrierMachine.onDrainRemaining(watchdogReleased))

        val sim = SyscallBarrierMachine.partitionReleaseBatch(BarrierReleaseOrder.SIMULTANEOUS, longArrayOf(1L, 2L), longArrayOf(3L))
        assertArrayEquals(longArrayOf(1L, 2L, 3L), sim.immediate)
        assertArrayEquals(longArrayOf(), sim.staggered)

        val fifo = SyscallBarrierMachine.partitionReleaseBatch(BarrierReleaseOrder.FIFO_STAGGERED, longArrayOf(1L, 2L), longArrayOf(3L))
        assertArrayEquals(longArrayOf(), fifo.immediate)
        assertArrayEquals(longArrayOf(1L, 2L, 3L), fifo.staggered)
    }

    @Test
    fun `SyscallFaultMachine enforces skip, maxInjections, and Closed state`() {
        assertEquals(
            FaultReservationDecision.SkipOccurrence,
            SyscallFaultMachine.evaluateReservation(
                phase = FaultCoordinatorPhase.Active,
                skippedOccurrences = 0,
                skipTarget = 2,
                committedCount = 0,
                stagedCount = 0,
                maxInjections = 1,
            ),
        )
        assertEquals(
            FaultReservationDecision.Reserve,
            SyscallFaultMachine.evaluateReservation(
                phase = FaultCoordinatorPhase.Active,
                skippedOccurrences = 2,
                skipTarget = 2,
                committedCount = 0,
                stagedCount = 0,
                maxInjections = 1,
            ),
        )
        assertEquals(
            FaultReservationDecision.ExhaustedOrClosed,
            SyscallFaultMachine.evaluateReservation(
                phase = FaultCoordinatorPhase.Active,
                skippedOccurrences = 2,
                skipTarget = 2,
                committedCount = 0,
                stagedCount = 1,
                maxInjections = 1,
            ),
        )
        assertEquals(
            FaultReservationDecision.ExhaustedOrClosed,
            SyscallFaultMachine.evaluateReservation(
                phase = SyscallFaultMachine.close(FaultCoordinatorPhase.Active),
                skippedOccurrences = 2,
                skipTarget = 2,
                committedCount = 0,
                stagedCount = 0,
                maxInjections = 5,
            ),
        )
    }
}
