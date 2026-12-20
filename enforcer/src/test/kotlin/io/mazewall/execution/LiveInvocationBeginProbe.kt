package io.mazewall.enforcer.api.execution

import io.mazewall.enforcer.api.*
import io.mazewall.enforcer.internal.execution.LiveCancellationPermit
import io.mazewall.enforcer.internal.execution.OwnedDomain
import io.mazewall.enforcer.internal.execution.RuntimeWorkerContext
import io.mazewall.enforcer.internal.execution.ScopingPreparation
import io.mazewall.enforcer.internal.supervisor.ConfinedHelperProtocol
import io.mazewall.enforcer.internal.supervisor.ConfinedHelperProtocol.Frame
import io.mazewall.ffi.enforcer.networking.ConfinedDeadline
import io.mazewall.ffi.internal.RecordingCapture
import io.mazewall.ffi.internal.captureSyntheticWithSupport
import io.mazewall.platform.engine.LiveFailure
import io.mazewall.platform.engine.LiveFailureReason
import io.mazewall.platform.engine.LiveFailureStatus
import io.mazewall.platform.engine.LiveSetup
import io.mazewall.platform.engine.TaskId
import io.mazewall.platform.engine.TaskLease
import io.mazewall.platform.engine.WorkerOwner
import org.junit.jupiter.api.Test
import java.util.concurrent.Callable
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CountDownLatch
import java.util.concurrent.ExecutionException
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import kotlin.test.assertEquals
import kotlin.test.assertFails
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue
import kotlin.test.fail

/** Child-JVM probes for live invocation begin, cancellation, recovery, and history-only refusal. */
internal class LiveInvocationBeginProbe : ConfinedHelperRuntimeWhiteBoxHarness() {
    internal fun historyOnlyProbe() =
        withRuntime(canonical = true) { fixture ->
            val recording = RecordingCapture(completeCapture = true)
            val owner = checkNotNull(fixture.canonicalOwner)
            // This reflection-only composition models ownership transitions; it is not native provenance evidence.
            val historyHelper = io.mazewall.enforcer.internal.supervisor
                .SupervisorDaemonManagerTest()
                .attachSyntheticHistoryHelper(owner, fixture.endpoint.context)
            assertSame(historyHelper.manager, canonicalOwnerHelperManager(owner))
            assertSame(historyHelper.context, owner.startedHelperContext)
            assertSame(historyHelper.context, confinedHelperManagerOriginalContext(historyHelper.manager))
            val permit = owner.canonicalPermit
            assertEquals(false, fixture.runtime.canonicalOps.canonicalTransferredHelperRetired(permit, owner, historyHelper.context))
            // The relay and capture are synthetic; this proves the domain/session protocol only.
            val ready = assertIs<LiveSetup.Ready<PreparedStackScoping>>(
                captureSyntheticWithSupport(
                    fixture.runtime,
                    fixture.reviewed,
                    fixture.resources,
                    recording,
                    helperContext = historyHelper.context,
                ) {},
            )
            recording.afterRegisterFailure.set(UnsupportedOperationException("controlled post-registration failure"))
            val outcome = CompletableFuture<Throwable?>()
            val caller = Thread.ofPlatform().start {
                outcome.complete(
                    runCatching {
                        fixture.runtime.prepare(
                            (fixture.reviewed.document.policy as CanonicalPolicyArtifact.Worker).policy,
                            DomainLimits(1, 1),
                            ready.value,
                        )
                    }.exceptionOrNull(),
                )
            }
            try {
                val first = CompletableFuture.anyOf(fixture.endpoint.firstAccepted, outcome).get(5, TimeUnit.SECONDS)
                if (first is Throwable) throw AssertionError("B6 refused before helper SETUP", first)
                val deadline = ConfinedDeadline.mint(fixture.relay.native) { 5_000_000_000 }
                val helper = fixture.relay.helper
                val setup = assertIs<Frame.Setup>(helper.receiveFrame(deadline).frame)
                assertEquals(1, installs.get())
                helper.sendFrame(Frame.Control(ConfinedHelperProtocol.ControlTag.SetupAccepted, setup.binding, setup.deadline))
                setup.manifest.capabilities.forEachIndexed { index, capability ->
                    assertEquals(Frame.Root(ConfinedHelperProtocol.RootTag.Offer, setup.binding, index, setup.deadline), helper.receiveFrame(deadline).frame)
                    helper.sendFrame(Frame.Root(ConfinedHelperProtocol.RootTag.Expected, setup.binding, index, setup.deadline))
                    helper.receiveDescriptor(deadline).use { assertEquals(capability.identity, fixture.relay.observations.observeRoot(it.handle)) }
                    helper.sendFrame(Frame.Root(ConfinedHelperProtocol.RootTag.Received, setup.binding, index, setup.deadline))
                }
                assertEquals(Frame.Root(ConfinedHelperProtocol.RootTag.Complete, setup.binding, 2, setup.deadline), helper.receiveFrame(deadline).frame)
                helper.sendFrame(Frame.Control(ConfinedHelperProtocol.ControlTag.Ready, setup.binding, setup.deadline))
                assertIs<UnsupportedOperationException>(outcome.get(5, TimeUnit.SECONDS))
                assertEquals(1, recording.registerCalls.get(), "exact Ready must reach current-worker registration")
                assertEquals(0, recording.beginCalls.get())
                assertEquals(1, installs.get(), "B6 refusal must precede worker restrictions")
                fixture.runtime.drain(timeout)
                assertTrue(runtimeManager(fixture.runtime).awaitTermination(5, TimeUnit.SECONDS))
                historyHelper.process.setAlive(false)
                assertEquals(true, fixture.runtime.canonicalOps.canonicalTransferredHelperRetired(permit, owner, historyHelper.context))
                assertEquals(false, fixture.runtime.canonicalOps.canonicalTransferredHelperRetired(permit, owner, historyHelper.context.copy()))
                val foreign = ManagedRuntime.newCanonicalAcquisition()
                assertFailsWith<IllegalStateException> {
                    fixture.runtime.canonicalOps.canonicalTransferredHelperRetired(permit, foreign, historyHelper.context)
                }
                assertEquals(1, recording.workerRetireCalls.get())
                assertFalse(recording.workerThread.get().isAlive)
                assertTrue(recording.lifecycle.indexOf("worker") < recording.lifecycle.indexOf("installation"))
                assertEquals(1, fixture.relay.reaps.get())
                // Negative control only: absent checked association leaves repeated retirement Unknown with zero helper stops.
                assertNull(owner.originalAssociation)
                val firstHistory = assertIs<ManagedRuntimeAcquisitionStatus.Unknown>(owner.retire(timeout))
                val secondHistory = assertIs<ManagedRuntimeAcquisitionStatus.Unknown>(owner.retire(timeout))
                assertSame(firstHistory.history, secondHistory.history)
                val thirdHistory = assertIs<ManagedRuntimeAcquisitionStatus.Unknown>(owner.retire(timeout))
                assertSame(firstHistory.history, thirdHistory.history)
                assertEquals(0, historyHelper.stops.get())
            } finally {
                historyHelper.release.countDown()
                caller.join(6000)
                assertFalse(caller.isAlive)
            }
        }

    private class TaskBeginProbeState(
        mode: String,
    ) {
        val beginFailure: Throwable =
            if (mode == "task_begin_fatal") {
                AssertionError("controlled fatal Begin failure")
            } else {
                IllegalStateException("controlled attached Begin failure")
            }
        val contextFailure: Throwable =
            if (mode == "task_begin_fatal_pending") {
                LinkageError("controlled fatal context failure")
            } else {
                IllegalStateException("controlled callback context failure")
            }
        val endFailure = LinkageError("controlled fatal End failure")
        val refusalCause = IllegalArgumentException("controlled Begin refusal")
        val recoveryFailure = LinkageError("controlled task recovery fatal")
        val invalidationFailure = IllegalStateException("controlled pending End invalidation failure")
        val bodyEntries = AtomicInteger()
        val firstLease = AtomicReference<TaskLease>()
        val secondLease = AtomicReference<TaskLease>()
        val callbackCalls = AtomicInteger()
        val callbackEntered = CountDownLatch(1)
        val releaseCallback = CountDownLatch(1)
        val bodyEntered = CountDownLatch(1)
        val releaseBody = CountDownLatch(1)
        val beforeRun = CountDownLatch(1)
        val releaseRun = CountDownLatch(1)
        val secondEntered = CountDownLatch(1)
        val releaseSecond = CountDownLatch(1)
        val error = AtomicReference<Throwable?>()
    }

    private fun configureTaskBeginRecording(
        mode: String,
        recording: RecordingCapture,
        state: TaskBeginProbeState,
    ) {
        when (mode) {
            "task_begin_throw", "task_begin_fatal" -> recording.taskBeginFailure.set(state.beginFailure)
            "task_begin_foreign" -> recording.foreignTaskWorker.set(true)
            "task_begin_foreign_recovered" -> {
                recording.taskBeginFailure.set(state.beginFailure)
                recording.foreignTaskWorker.set(true)
            }
            "task_begin_pending", "task_begin_fatal_pending" -> recording.taskEndResult.set(recording.pendingRetireOutcome)
            "task_begin_pending_throw" -> {
                recording.taskEndResult.set(recording.pendingRetireOutcome)
                recording.beforeInvalidate = { throw state.invalidationFailure }
            }
            "task_begin_refused", "task_begin_late_refused" -> recording.taskEndResult.set(recording.refusedOutcome)
            "task_begin_late_fatal_end" -> recording.taskEndFailure.set(state.endFailure)
            "task_begin_refused_recovery" -> {
                recording.taskBeginRefusal.set(LiveFailure(LiveFailureStatus.Stale, LiveFailureReason.IdentityMismatch, state.refusalCause))
                recording.taskRecoveryFailure.set(state.recoveryFailure)
            }
        }
    }

    private fun exerciseLiveTaskRevocationMode(
        mode: String,
        domain: OwnedDomain,
        invocation: io.mazewall.enforcer.internal.execution.OwnedInvocation<Int>,
        current: TaskLease,
        recording: RecordingCapture,
    ) {
        val slot = domainLiveWorkers(domain).slot(0)
        if (mode == "task_begin_retained_frontier" || mode == "task_begin_retained_slot") {
            // Synthetic state frontier: model a retained lease before slot record publication.
            clearLiveWorkerSlotPublication(slot) {
                if (mode == "task_begin_retained_slot") slot.retainCleanup(invocation, current)
            }
            domain.liveTaskAdmission.revokeLiveTask(slot, invocation, current)
            assertEquals(0, recording.copyCalls.get())
            return
        }
        domain.liveTaskAdmission.revokeLiveTask(slot, invocation, current)
        val foreign = TaskLease(current.worker, TaskId(current.task.value + 1))
        assertFailsWith<IllegalStateException> { domain.liveTaskAdmission.revokeLiveTask(slot, invocation, foreign) }
    }

    private fun buildPrimaryTaskInvocation(
        mode: String,
        fixture: RuntimeFixture,
        domain: OwnedDomain,
        recording: RecordingCapture,
        cancellationPermit: LiveCancellationPermit,
        state: TaskBeginProbeState,
    ): io.mazewall.enforcer.internal.execution.OwnedInvocation<Int> {
        lateinit var invocation: io.mazewall.enforcer.internal.execution.OwnedInvocation<Int>
        invocation = io.mazewall.enforcer.internal.execution.OwnedInvocation(
            domain,
            Callable {
                val current = checkNotNull(RuntimeWorkerContext.liveTask)
                assertSame(recording.workerOwner.get(), current.worker)
                state.firstLease.set(current)
                state.bodyEntries.incrementAndGet()
                if (mode == "task_begin_tombstone" || mode == "task_begin_retained_frontier" || mode == "task_begin_retained_slot") {
                    exerciseLiveTaskRevocationMode(mode, domain, invocation, current, recording)
                }
                if (mode == "task_begin_context_inline") {
                    val snapshot = InvocationContextSnapshot(emptyMap()) {
                        assertSame(current, RuntimeWorkerContext.liveTask)
                        AutoCloseable { assertSame(current, RuntimeWorkerContext.liveTask) }
                    }
                    invocation.withContext(
                        snapshot,
                        Callable {
                            callRuntimeInline(fixture.runtime) { assertSame(current, RuntimeWorkerContext.liveTask) }
                        },
                    )
                }
                if (mode == "task_begin_cancel_running" || mode == "task_begin_fail_running") {
                    state.bodyEntered.countDown()
                    while (state.releaseBody.count != 0L) {
                        runCatching { state.releaseBody.await() }
                    }
                }
                42
            },
            cancellationPermit,
        )
        return invocation
    }

    private fun attachTaskBeginCallback(
        mode: String,
        recording: RecordingCapture,
        invocation: io.mazewall.enforcer.internal.execution.OwnedInvocation<Int>,
        state: TaskBeginProbeState,
    ): java.util.concurrent.CompletionStage<Void> =
        invocation.result().thenRun {
            assertSame(invocation, RuntimeWorkerContext.invocation)
            assertSame(state.firstLease.get(), RuntimeWorkerContext.liveTask)
            assertEquals(1, recording.beginCalls.get())
            assertEquals(0, recording.endCalls.get())
            if (mode in setOf("task_begin_late", "task_begin_late_refused", "task_begin_late_fatal_end", "task_begin_fatal_pending")) {
                val snapshot = InvocationContextSnapshot(emptyMap()) {
                    if (mode == "task_begin_fatal_pending") AutoCloseable { throw state.contextFailure } else throw state.contextFailure
                }
                val observed = assertFailsWith<Throwable> { invocation.withContext(snapshot, Callable { 1 }) }
                assertSame(state.contextFailure, observed)
            }
            state.callbackCalls.incrementAndGet()
            if (mode == "task_begin_callback_blocked") {
                state.callbackEntered.countDown()
                check(state.releaseCallback.await(5, TimeUnit.SECONDS))
            }
        }

    private fun startTaskBeginWorker(
        mode: String,
        domain: OwnedDomain,
        frozen: io.mazewall.enforcer.internal.execution.FrozenStackScoping.Live,
        recording: RecordingCapture,
        admission: java.util.concurrent.Semaphore,
        pending: MutableSet<Any>,
        invocation: io.mazewall.enforcer.internal.execution.OwnedInvocation<Int>,
        second: io.mazewall.enforcer.internal.execution.OwnedInvocation<Int>,
        state: TaskBeginProbeState,
    ): Thread =
        Thread.ofPlatform().unstarted {
            try {
                val owner = frozen.bootstrap.sealed
                val receipt = recording.contexts.prepareWorkerReceipt(owner)
                val registered = assertIs<LiveSetup.Ready<WorkerOwner>>(recording.contexts.registerCurrent(owner, receipt)).value
                val slot = domainLiveWorkers(domain).slot(0)
                slot.thread = Thread.currentThread()
                slot.tid = registered.tid
                slot.worker = registered
                slot.registrationReserved = true
                RuntimeWorkerContext.enter(domain, frozen)
                RuntimeWorkerContext.bindLiveWorker(registered)
                try {
                    if (mode == "task_begin_cancel_before_run" || mode == "task_begin_fail_before_run") {
                        state.beforeRun.countDown()
                        check(state.releaseRun.await(5, TimeUnit.SECONDS))
                    }
                    invocation.run()
                    if (mode == "task_begin" || mode == "task_begin_stale") {
                        admission.acquire()
                        check(pending.add(second))
                        second.run()
                    }
                } finally {
                    RuntimeWorkerContext.exit()
                }
            } catch (problem: Throwable) {
                state.error.set(problem)
            }
        }

    private fun runTaskBeginCancelIdentity(
        fixture: RuntimeFixture,
        preparation: ScopingPreparation,
        domain: OwnedDomain,
        frozen: io.mazewall.enforcer.internal.execution.FrozenStackScoping.Live,
        recording: RecordingCapture,
        invocation: io.mazewall.enforcer.internal.execution.OwnedInvocation<Int>,
        cancellationPermit: LiveCancellationPermit,
    ) {
        val foreign = OwnedDomain(
            2,
            DomainLimits(1, 1),
            (fixture.reviewed.document.policy as CanonicalPolicyArtifact.Worker).policy.definition,
            preparation.environment,
            null,
            null,
            "synthetic-foreign-live-",
            frozen,
        )
        setDomainPhase(foreign, io.mazewall.enforcer.internal.execution.GenerationPhase.Ready)
        val foreignPermit = domainCancellationPermit(foreign)
        val unregistered = io.mazewall.enforcer.internal.execution
            .OwnedInvocation(domain, Callable { 7 }, cancellationPermit)
        assertFailsWith<IllegalStateException> { invocation.markLiveCancellation(LiveCancellationPermit()) }
        assertFailsWith<IllegalStateException> { domain.cancelLiveInvocation(invocation, LiveCancellationPermit()) }
        assertFailsWith<IllegalStateException> { foreign.cancelLiveInvocation(invocation, foreignPermit) }
        assertEquals(io.mazewall.enforcer.internal.execution.OwnedInvocation.LiveCancellation.Ended, domain.cancelLiveInvocation(unregistered, cancellationPermit))
        assertEquals(io.mazewall.enforcer.internal.execution.GenerationPhase.Ready, domainPhase(domain))
        assertEquals(io.mazewall.enforcer.internal.execution.GenerationPhase.Ready, domainPhase(foreign))
        assertEquals(0, recording.retireCalls.get())
        assertEquals(0, recording.beginCalls.get())
    }

    private fun runTaskBeginCancelConcurrent(
        recording: RecordingCapture,
        admission: java.util.concurrent.Semaphore,
        pending: MutableSet<Any>,
        invocation: io.mazewall.enforcer.internal.execution.OwnedInvocation<Int>,
        second: io.mazewall.enforcer.internal.execution.OwnedInvocation<Int>,
    ) {
        admission.acquire()
        check(pending.add(second))
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        val entries = AtomicInteger()
        recording.beforeInvalidate = {
            entries.incrementAndGet()
            entered.countDown()
            check(release.await(5, TimeUnit.SECONDS))
        }
        val firstCancellation = AtomicReference<CancellationDisposition>()
        val canceller = Thread.ofPlatform().start { firstCancellation.set(invocation.requestCancellation()) }
        try {
            assertTrue(entered.await(5, TimeUnit.SECONDS))
            assertEquals(CancellationDisposition.REQUESTED, second.requestCancellation())
            assertEquals(1, entries.get())
        } finally {
            release.countDown()
            canceller.join(6000)
        }
        assertFalse(canceller.isAlive)
        assertEquals(CancellationDisposition.REQUESTED, firstCancellation.get())
        assertEquals(1, recording.retireCalls.get())
        assertEquals(0, recording.beginCalls.get())
    }

    private fun runPreWorkerTaskBeginMode(
        mode: String,
        fixture: RuntimeFixture,
        preparation: ScopingPreparation,
        domain: OwnedDomain,
        frozen: io.mazewall.enforcer.internal.execution.FrozenStackScoping.Live,
        recording: RecordingCapture,
        admission: java.util.concurrent.Semaphore,
        pending: MutableSet<Any>,
        invocation: io.mazewall.enforcer.internal.execution.OwnedInvocation<Int>,
        second: io.mazewall.enforcer.internal.execution.OwnedInvocation<Int>,
        cancellationPermit: LiveCancellationPermit,
    ): Boolean {
        when (mode) {
            "task_begin_cancel_identity" ->
                runTaskBeginCancelIdentity(fixture, preparation, domain, frozen, recording, invocation, cancellationPermit)
            "task_begin_cancel_concurrent" ->
                runTaskBeginCancelConcurrent(recording, admission, pending, invocation, second)
            "task_begin_cancel" -> {
                val cancellationContext = AtomicReference<Any?>()
                invocation.result().whenComplete { _, _ -> cancellationContext.set(RuntimeWorkerContext.liveTask) }
                assertEquals(CancellationDisposition.REQUESTED, invocation.requestCancellation())
                assertEquals(CancellationDisposition.ALREADY_ENDED, invocation.requestCancellation())
                assertNull(cancellationContext.get())
                assertIs<ExecutionEnd.NotStarted>(invocation.executionEnd().toCompletableFuture().get(1, TimeUnit.SECONDS))
                assertEquals(0, recording.beginCalls.get())
                assertEquals(1, recording.retireCalls.get())
            }
            "task_begin_cancel_throw" -> {
                val failure = IllegalStateException("controlled invalidation failure")
                val attempts = AtomicInteger()
                recording.beforeInvalidate = {
                    attempts.incrementAndGet()
                    throw failure
                }
                assertSame(failure, assertFailsWith<IllegalStateException> { invocation.requestCancellation() })
                assertIs<ExecutionEnd.NotStarted>(invocation.executionEnd().toCompletableFuture().get(1, TimeUnit.SECONDS))
                assertEquals(CancellationDisposition.ALREADY_ENDED, invocation.requestCancellation())
                assertEquals(1, attempts.get())
                assertEquals(0, recording.beginCalls.get())
            }
            else -> return false
        }
        return true
    }

    private fun runConcurrentTaskBeginInterference(
        mode: String,
        domain: OwnedDomain,
        recording: RecordingCapture,
        admission: java.util.concurrent.Semaphore,
        invocation: io.mazewall.enforcer.internal.execution.OwnedInvocation<Int>,
        second: io.mazewall.enforcer.internal.execution.OwnedInvocation<Int>,
        state: TaskBeginProbeState,
    ) {
        when (mode) {
            "task_begin_stale" -> {
                try {
                    assertTrue(state.secondEntered.await(5, TimeUnit.SECONDS))
                    val slot = domainLiveWorkers(domain).slot(0)
                    assertFails { invokeEndLiveTask(invocation, slot, state.firstLease.get()) }
                    assertSame(second, slot.activeTask)
                    assertEquals(1, recording.endCalls.get())
                } finally {
                    state.releaseSecond.countDown()
                }
            }
            "task_begin_cancel_before_run", "task_begin_fail_before_run" -> {
                try {
                    assertTrue(state.beforeRun.await(5, TimeUnit.SECONDS))
                    if (mode == "task_begin_fail_before_run") {
                        domain.fail(IllegalStateException("controlled pre-claim failure"))
                        assertEquals(0, recording.retireCalls.get())
                    } else {
                        assertEquals(CancellationDisposition.REQUESTED, invocation.requestCancellation())
                    }
                    assertEquals(0, recording.beginCalls.get())
                } finally {
                    state.releaseRun.countDown()
                }
            }
            "task_begin_cancel_running" -> {
                try {
                    assertTrue(state.bodyEntered.await(5, TimeUnit.SECONDS))
                    val callbackContext = AtomicReference<Pair<Any?, Any?>>()
                    invocation.result().whenComplete { _, _ -> callbackContext.set(RuntimeWorkerContext.invocation to RuntimeWorkerContext.liveTask) }
                    assertEquals(CancellationDisposition.REQUESTED, invocation.requestCancellation())
                    assertNull(callbackContext.get().first)
                    assertNull(callbackContext.get().second)
                    assertEquals(1, recording.retireCalls.get())
                    assertEquals(0, recording.endCalls.get())
                    assertFalse(invocation.executionEnd().toCompletableFuture().isDone)
                    assertEquals(0, admission.availablePermits())
                } finally {
                    state.releaseBody.countDown()
                }
            }
            "task_begin_fail_running" -> {
                try {
                    assertTrue(state.bodyEntered.await(5, TimeUnit.SECONDS))
                    domain.fail(IllegalStateException("controlled active-task failure"))
                    assertEquals(1, recording.retireCalls.get())
                    assertEquals(0, recording.endCalls.get())
                    assertFalse(invocation.executionEnd().toCompletableFuture().isDone)
                } finally {
                    state.releaseBody.countDown()
                }
            }
            "task_begin_callback_blocked" -> {
                try {
                    assertTrue(state.callbackEntered.await(5, TimeUnit.SECONDS))
                    assertEquals(0, recording.endCalls.get())
                    assertFalse(invocation.executionEnd().toCompletableFuture().isDone)
                    assertEquals(0, admission.availablePermits())
                } finally {
                    state.releaseCallback.countDown()
                }
            }
        }
    }

    private fun assertTaskBeginRefusedRecoveryOutcome(
        domain: OwnedDomain,
        recording: RecordingCapture,
        invocation: io.mazewall.enforcer.internal.execution.OwnedInvocation<Int>,
        state: TaskBeginProbeState,
    ) {
        val failure = assertFailsWith<ExecutionException> { invocation.result().toCompletableFuture().get(1, TimeUnit.SECONDS) }
        assertSame(state.recoveryFailure, failure.cause)
        assertTrue(state.recoveryFailure.suppressed.any { it.cause === state.refusalCause })
        assertEquals(1, recording.beginCalls.get())
        assertEquals(1, recording.taskRecoveryCalls.get())
        assertEquals(0, recording.endCalls.get())
        assertEquals(0, state.bodyEntries.get())
        val taskReceipt = invocationTaskReceipt(invocation)
        assertNotNull(taskReceipt)
        assertNull(state.firstLease.get())
        assertFailsWith<RejectedExecutionException> { domain.submit(Callable { 7 }) }
        val invalidations = recording.retireCalls.get()
        domain.fail(state.recoveryFailure)
        assertEquals(invalidations, recording.retireCalls.get())
        assertEquals(1, recording.beginCalls.get())
        assertEquals(1, recording.taskRecoveryCalls.get())
        assertEquals(0, recording.endCalls.get())
    }

    private fun assertTaskBeginLateFailureOutcome(
        mode: String,
        recording: RecordingCapture,
        invocation: io.mazewall.enforcer.internal.execution.OwnedInvocation<Int>,
        state: TaskBeginProbeState,
    ) {
        assertEquals(42, invocation.result().toCompletableFuture().get(1, TimeUnit.SECONDS))
        val end = assertIs<ExecutionEnd.Finished>(invocation.executionEnd().toCompletableFuture().get(1, TimeUnit.SECONDS))
        val expected = if (mode == "task_begin_late_fatal_end") state.endFailure else state.contextFailure
        assertSame(expected, end.failure)
        when (mode) {
            "task_begin_late_fatal_end" -> assertTrue(expected.suppressed.any { it === state.contextFailure })
            "task_begin_late_refused" -> {
                assertSame(recording.refusedOutcome, invocationTaskEnd(invocation))
                assertTrue(expected.suppressed.any { it.message?.startsWith("Live task end refused:") == true })
            }
            else -> {
                assertSame(recording.pendingRetireOutcome, invocationTaskEnd(invocation))
                assertTrue(expected.suppressed.any { it.javaClass.simpleName == "LiveTaskEndPending" })
            }
        }
        assertEquals(1, recording.endCalls.get())
    }

    private fun assertTaskBeginPendingOrRefusedOutcome(
        mode: String,
        domain: OwnedDomain,
        recording: RecordingCapture,
        invocation: io.mazewall.enforcer.internal.execution.OwnedInvocation<Int>,
        state: TaskBeginProbeState,
    ) {
        assertEquals(42, invocation.result().toCompletableFuture().get(1, TimeUnit.SECONDS))
        assertEquals(1, recording.beginCalls.get())
        assertEquals(1, recording.endCalls.get())
        val end = assertIs<ExecutionEnd.Finished>(invocation.executionEnd().toCompletableFuture().get(1, TimeUnit.SECONDS))
        assertNotNull(end.failure)
        if (mode == "task_begin_pending_throw") {
            assertSame(state.invalidationFailure, end.failure)
            assertSame(recording.pendingRetireOutcome, invocationTaskEnd(invocation))
        }
        val slot = domainLiveWorkers(domain).slot(0)
        assertSame(invocation, slot.activeTask)
        assertFailsWith<RejectedExecutionException> { domain.submit(Callable { 7 }) }
    }

    private fun assertTaskBeginWorkerError(
        mode: String,
        state: TaskBeginProbeState,
    ) {
        when (mode) {
            "task_begin_fatal" -> assertSame(state.beginFailure, state.error.get())
            "task_begin_late_fatal_end" -> assertSame(state.endFailure, state.error.get())
            "task_begin_fatal_pending" -> assertSame(state.contextFailure, state.error.get())
            "task_begin_refused_recovery" -> assertSame(state.recoveryFailure, state.error.get())
            else -> state.error.get()?.let { throw it }
        }
    }

    private fun assertTaskBeginOutcome(
        mode: String,
        domain: OwnedDomain,
        recording: RecordingCapture,
        invocation: io.mazewall.enforcer.internal.execution.OwnedInvocation<Int>,
        callback: java.util.concurrent.CompletionStage<Void>,
        dependent: java.util.concurrent.CompletionStage<Int>,
        second: io.mazewall.enforcer.internal.execution.OwnedInvocation<Int>,
        state: TaskBeginProbeState,
    ) {
        when (mode) {
            "task_begin_cancel_before_run", "task_begin_fail_before_run" -> {
                assertEquals(0, recording.beginCalls.get())
                assertEquals(0, state.bodyEntries.get())
                assertIs<ExecutionEnd.NotStarted>(invocation.executionEnd().toCompletableFuture().get(1, TimeUnit.SECONDS))
            }
            "task_begin" -> {
                assertEquals(42, invocation.result().toCompletableFuture().get(1, TimeUnit.SECONDS))
                callback.toCompletableFuture().get(1, TimeUnit.SECONDS)
                assertEquals(43, second.result().toCompletableFuture().get(1, TimeUnit.SECONDS))
                assertEquals(2, state.bodyEntries.get())
                assertEquals(2, recording.beginCalls.get())
                assertEquals(2, recording.endCalls.get())
                assertEquals(1, state.callbackCalls.get())
                assertTrue(state.firstLease.get() !== state.secondLease.get())
            }
            "task_begin_throw", "task_begin_fatal" -> {
                val failure = assertFailsWith<ExecutionException> { invocation.result().toCompletableFuture().get(1, TimeUnit.SECONDS) }
                assertSame(state.beginFailure, failure.cause)
                assertEquals(0, state.bodyEntries.get())
                assertEquals(1, recording.beginCalls.get())
                assertEquals(1, recording.endCalls.get())
            }
            "task_begin_cancel_running", "task_begin_fail_running" -> {
                assertEquals(1, recording.beginCalls.get())
                assertEquals(1, recording.endCalls.get())
                assertEquals(1, recording.retireCalls.get())
                assertIs<ExecutionEnd.Finished>(invocation.executionEnd().toCompletableFuture().get(1, TimeUnit.SECONDS))
            }
            "task_begin_callback_blocked" -> {
                assertEquals(42, invocation.result().toCompletableFuture().get(1, TimeUnit.SECONDS))
                callback.toCompletableFuture().get(1, TimeUnit.SECONDS)
                assertEquals(1, recording.beginCalls.get())
                assertEquals(1, recording.endCalls.get())
                assertEquals(1, state.callbackCalls.get())
            }
            "task_begin_foreign", "task_begin_foreign_recovered" -> {
                val failure = assertFailsWith<ExecutionException> { invocation.result().toCompletableFuture().get(1, TimeUnit.SECONDS) }
                if (mode == "task_begin_foreign_recovered") assertSame(state.beginFailure, failure.cause)
                assertEquals(0, state.bodyEntries.get())
                assertEquals(1, recording.beginCalls.get())
                assertEquals(0, recording.endCalls.get())
                assertNull(state.firstLease.get())
            }
            "task_begin_refused_recovery" -> assertTaskBeginRefusedRecoveryOutcome(domain, recording, invocation, state)
            "task_begin_late" -> {
                assertEquals(42, invocation.result().toCompletableFuture().get(1, TimeUnit.SECONDS))
                callback.toCompletableFuture().get(1, TimeUnit.SECONDS)
                val end = assertIs<ExecutionEnd.Finished>(invocation.executionEnd().toCompletableFuture().get(1, TimeUnit.SECONDS))
                assertSame(state.contextFailure, end.failure)
                assertSame(state.contextFailure, invocation.evidence().observedFailure)
                assertEquals(1, recording.beginCalls.get())
                assertEquals(1, recording.endCalls.get())
                assertEquals(1, state.callbackCalls.get())
            }
            "task_begin_late_refused", "task_begin_late_fatal_end", "task_begin_fatal_pending" ->
                assertTaskBeginLateFailureOutcome(mode, recording, invocation, state)
            "task_begin_dependent", "task_begin_context_inline", "task_begin_tombstone", "task_begin_retained_frontier", "task_begin_retained_slot" -> {
                assertEquals(42, invocation.result().toCompletableFuture().get(1, TimeUnit.SECONDS))
                assertFailsWith<ExecutionException> { dependent.toCompletableFuture().get(1, TimeUnit.SECONDS) }
                assertNull(assertIs<ExecutionEnd.Finished>(invocation.executionEnd().toCompletableFuture().get(1, TimeUnit.SECONDS)).failure)
                assertEquals(1, recording.endCalls.get())
            }
            "task_begin_stale" -> {
                assertEquals(43, second.result().toCompletableFuture().get(1, TimeUnit.SECONDS))
                assertEquals(2, recording.beginCalls.get())
                assertEquals(2, recording.endCalls.get())
            }
            "task_begin_pending", "task_begin_pending_throw", "task_begin_refused" ->
                assertTaskBeginPendingOrRefusedOutcome(mode, domain, recording, invocation, state)
            else -> error("Unexpected task test mode")
        }
    }

    internal fun liveInvocationBeginProbe(mode: String) =
        withRuntime(retainOnExit = mode != "task_begin") { fixture ->
            // Test-only already-installed domain: this is not a successful Live preparation or native qualification.
            val recording = RecordingCapture(completeCapture = true)
            val state = TaskBeginProbeState(mode)
            configureTaskBeginRecording(mode, recording, state)
            val ready = assertIs<LiveSetup.Ready<PreparedStackScoping>>(
                captureSyntheticWithSupport(fixture.runtime, fixture.reviewed, fixture.resources, recording, helperContext = fixture.endpoint.context) {},
            )
            val preparation = checkNotNull(runtimeState(fixture.runtime).scoping.preparation)
            val frozen = assertIs<ScopingPreparation.State.Ready>(preparation.state).frozen
            val domain = OwnedDomain(
                1,
                DomainLimits(1, if (mode == "task_begin_cancel_concurrent") 2 else 1),
                (fixture.reviewed.document.policy as CanonicalPolicyArtifact.Worker).policy.definition,
                preparation.environment,
                null,
                null,
                "synthetic-installed-live-",
                frozen,
            )
            setDomainPhase(domain, io.mazewall.enforcer.internal.execution.GenerationPhase.Ready)
            val cancellationPermit = domainCancellationPermit(domain)
            val invocation = buildPrimaryTaskInvocation(mode, fixture, domain, recording, cancellationPermit, state)
            val callback = attachTaskBeginCallback(mode, recording, invocation, state)
            val dependent = invocation.result().thenApply<Int> { throw IllegalStateException("dependent stage only") }
            val second = io.mazewall.enforcer.internal.execution.OwnedInvocation(
                domain,
                Callable {
                    state.secondLease.set(checkNotNull(RuntimeWorkerContext.liveTask))
                    state.bodyEntries.incrementAndGet()
                    if (mode == "task_begin_stale") {
                        state.secondEntered.countDown()
                        check(state.releaseSecond.await(5, TimeUnit.SECONDS))
                    }
                    43
                },
                cancellationPermit,
            )
            val admission = domainAdmission(domain)
            admission.acquire()
            val pending = domainPending(domain)
            check(pending.add(invocation))
            val worker = startTaskBeginWorker(mode, domain, frozen, recording, admission, pending, invocation, second, state)
            try {
                if (runPreWorkerTaskBeginMode(mode, fixture, preparation, domain, frozen, recording, admission, pending, invocation, second, cancellationPermit)) {
                    return@withRuntime
                }
                worker.start()
                runConcurrentTaskBeginInterference(mode, domain, recording, admission, invocation, second, state)
                worker.join(6000)
                assertFalse(worker.isAlive)
                assertTaskBeginWorkerError(mode, state)
                assertTaskBeginOutcome(mode, domain, recording, invocation, callback, dependent, second, state)
            } finally {
                worker.join()
                if (mode == "task_begin") {
                    recording.workerOwner.get()?.let { recording.contexts.retireWorker(it) }
                    ready.value.close()
                }
            }
        }
}
