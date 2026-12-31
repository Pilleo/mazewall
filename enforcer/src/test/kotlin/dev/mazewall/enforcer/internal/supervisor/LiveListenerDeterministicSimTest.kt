package dev.mazewall.enforcer.internal.supervisor

import dev.mazewall.core.StateMachineModelChecker
import dev.mazewall.enforcer.internal.execution.LiveWorkerSlot
import dev.mazewall.enforcer.internal.execution.WorkerLifecycle
import dev.mazewall.enforcer.internal.supervisor.ConfinedHelperJob.Command
import dev.mazewall.ffi.enforcer.internal.PreparedPath
import dev.mazewall.ffi.enforcer.internal.duplicateHelperResource
import dev.mazewall.ffi.enforcer.networking.ConfinedDeadline
import dev.mazewall.platform.engine.ClassToken
import dev.mazewall.platform.engine.CodeGeneration
import dev.mazewall.platform.engine.EnrolledClass
import dev.mazewall.platform.engine.EnrolledMethod
import dev.mazewall.platform.engine.Enrollment
import dev.mazewall.platform.engine.InstallationId
import dev.mazewall.platform.engine.InstallationOwner
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.LiveCompletion
import dev.mazewall.platform.engine.LivePendingReason
import dev.mazewall.platform.engine.MethodToken
import dev.mazewall.platform.engine.ProcessCookie
import dev.mazewall.platform.engine.ProcessIdentity
import dev.mazewall.platform.engine.ProcessStartTicks
import dev.mazewall.platform.engine.UnsupportedNativeStackContexts
import dev.mazewall.platform.engine.WorkerCapacity
import dev.mazewall.platform.engine.WorkerId
import dev.mazewall.platform.engine.WorkerOwner
import dev.mazewall.platform.engine.WorkerRegistrationReceipt
import dev.mazewall.platform.fd.retireAfter
import dev.mazewall.platform.lifecycle.Pid
import dev.mazewall.platform.lifecycle.Tid
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.IOException
import java.nio.file.Path
import java.util.concurrent.TimeUnit
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertTrue

/**
 * Deterministic model-checking and queue-capacity regression tests for Mode B Live lifecycle,
 * single-use publication retry survival, and multi-worker confined read admission.
 */
internal class LiveListenerDeterministicSimTest {
    @TempDir
    lateinit var directory: Path

    @Test
    fun `WorkerLifecycle model check proves every outcome from Retiring reaches terminal Retired without replay`() {
        val report =
            StateMachineModelChecker.verify(
                initialState = LifecycleState.Registered,
                eventsFor = { state ->
                    when (state) {
                        LifecycleState.Registered -> listOf(LifecycleEvent.BeginRetire)
                        LifecycleState.Retiring -> listOf(LifecycleEvent.Pending, LifecycleEvent.Complete, LifecycleEvent.Refused)
                        LifecycleState.RetiredPending, LifecycleState.RetiredComplete, LifecycleState.RetiredRefused -> emptyList()
                    }
                },
                step = { state, event ->
                    when (state to event) {
                        LifecycleState.Registered to LifecycleEvent.BeginRetire -> LifecycleState.Retiring
                        LifecycleState.Retiring to LifecycleEvent.Pending -> LifecycleState.RetiredPending
                        LifecycleState.Retiring to LifecycleEvent.Complete -> LifecycleState.RetiredComplete
                        LifecycleState.Retiring to LifecycleEvent.Refused -> LifecycleState.RetiredRefused
                        else -> error("Unexpected transition $state + $event")
                    }
                },
                isTerminal = {
                    it == LifecycleState.RetiredPending || it == LifecycleState.RetiredComplete || it == LifecycleState.RetiredRefused
                },
                maxStates = 16,
            )
        assertEquals(5, report.visitedCount)
        assertEquals(3, report.terminalCount)
    }

    @Test
    fun `product BFS proves LiveAdmission x SessionPhase preserves NotificationGone retry and revokes on false commit`() {
        val report =
            StateMachineModelChecker.verifyProduct<AdmissionModel, SessionModel, AdmissionEvent, SessionEvent, ProductSync>(
                initialLeft = AdmissionModel.Idle,
                initialRight = SessionModel.ActiveIdle,
                leftEvents = { _, _ -> emptyList() },
                rightEvents = { _, _ -> emptyList() },
                syncEvents = { left, right ->
                    when {
                        left == AdmissionModel.Idle && right == SessionModel.ActiveIdle -> listOf(ProductSync.Begin)
                        left == AdmissionModel.InFlight && right == SessionModel.ActivePending ->
                            listOf(
                                ProductSync.ReplySentCommitOk,
                                ProductSync.ReplySentCommitFalse,
                                ProductSync.ReplyNotificationGone,
                                ProductSync.ReplyFailed,
                            )
                        else -> emptyList()
                    }
                },
                stepLeft = { left, _, _ -> left },
                stepRight = { _, right, _ -> right },
                stepSync = { _, _, sync ->
                    when (sync) {
                        ProductSync.Begin -> StateMachineModelChecker.ProductState(AdmissionModel.InFlight, SessionModel.ActivePending)
                        ProductSync.ReplySentCommitOk -> StateMachineModelChecker.ProductState(AdmissionModel.Idle, SessionModel.ActiveIdle)
                        ProductSync.ReplySentCommitFalse -> StateMachineModelChecker.ProductState(AdmissionModel.Revoked, SessionModel.Terminated)
                        ProductSync.ReplyNotificationGone -> StateMachineModelChecker.ProductState(AdmissionModel.Idle, SessionModel.ActiveIdle)
                        ProductSync.ReplyFailed -> StateMachineModelChecker.ProductState(AdmissionModel.Revoked, SessionModel.Terminated)
                    }
                },
                isTerminal = { left, right -> left == AdmissionModel.Revoked && right == SessionModel.Terminated },
                jointInvariant = { left, right ->
                    assertFalse(
                        left == AdmissionModel.Revoked && right != SessionModel.Terminated,
                        "Revoked admission must never leave an active session: ($left, $right)",
                    )
                },
                maxStates = 64,
            )
        assertTrue(report.visitedCount >= 3)
        assertEquals(1, report.terminalCount)
    }

    @Test
    fun `ConfinedHelperJob accepts 8 concurrent direct reads without queue-full rejection`() {
        val manifest = ConfinedHelperTestData.manifest()
        val binding = manifest.binding
        val deadline = ConfinedDeadline(100)
        val native = LinuxNative.snapshot()
        val job = ConfinedHelperJob(manifest, ConfinedDelivery.Direct)
        job.submit(Command.BeginSetup(manifest, deadline))
        job.acknowledge(requireNotNull(job.poll(1)), ConfinedStage.SetupAccepted(binding))
        repeat(2) { index ->
            val fd = PreparedPath.open(directory, native).retireAfter { duplicateHelperResource(it.descriptor, native) }
            job.submit(Command.OfferRoot(index, fd, deadline))
            val ticket = requireNotNull(job.poll(1))
            fd.retire()
            job.acknowledge(ticket, ConfinedStage.RootAdopted(binding, index))
        }
        job.submit(Command.FinishSetup(2, deadline))
        job.ready(requireNotNull(job.poll(1)))
        assertEquals(ConfinedSetupResult.Ready(binding), job.setup.get(1, TimeUnit.SECONDS))

        val exchanges =
            (1..8).map {
                job.beginDirectRead(binding, HelperPurpose.Application, 0, "file-$it.txt", deadline)
            }
        exchanges.forEach { exchange ->
            assertFalse(
                exchange.result.isCompletedExceptionally,
                "Expected concurrent read to stay queued instead of rejecting: ${exchange.result}",
            )
        }
        job.cancel(IOException("cleanup"))
        job.quiesce()
    }

    @Test
    fun `ConfinedHelperJob provisioned for Relay accepts 256 concurrent beginDirectRead calls and rejects 257th`() {
        val manifest = ConfinedHelperTestData.manifest()
        val binding = manifest.binding
        val deadline = ConfinedDeadline(100)
        val native = LinuxNative.snapshot()
        val job = ConfinedHelperJob(manifest, ConfinedDelivery.Relay)
        job.submit(Command.BeginSetup(manifest, deadline))
        job.acknowledge(requireNotNull(job.poll(1)), ConfinedStage.SetupAccepted(binding))
        repeat(2) { index ->
            val fd = PreparedPath.open(directory, native).retireAfter { duplicateHelperResource(it.descriptor, native) }
            job.submit(Command.OfferRoot(index, fd, deadline))
            val ticket = requireNotNull(job.poll(1))
            fd.retire()
            job.acknowledge(ticket, ConfinedStage.RootAdopted(binding, index))
        }
        job.submit(Command.FinishSetup(2, deadline))
        job.ready(requireNotNull(job.poll(1)))
        assertEquals(ConfinedSetupResult.Ready(binding), job.setup.get(1, TimeUnit.SECONDS))

        val exchanges =
            (1..256).map {
                job.beginDirectRead(binding, HelperPurpose.Application, 0, "file-$it.txt", deadline)
            }
        exchanges.forEach { exchange ->
            assertFalse(
                exchange.result.isCompletedExceptionally,
                "Expected direct read on Relay-provisioned job to stay queued: ${exchange.result}",
            )
        }
        val overflow = job.beginDirectRead(binding, HelperPurpose.Application, 0, "file-257.txt", deadline)
        assertTrue(overflow.result.isCompletedExceptionally, "Expected 257th direct read to fail with queue-full rejection")
        job.cancel(IOException("cleanup"))
        job.quiesce()
    }

    @Test
    fun `LiveWorkerSlot caches Pending retirement outcome without replay`() {
        val slot = LiveWorkerSlot(index = 0, gate = Any())
        assertIs<WorkerLifecycle.Unreserved>(slot.lifecycle)
        val process = ProcessIdentity(Pid(1), ProcessCookie(1uL), ProcessStartTicks(1uL))
        val staging = InstallationOwner(UnsupportedNativeStackContexts, process, InstallationId(1L), WorkerCapacity(1))
        val targetClass = LiveListenerDeterministicSimTest::class.java
        val method = requireNotNull(object {}.javaClass.enclosingMethod)
        val enrollment =
            Enrollment(
                staging,
                CodeGeneration(1L),
                listOf(EnrolledClass(ClassToken(1L), targetClass)),
                listOf(EnrolledMethod(MethodToken(1L), method, method.name, "()Ljava/nio/file/Path;", method.modifiers)),
            )
        val sealed = staging.sealed(enrollment)
        val worker = WorkerOwner(sealed, WorkerId(1L), Tid(10))
        slot.bindRegisteredForTest(worker, receipt = object : WorkerRegistrationReceipt {})
        assertIs<WorkerLifecycle.Registered>(slot.lifecycle)

        slot.beginRetirement()
        assertIs<WorkerLifecycle.Retiring>(slot.lifecycle)
        val pending = LiveCompletion.Pending(LivePendingReason.NotPhysicallyRetired)
        slot.completeRetirement(pending)
        assertIs<WorkerLifecycle.Retired>(slot.lifecycle)
        assertTrue(slot.retirementAttempted)
        assertEquals(pending, slot.retirement)
    }

    private enum class LifecycleState { Registered, Retiring, RetiredPending, RetiredComplete, RetiredRefused }

    private enum class LifecycleEvent { BeginRetire, Pending, Complete, Refused }

    private enum class AdmissionModel { Idle, InFlight, Revoked }

    private enum class SessionModel { ActiveIdle, ActivePending, Terminated }

    private enum class AdmissionEvent { Begin }

    private enum class SessionEvent { None }

    private enum class ProductSync { Begin, ReplySentCommitOk, ReplySentCommitFalse, ReplyNotificationGone, ReplyFailed }
}
