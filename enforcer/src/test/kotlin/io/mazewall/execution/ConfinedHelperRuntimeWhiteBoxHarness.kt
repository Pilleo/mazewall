package io.mazewall.enforcer.api.execution

import io.mazewall.enforcer.api.Policy
import io.mazewall.enforcer.api.PolicyDefinition
import io.mazewall.enforcer.internal.execution.CanonicalAcquisition
import io.mazewall.enforcer.internal.execution.GenerationPhase
import io.mazewall.enforcer.internal.execution.HelperSupportCapture
import io.mazewall.enforcer.internal.execution.HelperSweepController
import io.mazewall.enforcer.internal.execution.LegacyPreparationTask
import io.mazewall.enforcer.internal.execution.LiveCancellationPermit
import io.mazewall.enforcer.internal.execution.LiveRelease
import io.mazewall.enforcer.internal.execution.LiveValidationTransport
import io.mazewall.enforcer.internal.execution.LiveWorkerSlot
import io.mazewall.enforcer.internal.execution.LiveWorkers
import io.mazewall.enforcer.internal.execution.OwnedDomain
import io.mazewall.enforcer.internal.execution.OwnedInvocation
import io.mazewall.enforcer.internal.execution.PreparedHelperReadPlan
import io.mazewall.enforcer.internal.execution.RuntimeLegacyControl
import io.mazewall.enforcer.internal.execution.RuntimeOperationsPermit
import io.mazewall.enforcer.internal.execution.ScopingPreparation
import io.mazewall.enforcer.internal.execution.ScopingTestEffects
import io.mazewall.enforcer.internal.supervisor.ConfinedHelperControl
import io.mazewall.enforcer.internal.supervisor.ConfinedHelperSession
import io.mazewall.enforcer.internal.supervisor.SupervisorDaemonManager
import io.mazewall.enforcer.internal.supervisor.SupervisorOwnedFd
import io.mazewall.enforcer.internal.supervisor.liveObservationOfForTest
import io.mazewall.ffi.enforcer.networking.SeccompInstallHandshake
import io.mazewall.ffi.enforcer.networking.SupervisorSeccompNotifInstaller
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.ffi.networking.ConfinedHelperControlTest
import io.mazewall.landlock.PreparedLandlock
import io.mazewall.platform.engine.TaskLease
import io.mazewall.platform.engine.getFdOrThrow
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.lifecycle.Deadline
import io.mazewall.platform.lifecycle.OpenFlags
import io.mazewall.platform.seccomp.daemon.NotificationWork
import io.mazewall.platform.seccomp.daemon.PreludeOutcome
import io.mazewall.platform.socket.RealSocketManager
import java.lang.reflect.InvocationTargetException
import java.util.concurrent.Callable
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Semaphore
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertSame
import kotlin.test.assertTrue

// SUPPRESSION-RATIONALE: [security-encapsulation-proof] OwnedDomain.pending stays private; EnforcerEncapsulationArchitectureTest enforces no accessor exists.
@Suppress("UNCHECKED_CAST")
internal fun ownedDomainPendingForTest(domain: OwnedDomain): MutableSet<Any> =
    OwnedDomain::class.java
        .getDeclaredField("pending")
        .apply { isAccessible = true }
        .get(domain) as MutableSet<Any>

/** Shared white-box state inspection and synthetic transfer harness for confined helper drain tests. */
internal abstract class ConfinedHelperRuntimeWhiteBoxHarness : ConfinedHelperRuntimeHarness() {
    private fun readRuntimeField(
        runtime: ManagedRuntime,
        name: String,
    ): Any? =
        ManagedRuntime::class.java
            .getDeclaredField(name)
            .apply { isAccessible = true }
            .get(runtime)

    protected fun runtimeState(runtime: ManagedRuntime): ManagedRuntime.RuntimeState = readRuntimeField(runtime, "shared") as ManagedRuntime.RuntimeState

    protected fun runtimeManager(runtime: ManagedRuntime): ThreadPoolExecutor = readRuntimeField(runtime, "manager") as ThreadPoolExecutor

    protected fun domainHelperPlan(domain: OwnedDomain): PreparedHelperReadPlan = checkNotNull(domain.helperPlan)

    protected fun setDomainHelperPlan(
        domain: OwnedDomain,
        plan: PreparedHelperReadPlan?,
    ) {
        domain.helperPlan = plan
    }

    protected fun domainHelperCapture(domain: OwnedDomain): HelperSupportCapture = checkNotNull(domain.helperCapture)

    protected fun preparedLandlockRuleset(landlock: PreparedLandlock): Any? = landlock.acquiredRulesetForTest

    protected fun runtimeLegacyControl(runtime: ManagedRuntime): RuntimeLegacyControl = readRuntimeField(runtime, "legacyControl") as RuntimeLegacyControl

    protected fun runtimeOperations(runtime: ManagedRuntime): ManagedRuntime.RuntimeOperations = readRuntimeField(runtime, "operations") as ManagedRuntime.RuntimeOperations

    protected fun runtimeOperationsPermit(runtime: ManagedRuntime): RuntimeOperationsPermit = checkNotNull(readRuntimeField(runtime, "operationsPermit")) as RuntimeOperationsPermit

    protected fun setDomainHelperSession(
        domain: OwnedDomain,
        session: ConfinedHelperSession?,
    ) {
        domain.helperSession = session
    }

    protected fun domainHelperSession(domain: OwnedDomain): ConfinedHelperSession? = domain.helperSession

    protected fun domainLiveWorkers(domain: OwnedDomain): LiveWorkers = domain.liveWorkers

    protected fun domainThreads(domain: OwnedDomain): MutableList<Thread> = domain.threads

    private fun domainPhaseField() =
        OwnedDomain::class.java
            .getDeclaredField("phase")
            .apply { isAccessible = true }

    protected fun domainPhase(domain: OwnedDomain): Any = checkNotNull(domainPhaseField().get(domain))

    protected fun setDomainPhase(
        domain: OwnedDomain,
        phase: GenerationPhase,
    ) {
        domainPhaseField().set(domain, phase)
    }

    protected fun domainCancellationPermit(domain: OwnedDomain): LiveCancellationPermit =
        checkNotNull(
            OwnedDomain::class.java
                .getDeclaredField("liveCancellationPermit")
                .apply { isAccessible = true }
                .get(domain),
        ) as LiveCancellationPermit

    protected fun domainAdmission(domain: OwnedDomain): Semaphore = domain.admission

    protected fun domainPending(domain: OwnedDomain): MutableSet<Any> = ownedDomainPendingForTest(domain)

    protected fun isPlanClosed(plan: PreparedHelperReadPlan): Boolean = plan.isClosedForTest()

    private fun scopingMethod() =
        ManagedRuntime::class.java
            .getDeclaredMethod("prepareScoping", Policy::class.java, DomainLimits::class.java, PreparedStackScoping::class.java, ScopingTestEffects::class.java)
            .apply { isAccessible = true }

    protected fun prepareScoping(
        runtime: ManagedRuntime,
        policy: Policy<*, *>,
        limits: DomainLimits,
        stackScoping: PreparedStackScoping,
        effects: ScopingTestEffects,
    ): Any? =
        try {
            scopingMethod().invoke(runtime, policy, limits, stackScoping, effects)
        } catch (failure: InvocationTargetException) {
            throw failure.targetException
        }

    protected fun invocationTaskEnd(invocation: OwnedInvocation<*>): Any? = invocation.taskEnd

    private fun awaitHelperSweepMethod() =
        ManagedRuntime::class.java
            .declaredMethods
            .single { it.name.startsWith("awaitHelperSweep-") }
            .apply { isAccessible = true }

    protected fun awaitHelperSweep(
        runtime: ManagedRuntime,
        control: RuntimeLegacyControl,
        deadline: Deadline,
    ): Any? =
        try {
            awaitHelperSweepMethod().invoke(runtime, control, deadline.nanoTime)
        } catch (failure: InvocationTargetException) {
            throw failure.targetException
        }

    protected fun scopingEffects(
        afterTypedStore: () -> Unit = {},
        waitFailureObserver: () -> Unit = {},
        afterDomainCommit: () -> Unit = {},
        beforeWait: () -> Unit = {},
    ): ScopingTestEffects = ScopingTestEffects(afterTypedStore, waitFailureObserver, afterDomainCommit, beforeWait)

    protected fun notificationWorkObservation(work: NotificationWork): Any? = liveObservationOfForTest(work)

    protected fun canonicalOwnerHelperManager(owner: CanonicalAcquisition): Any? = owner.helperManager

    protected fun confinedHelperManagerOriginalContext(manager: Any): Any? = (manager as SupervisorDaemonManager).confinedOriginalContextForTest()

    protected fun clearLiveWorkerSlotPublication(
        slot: LiveWorkerSlot,
        beforeUnlock: () -> Unit = {},
    ) = slot.clearPublicationForTest(beforeUnlock)

    protected fun callRuntimeInline(
        runtime: ManagedRuntime,
        body: Callable<*>,
    ): Any? =
        try {
            runtime.javaClass
                .getDeclaredMethod("callInline", Callable::class.java)
                .apply { isAccessible = true }
                .invoke(runtime, body)
        } catch (failure: InvocationTargetException) {
            throw failure.targetException
        }

    protected fun invokeEndLiveTask(
        invocation: OwnedInvocation<*>,
        slot: LiveWorkerSlot,
        lease: TaskLease?,
    ) = invocation.endLiveTask(slot, checkNotNull(lease))

    protected fun invocationTaskReceipt(invocation: OwnedInvocation<*>): Any? = invocation.taskReceipt

    protected fun runtimeHelperSweep(runtime: ManagedRuntime): HelperSweepController = readRuntimeField(runtime, "helperSweep") as HelperSweepController

    protected fun helperCaptureOwner(capture: HelperSupportCapture): Any = capture.ownerIdentityForTest

    protected fun helperCaptureClaimCarrier(capture: HelperSupportCapture): ScopingPreparation.ClaimProgress = capture.claimCarrierForTest

    protected fun helperPlanSupportOwner(plan: PreparedHelperReadPlan): Any? = plan.supportOwner

    protected fun domainLiveRelease(domain: OwnedDomain): LiveRelease = checkNotNull(domain.liveReleaseForTest)

    protected fun preparedResourcesPhaseName(resources: PreparedOperationResources): String = resources.phaseNameForTest()

    protected fun setPolicyDefinitionAllowedFsReadPaths(
        definition: PolicyDefinition<*>,
        paths: Any,
    ) {
        PolicyDefinition::class.java
            .getDeclaredField("allowedFsReadPaths")
            .apply { isAccessible = true }
            .set(definition, paths)
    }

    protected fun legacyControlParticipants(control: RuntimeLegacyControl): Int = control.participants

    protected fun queuedPreparationQuiescence(
        fixture: RuntimeFixture,
        queued: Runnable,
    ): CountDownLatch {
        val state = runtimeState(fixture.runtime)
        val manager = runtimeManager(fixture.runtime)
        return synchronized(state.lock) {
            assertEquals(1, state.preparations)
            assertEquals(1, manager.queue.size)
            assertSame(queued, manager.queue.single())
            val control = runtimeLegacyControl(fixture.runtime)
            assertTrue(assertIs<LegacyPreparationTask>(queued).belongsToControlForTest(control))
            control.quiescence.also { assertEquals(1L, it.count) }
        }
    }

    protected fun confinedReapAttempt(fixture: RuntimeFixture): CountDownLatch =
        fixture.relay.pool
        .singleConfinedReapLatchForTest()
        .also { assertEquals(1L, it.count) }

    protected fun dedicatedRetirementThread(runtime: ManagedRuntime): Thread {
        val state = runtimeState(runtime)
        return synchronized(state.lock) {
            val domain = assertIs<OwnedDomain>(state.domains.values.single())
            checkNotNull(domain.retirement).thread
        }
    }

    protected fun awaitPhysicalRetirement(
        actor: Thread,
        reapAttempt: CountDownLatch,
    ) {
        val completionDeadline = System.nanoTime() + timeout.toNanos()
        assertTrue(reapAttempt.await(timeout.toNanos(), TimeUnit.NANOSECONDS))
        val remaining = completionDeadline - System.nanoTime()
        assertTrue(remaining > 0, "retirement completion budget exhausted")
        TimeUnit.NANOSECONDS.timedJoin(actor, remaining)
        assertFalse(actor.isAlive, "original retirement actor must physically exit")
    }

    // The socket and task are genuine component authorities. This does not exercise a kernel notification.
    protected fun withTransferredLiveListener(
        fixture: RuntimeFixture,
        receipt: LiveValidationTransport,
        body: (
            live: ConfinedHelperControlTest.RelayFixture.Connection,
            received: FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>,
            admission: ConfinedHelperControl.LiveAdmission,
        ) -> Unit,
    ) {
        fixture.relay.connect(holdClose = true).use { live ->
            val socket = live.parentSocket
            NativeArena.ofConfined().use { arena ->
                val listener =
                    fixture.relay.native.fileSystem
                        .open(arena.allocateFrom("/dev/null"), OpenFlags.RDONLY)
                        .getFdOrThrow("synthetic owned listener", FileDescriptorRole.SeccompNotif)
                SupervisorOwnedFd(listener, fixture.relay.native.fileSystem).use {
                    assertTrue(
                        SupervisorSeccompNotifInstaller.transferLiveListener(
                            fixture.relay.native,
                            socket,
                            listener,
                            receipt,
                            SeccompInstallHandshake({}),
                        ),
                    )
                    val accepted = assertIs<PreludeOutcome.LiveListener>(live.loopEnded.get(5, TimeUnit.SECONDS))
                    val received = checkNotNull(RealSocketManager.capture(fixture.relay.native).recvDescriptor(live.accepted))
                    SupervisorOwnedFd(received, fixture.relay.native.fileSystem).use {
                        val admission = assertIs<ConfinedHelperControl.LiveAdmission>(accepted.admission)
                        admission.attach(live.accepted)
                        body(live, received, admission)
                    }
                }
            }
        }
    }
}
