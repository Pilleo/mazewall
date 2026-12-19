package io.mazewall.enforcer.api.execution

import io.mazewall.enforcer.api.Policy
import io.mazewall.enforcer.api.PolicyDefinition
import io.mazewall.enforcer.internal.execution.CanonicalAcquisition
import io.mazewall.enforcer.internal.execution.GenerationPhase
import io.mazewall.enforcer.internal.execution.HelperSupportCapture
import io.mazewall.enforcer.internal.execution.HelperSweepController
import io.mazewall.enforcer.internal.execution.LiveCancellationPermit
import io.mazewall.enforcer.internal.execution.LiveRelease
import io.mazewall.enforcer.internal.execution.LiveValidationTransport
import io.mazewall.enforcer.internal.execution.LiveWorkerSlot
import io.mazewall.enforcer.internal.execution.LiveWorkers
import io.mazewall.enforcer.internal.execution.OwnedDomain
import io.mazewall.enforcer.internal.execution.OwnedInvocation
import io.mazewall.enforcer.internal.execution.PreparedHelperReadPlan
import io.mazewall.enforcer.internal.execution.PreparedRetirement
import io.mazewall.enforcer.internal.execution.RuntimeLegacyControl
import io.mazewall.enforcer.internal.execution.RuntimeOperationsPermit
import io.mazewall.enforcer.internal.execution.ScopingPreparation
import io.mazewall.enforcer.internal.execution.ScopingTestEffects
import io.mazewall.enforcer.internal.supervisor.ConfinedHelperControl
import io.mazewall.enforcer.internal.supervisor.ConfinedHelperSession
import io.mazewall.enforcer.internal.supervisor.LiveInstallationLifetime
import io.mazewall.enforcer.internal.supervisor.SocketHelperPool
import io.mazewall.enforcer.internal.supervisor.SupervisorOwnedFd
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
import java.lang.reflect.Method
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

/** Shared white-box state inspection and synthetic transfer harness for confined helper drain tests. */
internal abstract class ConfinedHelperRuntimeWhiteBoxHarness : ConfinedHelperRuntimeHarness() {
    protected fun runtimeState(runtime: ManagedRuntime): ManagedRuntime.RuntimeState =
        ManagedRuntime::class.java
            .getDeclaredField("shared")
            .apply { isAccessible = true }
            .get(runtime) as ManagedRuntime.RuntimeState

    protected fun runtimeManager(runtime: ManagedRuntime): ThreadPoolExecutor =
        ManagedRuntime::class.java
            .getDeclaredField("manager")
            .apply { isAccessible = true }
            .get(runtime) as ThreadPoolExecutor

    private fun domainHelperPlanField() =
        OwnedDomain::class.java
            .getDeclaredField("helperPlan")
            .apply { isAccessible = true }

    protected fun domainHelperPlan(domain: OwnedDomain): PreparedHelperReadPlan = domainHelperPlanField().get(domain) as PreparedHelperReadPlan

    protected fun setDomainHelperPlan(
        domain: OwnedDomain,
        plan: PreparedHelperReadPlan?,
    ) {
        domainHelperPlanField().set(domain, plan)
    }

    protected fun domainHelperCapture(domain: OwnedDomain): HelperSupportCapture =
        OwnedDomain::class.java
            .getDeclaredField("helperCapture")
            .apply { isAccessible = true }
            .get(domain) as HelperSupportCapture

    protected fun preparedLandlockRuleset(landlock: PreparedLandlock): Any? =
        PreparedLandlock::class.java
            .getDeclaredField("acquiredRuleset")
            .apply { isAccessible = true }
            .get(landlock)

    protected fun preparedStackScopingBootstrap(wrapper: Any): Any =
        checkNotNull(
            wrapper::class.java
                .getDeclaredField("bootstrap")
                .apply { isAccessible = true }
                .get(wrapper),
        )

    protected fun runtimeLegacyControl(runtime: ManagedRuntime): RuntimeLegacyControl =
        ManagedRuntime::class.java
            .getDeclaredField("legacyControl")
            .apply { isAccessible = true }
            .get(runtime) as RuntimeLegacyControl

    protected fun runtimeOperations(runtime: ManagedRuntime): ManagedRuntime.RuntimeOperations =
        ManagedRuntime::class.java
            .getDeclaredField("operations")
            .apply { isAccessible = true }
            .get(runtime) as ManagedRuntime.RuntimeOperations

    protected fun runtimeOperationsPermit(runtime: ManagedRuntime): RuntimeOperationsPermit =
        checkNotNull(
            ManagedRuntime::class.java
                .getDeclaredField("operationsPermit")
                .apply { isAccessible = true }
                .get(runtime),
        ) as RuntimeOperationsPermit

    private fun domainHelperSessionField() =
        OwnedDomain::class.java
            .getDeclaredField("helperSession")
            .apply { isAccessible = true }

    protected fun setDomainHelperSession(
        domain: OwnedDomain,
        session: ConfinedHelperSession?,
    ) {
        domainHelperSessionField().set(domain, session)
    }

    protected fun domainHelperSession(domain: OwnedDomain): ConfinedHelperSession? = domainHelperSessionField().get(domain) as? ConfinedHelperSession

    protected fun domainLiveWorkers(domain: OwnedDomain): LiveWorkers =
        OwnedDomain::class.java
            .getDeclaredField("liveWorkers")
            .apply { isAccessible = true }
            .get(domain) as LiveWorkers

    @Suppress("UNCHECKED_CAST")
    protected fun domainThreads(domain: OwnedDomain): MutableList<Thread> =
        OwnedDomain::class.java
            .getDeclaredField("threads")
            .apply { isAccessible = true }
            .get(domain) as MutableList<Thread>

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

    protected fun domainAdmission(domain: OwnedDomain): Semaphore =
        OwnedDomain::class.java
            .getDeclaredField("admission")
            .apply { isAccessible = true }
            .get(domain) as Semaphore

    @Suppress("UNCHECKED_CAST")
    protected fun domainPending(domain: OwnedDomain): MutableSet<Any> =
        OwnedDomain::class.java
            .getDeclaredField("pending")
            .apply { isAccessible = true }
            .get(domain) as MutableSet<Any>

    protected fun lifetimeReactor(lifetime: LiveInstallationLifetime): Thread? =
        LiveInstallationLifetime::class.java
            .getDeclaredField("reactor")
            .apply { isAccessible = true }
            .get(lifetime) as? Thread

    protected fun isPlanClosed(plan: PreparedHelperReadPlan): Boolean =
        PreparedHelperReadPlan::class.java
            .getDeclaredField("closed")
            .apply { isAccessible = true }
            .getBoolean(plan)

    private fun scopingMethod(): Method =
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

    protected fun invocationTaskEnd(invocation: OwnedInvocation<*>): Any? =
        OwnedInvocation::class.java
            .getDeclaredField("taskEnd")
            .apply { isAccessible = true }
            .get(invocation)

    private fun awaitHelperSweepMethod(): Method =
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

    protected fun notificationWorkObservation(work: NotificationWork): Any? =
        work.javaClass
            .getDeclaredField("observation")
            .apply { isAccessible = true }
            .get(work)

    protected fun canonicalOwnerHelperManager(owner: CanonicalAcquisition): Any? = owner.helperManager

    protected fun confinedHelperManagerOriginalContext(manager: Any): Any? =
        manager.javaClass
            .getDeclaredField("confinedOriginalContext")
            .apply { isAccessible = true }
            .get(manager)

    protected fun clearLiveWorkerSlotPublication(
        slot: LiveWorkerSlot,
        beforeUnlock: () -> Unit = {},
    ) {
        val gate =
            checkNotNull(
                LiveWorkerSlot::class.java
                    .getDeclaredField("gate")
                    .apply { isAccessible = true }
                    .get(slot),
            )
        synchronized(gate) {
            LiveWorkerSlot::class.java
                .getDeclaredField("publication")
                .apply { isAccessible = true }
                .set(slot, null)
            beforeUnlock()
        }
    }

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
    ) {
        val endMethod =
            invocation.javaClass.declaredMethods
                .single { it.name == "endLiveTask" }
                .apply { isAccessible = true }
        try {
            endMethod.invoke(invocation, slot, lease)
        } catch (failure: InvocationTargetException) {
            throw failure.targetException
        }
    }

    protected fun invocationTaskReceipt(invocation: OwnedInvocation<*>): Any? =
        OwnedInvocation::class.java
            .getDeclaredField("taskReceipt")
            .apply { isAccessible = true }
            .get(invocation)

    protected fun runtimeHelperSweep(runtime: ManagedRuntime): HelperSweepController =
        ManagedRuntime::class.java
            .getDeclaredField("helperSweep")
            .apply { isAccessible = true }
            .get(runtime) as HelperSweepController

    protected fun helperCaptureOwner(capture: HelperSupportCapture): Any =
        checkNotNull(
            capture.javaClass
                .getDeclaredField("owner")
                .apply { isAccessible = true }
                .get(capture),
        )

    protected fun helperCaptureClaimCarrier(capture: HelperSupportCapture): ScopingPreparation.ClaimProgress {
        val owner = helperCaptureOwner(capture)
        return owner.javaClass
            .getDeclaredField("carrier")
            .apply { isAccessible = true }
            .get(owner) as ScopingPreparation.ClaimProgress
    }

    protected fun helperPlanSupportOwner(plan: PreparedHelperReadPlan): Any? =
        plan.javaClass
            .getDeclaredField("supportOwner")
            .apply { isAccessible = true }
            .get(plan)

    protected fun domainLiveRelease(domain: OwnedDomain): LiveRelease =
        checkNotNull(
            domain.javaClass
                .getDeclaredField("liveRelease")
                .apply { isAccessible = true }
                .get(domain),
        ) as LiveRelease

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

    protected fun legacyControlParticipants(control: RuntimeLegacyControl): Int =
        control.javaClass
            .getDeclaredField("participants")
            .apply { isAccessible = true }
            .getInt(control)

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
            val jobControl =
                queued.javaClass
                    .getDeclaredField("jobControl")
                    .apply { isAccessible = true }
                    .get(queued)
            assertSame(control, jobControl)
            val quiescence =
                control.javaClass
                    .getDeclaredField("quiescence")
                    .apply { isAccessible = true }
                    .get(control) as CountDownLatch
            quiescence.also { assertEquals(1L, it.count) }
        }
    }

    @Suppress("UNCHECKED_CAST")
    protected fun confinedReapAttempt(fixture: RuntimeFixture): CountDownLatch {
        val pool = fixture.relay.pool
        val gate =
            checkNotNull(
                SocketHelperPool::class.java
                    .getDeclaredField("gate")
                    .apply { isAccessible = true }
                    .get(pool),
            )
        return synchronized(gate) {
            // This fixture owns one prestarted pool and one confined session.
            val sessions =
                SocketHelperPool::class.java
                    .getDeclaredField("sessions")
                    .apply { isAccessible = true }
                    .get(pool) as Set<*>
            val session = requireNotNull(sessions.single())
            val jobs =
                session.javaClass
                    .getDeclaredField("jobs")
                    .apply { isAccessible = true }
                    .get(session) as Set<*>
            val job = requireNotNull(jobs.single())
            val work =
                assertIs<SocketHelperPool.Work.Confined>(
                    job.javaClass
                        .getDeclaredField("work")
                        .apply { isAccessible = true }
                        .get(job),
                )
            val confined =
                session.javaClass
                    .getDeclaredField("confined")
                    .apply { isAccessible = true }
                    .get(session)
            assertSame(confined, work)
            val reaping =
                job.javaClass
                    .getDeclaredField("reaping")
                    .apply { isAccessible = true }
                    .get(job) as CountDownLatch
            reaping.also { assertEquals(1L, it.count) }
        }
    }

    protected fun dedicatedRetirementThread(runtime: ManagedRuntime): Thread {
        val state = runtimeState(runtime)
        return synchronized(state.lock) {
            val domain = assertIs<OwnedDomain>(state.domains.values.single())
            val retirement =
                OwnedDomain::class.java
                    .getDeclaredField("retirement")
                    .apply { isAccessible = true }
                    .get(domain) as PreparedRetirement
            PreparedRetirement::class.java
                .getDeclaredField("thread")
                .apply { isAccessible = true }
                .get(retirement) as Thread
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
