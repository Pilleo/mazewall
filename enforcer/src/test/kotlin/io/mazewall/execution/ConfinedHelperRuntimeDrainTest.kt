package io.mazewall.enforcer.api.execution

import io.mazewall.enforcer.api.*
import io.mazewall.enforcer.internal.execution.Deadline
import io.mazewall.enforcer.internal.execution.HelperSupportCapture
import io.mazewall.enforcer.internal.execution.HelperSupportLifetime
import io.mazewall.enforcer.internal.execution.LiveRelease
import io.mazewall.enforcer.internal.execution.LiveValidationTransport
import io.mazewall.enforcer.internal.execution.LiveWorkerSlot
import io.mazewall.enforcer.internal.execution.LiveWorkers
import io.mazewall.enforcer.internal.execution.OwnedDomain
import io.mazewall.enforcer.internal.execution.PreparedHelperReadPlan
import io.mazewall.enforcer.internal.execution.PreparedRetirement
import io.mazewall.enforcer.internal.execution.ReviewedHelperSupport
import io.mazewall.enforcer.internal.execution.RuntimeWorkerContext
import io.mazewall.enforcer.internal.execution.ScopingPreparation
import io.mazewall.enforcer.internal.seccomp.BpfFilter
import io.mazewall.enforcer.internal.supervisor.ConfinedHelperControl
import io.mazewall.enforcer.internal.supervisor.ConfinedHelperPreparation
import io.mazewall.enforcer.internal.supervisor.ConfinedHelperProtocol
import io.mazewall.enforcer.internal.supervisor.ConfinedHelperProtocol.Frame
import io.mazewall.enforcer.internal.supervisor.ConfinedHelperSession
import io.mazewall.enforcer.internal.supervisor.LiveInstallationLifetime
import io.mazewall.enforcer.internal.supervisor.LiveListenerHandler
import io.mazewall.enforcer.internal.supervisor.SocketHelperPool
import io.mazewall.enforcer.internal.supervisor.SupervisorExecRewriteExchange
import io.mazewall.enforcer.internal.supervisor.SupervisorInstaller
import io.mazewall.enforcer.internal.supervisor.SupervisorOwnedFd
import io.mazewall.enforcer.internal.supervisor.SupervisorReplyInterpreter
import io.mazewall.enforcer.internal.supervisor.TraceeDescriptorImporter
import io.mazewall.enforcer.state.ContainerState
import io.mazewall.enforcer.state.ContainmentStateRegistry
import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.enforcer.internal.HelperSecurityObservation
import io.mazewall.ffi.enforcer.networking.ConfinedDeadline
import io.mazewall.ffi.enforcer.networking.SeccompInstallHandshake
import io.mazewall.ffi.enforcer.networking.SeccompInstallationGate
import io.mazewall.ffi.enforcer.networking.SupervisorSeccompNotifInstaller
import io.mazewall.ffi.internal.RealNativeEngine
import io.mazewall.ffi.internal.RecordingCapture
import io.mazewall.ffi.internal.assertActualCaptureFreezesInputs
import io.mazewall.ffi.internal.captureSynthetic
import io.mazewall.ffi.internal.captureSyntheticWithPreparation
import io.mazewall.ffi.internal.captureSyntheticWithSupport
import io.mazewall.ffi.internal.captureWithMissingAgent
import io.mazewall.ffi.memory.ManagedSegment
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.ffi.memory.PollFdSegment
import io.mazewall.ffi.memory.readInt
import io.mazewall.ffi.memory.readString
import io.mazewall.ffi.memory.writeInt
import io.mazewall.ffi.memory.writeLong
import io.mazewall.ffi.networking.ConfinedHelperControlTest
import io.mazewall.landlock.PreparedLandlock
import io.mazewall.platform.engine.InvocationId
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.engine.LiveAbsentReason
import io.mazewall.platform.engine.LiveFailure
import io.mazewall.platform.engine.LiveFailureReason
import io.mazewall.platform.engine.LiveFailureStatus
import io.mazewall.platform.engine.LiveIncompleteReason
import io.mazewall.platform.engine.LiveRead
import io.mazewall.platform.engine.LiveSetup
import io.mazewall.platform.engine.LiveStaleReason
import io.mazewall.platform.engine.LiveUnsupportedReason
import io.mazewall.platform.engine.NativeEngine
import io.mazewall.platform.engine.NativeProcess
import io.mazewall.platform.engine.PublicationId
import io.mazewall.platform.engine.RawSyscallOperations
import io.mazewall.platform.engine.TaskId
import io.mazewall.platform.engine.TaskLease
import io.mazewall.platform.engine.WorkerOwner
import io.mazewall.platform.engine.getFdOrThrow
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.fd.NativeCloseFailure
import io.mazewall.platform.lifecycle.OpenFlags
import io.mazewall.platform.lifecycle.TestProcessLauncher
import io.mazewall.platform.lifecycle.Tid
import io.mazewall.platform.process.JvmChildProcess
import io.mazewall.platform.seccomp.daemon.PreludeOutcome
import io.mazewall.platform.seccomp.daemon.SeccompCleanupOutcome
import io.mazewall.platform.seccomp.daemon.SeccompSessionHandler
import io.mazewall.platform.socket.RealSocketManager
import io.mazewall.platform.syscall.Arch
import io.mazewall.platform.syscall.NativeArg
import io.mazewall.platform.syscall.PrctlCommand
import io.mazewall.platform.syscall.Syscall
import org.junit.jupiter.api.Test
import java.lang.reflect.InvocationTargetException
import java.lang.reflect.Method
import java.lang.reflect.Modifier
import java.nio.file.Files
import java.nio.file.Path
import java.security.MessageDigest
import java.time.Duration
import java.util.HexFormat
import java.util.concurrent.Callable
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.ExecutionException
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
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

/** Real runtime, owners, sockets and resource pins; only irreversible installs and H effects are controlled. */
internal class ConfinedHelperRuntimeDrainTest : ConfinedHelperRuntimeHarness() {
    private fun runtimeState(runtime: ManagedRuntime): ManagedRuntime.RuntimeState =
        ManagedRuntime::class.java
            .getDeclaredField("shared")
            .apply { isAccessible = true }
            .get(runtime) as ManagedRuntime.RuntimeState

    private fun runtimeManager(runtime: ManagedRuntime): ThreadPoolExecutor =
        ManagedRuntime::class.java
            .getDeclaredField("manager")
            .apply { isAccessible = true }
            .get(runtime) as ThreadPoolExecutor

    private fun domainHelperPlanField() =
        OwnedDomain::class.java
            .getDeclaredField("helperPlan")
            .apply { isAccessible = true }

    private fun domainHelperPlan(domain: OwnedDomain): PreparedHelperReadPlan = domainHelperPlanField().get(domain) as PreparedHelperReadPlan

    private fun setDomainHelperPlan(
        domain: OwnedDomain,
        plan: PreparedHelperReadPlan?,
    ) {
        domainHelperPlanField().set(domain, plan)
    }

    private fun domainHelperCapture(domain: OwnedDomain): HelperSupportCapture =
        OwnedDomain::class.java
            .getDeclaredField("helperCapture")
            .apply { isAccessible = true }
            .get(domain) as HelperSupportCapture

    private fun preparedLandlockRuleset(landlock: PreparedLandlock): Any? =
        PreparedLandlock::class.java
            .getDeclaredField("acquiredRuleset")
            .apply { isAccessible = true }
            .get(landlock)

    private fun preparedStackScopingBootstrap(wrapper: Any): Any =
        checkNotNull(
            wrapper::class.java
                .getDeclaredField("bootstrap")
                .apply { isAccessible = true }
                .get(wrapper),
        )

    private fun runtimeLegacyControl(runtime: ManagedRuntime): RuntimeLegacyControl =
        ManagedRuntime::class.java
            .getDeclaredField("legacyControl")
            .apply { isAccessible = true }
            .get(runtime) as RuntimeLegacyControl

    private fun runtimeOperations(runtime: ManagedRuntime): ManagedRuntime.RuntimeOperations =
        ManagedRuntime::class.java
            .getDeclaredField("operations")
            .apply { isAccessible = true }
            .get(runtime) as ManagedRuntime.RuntimeOperations

    private fun runtimeOperationsPermit(runtime: ManagedRuntime): Any =
        checkNotNull(
            ManagedRuntime::class.java
                .getDeclaredField("operationsPermit")
                .apply { isAccessible = true }
                .get(runtime),
        )

    private fun setDomainHelperSession(
        domain: OwnedDomain,
        session: ConfinedHelperSession?,
    ) {
        OwnedDomain::class.java
            .getDeclaredField("helperSession")
            .apply { isAccessible = true }
            .set(domain, session)
    }

    private fun domainHelperSession(domain: OwnedDomain): ConfinedHelperSession? =
        OwnedDomain::class.java
            .getDeclaredField("helperSession")
            .apply { isAccessible = true }
            .get(domain) as? ConfinedHelperSession

    private fun domainLiveWorkers(domain: OwnedDomain): LiveWorkers =
        OwnedDomain::class.java
            .getDeclaredField("liveWorkers")
            .apply { isAccessible = true }
            .get(domain) as LiveWorkers

    @Suppress("UNCHECKED_CAST")
    private fun domainThreads(domain: OwnedDomain): MutableList<Thread> =
        OwnedDomain::class.java
            .getDeclaredField("threads")
            .apply { isAccessible = true }
            .get(domain) as MutableList<Thread>

    private fun domainPhase(domain: OwnedDomain): Any =
        checkNotNull(
            OwnedDomain::class.java
                .getDeclaredField("phase")
                .apply { isAccessible = true }
                .get(domain),
        )

    private fun setDomainPhase(
        domain: OwnedDomain,
        phase: io.mazewall.enforcer.internal.execution.GenerationPhase,
    ) {
        OwnedDomain::class.java
            .getDeclaredField("phase")
            .apply { isAccessible = true }
            .set(domain, phase)
    }

    private fun domainCancellationPermit(domain: OwnedDomain): Any =
        checkNotNull(
            OwnedDomain::class.java
                .getDeclaredField("liveCancellationPermit")
                .apply { isAccessible = true }
                .get(domain),
        )

    private fun domainAdmission(domain: OwnedDomain): java.util.concurrent.Semaphore =
        OwnedDomain::class.java
            .getDeclaredField("admission")
            .apply { isAccessible = true }
            .get(domain) as java.util.concurrent.Semaphore

    @Suppress("UNCHECKED_CAST")
    private fun domainPending(domain: OwnedDomain): MutableSet<Any> =
        OwnedDomain::class.java
            .getDeclaredField("pending")
            .apply { isAccessible = true }
            .get(domain) as MutableSet<Any>

    private fun lifetimeReactor(lifetime: LiveInstallationLifetime): Thread? =
        LiveInstallationLifetime::class.java
            .getDeclaredField("reactor")
            .apply { isAccessible = true }
            .get(lifetime) as? Thread

    private fun isPlanClosed(plan: PreparedHelperReadPlan): Boolean =
        PreparedHelperReadPlan::class.java
            .getDeclaredField("closed")
            .apply { isAccessible = true }
            .getBoolean(plan)

    private fun scopingMethod(): Method =
        ManagedRuntime::class.java
            .getDeclaredMethod("prepareScoping", Policy::class.java, DomainLimits::class.java, PreparedStackScoping::class.java, ScopingTestEffects::class.java)
            .apply { isAccessible = true }

    private fun invocationTaskEnd(invocation: io.mazewall.enforcer.internal.execution.OwnedInvocation<*>): Any? =
        io.mazewall.enforcer.internal.execution.OwnedInvocation::class.java
            .getDeclaredField("taskEnd")
            .apply { isAccessible = true }
            .get(invocation)

    private fun awaitHelperSweepMethod(): Method =
        ManagedRuntime::class.java
            .getDeclaredMethod("awaitHelperSweep", RuntimeLegacyControl::class.java, Deadline::class.java)
            .apply { isAccessible = true }

    private fun scopingEffects(
        afterTypedStore: () -> Unit = {},
        waitFailureObserver: () -> Unit = {},
        afterDomainCommit: () -> Unit = {},
        beforeWait: () -> Unit = {},
    ): ScopingTestEffects = ScopingTestEffects(afterTypedStore, waitFailureObserver, afterDomainCommit, beforeWait)

    private fun queuedPreparationQuiescence(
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
            val jobControl = queued.javaClass
                .getDeclaredField("jobControl")
                .apply { isAccessible = true }
                .get(queued)
            assertSame(control, jobControl)
            val quiescence = control.javaClass
                .getDeclaredField("quiescence")
                .apply { isAccessible = true }
                .get(control) as CountDownLatch
            quiescence.also { assertEquals(1L, it.count) }
        }
    }

    @Suppress("UNCHECKED_CAST")
    private fun confinedReapAttempt(fixture: RuntimeFixture): CountDownLatch {
        val pool = fixture.relay.pool
        val gate = checkNotNull(
            SocketHelperPool::class.java
                .getDeclaredField("gate")
                .apply { isAccessible = true }
                .get(pool),
        )
        return synchronized(gate) {
            // This fixture owns one prestarted pool and one confined session.
            val sessions = SocketHelperPool::class.java
                .getDeclaredField("sessions")
                .apply { isAccessible = true }
                .get(pool) as Set<*>
            val session = requireNotNull(sessions.single())
            val jobs = session.javaClass
                .getDeclaredField("jobs")
                .apply { isAccessible = true }
                .get(session) as Set<*>
            val job = requireNotNull(jobs.single())
            val work = assertIs<SocketHelperPool.Work.Confined>(
                job.javaClass
                    .getDeclaredField("work")
                    .apply { isAccessible = true }
                    .get(job),
            )
            val confined = session.javaClass
                .getDeclaredField("confined")
                .apply { isAccessible = true }
                .get(session)
            assertSame(confined, work)
            val reaping = job.javaClass
                .getDeclaredField("reaping")
                .apply { isAccessible = true }
                .get(job) as CountDownLatch
            reaping.also { assertEquals(1L, it.count) }
        }
    }

    private fun dedicatedRetirementThread(runtime: ManagedRuntime): Thread {
        val state = runtimeState(runtime)
        return synchronized(state.lock) {
            val domain = assertIs<OwnedDomain>(state.domains.values.single())
            val retirement = OwnedDomain::class.java
                .getDeclaredField("retirement")
                .apply { isAccessible = true }
                .get(domain) as PreparedRetirement
            PreparedRetirement::class.java
                .getDeclaredField("thread")
                .apply { isAccessible = true }
                .get(retirement) as Thread
        }
    }

    private fun awaitPhysicalRetirement(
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

    companion object {
        internal fun runSupportCloseProbe(
            directory: Path,
            mode: String,
        ) {
            val jar = directory.resolve("operation.jar")
            if (!Files.isRegularFile(jar)) {
                Files.write(jar, compiledDrainOperationJar)
            }
            ChildProbePool.runIsolated(ConfinedHelperRuntimeDrainTest::class.java.name, "ownership", directory, mode, "support-close-$mode.log")
        }

        internal fun runSingleProbe(
            directory: Path,
            mode: String,
        ) {
            when {
                mode == "worker_refused" -> LiveWorkerLifecycleAndSupportCloseTest().run { runAsProbe(directory) { refusedWorkerRegistrationProbe(false) } }
                mode == "worker_wrong_identity" -> LiveWorkerLifecycleAndSupportCloseTest().run { runAsProbe(directory) { refusedWorkerRegistrationProbe(true) } }
                mode.startsWith("worker_retire_") -> LiveWorkerLifecycleAndSupportCloseTest().run { runAsProbe(directory) { workerRetirementIncompleteProbe(mode) } }
                mode == "receiver_retirement" -> ConfinedHelperRuntimeDrainTest().run { runAsProbe(directory) { receiverRetirementProbe() } }
                mode == "b6_unprepared_receiver" || mode.startsWith("b6_handshake_frame_") ->
                    ConfinedHelperRuntimeDrainTest().run { runAsProbe(directory) { standaloneTransportProbe(mode) } }
                mode.startsWith("task_begin") -> ConfinedHelperRuntimeDrainTest().run { runAsProbe(directory) { liveInvocationBeginProbe(mode) } }
                mode.startsWith("b6_handshake") -> ConfinedHelperRuntimeDrainTest().run { runAsProbe(directory) { liveHandshakeProbe(mode) } }
                mode == "history_only" -> ConfinedHelperRuntimeDrainTest().run { runAsProbe(directory) { historyOnlyProbe() } }
                mode.startsWith("live_session") -> ConfinedHelperRuntimeDrainTest().run { runAsProbe(directory) { liveSessionRetirementProbe(mode) } }
                else -> LiveWorkerLifecycleAndSupportCloseTest().run { runAsProbe(directory) { failedSupportCloseProbe(mode) } }
            }
        }

        @JvmStatic
        fun main(args: Array<String>) {
            try {
                if (args.firstOrNull() == ChildProbePool.BATCH_ARG) {
                    ChildProbePool.serve(::runSingleProbe)
                    kotlin.system.exitProcess(0)
                }
                runSingleProbe(Path.of(args[0]), args[1])
                kotlin.system.exitProcess(0)
            } catch (failure: Throwable) {
                System.err.print(failure.stackTraceToString())
                kotlin.system.exitProcess(1)
            }
        }
    }

    @Test
    fun `live installation lifetime exposes no public thread returning method`() {
        val exposed = LiveInstallationLifetime::class.java
            .declaredMethods
            .filter {
                Modifier.isPublic(it.modifiers) && it.returnType == Thread::class.java
            }
        assertTrue(exposed.isEmpty(), "Live lifetime exposes receiver threads: $exposed")
    }

    // The socket and task are genuine component authorities. This does not exercise a kernel notification.
    private fun withTransferredLiveListener(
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
                val listener = fixture.relay.native.fileSystem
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

    private class ReceiverRetirementState {
        val domainReady = CompletableFuture<OwnedDomain>()
        val receiptReady = CompletableFuture<LiveValidationTransport>()
        val invocationReady = CompletableFuture<io.mazewall.enforcer.internal.execution.OwnedInvocation<Int>>()
        val lifetimeReady = CompletableFuture<LiveInstallationLifetime>()
        val closeFailure = CompletableFuture<Throwable>()
        val copyEntered = CountDownLatch(1)
        val copyRelease = CountDownLatch(1)
        val taskEntered = CountDownLatch(1)
        val taskRelease = CountDownLatch(1)
        val callerResult = CompletableFuture<Throwable?>()
    }

    private fun startReceiverRetirementCaller(
        fixture: RuntimeFixture,
        ready: PreparedStackScoping,
        preparation: ScopingPreparation,
        frozen: io.mazewall.enforcer.internal.execution.FrozenStackScoping.Live,
        state: ReceiverRetirementState,
    ): Thread =
        Thread.ofPlatform().start {
            state.callerResult.complete(
                runCatching {
                    scopingMethod().invoke(
                        fixture.runtime,
                        (fixture.reviewed.document.policy as CanonicalPolicyArtifact.Worker).policy,
                        DomainLimits(1, 1),
                        ready,
                        scopingEffects(afterDomainCommit = {
                            runCommittedReceiverWorker(fixture, preparation, frozen, state)
                        }),
                    )
                }.exceptionOrNull(),
            )
        }

    private fun runCommittedReceiverWorker(
        fixture: RuntimeFixture,
        preparation: ScopingPreparation,
        frozen: io.mazewall.enforcer.internal.execution.FrozenStackScoping.Live,
        state: ReceiverRetirementState,
    ): Nothing {
        val domain = assertIs<ScopingPreparation.State.DomainOwned>(preparation.state).domain
        val plan = domainHelperPlan(domain)
        val helperSetup = SupervisorInstaller.prepareConfinedHelper(
            plan,
            fixture.endpoint.context,
            fixture.resources.native,
            ConfinedDeadline.mint(fixture.relay.native) { 5_000_000_000 },
            retain = { session -> setDomainHelperSession(domain, session) },
            observations = observations(parent = true),
        )
        if (helperSetup is ConfinedHelperPreparation.Rejected) {
            throw AssertionError("Original committed helper setup rejected", helperSetup.cause)
        }
        assertIs<ConfinedHelperPreparation.Ready>(helperSetup)
        val slots = domainLiveWorkers(domain)
        val slot = slots.slot(0)
        val worker = startLiveValidationWorkerThread(domain, frozen, slots, slot, state)
        domainThreads(domain).add(worker)
        slot.thread = worker
        worker.start()
        state.domainReady.complete(domain)
        val failure = state.closeFailure.get(20, TimeUnit.SECONDS)
        worker.join(5000)
        check(!worker.isAlive)
        throw failure
    }

    private fun startLiveValidationWorkerThread(
        domain: OwnedDomain,
        frozen: io.mazewall.enforcer.internal.execution.FrozenStackScoping.Live,
        slots: LiveWorkers,
        slot: LiveWorkerSlot,
        state: ReceiverRetirementState,
    ): Thread =
        Thread.ofPlatform().unstarted {
            try {
                val registered = slots.register(slot, frozen)
                RuntimeWorkerContext.enter(domain, frozen)
                RuntimeWorkerContext.bindLiveWorker(registered)
                try {
                    state.receiptReady.complete(domain.liveWorkerAdmission.reserveLiveValidation(slot))
                    state.invocationReady.get(15, TimeUnit.SECONDS).run()
                    val lifetime = state.lifetimeReady.get(15, TimeUnit.SECONDS)
                    val failure = assertFails { lifetime.closeAndAwait() }
                    state.closeFailure.complete((failure as? InvocationTargetException)?.targetException ?: failure)
                } finally {
                    RuntimeWorkerContext.exit()
                }
            } catch (failure: Throwable) {
                state.receiptReady.completeExceptionally(failure)
                state.closeFailure.completeExceptionally(failure)
            }
        }

    private fun driveBlockedReceiverObservation(
        fixture: RuntimeFixture,
        domain: OwnedDomain,
        frozen: io.mazewall.enforcer.internal.execution.FrozenStackScoping.Live,
        originalPlan: PreparedHelperReadPlan,
        recording: RecordingCapture,
        invalidations: AtomicInteger,
        lifetime: LiveInstallationLifetime,
        channel: io.mazewall.ffi.enforcer.networking.ConfinedHelperChannel,
        socket: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        caller: Thread,
        state: ReceiverRetirementState,
    ) {
        val receiverReady = CountDownLatch(1)
        try {
            lifetime.start()
            lifetime.attach(socket, receiverReady)
            val deadline = ConfinedDeadline.mint(fixture.relay.native) { 30_000_000_000 }
            channel.send(byteArrayOf(0xac.toByte()), deadline)
            check(receiverReady.await(5, TimeUnit.SECONDS))
            setDomainPhase(domain, io.mazewall.enforcer.internal.execution.GenerationPhase.Ready)
            val invocation = io.mazewall.enforcer.internal.execution.OwnedInvocation(
                domain,
                Callable {
                    state.taskEntered.countDown()
                    check(state.taskRelease.await(15, TimeUnit.SECONDS))
                    42
                },
                domainCancellationPermit(domain),
            )
            domainAdmission(domain).acquire()
            check(domainPending(domain).add(invocation))
            state.lifetimeReady.complete(lifetime)
            state.invocationReady.complete(invocation)
            check(state.taskEntered.await(5, TimeUnit.SECONDS))
            channel.send(buildDrainObservationFrame(1, deadline.nanos, checkNotNull(recording.workerOwner.get()).tid.value), deadline)
            check(state.copyEntered.await(5, TimeUnit.SECONDS))
            state.taskRelease.countDown()
            assertEquals("Socket helper cleanup timed out", state.closeFailure.get(8, TimeUnit.SECONDS).message)
            caller.join(5000)
            check(!caller.isAlive)
            assertNotNull(state.callerResult.get(1, TimeUnit.SECONDS))
            val report = assertIs<DrainReport.Incomplete>(fixture.runtime.drain(Duration.ofMillis(500)))
            assertNotNull(report.cleanupFailure)
            assertTrue(checkNotNull(lifetimeReactor(lifetime)).isAlive)
            org.junit.jupiter.api.Assertions.assertAll(
                "original resources remain owned while receiver is alive",
                { assertFalse(isPlanClosed(originalPlan), "original helper plan closed") },
                { assertEquals(0, recording.workerRetireCalls.get(), "original worker retired") },
                { assertFalse(domain.retired(), "original domain retired") },
                { assertEquals(0, recording.lifecycle.count { it == "installation" }, "installation retired") },
                { assertEquals(0, fixture.relay.reaps.get(), "original helper reaped") },
                { fixture.resources.validate() },
            )
        } finally {
            state.copyRelease.countDown()
            state.taskRelease.countDown()
            val receiver = lifetimeReactor(lifetime)
            receiver?.join(10000)
            check(receiver == null || !receiver.isAlive)
        }
        assertReceiverRetirementSettled(fixture, frozen, originalPlan, recording, invalidations)
    }

    private fun assertReceiverRetirementSettled(
        fixture: RuntimeFixture,
        frozen: io.mazewall.enforcer.internal.execution.FrozenStackScoping.Live,
        originalPlan: PreparedHelperReadPlan,
        recording: RecordingCapture,
        invalidations: AtomicInteger,
    ) {
        val settled = assertIs<DrainReport.Incomplete>(fixture.runtime.drain(timeout))
        assertNotNull(settled.cleanupFailure)
        assertEquals(1, recording.copyCalls.get())
        assertEquals(1, recording.workerRetireCalls.get())
        assertEquals(1, invalidations.get())
        assertEquals(1, recording.lifecycle.count { it == "installation" })
        assertEquals(2, recording.retireCalls.get())
        assertSame(frozen.bootstrap.staging, recording.retiredOwner.get())
        assertEquals(1, fixture.relay.reaps.get())
        assertTrue(isPlanClosed(originalPlan))
        assertFails { fixture.resources.validate() }
    }

    private fun receiverRetirementProbe() =
        withRuntime { fixture ->
            skipFixtureResourceClose = true
            val recording = RecordingCapture(completeCapture = true)
            val invalidations = AtomicInteger()
            recording.beforeInvalidate = { invalidations.incrementAndGet() }
            val ready = assertIs<LiveSetup.Ready<PreparedStackScoping>>(
                captureSyntheticWithSupport(fixture.runtime, fixture.reviewed, fixture.resources, recording, helperContext = fixture.endpoint.context) {},
            )
            val preparation = checkNotNull(runtimeState(fixture.runtime).scopingPreparation)
            val frozen = assertIs<ScopingPreparation.State.Ready>(preparation.state).frozen
            val state = ReceiverRetirementState()
            recording.copyResult = { _, _ ->
                state.copyEntered.countDown()
                while (state.copyRelease.count != 0L) {
                    runCatching { state.copyRelease.await() }
                }
                LiveRead.Absent(LiveAbsentReason.NoTask)
            }
            val caller = startReceiverRetirementCaller(fixture, ready.value, preparation, frozen, state)
            try {
                try {
                    completeLiveRelaySetup(fixture)
                } catch (failure: Throwable) {
                    val setupFailure = state.callerResult.get(1, TimeUnit.SECONDS)
                    throw AssertionError("Committed domain setup failed before relay setup", setupFailure ?: failure)
                }
                val domain = state.domainReady.get(5, TimeUnit.SECONDS)
                val originalPlan = domainHelperPlan(domain)
                assertFalse(isPlanClosed(originalPlan))
                val receipt = state.receiptReady.get(5, TimeUnit.SECONDS)
                withTransferredLiveListener(fixture, receipt) { live, _, _ ->
                    val worker = checkNotNull(recording.workerThread.get())
                    val lifetime = LiveInstallationLifetime(worker, fixture.relay.native, receipt)
                    val channel = io.mazewall.ffi.enforcer.networking
                        .ConfinedHelperChannel(fixture.relay.native, live.accepted, { false }, { true })
                    driveBlockedReceiverObservation(fixture, domain, frozen, originalPlan, recording, invalidations, lifetime, channel, live.parentSocket, caller, state)
                }
            } finally {
                state.copyRelease.countDown()
                state.taskRelease.countDown()
                caller.join(10000)
                check(!caller.isAlive)
            }
        }

    private fun prepareStandaloneDomainSession(fixture: RuntimeFixture): ConfinedHelperSession {
        val session = CompletableFuture<ConfinedHelperSession>()
        val setup = CompletableFuture<ConfinedHelperPreparation>()
        val setupThread = Thread.ofPlatform().start {
            runCatching {
                SupervisorInstaller.prepareConfinedHelper(
                    fixture.relay.plan,
                    fixture.endpoint.context,
                    fixture.relay.native,
                    ConfinedDeadline.mint(fixture.relay.native) { 5_000_000_000 },
                    { session.complete(it) },
                    observations = fixture.relay.observations,
                )
            }.onSuccess(setup::complete).onFailure(setup::completeExceptionally)
        }
        try {
            completeLiveRelaySetup(fixture)
        } catch (failure: Throwable) {
            val outcome = runCatching { setup.get(1, TimeUnit.SECONDS) }.getOrElse { setupFailure ->
                throw AssertionError("Original helper setup failed before relay setup", setupFailure)
            }
            if (outcome is ConfinedHelperPreparation.Rejected) {
                throw AssertionError("Original helper setup rejected before relay setup", outcome.cause)
            }
            throw failure
        }
        assertIs<ConfinedHelperPreparation.Ready>(setup.get(5, TimeUnit.SECONDS))
        setupThread.join(5000)
        check(!setupThread.isAlive)
        return session.get(1, TimeUnit.SECONDS).also {
            check(it.matchesOriginal(fixture.relay.plan, fixture.endpoint.context))
        }
    }

    private fun startStandaloneValidationWorker(
        fixture: RuntimeFixture,
        domain: OwnedDomain,
        frozen: io.mazewall.enforcer.internal.execution.FrozenStackScoping.Live,
        originalSession: ConfinedHelperSession,
        recording: RecordingCapture,
        receipt: CompletableFuture<LiveValidationTransport>,
        release: CountDownLatch,
    ): Thread {
        val slots = domainLiveWorkers(domain)
        val slot = slots.slot(0)
        val worker = Thread.ofPlatform().unstarted {
            try {
                val owner = frozen.bootstrap.sealed
                val registration = recording.contexts.prepareWorkerReceipt(owner)
                slot.receipt = registration
                slot.registrationAttempted = true
                val registered = assertIs<LiveSetup.Ready<WorkerOwner>>(recording.contexts.registerCurrent(owner, registration)).value
                slot.tid = registered.tid
                slot.worker = registered
                slot.registrationReserved = true
                RuntimeWorkerContext.enter(domain, frozen)
                RuntimeWorkerContext.bindLiveWorker(registered)
                try {
                    val copiedContext = fixture.endpoint.context.copy()
                    check(copiedContext == fixture.endpoint.context && copiedContext !== fixture.endpoint.context)
                    val foreignSession = ConfinedHelperSession(fixture.relay.plan, copiedContext, fixture.relay.native, { false }, fixture.relay.observations)
                    setDomainHelperSession(domain, foreignSession)
                    val failure = assertFailsWith<IllegalStateException> { domain.liveWorkerAdmission.reserveLiveValidation(slot) }
                    assertEquals("Live validation original binding differs", failure.message)
                    setDomainHelperSession(domain, originalSession)
                    receipt.complete(domain.liveWorkerAdmission.reserveLiveValidation(slot))
                    check(release.await(10, TimeUnit.SECONDS))
                } finally {
                    RuntimeWorkerContext.exit()
                }
            } catch (failure: Throwable) {
                receipt.completeExceptionally(failure)
            }
        }
        domainThreads(domain).add(worker)
        slot.thread = worker
        worker.start()
        return worker
    }

    private fun assertUnpreparedReceiverRefused(
        relayNative: NativeEngine,
        worker: Thread,
        socket: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        originalReceipt: LiveValidationTransport,
    ) {
        val closes = AtomicInteger()
        val native = object : NativeEngine by relayNative {
            override val fileSystem = object : io.mazewall.platform.engine.NativeFileSystem by relayNative.fileSystem {
                override fun close(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                    if (fd === socket) closes.incrementAndGet()
                    return relayNative.fileSystem.close(fd)
                }
            }
        }
        val lifetime = LiveInstallationLifetime(worker, native, originalReceipt)
        val ready = CountDownLatch(1)
        val failure = assertFailsWith<IllegalStateException> { lifetime.attach(socket, ready) }
        assertEquals("Live receiver has no current retirement owner", failure.message)
        assertEquals(0L, ready.count)
        assertEquals(1, closes.get())
        assertNull(lifetimeReactor(lifetime))
        val closeFailure = assertFailsWith<IllegalStateException> { lifetime.closeAndAwait() }
        assertSame(failure, closeFailure)
        assertEquals(1, closes.get())
    }

    private fun standaloneTransportProbe(mode: String) {
        val shared = HelperSecurityObservation()
        withRuntime(sharedObservations = shared) { fixture ->
            // Reflection composes one synthetic domain with its own exact real relay plan and session;
            // it does not establish protected startup, native provenance or production custody.
            assertSame(shared, fixture.relay.observations)
            assertSame(shared, fixture.relay.controlObservationsUsed)
            val ownerBinding = fixture.relay.manifest.binding.owner
            val observed = shared.observeAncestry(ownerBinding.ownerPid, Tid(ownerBinding.ownerPid.value), HelperSecurityObservation.Lineage.Bootstrap)
            assertEquals(ownerBinding.ownerStartTicks, observed.identity.startTimeTicks)
            assertEquals(fixture.relay.manifest.ancestry.canonical, observed.ancestry.canonical)
            val recording = RecordingCapture(completeCapture = true)
            val prepared = assertIs<LiveSetup.Ready<PreparedStackScoping>>(
                captureSyntheticWithSupport(fixture.runtime, fixture.reviewed, fixture.resources, recording, helperContext = fixture.endpoint.context) {},
            )
            val preparation = checkNotNull(runtimeState(fixture.runtime).scopingPreparation)
            val frozen = assertIs<ScopingPreparation.State.Ready>(preparation.state).frozen
            val domain = OwnedDomain(
                fixture.relay.manifest.binding.owner.domainGeneration,
                DomainLimits(1, 1),
                fixture.relay.policy.policy.definition,
                preparation.environment,
                null,
                null,
                "synthetic-b6-handshake-",
                frozen,
            )
            val originalSession = prepareStandaloneDomainSession(fixture)
            setDomainHelperPlan(domain, fixture.relay.plan)
            setDomainHelperSession(domain, originalSession)
            val receipt = CompletableFuture<LiveValidationTransport>()
            val release = CountDownLatch(1)
            val worker = startStandaloneValidationWorker(fixture, domain, frozen, originalSession, recording, receipt, release)
            try {
                val originalReceipt = receipt.get(5, TimeUnit.SECONDS)
                withTransferredLiveListener(fixture, originalReceipt) { live, _, _ ->
                    if (mode.startsWith("b6_handshake_frame_")) {
                        runUnboundFrameProbe(mode, worker, live.parentSocket, live.accepted, fixture.relay.native, recording)
                    } else {
                        assertUnpreparedReceiverRefused(fixture.relay.native, worker, live.parentSocket, originalReceipt)
                    }
                }
            } finally {
                release.countDown()
                worker.join(10000)
                check(!worker.isAlive)
                recording.workerOwner.get()?.let { recording.contexts.retireWorker(it) }
                originalSession.retire(ConfinedDeadline.mint(fixture.relay.native) { 5_000_000_000 })
                prepared.value.close()
            }
        }
    }

    // Unbound framing controls own no domain endpoint or receiver retirement handle.
    private fun runUnboundFrameProbe(
        mode: String,
        worker: Thread,
        socket: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        accepted: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        native: NativeEngine,
        recording: RecordingCapture,
    ) {
        val shortRead = CountDownLatch(1)
        val receiverNative = if (mode == "b6_handshake_frame_short" || mode == "b6_handshake_frame_slow") {
            object : NativeEngine by native {
                override val networking = object : io.mazewall.platform.engine.NativeNetworking by native.networking {
                    override fun recvmsg(
                        sockfd: FileDescriptor<*, FdState.Open, FdOwnership>,
                        msg: ManagedSegment,
                        flags: Int,
                    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                        val result = native.networking.recvmsg(sockfd, msg, flags)
                        if (sockfd === socket && result is LinuxNative.SyscallResult.Success && result.value == 19L) shortRead.countDown()
                        return result
                    }
                }
            }
        } else {
            native
        }
        val lifetime = LiveInstallationLifetime(worker, receiverNative)
        val poisoned = mode != "b6_handshake_frame_short" && mode != "b6_handshake_frame_slow" && mode != "b6_handshake_frame_idle"
        try {
            lifetime.start()
            val ready = CountDownLatch(1)
            lifetime.attach(socket, ready)
            val channel = io.mazewall.ffi.enforcer.networking
                .ConfinedHelperChannel(native, accepted, { false }, { true })
            val deadline = ConfinedDeadline.mint(native) { 5_000_000_000 }
            channel.send(byteArrayOf(0xac.toByte()), deadline)
            check(ready.await(5, TimeUnit.SECONDS))

            val first = buildDrainObservationFrame(
                serial = if (mode == "b6_handshake_frame_overflow") Long.MAX_VALUE else 1,
                deadlineNanos = deadline.nanos,
                tid = checkNotNull(recording.workerOwner.get()).tid.value,
            )
            when (mode) {
                "b6_handshake_frame_short", "b6_handshake_frame_slow" -> {
                    channel.send(first.copyOfRange(0, 19), deadline)
                    check(shortRead.await(5, TimeUnit.SECONDS))
                    if (mode == "b6_handshake_frame_slow") assertFalse(CountDownLatch(1).await(1200, TimeUnit.MILLISECONDS))
                    channel.send(first.copyOfRange(19, first.size), deadline)
                    kotlin.test.assertContentEquals(first, channel.receive(108, deadline).copyOfRange(0, 104))
                    lifetime.requireReusable()
                }
                "b6_handshake_frame_idle" -> {
                    assertFalse(CountDownLatch(1).await(1200, TimeUnit.MILLISECONDS))
                    channel.send(first, deadline)
                    kotlin.test.assertContentEquals(first, channel.receive(108, deadline).copyOfRange(0, 104))
                    lifetime.requireReusable()
                }
                "b6_handshake_frame_partial" -> {
                    channel.send(first.copyOfRange(0, 40), deadline)
                    assertFails { channel.receive(108, deadline) }
                }
                "b6_handshake_frame_malformed" -> {
                    java.nio.ByteBuffer
                        .wrap(first)
                        .putInt(4, 2)
                    channel.send(first, deadline)
                    assertFails { channel.receive(108, deadline) }
                }
                "b6_handshake_frame_replay", "b6_handshake_frame_overflow" -> {
                    channel.send(first, deadline)
                    kotlin.test.assertContentEquals(first, channel.receive(108, deadline).copyOfRange(0, 104))
                    channel.send(buildDrainObservationFrame(1, deadline.nanos, checkNotNull(recording.workerOwner.get()).tid.value), deadline)
                    assertFails { channel.receive(108, deadline) }
                }
                else -> error("Unknown frame case")
            }
            assertEquals(0, recording.copyCalls.get())
        } finally {
            try {
                if (poisoned) assertFails { lifetime.closeAndAwait() } else lifetime.closeAndAwait()
            } finally {
                val reactor = lifetimeReactor(lifetime)
                reactor?.join(5000)
                check(reactor == null || !reactor.isAlive)
            }
        }
    }

    private fun liveHandshakeProbe(mode: String) =
        withRuntime { fixture ->
            skipFixtureResourceClose = true
            val recording = RecordingCapture(completeCapture = true)
            val captured = captureSyntheticWithPreparation(
                fixture.runtime,
                fixture.reviewed,
                fixture.resources,
                recording,
                helperContext = fixture.endpoint.context,
            ) {}
            val preparation = captured.preparation
            val frozen = assertIs<ScopingPreparation.State.Ready>(preparation.state).frozen
            val boundary = IllegalStateException("controlled committed handshake boundary")
            val result = CompletableFuture<Throwable?>()
            val caller = Thread.ofPlatform().start {
                result.complete(
                    runCatching {
                        scopingMethod().invoke(
                            fixture.runtime,
                            (fixture.reviewed.document.policy as CanonicalPolicyArtifact.Worker).policy,
                            DomainLimits(1, 1),
                            (captured.result as LiveSetup.Ready<*>).value,
                            scopingEffects(afterDomainCommit = {
                                val domain = assertIs<ScopingPreparation.State.DomainOwned>(preparation.state).domain
                                val plan = domainHelperPlan(domain)
                                runCommittedHandshake(fixture, domain, frozen, plan, recording, mode, listOf(captured.boundary, captured.entry))
                                throw boundary
                            }),
                        )
                    }.exceptionOrNull(),
                )
            }
            try {
                try {
                    completeLiveRelaySetup(fixture)
                } catch (failure: Throwable) {
                    val setupFailure = result.get(1, TimeUnit.SECONDS)
                    throw AssertionError("Committed handshake setup failed before relay setup", setupFailure ?: failure)
                }
                caller.join(35000)
                check(!caller.isAlive) { "Committed handshake did not finish" }
                val failure = result.get(1, TimeUnit.SECONDS)
                val actual = (failure as? InvocationTargetException)?.targetException ?: failure
                if (actual !== boundary) throw AssertionError("Committed handshake failed", actual)
            } finally {
                caller.join(10000)
                check(!caller.isAlive)
            }
        }

    // Component composition only: the committed domain owns the plan, session, worker and retirement actor.
    private class HandshakeLatches {
        val release = CountDownLatch(1)
        val taskBody = CountDownLatch(1)
        val taskRelease = CountDownLatch(1)
        val copyEntered = CountDownLatch(1)
        val copyRelease = CountDownLatch(1)
        val copyResumed = CountDownLatch(1)
        val beginEntered = CountDownLatch(1)
        val beginRelease = CountDownLatch(1)
        val endEntered = CountDownLatch(1)
        val endRelease = CountDownLatch(1)
        val workerExit = CountDownLatch(1)
        val observationTask = AtomicReference<io.mazewall.enforcer.internal.execution.OwnedInvocation<Int>>()
        val validationSocket = AtomicReference<FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>>()
        val drainedAfterCredentials = AtomicBoolean()
        val sentBytes = AtomicLong()

        fun releaseAll() {
            workerExit.countDown()
            endRelease.countDown()
            beginRelease.countDown()
            copyRelease.countDown()
            taskRelease.countDown()
            release.countDown()
        }
    }

    private fun isRevokeAfterCredentialsSyscall(
        mode: String,
        nr: Long,
        a1: NativeArg,
        a2: NativeArg,
        a3: NativeArg,
        targetSocket: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>?,
        result: LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled>,
    ): Boolean {
        if (mode != "b6_handshake_after_auth" || result !is LinuxNative.SyscallResult.Success) return false
        if (nr != Arch.current().getsockopt.toLong() || a1 !is NativeArg.FdArg) return false
        return a1.fd === targetSocket && a2.asLong == 1L && a3.asLong == 17L
    }

    private fun buildHandshakeSessionNative(
        fixture: RuntimeFixture,
        domain: OwnedDomain,
        mode: String,
        latches: HandshakeLatches,
    ): NativeEngine {
        val raw = object : RawSyscallOperations by fixture.relay.native.raw {
            override fun syscall(
                nr: Long,
                a1: NativeArg,
                a2: NativeArg,
                a3: NativeArg,
                a4: NativeArg,
                a5: NativeArg,
                a6: NativeArg,
            ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                val result = fixture.relay.native.raw
                    .syscall(nr, a1, a2, a3, a4, a5, a6)
                if (isRevokeAfterCredentialsSyscall(mode, nr, a1, a2, a3, latches.validationSocket.get(), result)) {
                    latches.drainedAfterCredentials.set(true)
                    domain.beginDrain()
                }
                return result
            }
        }
        val networking = object : io.mazewall.platform.engine.NativeNetworking by fixture.relay.native.networking {
            override fun sendmsg(
                sockfd: FileDescriptor<*, FdState.Open, FdOwnership>,
                msg: ManagedSegment,
                flags: Int,
            ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                val result = fixture.relay.native.networking
                    .sendmsg(sockfd, msg, flags)
                if (mode == "b6_handshake_after_write" && sockfd === latches.validationSocket.get() && result is LinuxNative.SyscallResult.Success) {
                    if (result.value > 0 && latches.sentBytes.addAndGet(result.value) == 149L) {
                        domain.beginDrain()
                    }
                }
                return result
            }
        }
        return object : NativeEngine by fixture.relay.native {
            override val raw = raw
            override val networking = networking
        }
    }

    private fun prepareHandshakeSession(
        fixture: RuntimeFixture,
        plan: PreparedHelperReadPlan,
        sessionNative: NativeEngine,
    ): ConfinedHelperSession {
        val session = CompletableFuture<ConfinedHelperSession>()
        val setup = SupervisorInstaller.prepareConfinedHelper(
            plan,
            fixture.endpoint.context,
            sessionNative,
            ConfinedDeadline.mint(fixture.relay.native) { 5_000_000_000 },
            { session.complete(it) },
            observations = observations(parent = true),
        )
        if (setup is ConfinedHelperPreparation.Rejected) {
            throw AssertionError("Original committed helper setup rejected", setup.cause)
        }
        assertIs<ConfinedHelperPreparation.Ready>(setup)
        return session.get(1, TimeUnit.SECONDS).also {
            check(it.matchesOriginal(plan, fixture.endpoint.context))
        }
    }

    private fun startHandshakeWorker(
        fixture: RuntimeFixture,
        domain: OwnedDomain,
        frozen: io.mazewall.enforcer.internal.execution.FrozenStackScoping.Live,
        plan: PreparedHelperReadPlan,
        originalSession: ConfinedHelperSession,
        mode: String,
        receipt: CompletableFuture<LiveValidationTransport>,
        latches: HandshakeLatches,
    ): Thread {
        val slots = domainLiveWorkers(domain)
        val slot = slots.slot(0)
        val worker = Thread.ofPlatform().unstarted {
            try {
                val registered = slots.register(slot, frozen)
                RuntimeWorkerContext.enter(domain, frozen)
                RuntimeWorkerContext.bindLiveWorker(registered)
                try {
                    val copiedContext = fixture.endpoint.context.copy()
                    check(copiedContext == fixture.endpoint.context && copiedContext !== fixture.endpoint.context)
                    val foreignSession = ConfinedHelperSession(plan, copiedContext, fixture.relay.native, { false }, fixture.relay.observations)
                    setDomainHelperSession(domain, foreignSession)
                    val failure = assertFailsWith<IllegalStateException> { domain.liveWorkerAdmission.reserveLiveValidation(slot) }
                    assertEquals("Live validation original binding differs", failure.message)
                    setDomainHelperSession(domain, originalSession)
                    receipt.complete(domain.liveWorkerAdmission.reserveLiveValidation(slot))
                    check(latches.release.await(10, TimeUnit.SECONDS))
                    if (mode.startsWith("b6_handshake_observe_task")) {
                        checkNotNull(latches.observationTask.get()).run()
                        if (mode.startsWith("b6_handshake_observe_task_copy_")) {
                            while (latches.workerExit.count != 0L) {
                                runCatching { latches.workerExit.await() }
                            }
                        }
                    }
                } finally {
                    RuntimeWorkerContext.exit()
                }
            } catch (failure: Throwable) {
                receipt.completeExceptionally(failure)
            }
        }
        domainThreads(domain).add(worker)
        slot.thread = worker
        worker.start()
        return worker
    }

    private fun assertUnsupportedLiveInstallRefused(originalReceipt: LiveValidationTransport) {
        val unsupportedNative = MockNativeEngine().apply {
            onSyscall = { _, _, _, _, _, _, _ -> error("unsupported Live install invoked a syscall") }
        }
        val filter = BpfFilter.build(
            Arch.current(),
            ProcessPolicyBuilder.denyList(RuntimeProfile.NATIVE_IMAGE).build().definition,
        )
        assertFailsWith<UnsupportedKernelFeatureException> {
            SupervisorSeccompNotifInstaller.installLiveOwned(
                native = unsupportedNative,
                userNotifSupported = false,
                socketPath = originalReceipt.socketPath,
                filter = filter,
                receipt = originalReceipt,
                onFilterApplied = { error("unsupported Live install applied a filter") },
                installationGate = SeccompInstallationGate.Direct,
                onSocketConnected = { _, _ -> error("unsupported Live install connected a socket") },
            )
        }
    }

    private fun runRevokedDuringHandoffProbe(
        fixture: RuntimeFixture,
        mode: String,
        originalReceipt: LiveValidationTransport,
        latches: HandshakeLatches,
        worker: Thread,
    ) {
        fixture.relay.connect(holdClose = true).use { live ->
            val ownedSocket = live.parentSocket
            latches.validationSocket.set(ownedSocket)
            val failure = assertFailsWith<IllegalStateException> {
                originalReceipt.send(ownedSocket, ConfinedDeadline.mint(fixture.relay.native) { 1_000_000_000 })
            }
            if (mode == "b6_handshake_after_auth") {
                assertEquals("Live validation was revoked during authentication", failure.message)
                assertTrue(latches.drainedAfterCredentials.get())
            } else {
                assertEquals("Live validation was revoked during handoff", failure.message)
                assertEquals(149L, latches.sentBytes.get())
                assertFailsWith<IllegalStateException> {
                    originalReceipt.send(ownedSocket, ConfinedDeadline.mint(fixture.relay.native) { 1_000_000_000 })
                }
            }
            assertTrue(worker.isAlive)
        }
    }

    private fun runPreHandoffRevocationProbe(
        fixture: RuntimeFixture,
        domain: OwnedDomain,
        mode: String,
        originalReceipt: LiveValidationTransport,
        latches: HandshakeLatches,
        worker: Thread,
    ) {
        if (mode == "b6_handshake_drained") {
            domain.beginDrain()
            assertTrue(worker.isAlive)
        } else {
            latches.release.countDown()
            worker.join(10000)
            check(!worker.isAlive)
        }
        assertFailsWith<IllegalStateException> { originalReceipt.socketPath }
        fixture.relay.connect(holdClose = true).use { live ->
            val ownedSocket = live.parentSocket
            assertFailsWith<IllegalStateException> {
                originalReceipt.send(ownedSocket, ConfinedDeadline.mint(fixture.relay.native) { 1_000_000_000 })
            }
            assertFalse(live.loopEnded.isDone)
        }
    }

    private fun withStartedLiveLifetime(
        fixture: RuntimeFixture,
        worker: Thread,
        socket: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        accepted: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        receipt: LiveValidationTransport,
        latches: HandshakeLatches,
        attachReceipt: Boolean,
        body: (LiveInstallationLifetime, io.mazewall.ffi.enforcer.networking.ConfinedHelperChannel, ConfinedDeadline) -> Unit,
    ) {
        val lifetime = if (attachReceipt) {
            LiveInstallationLifetime(worker, fixture.relay.native, receipt)
        } else {
            LiveInstallationLifetime(worker, fixture.relay.native)
        }
        val ready = CountDownLatch(1)
        val channel = io.mazewall.ffi.enforcer.networking
            .ConfinedHelperChannel(fixture.relay.native, accepted, { false }, { true })
        try {
            lifetime.start()
            lifetime.attach(socket, ready)
            val deadline = ConfinedDeadline.mint(fixture.relay.native) { 5_000_000_000 }
            channel.send(byteArrayOf(0xac.toByte()), deadline)
            check(ready.await(5, TimeUnit.SECONDS))
            body(lifetime, channel, deadline)
        } finally {
            try {
                lifetime.closeAndAwait()
            } finally {
                latches.copyRelease.countDown()
                val reactor = lifetimeReactor(lifetime)
                reactor?.join(5000)
                check(reactor == null || !reactor.isAlive) { "Original receiver did not physically exit" }
            }
        }
    }

    private fun runEndpointLossProbe(
        domain: OwnedDomain,
        lifetime: LiveInstallationLifetime,
    ) {
        setDomainPhase(domain, io.mazewall.enforcer.internal.execution.GenerationPhase.Ready)
        val bodyEntries = AtomicInteger()
        val queued = io.mazewall.enforcer.internal.execution.OwnedInvocation(
            domain,
            Callable { bodyEntries.incrementAndGet() },
            domainCancellationPermit(domain),
        )
        domainAdmission(domain).acquire()
        check(domainPending(domain).add(queued))
        lifetime.close()
        assertIs<ExecutionEnd.NotStarted>(queued.executionEnd().toCompletableFuture().get(1, TimeUnit.SECONDS))
        assertIs<io.mazewall.enforcer.internal.execution.GenerationPhase.Failed>(domainPhase(domain))
        assertEquals(0, bodyEntries.get())
    }

    private fun runEmptyObservationProbe(
        channel: io.mazewall.ffi.enforcer.networking.ConfinedHelperChannel,
        deadline: ConfinedDeadline,
        recording: RecordingCapture,
        lifetime: LiveInstallationLifetime,
    ) {
        repeat(2) { index ->
            // Frozen v1 observation vector: header, sequence, notification,
            // absolute monotonic deadline, TID, raw nr/arch, reserved and six args.
            val request = buildDrainObservationFrame(index.toLong() + 1, deadline.nanos, checkNotNull(recording.workerOwner.get()).tid.value)
            channel.send(request, deadline)
            val response = channel.receive(108, deadline)
            kotlin.test.assertContentEquals(request, response.copyOfRange(0, 104))
            assertEquals(
                0,
                java.nio.ByteBuffer
                .wrap(response, 104, 4)
                .int,
            )
        }
        assertEquals(0, recording.copyCalls.get())
        lifetime.requireReusable()
    }

    private fun configureTaskObservationCapture(
        recording: RecordingCapture,
        frozen: io.mazewall.enforcer.internal.execution.FrozenStackScoping.Live,
        mode: String,
        syntheticCorridor: List<Any>,
        latches: HandshakeLatches,
    ) {
        val actualBinding = io.mazewall.platform.engine.LiveBinding.Open0
        val binding = if (mode == "b6_handshake_observe_task_wrong_binding") {
            io.mazewall.platform.engine.LiveBinding.Openat0
        } else {
            actualBinding
        }
        val frames = syntheticCorridor.map { method ->
            io.mazewall.platform.engine
                .LiveFrame(
                    frozen.bootstrap.enrollment.methods
                    .single { it.identity == method }
                    .token,
                    0,
                )
        }
        recording.copyResult = { lease, expected ->
            if ((mode == "b6_handshake_observe_task_timeout" || mode.startsWith("b6_handshake_observe_task_copy_")) && expected == null) {
                latches.copyEntered.countDown()
                check(latches.copyRelease.await(5, TimeUnit.SECONDS))
                latches.copyResumed.countDown()
            }
            check(expected == null || expected == InvocationId(1))
            unavailableTaskReadForMode(mode) ?: io.mazewall.platform.engine.LiveRead.Available(
                io.mazewall.platform.engine.LiveSnapshot(
                    if (mode == "b6_handshake_observe_task_foreign") TaskLease(lease.worker, TaskId(lease.task.value + 1)) else lease,
                    InvocationId(if (expected != null && mode == "b6_handshake_observe_task_changed_invocation") 2 else 1),
                    PublicationId(if (expected != null && mode == "b6_handshake_observe_task_changed_publication") 2 else 1),
                    binding,
                    if (expected != null && mode == "b6_handshake_observe_task_changed_frame") frames.map { it.copy(location = it.location + 1) } else frames,
                ),
            )
        }
    }

    private fun unavailableTaskReadForMode(mode: String): LiveRead? =
        when (mode) {
            "b6_handshake_observe_task_busy" -> LiveRead.Busy
            "b6_handshake_observe_task_absent" -> LiveRead.Absent(LiveAbsentReason.NoTask)
            "b6_handshake_observe_task_incomplete" -> LiveRead.Incomplete(LiveIncompleteReason.CaptureFailed)
            "b6_handshake_observe_task_stale" -> LiveRead.Stale(LiveStaleReason.IdentityMismatch)
            "b6_handshake_observe_task_unsupported" -> LiveRead.Unsupported(LiveUnsupportedReason.AdapterNotImplemented)
            else -> null
        }

    private fun configureTaskObservationLifecycleHooks(
        recording: RecordingCapture,
        mode: String,
        latches: HandshakeLatches,
    ) {
        if (mode == "b6_handshake_observe_task_recovered_end") {
            recording.taskBeginFailure.set(IllegalStateException("controlled Begin failure"))
        }
        if (mode == "b6_handshake_observe_task_pending_end") {
            recording.taskEndResult.set(recording.pendingRetireOutcome)
        }
        if (mode == "b6_handshake_observe_task_recovered_end" || mode == "b6_handshake_observe_task_pending_end") {
            recording.duringTaskEnd = {
                latches.endEntered.countDown()
                check(latches.endRelease.await(5, TimeUnit.SECONDS))
            }
        }
        if (mode == "b6_handshake_observe_task_loss_begin") {
            recording.afterTaskBegin = {
                latches.beginEntered.countDown()
                while (latches.beginRelease.count != 0L) {
                    runCatching { latches.beginRelease.await() }
                }
            }
        }
    }

    private fun runTaskEndUnobservableProbe(
        channel: io.mazewall.ffi.enforcer.networking.ConfinedHelperChannel,
        deadline: ConfinedDeadline,
        recording: RecordingCapture,
        invocation: io.mazewall.enforcer.internal.execution.OwnedInvocation<Int>,
        latches: HandshakeLatches,
    ) {
        check(latches.endEntered.await(5, TimeUnit.SECONDS))
        val request = buildDrainObservationFrame(1, deadline.nanos, checkNotNull(recording.workerOwner.get()).tid.value)
        channel.send(request, deadline)
        val reply = channel.receive(108, deadline)
        kotlin.test.assertContentEquals(request, reply.copyOfRange(0, 104))
        assertEquals(
            0,
            java.nio.ByteBuffer
            .wrap(reply, 104, 4)
            .int,
        )
        assertEquals(0, recording.copyCalls.get())
        latches.endRelease.countDown()
        invocation.executionEnd().toCompletableFuture().get(5, TimeUnit.SECONDS)
        assertEquals(1, recording.endCalls.get())
    }

    private fun runTaskLossDuringBeginProbe(
        lifetime: LiveInstallationLifetime,
        invocation: io.mazewall.enforcer.internal.execution.OwnedInvocation<Int>,
        recording: RecordingCapture,
        latches: HandshakeLatches,
    ) {
        check(latches.beginEntered.await(5, TimeUnit.SECONDS))
        lifetime.close()
        latches.beginRelease.countDown()
        invocation.executionEnd().toCompletableFuture().get(5, TimeUnit.SECONDS)
        assertEquals(1L, latches.taskBody.count)
        assertEquals(1, recording.endCalls.get())
        assertEquals(0, recording.copyCalls.get())
    }

    private fun driveReactorForTaskObservation(
        arena: NativeArena,
        reactor: SeccompSessionHandler,
        poll: ManagedSegment,
        mode: String,
        sends: AtomicInteger,
        lifetime: LiveInstallationLifetime,
        invocation: io.mazewall.enforcer.internal.execution.OwnedInvocation<Int>,
        latches: HandshakeLatches,
    ): Boolean {
        val end = System.nanoTime() + TimeUnit.SECONDS.toNanos(4)
        val blockCopy = mode == "b6_handshake_observe_task_timeout" || mode.startsWith("b6_handshake_observe_task_copy_")
        while (sends.get() == 0 && System.nanoTime() < end && (!blockCopy || latches.copyEntered.count != 0L)) {
            with(arena) { reactor.handleActiveListener(poll) }
            Thread.yield()
        }
        return blockCopy
    }

    private fun advanceBlockedCopyObservation(
        arena: NativeArena,
        reactor: SeccompSessionHandler,
        poll: ManagedSegment,
        mode: String,
        sends: AtomicInteger,
        lifetime: LiveInstallationLifetime,
        invocation: io.mazewall.enforcer.internal.execution.OwnedInvocation<Int>,
        latches: HandshakeLatches,
        advanceClock: () -> Unit,
    ) {
        assertEquals(0L, latches.copyEntered.count)
        if (mode == "b6_handshake_observe_task_timeout") {
            advanceClock()
            with(arena) { reactor.handleActiveListener(poll) }
            latches.copyRelease.countDown()
            check(latches.copyResumed.await(5, TimeUnit.SECONDS))
            with(arena) { reactor.handleActiveListener(poll) }
            return
        }
        when (mode) {
            "b6_handshake_observe_task_copy_end" -> {
                latches.taskRelease.countDown()
                invocation.executionEnd().toCompletableFuture().get(5, TimeUnit.SECONDS)
            }
            "b6_handshake_observe_task_copy_cancel" -> invocation.requestCancellation()
            "b6_handshake_observe_task_copy_loss" -> lifetime.close()
        }
        latches.copyRelease.countDown()
        check(latches.copyResumed.await(5, TimeUnit.SECONDS))
        val end = System.nanoTime() + TimeUnit.SECONDS.toNanos(4)
        while (sends.get() == 0 && System.nanoTime() < end) {
            try {
                with(arena) { reactor.handleActiveListener(poll) }
            } catch (_: Exception) {
                check(sends.get() == 1) { "Transport failed before terminal denial" }
            }
            Thread.yield()
        }
    }

    private fun assertTaskObservationOutcome(
        mode: String,
        capturedWork: AtomicReference<io.mazewall.platform.seccomp.daemon.NotificationWork>,
        recording: RecordingCapture,
    ) {
        val work = checkNotNull(capturedWork.get())
        val observation = work.javaClass
            .getDeclaredField("observation")
            .apply { isAccessible = true }
            .get(work)
        val expected = if (mode == "b6_handshake_observe_task" || mode == "b6_handshake_observe_task_input_mutation") {
            "ObservationMatched"
        } else {
            "ObservationDenied"
        }
        if (mode == "b6_handshake_observe_task_copy_loss") {
            assertTrue(observation?.toString() != "ObservationMatched")
        } else {
            assertEquals(expected, observation.toString())
        }
        val expectedCopies = when (mode) {
            "b6_handshake_observe_task_wrong_tid", "b6_handshake_observe_task_notinstalled" -> 0
            "b6_handshake_observe_task_wrong_binding", "b6_handshake_observe_task_busy", "b6_handshake_observe_task_absent",
            "b6_handshake_observe_task_incomplete", "b6_handshake_observe_task_stale", "b6_handshake_observe_task_unsupported",
            "b6_handshake_observe_task_foreign",
            -> 1
            "b6_handshake_observe_task_copy_loss" -> null
            else -> 2
        }
        expectedCopies?.let { assertEquals(it, recording.copyCalls.get()) }
    }

    private fun driveLiveListenerNotification(
        fixture: RuntimeFixture,
        live: ConfinedHelperControlTest.RelayFixture.Connection,
        received: FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>,
        liveAdmission: ConfinedHelperControl.LiveAdmission,
        recording: RecordingCapture,
        mode: String,
        lifetime: LiveInstallationLifetime,
        invocation: io.mazewall.enforcer.internal.execution.OwnedInvocation<Int>,
        latches: HandshakeLatches,
    ) {
        NativeArena.ofConfined().use { arena ->
            val sends = AtomicInteger()
            val errors = CopyOnWriteArrayList<Int>()
            val raw = object : RawSyscallOperations by fixture.relay.native.raw {
                override fun <Req, Res> ioctl(
                    fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                    command: io.mazewall.ffi.IoctlCommand<Req, Res>,
                    arg: Req,
                ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                    assertSame(received, fd)
                    val buffer = (arg as io.mazewall.ffi.TypedSegment<*>).segment
                    if (command.code == io.mazewall.ffi.IoctlCommand.SECCOMP_IOCTL_NOTIF_RECV.code) {
                        buffer.writeLong(io.mazewall.ffi.Layouts.SECCOMP_NOTIF_ID_OFFSET, 77L)
                        val tid = checkNotNull(recording.workerOwner.get()).tid.value
                        buffer.writeInt(io.mazewall.ffi.Layouts.SECCOMP_NOTIF_PID_OFFSET, if (mode == "b6_handshake_observe_task_wrong_tid") tid + 1 else tid)
                    } else {
                        assertEquals(io.mazewall.ffi.IoctlCommand.SECCOMP_IOCTL_NOTIF_SEND.code, command.code)
                        errors.add(buffer.readInt(io.mazewall.ffi.Layouts.SECCOMP_NOTIF_RESP_ERROR_OFFSET))
                        sends.incrementAndGet()
                    }
                    return LinuxNative.SyscallResult.Success(0L)
                }
            }
            val native = object : NativeEngine by fixture.relay.native {
                override val raw = raw
            }
            val replies = SupervisorReplyInterpreter(native, received, SupervisorExecRewriteExchange(native, live.accepted), TraceeDescriptorImporter(native))
            val actual = LiveListenerHandler(received, replies, native, liveAdmission)
            val capturedWork = AtomicReference<io.mazewall.platform.seccomp.daemon.NotificationWork>()
            val handler = object : io.mazewall.platform.seccomp.daemon.SeccompNotifHandler by actual {
                context(scope: NativeArena)
                override fun beginNotification(
                    notif: ManagedSegment,
                    resp: ManagedSegment,
                    listenerFd: FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>,
                    socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
                    deadline: io.mazewall.platform.lifecycle.Deadline,
                ): io.mazewall.platform.seccomp.daemon.NotificationWork =
                    actual.beginNotification(notif, resp, listenerFd, socketFd, deadline).also {
                        capturedWork.set(it)
                        if (mode == "b6_handshake_observe_task_input_mutation") notif.writeInt(io.mazewall.ffi.Layouts.SECCOMP_NOTIF_PID_OFFSET, 1)
                    }
            }
            var now = System.nanoTime()
            SeccompSessionHandler(live.accepted, received, handler, engine = native, nanoTime = { now }).use { reactor ->
                val poll = arena.allocate(io.mazewall.ffi.Layouts.POLLFD, 2)
                PollFdSegment.of(poll).setRevents(NativeConstants.POLLIN)
                with(arena) { reactor.handleActiveListener(poll) }
                val blockedCopy = driveReactorForTaskObservation(arena, reactor, poll, mode, sends, lifetime, invocation, latches)
                if (blockedCopy) {
                    advanceBlockedCopyObservation(arena, reactor, poll, mode, sends, lifetime, invocation, latches) { now += TimeUnit.SECONDS.toNanos(31) }
                }
                if (mode != "b6_handshake_observe_task_timeout") {
                    assertTaskObservationOutcome(mode, capturedWork, recording)
                }
                assertEquals(listOf(-NativeConstants.EPERM), errors)
                assertEquals(1, sends.get())
            }
        }
    }

    private fun runCommittedTaskObservationProbe(
        fixture: RuntimeFixture,
        domain: OwnedDomain,
        frozen: io.mazewall.enforcer.internal.execution.FrozenStackScoping.Live,
        recording: RecordingCapture,
        mode: String,
        syntheticCorridor: List<Any>,
        live: ConfinedHelperControlTest.RelayFixture.Connection,
        received: FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>,
        liveAdmission: ConfinedHelperControl.LiveAdmission,
        lifetime: LiveInstallationLifetime,
        channel: io.mazewall.ffi.enforcer.networking.ConfinedHelperChannel,
        deadline: ConfinedDeadline,
        latches: HandshakeLatches,
    ) {
        configureTaskObservationCapture(recording, frozen, mode, syntheticCorridor, latches)
        setDomainPhase(domain, io.mazewall.enforcer.internal.execution.GenerationPhase.Ready)
        val invocation = io.mazewall.enforcer.internal.execution.OwnedInvocation(
            domain,
            Callable {
                latches.taskBody.countDown()
                if (mode != "b6_handshake_observe_task_pending_end") check(latches.taskRelease.await(5, TimeUnit.SECONDS))
                42
            },
            domainCancellationPermit(domain),
        )
        domainAdmission(domain).acquire()
        check(domainPending(domain).add(invocation))
        latches.observationTask.set(invocation)
        configureTaskObservationLifecycleHooks(recording, mode, latches)
        latches.release.countDown()
        when (mode) {
            "b6_handshake_observe_task_recovered_end", "b6_handshake_observe_task_pending_end" ->
                runTaskEndUnobservableProbe(channel, deadline, recording, invocation, latches)
            "b6_handshake_observe_task_loss_begin" ->
                runTaskLossDuringBeginProbe(lifetime, invocation, recording, latches)
            else -> {
                check(latches.taskBody.await(5, TimeUnit.SECONDS))
                driveLiveListenerNotification(fixture, live, received, liveAdmission, recording, mode, lifetime, invocation, latches)
            }
        }
    }

    private fun runCommittedHandshake(
        fixture: RuntimeFixture,
        domain: OwnedDomain,
        frozen: io.mazewall.enforcer.internal.execution.FrozenStackScoping.Live,
        plan: PreparedHelperReadPlan,
        recording: RecordingCapture,
        mode: String,
        syntheticCorridor: List<Any>,
    ) {
        val latches = HandshakeLatches()
        val originalSession = prepareHandshakeSession(fixture, plan, buildHandshakeSessionNative(fixture, domain, mode, latches))
        setDomainHelperSession(domain, originalSession)
        val receipt = CompletableFuture<LiveValidationTransport>()
        val worker = startHandshakeWorker(fixture, domain, frozen, plan, originalSession, mode, receipt, latches)
        try {
            val originalReceipt = receipt.get(5, TimeUnit.SECONDS)
            assertEquals(fixture.endpoint.context.socketPath, originalReceipt.socketPath)
            assertFailsWith<IllegalStateException> { originalReceipt.requireCurrent() }
            assertUnsupportedLiveInstallRefused(originalReceipt)
            when {
                mode == "b6_handshake_after_auth" || mode == "b6_handshake_after_write" ->
                    runRevokedDuringHandoffProbe(fixture, mode, originalReceipt, latches, worker)
                mode == "b6_handshake_drained" || mode == "b6_handshake_worker_exit" ->
                    runPreHandoffRevocationProbe(fixture, domain, mode, originalReceipt, latches, worker)
                else -> {
                    withTransferredLiveListener(fixture, originalReceipt) { live, received, liveAdmission ->
                        if (mode == "b6_handshake_ack_worker_exit") {
                            latches.release.countDown()
                            worker.join(10000)
                            check(!worker.isAlive)
                            assertFails { originalReceipt.install(live.parentSocket) }
                        } else {
                            val attachReceipt = mode != "b6_handshake_observe_empty" && mode != "b6_handshake_observe_task_notinstalled"
                            withStartedLiveLifetime(fixture, worker, live.parentSocket, live.accepted, originalReceipt, latches, attachReceipt) { lifetime, channel, deadline ->
                                when {
                                    mode == "b6_handshake_endpoint_loss" -> runEndpointLossProbe(domain, lifetime)
                                    mode.startsWith("b6_handshake_observe_task") ->
                                        runCommittedTaskObservationProbe(
                                            fixture,
                                            domain,
                                            frozen,
                                            recording,
                                            mode,
                                            syntheticCorridor,
                                            live,
                                            received,
                                            liveAdmission,
                                            lifetime,
                                            channel,
                                            deadline,
                                            latches,
                                        )
                                    else -> runEmptyObservationProbe(channel, deadline, recording, lifetime)
                                }
                            }
                            if (mode == "b6_handshake") {
                                originalReceipt.requireCurrent()
                                assertFailsWith<IllegalStateException> { originalReceipt.socketPath }
                                assertFails { originalReceipt.send(live.parentSocket, ConfinedDeadline.mint(fixture.relay.native) { 1_000_000_000 }) }
                                latches.release.countDown()
                                worker.join(10000)
                                check(!worker.isAlive)
                                assertFailsWith<IllegalStateException> { originalReceipt.requireCurrent() }
                            }
                        }
                    }
                }
            }
        } finally {
            latches.releaseAll()
            worker.join(10000)
            check(!worker.isAlive)
        }
    }

    private fun historyOnlyProbe() =
        withRuntime(canonical = true) { fixture ->
            val recording = RecordingCapture(completeCapture = true)
            val owner = checkNotNull(fixture.canonicalOwner)
            // This reflection-only composition models ownership transitions; it is not native provenance evidence.
            val historyHelper = io.mazewall.enforcer.internal.supervisor
                .SupervisorDaemonManagerTest()
                .attachSyntheticHistoryHelper(owner, fixture.endpoint.context)
            val helperManager = owner.javaClass.getDeclaredField("helperManager").apply { isAccessible = true }
            val managerContext = historyHelper.manager.javaClass
                .getDeclaredField("confinedOriginalContext")
                .apply { isAccessible = true }
            assertSame(historyHelper.manager, helperManager.get(owner))
            assertSame(historyHelper.context, owner.startedHelperContext)
            assertSame(historyHelper.context, managerContext.get(historyHelper.manager))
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
            val gate = checkNotNull(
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
        cancellationPermit: Any,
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
                            val inline = fixture.runtime.javaClass
                                .getDeclaredMethod("callInline", Callable::class.java)
                                .apply { isAccessible = true }
                            inline.invoke(fixture.runtime, Callable { assertSame(current, RuntimeWorkerContext.liveTask) })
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
        cancellationPermit: Any,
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
        assertFailsWith<IllegalStateException> { invocation.markLiveCancellation(Any()) }
        assertFailsWith<IllegalStateException> { domain.cancelLiveInvocation(invocation, Any()) }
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
        cancellationPermit: Any,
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
                    val staleEnd = invocation.javaClass.declaredMethods
                        .single { it.name == "endLiveTask" }
                        .apply { isAccessible = true }
                    assertFailsWith<InvocationTargetException> { staleEnd.invoke(invocation, slot, state.firstLease.get()) }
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
        val taskReceipt = io.mazewall.enforcer.internal.execution.OwnedInvocation::class.java
            .getDeclaredField("taskReceipt")
            .apply { isAccessible = true }
            .get(invocation)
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

    private fun liveInvocationBeginProbe(mode: String) =
        withRuntime(retainOnExit = mode != "task_begin") { fixture ->
            // Test-only already-installed domain: this is not a successful Live preparation or native qualification.
            val recording = RecordingCapture(completeCapture = true)
            val state = TaskBeginProbeState(mode)
            configureTaskBeginRecording(mode, recording, state)
            val ready = assertIs<LiveSetup.Ready<PreparedStackScoping>>(
                captureSyntheticWithSupport(fixture.runtime, fixture.reviewed, fixture.resources, recording, helperContext = fixture.endpoint.context) {},
            )
            val preparation = checkNotNull(runtimeState(fixture.runtime).scopingPreparation)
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

    @Test
    fun `live Ready revalidation failure quarantines session before worker startup`() =
        withRuntime { fixture ->
            val recording = RecordingCapture(completeCapture = true)
            val ready = assertIs<LiveSetup.Ready<PreparedStackScoping>>(
                captureSyntheticWithSupport(
                    fixture.runtime,
                    fixture.reviewed,
                    fixture.resources,
                    recording,
                    helperContext = fixture.endpoint.context,
                ) {},
            )
            val peerChecks = AtomicInteger()
            val failure = IllegalStateException("controlled Ready peer revalidation failure")
            val reapEntered = CountDownLatch(1)
            val releaseReap = CountDownLatch(1)
            fixture.relay.beforeReap = {
                reapEntered.countDown()
                check(releaseReap.await(10, TimeUnit.SECONDS))
            }
            supportOpenPath.set(
                fixture.support
                    .single()
                    .path
                    .toRealPath()
                    .toString(),
            )
            beforePeerCredentials = {
                if (Thread.currentThread() === fixture.managerThread && peerChecks.incrementAndGet() == 2) throw failure
            }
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
            lateinit var actualRetirement: Thread
            lateinit var reapAttempt: CountDownLatch
            try {
                val deadline = ConfinedDeadline.mint(fixture.relay.native) { 5_000_000_000 }
                val helper = fixture.relay.helper
                val setup = assertIs<Frame.Setup>(helper.receiveFrame(deadline).frame)
                helper.sendFrame(Frame.Control(ConfinedHelperProtocol.ControlTag.SetupAccepted, setup.binding, setup.deadline))
                setup.manifest.capabilities.forEachIndexed { index, capability ->
                    assertEquals(Frame.Root(ConfinedHelperProtocol.RootTag.Offer, setup.binding, index, setup.deadline), helper.receiveFrame(deadline).frame)
                    helper.sendFrame(Frame.Root(ConfinedHelperProtocol.RootTag.Expected, setup.binding, index, setup.deadline))
                    helper.receiveDescriptor(deadline).use { assertEquals(capability.identity, fixture.relay.observations.observeRoot(it.handle)) }
                    helper.sendFrame(Frame.Root(ConfinedHelperProtocol.RootTag.Received, setup.binding, index, setup.deadline))
                }
                assertEquals(Frame.Root(ConfinedHelperProtocol.RootTag.Complete, setup.binding, 2, setup.deadline), helper.receiveFrame(deadline).frame)
                helper.sendFrame(Frame.Control(ConfinedHelperProtocol.ControlTag.Ready, setup.binding, setup.deadline))
                val rejected = assertIs<io.mazewall.enforcer.internal.supervisor.ConfinedHelperRejection>(outcome.get(5, TimeUnit.SECONDS))
                assertSame(failure, rejected.cause)
                assertEquals(2, peerChecks.get())
                assertEquals(1, installs.get())
                assertTrue(reapEntered.await(5, TimeUnit.SECONDS))
                actualRetirement = dedicatedRetirementThread(fixture.runtime)
                reapAttempt = confinedReapAttempt(fixture)
                assertFalse(actualRetirement === fixture.managerThread)
                assertIs<DrainReport.Incomplete>(fixture.runtime.drain(Duration.ofMillis(100)))
                assertEquals(0, supportCloseCalls.get())
                fixture.resources.validate()
            } finally {
                beforePeerCredentials = {}
                releaseReap.countDown()
                caller.join(6000)
                assertFalse(caller.isAlive)
            }
            awaitPhysicalRetirement(actualRetirement, reapAttempt)
            fixture.runtime.drain(timeout)
            assertEquals(1, fixture.relay.reaps.get())
            assertEquals(1, supportCloseCalls.get())
        }

    @Test
    fun `transferred live setup remains counted while connect is blocked`() =
        withRuntime { fixture ->
            val recording = RecordingCapture(completeCapture = true)
            val ready = assertIs<LiveSetup.Ready<PreparedStackScoping>>(
                captureSyntheticWithSupport(
                    fixture.runtime,
                    fixture.reviewed,
                    fixture.resources,
                    recording,
                    helperContext = fixture.endpoint.context,
                ) {},
            )
            val entered = CountDownLatch(1)
            val release = CountDownLatch(1)
            val outcome = CompletableFuture<Throwable?>()
            val reapEntered = CountDownLatch(1)
            val releaseReap = CountDownLatch(1)
            fixture.relay.beforeReap = {
                reapEntered.countDown()
                check(releaseReap.await(10, TimeUnit.SECONDS))
            }
            supportOpenPath.set(
                fixture.support
                    .single()
                    .path
                    .toRealPath()
                    .toString(),
            )
            beforeConnect = {
                entered.countDown()
                check(release.await(5, TimeUnit.SECONDS))
            }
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
                assertTrue(entered.await(5, TimeUnit.SECONDS))
                assertIs<DrainReport.Incomplete>(fixture.runtime.drain(Duration.ofMillis(100)))
                assertEquals(0, supportCloseCalls.get())
                assertEquals(0, recording.retireCalls.get())
                fixture.resources.validate()
                assertEquals(1, installs.get())
            } finally {
                beforeConnect = {}
                release.countDown()
                caller.join(6000)
            }
            assertFalse(caller.isAlive)
            assertNotNull(outcome.get(1, TimeUnit.SECONDS))
            val failure: Throwable
            lateinit var actualRetirement: Thread
            lateinit var reapAttempt: CountDownLatch
            try {
                assertTrue(reapEntered.await(5, TimeUnit.SECONDS))
                actualRetirement = dedicatedRetirementThread(fixture.runtime)
                reapAttempt = confinedReapAttempt(fixture)
                assertFalse(actualRetirement === fixture.managerThread)
                assertFalse(actualRetirement === Thread.currentThread())
                val first = assertIs<DrainReport.Incomplete>(fixture.runtime.drain(Duration.ofMillis(100)))
                failure = assertNotNull(first.cleanupFailure)
                assertEquals(0, supportCloseCalls.get())
                fixture.resources.validate()
                assertEquals(1, fixture.relay.reaps.get())
            } finally {
                releaseReap.countDown()
            }
            awaitPhysicalRetirement(actualRetirement, reapAttempt)
            val second = assertIs<DrainReport.Incomplete>(fixture.runtime.drain(timeout))
            assertSame(failure, second.cleanupFailure)
            assertEquals(1, fixture.relay.reaps.get())
            assertEquals(1, supportCloseCalls.get())
            assertFails { fixture.resources.validate() }
            fixture.runtime.drain(timeout)
            assertEquals(1, fixture.relay.reaps.get())
            assertEquals(1, supportCloseCalls.get())
        }

    @Test
    fun `drain after live commit retains helper session before refusing connection`() =
        withRuntime { fixture ->
            val recording = RecordingCapture(completeCapture = true)
            val ready = assertIs<LiveSetup.Ready<PreparedStackScoping>>(
                captureSyntheticWithSupport(
                    fixture.runtime,
                    fixture.reviewed,
                    fixture.resources,
                    recording,
                    helperContext = fixture.endpoint.context,
                ) {},
            )
            val committed = CountDownLatch(1)
            val release = CountDownLatch(1)
            val domainRef = AtomicReference<io.mazewall.enforcer.internal.execution.OwnedDomain>()
            val result = CompletableFuture<Throwable?>()
            val connects = AtomicInteger()
            supportOpenPath.set(
                fixture.support
                    .single()
                    .path
                    .toRealPath()
                    .toString(),
            )
            beforeConnect = { connects.incrementAndGet() }
            val caller = Thread.ofPlatform().start {
                result.complete(
                    runCatching {
                        scopingMethod().invoke(
                            fixture.runtime,
                            (fixture.reviewed.document.policy as CanonicalPolicyArtifact.Worker).policy,
                            DomainLimits(1, 1),
                            ready.value,
                            scopingEffects(afterDomainCommit = {
                                val association = checkNotNull(runtimeState(fixture.runtime).scopingPreparation)
                                domainRef.set(assertIs<io.mazewall.enforcer.internal.execution.ScopingPreparation.State.DomainOwned>(association.state).domain)
                                committed.countDown()
                                check(release.await(5, TimeUnit.SECONDS))
                            }),
                        )
                    }.exceptionOrNull(),
                )
            }
            try {
                assertTrue(committed.await(5, TimeUnit.SECONDS))
                assertIs<DrainReport.Incomplete>(fixture.runtime.drain(Duration.ofMillis(100)))
                assertEquals(0, connects.get())
                assertEquals(0, supportCloseCalls.get())
                assertEquals(0, recording.retireCalls.get())
                fixture.resources.validate()
            } finally {
                release.countDown()
                caller.join(6000)
                beforeConnect = {}
            }
            assertFalse(caller.isAlive)
            assertNotNull(result.get(1, TimeUnit.SECONDS))
            val session = domainHelperSession(checkNotNull(domainRef.get()))
            assertNotNull(session, "session must be retained before the phase refusal")
            assertEquals(1, installs.get())
        }

    @Test
    fun `live committed callback failure settles helper preparation obligation`() =
        withRuntime { fixture ->
            val recording = RecordingCapture(completeCapture = true)
            val ready = assertIs<LiveSetup.Ready<PreparedStackScoping>>(
                captureSyntheticWithSupport(
                    fixture.runtime,
                    fixture.reviewed,
                    fixture.resources,
                    recording,
                    helperContext = fixture.endpoint.context,
                ) {},
            )
            val failure = IllegalStateException("controlled postcommit failure")
            val thrown = assertFailsWith<InvocationTargetException> {
                scopingMethod().invoke(
                    fixture.runtime,
                    (fixture.reviewed.document.policy as CanonicalPolicyArtifact.Worker).policy,
                    DomainLimits(1, 1),
                    ready.value,
                    scopingEffects(afterDomainCommit = { throw failure }),
                )
            }
            assertSame(failure, thrown.targetException)
            fixture.runtime.drain(timeout)
            assertFalse(fixture.managerThread.isAlive)
            assertEquals(0, fixture.relay.reaps.get())
        }

    private fun liveSessionRetirementProbe(mode: String) =
        withRuntime { fixture ->
            skipFixtureResourceClose = true
            val recording = RecordingCapture(completeCapture = true)
            val ready = assertIs<LiveSetup.Ready<PreparedStackScoping>>(captureSynthetic(fixture.runtime, fixture.reviewed, fixture.resources, recording) {})
            val association = checkNotNull(runtimeState(fixture.runtime).scopingPreparation)
            val entered = CountDownLatch(1)
            val release = CountDownLatch(1)
            val outcome = CompletableFuture<Throwable?>()
            val supportPath = fixture.support
                .single()
                .path
                .toRealPath()
            supportOpenPath.set(supportPath.toString())
            val failing = mode == "live_session_failure"
            fixture.relay.failReap.set(failing)
            fixture.relay.beforeReap = {
                entered.countDown()
                if (!failing) check(release.await(10, TimeUnit.SECONDS))
            }
            val caller = Thread.ofPlatform().start {
                outcome.complete(
                    runCatching {
                        scopingMethod().invoke(
                            fixture.runtime,
                            (fixture.reviewed.document.policy as CanonicalPolicyArtifact.Worker).policy,
                            DomainLimits(1, 1),
                            ready.value,
                            scopingEffects(afterDomainCommit = {
                                val domain = assertIs<io.mazewall.enforcer.internal.execution.ScopingPreparation.State.DomainOwned>(association.state).domain
                                val plan = domainHelperPlan(domain)
                                val prepared = io.mazewall.enforcer.internal.supervisor.SupervisorInstaller.prepareConfinedHelper(
                                    plan,
                                    fixture.endpoint.context,
                                    fixture.resources.native,
                                    ConfinedDeadline.mint(fixture.relay.native) { 5_000_000_000 },
                                    retain = { session -> setDomainHelperSession(domain, session) },
                                    observations = observations(parent = true),
                                )
                                assertIs<io.mazewall.enforcer.internal.supervisor.ConfinedHelperPreparation.Ready>(prepared)
                            }),
                        )
                    }.exceptionOrNull(),
                )
            }
            try {
                val deadline = ConfinedDeadline.mint(fixture.relay.native) { 5_000_000_000 }
                val helper = fixture.relay.helper
                val setup = assertIs<Frame.Setup>(helper.receiveFrame(deadline).frame)
                helper.sendFrame(Frame.Control(ConfinedHelperProtocol.ControlTag.SetupAccepted, setup.binding, setup.deadline))
                setup.manifest.capabilities.forEachIndexed { index, capability ->
                    assertEquals(Frame.Root(ConfinedHelperProtocol.RootTag.Offer, setup.binding, index, setup.deadline), helper.receiveFrame(deadline).frame)
                    helper.sendFrame(Frame.Root(ConfinedHelperProtocol.RootTag.Expected, setup.binding, index, setup.deadline))
                    helper.receiveDescriptor(deadline).use { assertEquals(capability.identity, fixture.relay.observations.observeRoot(it.handle)) }
                    helper.sendFrame(Frame.Root(ConfinedHelperProtocol.RootTag.Received, setup.binding, index, setup.deadline))
                }
                assertEquals(Frame.Root(ConfinedHelperProtocol.RootTag.Complete, setup.binding, 2, setup.deadline), helper.receiveFrame(deadline).frame)
                helper.sendFrame(Frame.Control(ConfinedHelperProtocol.ControlTag.Ready, setup.binding, setup.deadline))
                assertTrue(entered.await(5, TimeUnit.SECONDS), "live session retirement must begin before support pins close")
                if (failing) {
                    val first = assertIs<DrainReport.Incomplete>(fixture.runtime.drain(timeout))
                    val failure = assertNotNull(first.cleanupFailure)
                    assertEquals(1, fixture.relay.reaps.get())
                    assertEquals(0, supportCloseCalls.get())
                    fixture.resources.validate()
                    val second = assertIs<DrainReport.Incomplete>(fixture.runtime.drain(timeout))
                    assertSame(failure, second.cleanupFailure)
                    assertEquals(1, fixture.relay.reaps.get())
                    assertEquals(0, supportCloseCalls.get())
                    fixture.resources.validate()
                } else {
                    assertIs<DrainReport.Incomplete>(fixture.runtime.drain(Duration.ofMillis(100)))
                    assertEquals(0, supportCloseCalls.get())
                    fixture.resources.validate()
                }
            } finally {
                release.countDown()
                caller.join(6000)
            }
            assertFalse(caller.isAlive)
            assertIs<InvocationTargetException>(outcome.get(2, TimeUnit.SECONDS))
            if (!failing) {
                fixture.runtime.drain(timeout)
                assertEquals(1, supportCloseCalls.get())
                assertEquals(1, fixture.relay.reaps.get())
                assertFails { fixture.resources.validate() }
            }
        }

    @Test
    fun `foreign plan close leaves domain helper usable`() =
        withRuntime { f ->
        f.startPreparation()
        val domain = f.completeSetup()
        val plan = domainHelperPlan(domain.resource)
        assertFailsWith<IllegalStateException> { plan.close() }
        plan.validate()
        val value = f.runtime
            .submit(domain, Callable { 42 })
            .result()
            .toCompletableFuture()
            .get(2, TimeUnit.SECONDS)
        assertEquals(42, value)
        }

    @Test
    fun `reserveReturnedBeforeAttachmentBlocksDrainUntilOwnerRetained`() =
        withRuntime { fixture ->
            val arrived = CountDownLatch(1)
            val release = CountDownLatch(1)
            val recording = RecordingCapture()
            val finished = CompletableFuture<Any>()
            val caller = Thread.ofPlatform().start {
                try {
                    finished.complete(
                        captureSynthetic(fixture.runtime, fixture.reviewed, fixture.resources, recording) { owner ->
                        assertSame(recording.reserved.get(), owner)
                        arrived.countDown()
                        check(release.await(5, TimeUnit.SECONDS))
                    },
                    )
                } catch (failure: Throwable) {
                    finished.completeExceptionally(failure)
                }
            }
            try {
                assertTrue(arrived.await(5, TimeUnit.SECONDS), "Reserve hook was not reached")
                assertIs<DrainReport.Incomplete>(fixture.runtime.drain(Duration.ofMillis(100)))
                assertFalse(runtimeManager(fixture.runtime).isShutdown)
                assertEquals(0, recording.retireCalls.get())
            } finally {
                release.countDown()
                caller.join(6000)
                assertFalse(caller.isAlive)
            }
            assertIs<LiveSetup.Refused>(finished.get(5, TimeUnit.SECONDS))
            fixture.runtime.drain(timeout)
            assertSame(recording.reserved.get(), recording.retiredOwner.get())
            assertEquals(2, recording.retireCalls.get())
        }

    private fun assertRetainedNativeOutcome(
        fixture: RuntimeFixture,
        expected: io.mazewall.platform.engine.LiveCompletion,
    ) {
        val association = checkNotNull(runtimeState(fixture.runtime).scopingPreparation)
        val state = assertIs<ScopingPreparation.State.Retiring>(association.state)
        assertSame(expected, state.retained.nativeOutcome, "actual native outcome was not retained")
    }

    @Test
    fun `pendingInvalidateOutcomeRemainsAttachedUntilExplicitRetry`() =
        withRuntime { fixture ->
            val recording = RecordingCapture()
            recording.pendingInvalidate.set(1)
            assertIs<LiveSetup.Refused>(captureSynthetic(fixture.runtime, fixture.reviewed, fixture.resources, recording) {})
            assertIs<DrainReport.Incomplete>(fixture.runtime.drain(timeout))
            assertRetainedNativeOutcome(fixture, recording.pendingInvalidateOutcome)
            assertEquals(1, recording.retireCalls.get())
            assertIs<DrainReport.Complete>(fixture.runtime.drain(timeout))
            assertEquals(3, recording.retireCalls.get())
        }

    @Test
    fun `refusedNativeOutcomeRemainsAttachedWithoutRetry`() =
        withRuntime { fixture ->
            val recording = RecordingCapture()
            recording.refuseInvalidate.set(true)
            assertIs<LiveSetup.Refused>(captureSynthetic(fixture.runtime, fixture.reviewed, fixture.resources, recording) {})
            val manager = runtimeManager(fixture.runtime)
            try {
                assertIs<DrainReport.Incomplete>(fixture.runtime.drain(timeout))
                assertRetainedNativeOutcome(fixture, recording.refusedOutcome)
                assertEquals(1, recording.retireCalls.get())
                assertIs<DrainReport.Incomplete>(fixture.runtime.drain(timeout))
                assertEquals(1, recording.retireCalls.get())
                assertFalse(manager.isShutdown)
            } finally {
                if (!manager.isShutdown) {
                    manager.submit { }.get(5, TimeUnit.SECONDS)
                    manager.shutdown()
                }
                assertTrue(manager.awaitTermination(5, TimeUnit.SECONDS))
            }
        }

    @Test
    fun `pendingCloseAndDrainRetainOwnerOnSameManager`() =
        withRuntime { fixture ->
            val recording = RecordingCapture()
            recording.pendingRetire.set(1)
            assertIs<LiveSetup.Refused>(captureSynthetic(fixture.runtime, fixture.reviewed, fixture.resources, recording) {})
            assertIs<DrainReport.Incomplete>(fixture.runtime.drain(timeout))
            assertFalse(runtimeManager(fixture.runtime).isShutdown)
            assertSame(recording.reserved.get(), recording.retiredOwner.get())
            assertEquals(2, recording.retireCalls.get())
            assertRetainedNativeOutcome(fixture, recording.pendingRetireOutcome)
            assertIs<DrainReport.Complete>(fixture.runtime.drain(timeout))
            assertEquals(3, recording.retireCalls.get())
        }

    @Test
    fun `prepublicationHookFailureRetainsOriginalCauseAndOwner`() =
        withRuntime { fixture ->
            val recording = RecordingCapture(completeCapture = true)
            val original = OutOfMemoryError("controlled pre-publication failure")
            val preallocated = java.util.concurrent.atomic
                .AtomicReference<Any>()
            val failure = assertFailsWith<OutOfMemoryError> {
                captureSynthetic(fixture.runtime, fixture.reviewed, fixture.resources, recording, {
                    preallocated.set(it)
                    throw original
                }, {})
            }
            assertSame(original, failure)
            val association = checkNotNull(runtimeState(fixture.runtime).scopingPreparation)
            val retiring = assertIs<ScopingPreparation.State.Retiring>(association.state)
            assertSame(preallocated.get(), retiring.retained.result)
            val wrapper = assertIs<LiveSetup.Ready<*>>(preallocated.get()).value
            val bootstrap = preparedStackScopingBootstrap(wrapper!!)
            assertSame<Any?>(bootstrap, retiring.retained.frozen?.bootstrap)
            fixture.runtime.drain(timeout)
            assertSame(recording.reserved.get(), recording.retiredOwner.get())
            assertEquals(2, recording.retireCalls.get())
            fixture.resources.validate()
        }

    @Test
    fun `readyReturnedButUnobservedRemainsCounted`() =
        withRuntime { fixture ->
            val returned = CountDownLatch(1)
            val release = CountDownLatch(1)
            val recording = RecordingCapture(completeCapture = true)
            val finished = CompletableFuture<Any>()
            val actualReady = java.util.concurrent.atomic
                .AtomicReference<Any>()
            val preallocatedReady = java.util.concurrent.atomic
                .AtomicReference<Any>()
            val caller = Thread.ofPlatform().start {
                try {
                    val result = captureSynthetic(fixture.runtime, fixture.reviewed, fixture.resources, recording, { preallocatedReady.set(it) }) {}
                    actualReady.set(result)
                    returned.countDown()
                    check(release.await(5, TimeUnit.SECONDS))
                    finished.complete(result)
                } catch (failure: Throwable) {
                    finished.completeExceptionally(failure)
                }
            }
            try {
                assertTrue(returned.await(5, TimeUnit.SECONDS))
                assertIs<LiveSetup.Ready<*>>(actualReady.get())
                assertSame(preallocatedReady.get(), actualReady.get())
                val association = checkNotNull(runtimeState(fixture.runtime).scopingPreparation)
                val readyState = assertIs<ScopingPreparation.State.Ready>(association.state)
                assertSame(actualReady.get(), readyState.result)
                val wrapper = assertIs<LiveSetup.Ready<*>>(actualReady.get()).value
                val bootstrap = preparedStackScopingBootstrap(wrapper!!)
                assertSame(bootstrap, readyState.frozen.bootstrap)
                assertIs<DrainReport.Complete>(fixture.runtime.drain(timeout))
                assertSame(recording.reserved.get(), recording.retiredOwner.get())
                assertFails { fixture.resources.validate() }
            } finally {
                release.countDown()
                caller.join(6000)
                assertFalse(caller.isAlive)
            }
            assertSame(actualReady.get(), assertIs<LiveSetup.Ready<*>>(finished.get(5, TimeUnit.SECONDS)))
        }

    @Test
    fun `wrong live limits refuse without consuming exact ready or resources`() =
        withRuntime { fixture ->
            val recording = RecordingCapture(completeCapture = true)
            val ready = assertIs<LiveSetup.Ready<PreparedStackScoping>>(captureSynthetic(fixture.runtime, fixture.reviewed, fixture.resources, recording) {})
            val association = checkNotNull(runtimeState(fixture.runtime).scopingPreparation)
            val original = assertIs<ScopingPreparation.State.Ready>(association.state)
            try {
                assertFailsWith<IllegalArgumentException> {
                    fixture.runtime.prepare((fixture.reviewed.document.policy as CanonicalPolicyArtifact.Worker).policy, DomainLimits(2, 1), ready.value)
                }
                assertSame(original, association.state)
                assertSame(ready, original.result)
                fixture.resources.validate()
                assertEquals(0, recording.retireCalls.get())
            } finally {
                ready.value.close()
            }
        }

    @Test
    fun `wrong live policy refuses without consuming ready or resources`() =
        withRuntime { fixture ->
            val recording = RecordingCapture(completeCapture = true)
            val ready = assertIs<LiveSetup.Ready<PreparedStackScoping>>(captureSynthetic(fixture.runtime, fixture.reviewed, fixture.resources, recording) {})
            val association = checkNotNull(runtimeState(fixture.runtime).scopingPreparation)
            val original = assertIs<ScopingPreparation.State.Ready>(association.state)
            try {
                assertFailsWith<IllegalArgumentException> { fixture.runtime.prepare(Policy.NO_EXEC_HOTSPOT, DomainLimits(1, 1), ready.value) }
                assertSame(original, association.state)
                fixture.resources.validate()
                assertEquals(0, recording.retireCalls.get())
            } finally {
                ready.value.close()
            }
        }

    @Test
    fun `direct result is refused before Live handler capture`() =
        withRuntime { fixture ->
            val policy = (fixture.reviewed.document.policy as CanonicalPolicyArtifact.Worker).policy
            val owner = DirectResolutionCapture.create()
            val direct = owner.prepare(RuntimeProfile.HOTSPOT_JIT, policy, fixture.resources.implementationClass, emptySet())
            val getters = AtomicInteger()
            val nativeCalls = AtomicInteger()
            beforeNative = { nativeCalls.incrementAndGet() }
            val scoping = object : StacktraceScopingPolicy {
                override val handlers: Map<Syscall, ScopingHandler>
                    get() {
                        getters.incrementAndGet()
                        error("handler getter must not run")
                    }
            }
            try {
                val failure = assertFailsWith<IllegalStateException> { captureWithMissingAgent(fixture.runtime, fixture.reviewed, direct, scopingPolicy = scoping) }
                assertTrue(failure.message.orEmpty().contains("Direct result Live scoping is not available"))
                assertEquals(0, getters.get())
                assertEquals(0, nativeCalls.get())
                assertNull(runtimeState(fixture.runtime).scopingPreparation)
                direct.validate()
            } finally {
                beforeNative = {}
                direct.close()
            }
        }

    @Test
    fun `direct result is refused before confined manager admission`() =
        withRuntime { fixture ->
            val policy = (fixture.reviewed.document.policy as CanonicalPolicyArtifact.Worker).policy
            val owner = DirectResolutionCapture.create()
            val direct = owner.prepare(RuntimeProfile.HOTSPOT_JIT, policy, fixture.resources.implementationClass, emptySet())
            val entered = CountDownLatch(1)
            val release = CountDownLatch(1)
            val manager = runtimeManager(fixture.runtime)
            val blocker = manager.submit {
                entered.countDown()
                check(release.await(5, TimeUnit.SECONDS))
            }
            val nativeCalls = AtomicInteger()
            beforeNative = { nativeCalls.incrementAndGet() }
            try {
                assertTrue(entered.await(5, TimeUnit.SECONDS))
                assertTrue(manager.queue.isEmpty())
                val failure = assertFailsWith<IllegalStateException> {
                    fixture.runtime.prepareConfinedRead(fixture.reviewed, DomainLimits(1, 1), direct, fixture.endpoint.context, fixture.support, HelperSupportLifetime.NoWriters)
                }
                assertTrue(failure.message.orEmpty().contains("Direct result confined preparation is not available"))
                assertTrue(manager.queue.isEmpty(), "A direct result must not queue a manager task")
                assertEquals(0, nativeCalls.get())
                val helperSweep = ManagedRuntime::class.java.getDeclaredField("helperSweep").apply { isAccessible = true }
                assertFalse((helperSweep.get(fixture.runtime) as HelperSweepController).mode)
                direct.validate()
            } finally {
                release.countDown()
                beforeNative = {}
                direct.close()
                blocker.get(5, TimeUnit.SECONDS)
            }
        }

    @Test
    fun `live planner notifies only selected open route and denies unused routes`() =
        withRuntime { fixture ->
            val recording = RecordingCapture(completeCapture = true)
            val ready = assertIs<LiveSetup.Ready<PreparedStackScoping>>(captureSynthetic(fixture.runtime, fixture.reviewed, fixture.resources, recording) {})
            val association = checkNotNull(runtimeState(fixture.runtime).scopingPreparation)
            try {
                val frozen = assertIs<io.mazewall.enforcer.internal.execution.ScopingPreparation.State.Ready>(association.state).frozen
                val original = (fixture.reviewed.document.policy as CanonicalPolicyArtifact.Worker).policy.definition
                val planned = ContainedExecutors.augmentForScoping(original, frozen)
                assertEquals(io.mazewall.platform.syscall.SeccompAction.ACT_NOTIFY, planned.syscallActions[Syscall.OPEN])
                assertFalse(planned.isSyscallAllowed(Syscall.OPENAT))
                assertFalse(planned.isSyscallAllowed(Syscall.OPENAT2))
                assertEquals(original.argumentRules, planned.argumentRules)
                assertFailsWith<IllegalArgumentException> {
                    ContainedExecutors.augmentForScoping(original.copy(defaultAction = io.mazewall.platform.syscall.SeccompAction.ACT_KILL_PROCESS), frozen)
                }
                val arch = Arch.AMD64
                val filter = io.mazewall.enforcer.internal.seccomp.BpfFilter
                    .build(arch, planned)
                    .instructions
                val baseFilter = io.mazewall.enforcer.internal.seccomp.BpfFilter
                    .build(arch, original)
                    .instructions

                fun verdict(
                    program: List<io.mazewall.platform.seccomp.BpfInstruction>,
                    syscall: Syscall,
                    args: LongArray = LongArray(6),
                ): Int? =
                    io.mazewall.platform.seccomp.BpfSimulator
                    .simulate(program, syscall.numberFor(arch), arch.audit, args)
                assertEquals(NativeConstants.SECCOMP_RET_USER_NOTIF, verdict(filter, Syscall.OPEN))
                assertEquals(NativeConstants.SECCOMP_RET_ERRNO or NativeConstants.EPERM, verdict(filter, Syscall.OPENAT))
                assertEquals(NativeConstants.SECCOMP_RET_ERRNO or NativeConstants.EPERM, verdict(filter, Syscall.OPENAT2))
                for ((syscall, args) in listOf(
                    Syscall.MMAP to longArrayOf(0, 0, 4, 0, 0, 0),
                    Syscall.MPROTECT to longArrayOf(0, 0, 4, 0, 0, 0),
                    Syscall.CLONE to longArrayOf(0x10000, 0, 0, 0, 0, 0),
                    Syscall.CLONE to LongArray(6),
                    Syscall.PRCTL to longArrayOf(15, 0, 0, 0, 0, 0),
                    Syscall.PRCTL to longArrayOf(0x7fffffff, 0, 0, 0, 0, 0),
                    Syscall.FUTEX to LongArray(6),
                )) {
                    assertEquals(verdict(baseFilter, syscall, args), verdict(filter, syscall, args), "argument behavior changed for $syscall")
                }
                assertEquals(io.mazewall.platform.syscall.SeccompAction.ACT_ALLOW, original.defaultAction)
                val additional = AtomicInteger()
                beforeNative = { additional.incrementAndGet() }
                assertFailsWith<UnsupportedOperationException> {
                    ContainedExecutors.installOnCurrentThread(original, frozen, association.environment, null)
                }
                assertEquals(0, additional.get())
                val virtualResult = CompletableFuture<Throwable>()
                val virtual = Thread.ofVirtual().start {
                    virtualResult.complete(
                        runCatching {
                        ContainedExecutors.installOnCurrentThread(original, frozen, association.environment, null)
                    }.exceptionOrNull() ?: AssertionError("virtual installer unexpectedly returned"),
                    )
                }
                assertIs<IllegalStateException>(virtualResult.get(5, TimeUnit.SECONDS))
                virtual.join(5000)
                assertFalse(virtual.isAlive)
                assertEquals(0, additional.get())
            } finally {
                beforeNative = {}
                ready.value.close()
            }
        }

    @Test
    fun `live planner rejects unrelated existing notification`() =
        withRuntime { fixture ->
        val base = (fixture.reviewed.document.policy as CanonicalPolicyArtifact.Worker).policy.definition
        val changed = Policy<PolicyScope.ThreadLocalOnly, Uncompiled>(
            base.copy(
            syscallActions = base.syscallActions + (Syscall.CONNECT to io.mazewall.platform.syscall.SeccompAction.ACT_NOTIFY),
        ),
        )
        val document = OperationPolicyDocument(fixture.reviewed.document.binding, CanonicalPolicyArtifact.worker(RuntimeProfile.HOTSPOT_JIT, changed), emptySet(), emptyMap())
        val reviewed = ReviewedOperationArtifact.load(document.toJson(), TrustedPolicyReview("operator", document.sha256(), emptySet()), document.binding)
        val recording = RecordingCapture(completeCapture = true)
        val ready = assertIs<LiveSetup.Ready<PreparedStackScoping>>(captureSynthetic(fixture.runtime, reviewed, fixture.resources, recording) {})
        val association = checkNotNull(runtimeState(fixture.runtime).scopingPreparation)
        try {
            val frozen = assertIs<io.mazewall.enforcer.internal.execution.ScopingPreparation.State.Ready>(association.state).frozen
            val failure = assertFailsWith<IllegalArgumentException> { ContainedExecutors.augmentForScoping(changed.definition, frozen) }
            assertTrue(failure.message.orEmpty().contains("Unrelated notification"))
        } finally {
            ready.value.close()
        }
    }

    @Test
    fun `synthetic live planning preserves restrictive argument verdicts`() =
        withRuntime { fixture ->
        val base = (fixture.reviewed.document.policy as CanonicalPolicyArtifact.Worker).policy.definition
        val definition = base.copy(
            allowMmapExec = false,
            allowNonThreadClone = false,
            allowUnsafePrctl = false,
            syscallActions = base.syscallActions +
                mapOf(
                Syscall.CLONE to io.mazewall.platform.syscall.SeccompAction
                    .ACT_ERRNO(),
                Syscall.PRCTL to io.mazewall.platform.syscall.SeccompAction.ACT_ALLOW,
            ),
        )
        val policy = Policy<PolicyScope.ThreadLocalOnly, Uncompiled>(definition)
        val document = OperationPolicyDocument(fixture.reviewed.document.binding, CanonicalPolicyArtifact.worker(RuntimeProfile.HOTSPOT_JIT, policy), emptySet(), emptyMap())
        val reviewed = ReviewedOperationArtifact.load(document.toJson(), TrustedPolicyReview("operator", document.sha256(), emptySet()), document.binding)
        val recording = RecordingCapture(completeCapture = true)
        val ready = assertIs<LiveSetup.Ready<PreparedStackScoping>>(captureSynthetic(fixture.runtime, reviewed, fixture.resources, recording) {})
        val association = checkNotNull(runtimeState(fixture.runtime).scopingPreparation)
        try {
            val frozen = assertIs<io.mazewall.enforcer.internal.execution.ScopingPreparation.State.Ready>(association.state).frozen
            val planned = ContainedExecutors.augmentForScoping(definition, frozen)
            assertEquals(definition.argumentRules, planned.argumentRules)
            val program = io.mazewall.enforcer.internal.seccomp.BpfFilter
                .build(Arch.AMD64, planned)
                .instructions

            fun verdict(
                syscall: Syscall,
                args: LongArray,
            ) = io.mazewall.platform.seccomp.BpfSimulator
                .simulate(program, syscall.numberFor(Arch.AMD64), Arch.AMD64.audit, args)
            val denied = NativeConstants.SECCOMP_RET_ERRNO or NativeConstants.EPERM
            assertEquals(denied, verdict(Syscall.MMAP, longArrayOf(0, 0, 4, 0, 0, 0)))
            assertEquals(denied, verdict(Syscall.MPROTECT, longArrayOf(0, 0, 4, 0, 0, 0)))
            assertEquals(NativeConstants.SECCOMP_RET_ALLOW, verdict(Syscall.CLONE, longArrayOf(0x10100, 0, 0, 0, 0, 0)))
            assertEquals(denied, verdict(Syscall.CLONE, LongArray(6)))
            assertEquals(NativeConstants.SECCOMP_RET_ALLOW, verdict(Syscall.PRCTL, longArrayOf(15, 0, 0, 0, 0, 0)))
            assertEquals(denied, verdict(Syscall.PRCTL, longArrayOf(0x7fffffff, 0, 0, 0, 0, 0)))
            assertEquals(NativeConstants.SECCOMP_RET_ALLOW, verdict(Syscall.FUTEX, LongArray(6)))
        } finally {
            ready.value.close()
        }
    }

    @Test
    fun `missing helper authority leaves the actual live association ready`() =
        withRuntime { fixture ->
            val recording = RecordingCapture(completeCapture = true)
            val ready = assertIs<LiveSetup.Ready<PreparedStackScoping>>(captureSyntheticWithSupport(fixture.runtime, fixture.reviewed, fixture.resources, recording, omitHelperAuthority = true) {})
            val association = checkNotNull(runtimeState(fixture.runtime).scopingPreparation)
            val original = assertIs<io.mazewall.enforcer.internal.execution.ScopingPreparation.State.Ready>(association.state)
            val before = runtimeState(fixture.runtime).nextGeneration
            val supportOpens = AtomicInteger()
            val supportPath = fixture.support
                .single()
                .path
                .toString()
            beforeSupportOpen = { path -> if (path == supportPath) supportOpens.incrementAndGet() }
            try {
                repeat(2) {
                    assertFailsWith<UnsupportedOperationException> {
                        fixture.runtime.prepare((fixture.reviewed.document.policy as CanonicalPolicyArtifact.Worker).policy, DomainLimits(1, 1), ready.value)
                    }
                    assertSame(original, association.state, "missing authority must not claim or transfer Ready")
                    assertEquals(before, runtimeState(fixture.runtime).nextGeneration)
                    fixture.resources.validate()
                    assertEquals(0, recording.retireCalls.get())
                    assertEquals(0, supportOpens.get())
                    assertEquals(0, supportCloseCalls.get())
                }
            } finally {
                beforeSupportOpen = {}
                ready.value.close()
            }
        }

    @Test
    fun `transferred live carrier refuses another support open before native dispatch`() =
        withRuntime { fixture ->
            val recording = RecordingCapture(completeCapture = true)
            val ready = assertIs<LiveSetup.Ready<PreparedStackScoping>>(captureSynthetic(fixture.runtime, fixture.reviewed, fixture.resources, recording) {})
            val association = checkNotNull(runtimeState(fixture.runtime).scopingPreparation)
            val supportPath = fixture.support
                .single()
                .path
                .toRealPath()
            supportOpenPath.set(supportPath.toString())
            val extraPath = directory.resolve("operation.jar").toRealPath()
            val extraOpens = AtomicInteger()
            beforeSupportOpen = { path -> if (path == extraPath.toString()) extraOpens.incrementAndGet() }
            try {
                val failure = assertFailsWith<InvocationTargetException> {
                    scopingMethod().invoke(
                        fixture.runtime,
                        (fixture.reviewed.document.policy as CanonicalPolicyArtifact.Worker).policy,
                        DomainLimits(1, 1),
                        ready.value,
                        scopingEffects(afterDomainCommit = {
                            val domain = assertIs<io.mazewall.enforcer.internal.execution.ScopingPreparation.State.DomainOwned>(association.state).domain
                            val capture = domainHelperCapture(domain)
                            val ownerField = capture.javaClass
                                .getDeclaredField("owner")
                                .apply { isAccessible = true }
                            val owner = ownerField.get(capture)
                            val carrier = owner.javaClass.getDeclaredField("carrier").let {
                                it.isAccessible = true
                                it.get(owner) as io.mazewall.enforcer.internal.execution.ScopingPreparation.ClaimProgress
                            }
                            assertFailsWith<IllegalStateException> { capture.prepareTransfer(carrier, domain) }
                            val foreignResult = CompletableFuture<Throwable?>()
                            val foreign = Thread.ofPlatform().start {
                                foreignResult.complete(runCatching { capture.prepareTransfer(carrier, domain) }.exceptionOrNull())
                            }
                            foreign.join(6000)
                            assertFalse(foreign.isAlive)
                            assertIs<IllegalStateException>(foreignResult.get(1, TimeUnit.SECONDS))
                            assertSame(owner, ownerField.get(capture))
                            assertEquals(0, supportCloseCalls.get())
                            assertFailsWith<IllegalStateException> { capture.open(extraPath) }
                        }),
                    )
                }
                assertIs<UnsupportedOperationException>(failure.targetException)
                assertEquals(0, extraOpens.get())
            } finally {
                beforeSupportOpen = {}
                ready.value.close()
            }
        }

    @Test
    fun `matching live claim transfers before unsupported start and preserves ownership`() =
        withRuntime { fixture ->
            val recording = RecordingCapture(completeCapture = true)
            val ready = assertIs<LiveSetup.Ready<PreparedStackScoping>>(captureSynthetic(fixture.runtime, fixture.reviewed, fixture.resources, recording) {})
            val association = checkNotNull(runtimeState(fixture.runtime).scopingPreparation)
            val original = assertIs<ScopingPreparation.State.Ready>(association.state)
            try {
                assertFailsWith<UnsupportedOperationException> {
                    fixture.runtime.prepare((fixture.reviewed.document.policy as CanonicalPolicyArtifact.Worker).policy, DomainLimits(1, 1), ready.value)
                }
                val domain = when (val transferred = association.state) {
                    is ScopingPreparation.State.DomainOwned -> transferred.domain
                    is ScopingPreparation.State.TransferredSettled -> transferred.domain
                    else -> fail("claim must have committed the exact domain before guarded refusal: $transferred")
                }
                val domains = runtimeState(fixture.runtime).domains
                assertTrue(domains.values.any { it === domain }, "the transferred domain must be the registered object")
                assertSame(original.frozen, domain.scoping)
                val helperPlan = domainHelperPlan(domain)
                val helperCapture = domainHelperCapture(domain)
                val planOwner = helperPlan.javaClass.getDeclaredField("supportOwner").let {
                    it.isAccessible = true
                    it.get(helperPlan)
                }
                assertSame(helperCapture, planOwner, "the genuine captured plan must retain the transferred owner")
                assertEquals(fixture.resources.resources.generation, helperPlan.binding.resourceGeneration)
                assertEquals(ProcessHandle.current().pid().toInt(), helperPlan.binding.ownerPid.value)
                assertEquals(1, installs.get(), "no worker restriction may run")
            } finally {
                ready.value.close()
            }
        }

    @Test
    fun `actual claim stores owned ruleset before post store failure`() =
        withRuntime { fixture ->
            val recording = RecordingCapture(completeCapture = true)
            val ready = assertIs<LiveSetup.Ready<PreparedStackScoping>>(captureSynthetic(fixture.runtime, fixture.reviewed, fixture.resources, recording) {})
            val original = OutOfMemoryError("post-store sentinel")
            val observedFd = java.util.concurrent.atomic
                .AtomicReference<Any>()
            val observedShell = java.util.concurrent.atomic
                .AtomicReference<Any>()
            val enteredRetirement = CountDownLatch(1)
            val releaseRetirement = CountDownLatch(1)
            recording.beforeInvalidate = {
                enteredRetirement.countDown()
                check(releaseRetirement.await(5, TimeUnit.SECONDS))
            }
            val association = checkNotNull(runtimeState(fixture.runtime).scopingPreparation)
            val hook = {
                val claiming = assertIs<ScopingPreparation.State.Claiming>(association.state)
                val shell = claiming.acquisition.landlock
                val fd = preparedLandlockRuleset(shell)
                observedShell.set(shell)
                observedFd.set(checkNotNull(fd))
                throw original
            }
            try {
                val method = scopingMethod()
                val thrown = assertFailsWith<InvocationTargetException> {
                    method.invoke(fixture.runtime, (fixture.reviewed.document.policy as CanonicalPolicyArtifact.Worker).policy, DomainLimits(1, 1), ready.value, scopingEffects(afterTypedStore = hook))
                }
                assertSame(original, thrown.targetException)
                assertNotNull(observedFd.get())
                assertTrue(enteredRetirement.await(5, TimeUnit.SECONDS))
                val retiring = assertIs<io.mazewall.enforcer.internal.execution.ScopingPreparation.State.Retiring>(association.state)
                assertSame(observedShell.get(), retiring.retained.landlock)
                val retainedFd = preparedLandlockRuleset(retiring.retained.landlock!!)
                assertSame(observedFd.get(), retainedFd)
                assertIs<DrainReport.Incomplete>(fixture.runtime.drain(Duration.ofMillis(100)))
                fixture.resources.validate()
            } finally {
                releaseRetirement.countDown()
                runCatching { ready.value.close() }
            }
        }

    @Test
    fun `transferred live native pending retries only on later explicit drain`() =
        withRuntime { fixture ->
            val recording = RecordingCapture(completeCapture = true)
            recording.pendingRetire.set(1)
            val ready = assertIs<LiveSetup.Ready<PreparedStackScoping>>(captureSynthetic(fixture.runtime, fixture.reviewed, fixture.resources, recording) {})
            val association = checkNotNull(runtimeState(fixture.runtime).scopingPreparation)
            val failure = assertFailsWith<UnsupportedOperationException> {
                fixture.runtime.prepare((fixture.reviewed.document.policy as CanonicalPolicyArtifact.Worker).policy, DomainLimits(1, 1), ready.value)
            }
            val domain = assertIs<io.mazewall.enforcer.internal.execution.ScopingPreparation.State.DomainOwned>(association.state).domain
            val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5)
            while (!domain.initialConfinedRetirementEnded() && System.nanoTime() < deadline) Thread.yield()
            assertTrue(domain.initialConfinedRetirementEnded(), "initial retirement thread must physically finish")
            assertFalse(domain.retired())
            assertEquals(2, recording.retireCalls.get(), "Pending must not be retried in the initial pass")
            fixture.resources.validate()
            ready.value.close()
            assertEquals(2, recording.retireCalls.get(), "transferred wrapper close must not retry")
            val report = assertIs<DrainReport.Incomplete>(fixture.runtime.drain(timeout))
            assertSame(failure, report.cleanupFailure)
            assertTrue(domain.retired(), "a later explicit drain may complete Pending")
            assertEquals(3, recording.retireCalls.get())
            assertIs<io.mazewall.enforcer.internal.execution.ScopingPreparation.State.TransferredSettled>(association.state)
            ready.value.close()
            assertEquals(3, recording.retireCalls.get())
        }

    @Test
    fun `startup live invalidation pending retries only on later explicit drain`() =
        withRuntime { fixture ->
            val recording = RecordingCapture(completeCapture = true)
            recording.pendingInvalidate.set(1)
            val ready = assertIs<LiveSetup.Ready<PreparedStackScoping>>(captureSynthetic(fixture.runtime, fixture.reviewed, fixture.resources, recording) {})
            val association = checkNotNull(runtimeState(fixture.runtime).scopingPreparation)
            val failure = assertFailsWith<UnsupportedOperationException> {
                fixture.runtime.prepare((fixture.reviewed.document.policy as CanonicalPolicyArtifact.Worker).policy, DomainLimits(1, 1), ready.value)
            }
            val domain = assertIs<io.mazewall.enforcer.internal.execution.ScopingPreparation.State.DomainOwned>(association.state).domain
            val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5)
            while (!domain.initialConfinedRetirementEnded() && System.nanoTime() < deadline) Thread.yield()
            assertTrue(domain.initialConfinedRetirementEnded())
            assertFalse(domain.retired())
            assertEquals(1, recording.retireCalls.get(), "automatic retirement must retain early Pending")
            fixture.resources.validate()
            ready.value.close()
            assertEquals(1, recording.retireCalls.get())
            val report = assertIs<DrainReport.Incomplete>(fixture.runtime.drain(timeout))
            assertSame(failure, report.cleanupFailure)
            assertTrue(domain.retired())
            assertEquals(3, recording.retireCalls.get(), "explicit drain retries invalidation then retires installation")
        }

    @Test
    fun `rejected claim enqueue retains available owner until manager is free`() =
        withRuntime { fixture ->
            val recording = RecordingCapture(completeCapture = true)
            val ready = assertIs<LiveSetup.Ready<PreparedStackScoping>>(captureSynthetic(fixture.runtime, fixture.reviewed, fixture.resources, recording) {})
            val association = checkNotNull(runtimeState(fixture.runtime).scopingPreparation)
            val entered = CountDownLatch(1)
            val release = CountDownLatch(1)
            val queuedDone = CountDownLatch(1)
            val manager = runtimeManager(fixture.runtime)
            manager.execute {
                entered.countDown()
                check(release.await(5, TimeUnit.SECONDS))
            }
            try {
                assertTrue(entered.await(5, TimeUnit.SECONDS))
                manager.execute { queuedDone.countDown() }
                val original = assertFailsWith<java.util.concurrent.RejectedExecutionException> {
                    fixture.runtime.prepare((fixture.reviewed.document.policy as CanonicalPolicyArtifact.Worker).policy, DomainLimits(1, 1), ready.value)
                }
                val retiring = assertIs<io.mazewall.enforcer.internal.execution.ScopingPreparation.State.Retiring>(association.state)
                assertSame(original, retiring.retained.failure)
                assertSame(fixture.resources, retiring.retained.resources)
                assertNotNull(retiring.retained.landlock)
                assertEquals(io.mazewall.enforcer.internal.execution.ScopingPreparation.ResourceDisposition.AvailableOwned, retiring.retained.disposition)
                assertEquals(0, recording.retireCalls.get())
                fixture.resources.validate()
            } finally {
                release.countDown()
                assertTrue(queuedDone.await(5, TimeUnit.SECONDS))
                runCatching { ready.value.close() }
            }
        }

    @Test
    fun `timed out live prepare cannot commit after accepted claim resumes`() =
        withRuntime(preparationTimeout = Duration.ofSeconds(1)) { fixture ->
            val recording = RecordingCapture(completeCapture = true)
            val ready = assertIs<LiveSetup.Ready<PreparedStackScoping>>(captureSynthetic(fixture.runtime, fixture.reviewed, fixture.resources, recording) {})
            val association = checkNotNull(runtimeState(fixture.runtime).scopingPreparation)
            val entered = CountDownLatch(1)
            val release = CountDownLatch(1)
            val interrupted = java.util.concurrent.atomic
                .AtomicBoolean()
            val result = CompletableFuture<Throwable>()
            beforeNative = { nr ->
                if (Thread.currentThread() === fixture.managerThread && nr == NativeConstants.LANDLOCK_CREATE_RULESET_NR) {
                    entered.countDown()
                    check(release.await(5, TimeUnit.SECONDS))
                    interrupted.set(Thread.currentThread().isInterrupted)
                }
            }
            val caller = Thread.ofPlatform().start {
                try {
                    fixture.runtime.prepare((fixture.reviewed.document.policy as CanonicalPolicyArtifact.Worker).policy, DomainLimits(1, 1), ready.value)
                    result.complete(AssertionError("prepare unexpectedly returned"))
                } catch (failure: Throwable) {
                    result.complete(failure)
                }
            }
            try {
                assertTrue(entered.await(5, TimeUnit.SECONDS))
                val failure = result.get(4, TimeUnit.SECONDS)
                assertIs<java.util.concurrent.TimeoutException>(failure)
                val claiming = assertIs<io.mazewall.enforcer.internal.execution.ScopingPreparation.State.Claiming>(association.state)
                assertSame(failure, assertIs<io.mazewall.enforcer.internal.execution.ScopingPreparation.PrepareRequest.Failed>(claiming.request).cause)
                assertFalse(association.claimFinished.isDone)
                fixture.resources.validate()
                release.countDown()
                association.claimFinished.get(5, TimeUnit.SECONDS)
                assertFalse(interrupted.get(), "accepted manager job must not be interrupted")
                val domains = (runtimeState(fixture.runtime) as ManagedRuntime.RuntimeState).domains
                assertTrue(domains.isEmpty(), "failed waiter must prevent later domain registration without drain")
                assertEquals(1, installs.get())
                val report = assertIs<DrainReport.Incomplete>(fixture.runtime.drain(timeout))
                assertSame(failure, report.cleanupFailure)
            } finally {
                release.countDown()
                caller.join(6000)
                assertFalse(caller.isAlive)
                beforeNative = {}
                runCatching { ready.value.close() }
            }
        }

    internal fun transferredUnknownProbe(rulesetFailure: Boolean) =
        withRuntime { fixture ->
            val recording = RecordingCapture(completeCapture = true)
            val nativeFailure = LinkageError("native invalidation unknown")
            val closeFailure = OutOfMemoryError("ruleset close unknown")
            if (!rulesetFailure) recording.invalidateFailure.set(nativeFailure)
            val ready = assertIs<LiveSetup.Ready<PreparedStackScoping>>(captureSynthetic(fixture.runtime, fixture.reviewed, fixture.resources, recording) {})
            val association = checkNotNull(runtimeState(fixture.runtime).scopingPreparation)
            if (rulesetFailure) {
                val hook = {
                    val claiming = assertIs<io.mazewall.enforcer.internal.execution.ScopingPreparation.State.Claiming>(association.state)
                    val shell = claiming.acquisition.landlock
                    val fd = preparedLandlockRuleset(shell)
                    targetRuleset.set(checkNotNull(fd))
                    rulesetCloseFailure.set(closeFailure)
                    Unit
                }
                val method = scopingMethod()
                val thrown = assertFailsWith<InvocationTargetException> {
                    method.invoke(fixture.runtime, (fixture.reviewed.document.policy as CanonicalPolicyArtifact.Worker).policy, DomainLimits(1, 1), ready.value, scopingEffects(afterTypedStore = hook))
                }
                assertIs<UnsupportedOperationException>(thrown.targetException)
            } else {
                assertFailsWith<UnsupportedOperationException> {
                    fixture.runtime.prepare((fixture.reviewed.document.policy as CanonicalPolicyArtifact.Worker).policy, DomainLimits(1, 1), ready.value)
                }
            }
            val domain = assertIs<io.mazewall.enforcer.internal.execution.ScopingPreparation.State.DomainOwned>(association.state).domain
            val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5)
            while (!domain.initialConfinedRetirementEnded() && System.nanoTime() < deadline) Thread.yield()
            assertTrue(domain.initialConfinedRetirementEnded())
            assertFalse(domain.retired())
            fixture.resources.validate()
            val first = assertIs<DrainReport.Incomplete>(fixture.runtime.drain(Duration.ofMillis(500)))
            assertSame(if (rulesetFailure) closeFailure else nativeFailure, first.cleanupFailure)
            val calls = recording.retireCalls.get()
            val closeCalls = rulesetCloseCalls.get()
            val replacements = mutableListOf<io.mazewall.ffi.enforcer.internal.PreparedPath>()
            var reused: io.mazewall.ffi.enforcer.internal.PreparedPath? = null
            if (rulesetFailure) {
                val originalFd = targetRuleset.get() as io.mazewall.platform.fd.FileDescriptor<*, *, *>
                repeat(128) {
                    if (reused == null) {
                        val replacement = io.mazewall.ffi.enforcer.internal.PreparedPath
                            .open(fixture.relay.roots[0].requested, LinuxNative.snapshot())
                        replacements.add(replacement)
                        if (replacement.descriptor.value == originalFd.value) reused = replacement
                    }
                }
                assertNotNull(reused, "a real newly owned descriptor must reuse the closed ruleset number")
                println("REUSED_RULESET_FD original=${originalFd.value} replacement=${reused!!.descriptor.value}")
            }
            ready.value.close()
            assertIs<DrainReport.Incomplete>(fixture.runtime.drain(Duration.ofMillis(500)))
            assertEquals(calls, recording.retireCalls.get(), "Unknown native effects cannot be replayed")
            assertEquals(closeCalls, rulesetCloseCalls.get(), "Unknown ruleset close cannot be replayed")
            reused?.validate()
            if (rulesetFailure) assertEquals(1, closeCalls) else assertEquals(1, calls)
            // Replacement owners are closed by disposable child-process teardown, never reclosed after an unknown outcome.
            assertFalse(domain.retired())
            assertTrue(fixture.managerThread.isAlive)
        }

    internal fun transferredRefusedProbe() =
        withRuntime { fixture ->
            val recording = RecordingCapture(completeCapture = true)
            recording.refuseInvalidate.set(true)
            val ready = assertIs<LiveSetup.Ready<PreparedStackScoping>>(
                captureSynthetic(fixture.runtime, fixture.reviewed, fixture.resources, recording) {},
            )
            val association = checkNotNull(runtimeState(fixture.runtime).scopingPreparation)
            assertFailsWith<UnsupportedOperationException> {
                fixture.runtime.prepare((fixture.reviewed.document.policy as CanonicalPolicyArtifact.Worker).policy, DomainLimits(1, 1), ready.value)
            }
            val domain = assertIs<io.mazewall.enforcer.internal.execution.ScopingPreparation.State.DomainOwned>(association.state).domain
            val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5)
            while (!domain.initialConfinedRetirementEnded() && System.nanoTime() < deadline) Thread.yield()
            assertTrue(domain.initialConfinedRetirementEnded())
            assertFalse(domain.retired())
            val release = domain.javaClass.getDeclaredField("liveRelease").let {
                it.isAccessible = true
                checkNotNull(it.get(domain)) as LiveRelease
            }
            assertSame(recording.refusedOutcome, release.nativeOutcome)
            val calls = recording.retireCalls.get()
            assertEquals(1, calls)
            skipFixtureResourceClose = true
            assertIs<DrainReport.Incomplete>(fixture.runtime.drain(timeout))
            ready.value.close()
            assertIs<DrainReport.Incomplete>(fixture.runtime.drain(timeout))
            assertEquals(calls, recording.retireCalls.get())
            assertFalse(domain.retired())
            fixture.resources.validate()
        }

    internal fun managerRulesetFatalProbe() =
        withRuntime { fixture ->
            val recording = RecordingCapture(completeCapture = true)
            val ready = assertIs<LiveSetup.Ready<PreparedStackScoping>>(
                captureSynthetic(fixture.runtime, fixture.reviewed, fixture.resources, recording) {},
            )
            val association = checkNotNull(runtimeState(fixture.runtime).scopingPreparation)
            val claimFailure = IllegalStateException("post-store claim failure")
            val closeFailure = OutOfMemoryError("actual manager ruleset close failure")
            val entered = CountDownLatch(1)
            val release = CountDownLatch(1)
            recording.beforeInvalidate = {
                entered.countDown()
                check(release.await(5, TimeUnit.SECONDS))
            }
            skipFixtureResourceClose = true
            val thrown = assertFailsWith<InvocationTargetException> {
                scopingMethod().invoke(
                    fixture.runtime,
                    (fixture.reviewed.document.policy as CanonicalPolicyArtifact.Worker).policy,
                    DomainLimits(1, 1),
                    ready.value,
                    scopingEffects(afterTypedStore = {
                        val state = assertIs<io.mazewall.enforcer.internal.execution.ScopingPreparation.State.Claiming>(association.state)
                        val shell = state.acquisition.landlock
                        val fd = preparedLandlockRuleset(shell)
                        targetRuleset.set(checkNotNull(fd))
                        rulesetCloseFailure.set(closeFailure)
                        throw claimFailure
                    }),
                )
            }
            assertSame(claimFailure, thrown.targetException)
            assertTrue(entered.await(5, TimeUnit.SECONDS))
            val observed = CompletableFuture<Throwable>()
            val closer = Thread.ofPlatform().start {
                observed.complete(runCatching { ready.value.close() }.exceptionOrNull() ?: AssertionError("close unexpectedly succeeded"))
            }
            try {
                val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5)
                while (closer.state != Thread.State.TIMED_WAITING && System.nanoTime() < deadline) Thread.yield()
                assertEquals(Thread.State.TIMED_WAITING, closer.state, "close must wait on the original release future")
            } finally {
                release.countDown()
            }
            assertSame(closeFailure, observed.get(5, TimeUnit.SECONDS))
            closer.join(6000)
            assertFalse(closer.isAlive)
            assertEquals(1, rulesetCloseCalls.get())
            val report = assertIs<DrainReport.Incomplete>(fixture.runtime.drain(timeout))
            assertSame(closeFailure, report.cleanupFailure)
            assertTrue(closeFailure.suppressed.any { it === claimFailure })
            assertSame(closeFailure, assertFailsWith<IllegalStateException> { ready.value.close() }.cause)
            assertEquals(1, rulesetCloseCalls.get())
            fixture.resources.validate()
        }

    @Test
    fun `ordinary wait observer failure retains actual timeout and claim`() = waitObserverFailureProbe(false)

    @Test
    fun `fatal wait observer failure retains actual timeout and claim`() = waitObserverFailureProbe(true)

    @Test
    fun `direct throwable wait observer retains actual timeout and claim`() = waitObserverFailureProbe(false, true)

    private fun waitObserverFailureProbe(
        fatal: Boolean,
        direct: Boolean = false,
    ) = withRuntime(preparationTimeout = Duration.ofSeconds(1)) { fixture ->
            val recording = RecordingCapture(completeCapture = true)
            val ready = assertIs<LiveSetup.Ready<PreparedStackScoping>>(captureSynthetic(fixture.runtime, fixture.reviewed, fixture.resources, recording) {})
            val association = checkNotNull(runtimeState(fixture.runtime).scopingPreparation)
            val method = scopingMethod()
            val entered = CountDownLatch(1)
            val release = CountDownLatch(1)
            val observerFailure: Throwable = if (direct) {
                object : Throwable("observer direct") {}
            } else if (fatal) {
                LinkageError("observer fatal")
            } else {
                IllegalStateException("observer ordinary")
            }
            val outcome = CompletableFuture<Throwable>()
            beforeNative = { nr ->
                if (Thread.currentThread() === fixture.managerThread && nr == NativeConstants.LANDLOCK_CREATE_RULESET_NR) {
                    entered.countDown()
                    check(release.await(5, TimeUnit.SECONDS))
                }
            }
            val caller = Thread.ofPlatform().start {
                try {
                    method.invoke(
                        fixture.runtime,
                        (fixture.reviewed.document.policy as CanonicalPolicyArtifact.Worker).policy,
                        DomainLimits(1, 1),
                        ready.value,
                        scopingEffects(waitFailureObserver = {
                        throw observerFailure
                    }),
                    )
                    outcome.complete(AssertionError("prepare unexpectedly returned"))
                } catch (failure: InvocationTargetException) {
                    outcome.complete(failure.targetException)
                }
            }
            try {
                assertTrue(entered.await(5, TimeUnit.SECONDS))
                val thrown = outcome.get(4, TimeUnit.SECONDS)
                val claiming = assertIs<io.mazewall.enforcer.internal.execution.ScopingPreparation.State.Claiming>(association.state)
                val timeoutFailure = assertIs<java.util.concurrent.TimeoutException>(assertIs<io.mazewall.enforcer.internal.execution.ScopingPreparation.PrepareRequest.Failed>(claiming.request).cause)
                if (fatal) {
                    assertSame(observerFailure, thrown)
                    assertTrue(thrown.suppressed.any { it === timeoutFailure })
                } else {
                    assertSame(timeoutFailure, thrown)
                    assertTrue(thrown.suppressed.any { it === observerFailure })
                }
                assertSame(if (fatal) observerFailure else timeoutFailure, claiming.history)
                val forged = io.mazewall.enforcer.internal.execution.ScopingPreparation.evaluate(
                    claiming,
                    io.mazewall.enforcer.internal.execution.ScopingPreparation.Event.PrepareWaitFailed(
                        io.mazewall.enforcer.internal.execution.ScopingPreparation.WaitObservation.HistoryObservation(
                            timeoutFailure,
                            observerFailure,
                            io.mazewall.enforcer.internal.execution.ScopingPreparation.ObservationOrigin
                                .Claim(Any()),
                        ),
                    ),
                )
                assertSame(claiming, forged.state)
                assertIs<io.mazewall.enforcer.internal.execution.ScopingPreparation.Effect.Reject>(forged.effects.single())
                assertFalse(association.claimFinished.isDone)
                release.countDown()
                association.claimFinished.get(5, TimeUnit.SECONDS)
                val domains = (runtimeState(fixture.runtime) as ManagedRuntime.RuntimeState).domains
                assertTrue(domains.isEmpty())
                assertSame(if (fatal) observerFailure else timeoutFailure, assertIs<DrainReport.Incomplete>(fixture.runtime.drain(timeout)).cleanupFailure)
            } finally {
                release.countDown()
                caller.join(6000)
                assertFalse(caller.isAlive)
                beforeNative = {}
                runCatching { ready.value.close() }
            }
        }

    @Test
    fun `physical settlement before duplicate waiter observation never repeats domain failure`() =
        withRuntime { fixture ->
            val recording = RecordingCapture(completeCapture = true)
            val ready = assertIs<LiveSetup.Ready<PreparedStackScoping>>(captureSynthetic(fixture.runtime, fixture.reviewed, fixture.resources, recording) {})
            val association = checkNotNull(runtimeState(fixture.runtime).scopingPreparation)
            val method = scopingMethod()
            val observed = CountDownLatch(1)
            val release = CountDownLatch(1)
            val calls = AtomicInteger()
            val outcome = CompletableFuture<Throwable>()
            val observer = {
                if (calls.incrementAndGet() == 1) {
                    observed.countDown()
                    check(release.await(5, TimeUnit.SECONDS))
                } else {
                    throw AssertionError("duplicate waiter must not reserve another FailDomain")
                }
            }
            val caller = Thread.ofPlatform().start {
                try {
                    method.invoke(
                        fixture.runtime,
                        (fixture.reviewed.document.policy as CanonicalPolicyArtifact.Worker).policy,
                        DomainLimits(1, 1),
                        ready.value,
                        scopingEffects(waitFailureObserver = observer),
                    )
                    outcome.complete(AssertionError("prepare unexpectedly returned"))
                } catch (failure: InvocationTargetException) {
                    outcome.complete(failure.targetException)
                }
            }
            try {
                assertTrue(observed.await(5, TimeUnit.SECONDS))
                val owned = assertIs<io.mazewall.enforcer.internal.execution.ScopingPreparation.State.DomainOwned>(association.state)
                val original = assertIs<UnsupportedOperationException>(owned.history)
                val first = assertIs<DrainReport.Incomplete>(fixture.runtime.drain(timeout))
                assertSame(original, first.cleanupFailure)
                val settled = assertIs<io.mazewall.enforcer.internal.execution.ScopingPreparation.State.TransferredSettled>(association.state)
                assertSame(owned.domain, settled.domain)
                assertTrue(settled.domain.retired())
                val nativeCalls = recording.retireCalls.get()
                ready.value.close()
                release.countDown()
                assertSame(original, outcome.get(5, TimeUnit.SECONDS))
                assertEquals(1, calls.get())
                assertSame(original, assertIs<DrainReport.Incomplete>(fixture.runtime.drain(timeout)).cleanupFailure)
                assertEquals(nativeCalls, recording.retireCalls.get())
            } finally {
                release.countDown()
                caller.join(6000)
                assertFalse(caller.isAlive)
                runCatching { ready.value.close() }
            }
        }

    @Test
    fun `committed live timeout retains exact failure across physical settlement before reserved effect`() =
        withRuntime(preparationTimeout = Duration.ofSeconds(1)) { fixture ->
            val recording = RecordingCapture(completeCapture = true)
            val ready = assertIs<LiveSetup.Ready<PreparedStackScoping>>(captureSynthetic(fixture.runtime, fixture.reviewed, fixture.resources, recording) {})
            val association = checkNotNull(runtimeState(fixture.runtime).scopingPreparation)
            val originalReady = assertIs<io.mazewall.enforcer.internal.execution.ScopingPreparation.State.Ready>(association.state)
            val method = scopingMethod()
            val committed = CountDownLatch(1)
            val releaseManager = CountDownLatch(1)
            val effectReserved = CountDownLatch(1)
            val releaseEffect = CountDownLatch(1)
            val observerCalls = AtomicInteger()
            val outcome = CompletableFuture<Throwable>()
            val afterCommit = {
                committed.countDown()
                check(releaseManager.await(5, TimeUnit.SECONDS))
            }
            val waitObserver = {
                if (observerCalls.incrementAndGet() == 2) {
                    effectReserved.countDown()
                    check(releaseEffect.await(5, TimeUnit.SECONDS))
                }
            }
            val caller = Thread.ofPlatform().start {
                try {
                    method.invoke(
                        fixture.runtime,
                        (fixture.reviewed.document.policy as CanonicalPolicyArtifact.Worker).policy,
                        DomainLimits(1, 1),
                        ready.value,
                        scopingEffects(waitFailureObserver = waitObserver, afterDomainCommit = afterCommit),
                    )
                    outcome.complete(AssertionError("prepare unexpectedly returned"))
                } catch (failure: InvocationTargetException) {
                    outcome.complete(failure.targetException)
                }
            }
            try {
                assertTrue(committed.await(5, TimeUnit.SECONDS))
                val owned = assertIs<io.mazewall.enforcer.internal.execution.ScopingPreparation.State.DomainOwned>(association.state)
                assertSame(originalReady.frozen, owned.domain.scoping)
                assertTrue(effectReserved.await(5, TimeUnit.SECONDS), "actual timed-out caller must reserve exact-domain failure")
                val reserved = assertIs<io.mazewall.enforcer.internal.execution.ScopingPreparation.State.DomainOwned>(association.state)
                assertSame(owned.domain, reserved.domain)
                val timeoutFailure = assertIs<java.util.concurrent.TimeoutException>(reserved.history)
                releaseManager.countDown()
                val first = assertIs<DrainReport.Incomplete>(fixture.runtime.drain(timeout))
                assertSame(timeoutFailure, first.cleanupFailure)
                val settled = assertIs<io.mazewall.enforcer.internal.execution.ScopingPreparation.State.TransferredSettled>(association.state)
                assertSame(owned.domain, settled.domain)
                assertTrue(settled.domain.retired())
                assertSame(timeoutFailure, settled.history)
                assertTrue(timeoutFailure.suppressed.any { it is UnsupportedOperationException })
                val nativeCalls = recording.retireCalls.get()
                ready.value.close()
                releaseEffect.countDown()
                assertSame(timeoutFailure, outcome.get(5, TimeUnit.SECONDS))
                assertEquals(2, observerCalls.get())
                assertSame(timeoutFailure, assertIs<DrainReport.Incomplete>(fixture.runtime.drain(timeout)).cleanupFailure)
                assertEquals(nativeCalls, recording.retireCalls.get())
                assertEquals(1, installs.get())
                ready.value.close()
            } finally {
                releaseManager.countDown()
                releaseEffect.countDown()
                caller.join(6000)
                assertFalse(caller.isAlive)
                runCatching { ready.value.close() }
            }
        }

    @Test
    fun `fatal observer after reserved effect survives physical settlement`() =
        withRuntime(preparationTimeout = Duration.ofSeconds(1)) { fixture ->
            val recording = RecordingCapture(completeCapture = true)
            val ready = assertIs<LiveSetup.Ready<PreparedStackScoping>>(captureSynthetic(fixture.runtime, fixture.reviewed, fixture.resources, recording) {})
            val association = checkNotNull(runtimeState(fixture.runtime).scopingPreparation)
            val originalReady = assertIs<io.mazewall.enforcer.internal.execution.ScopingPreparation.State.Ready>(association.state)
            val method = scopingMethod()
            val committed = CountDownLatch(1)
            val releaseManager = CountDownLatch(1)
            val effectReserved = CountDownLatch(1)
            val releaseEffect = CountDownLatch(1)
            val observerCalls = AtomicInteger()
            val observerFailure = LinkageError("observer after settlement")
            val outcome = CompletableFuture<Throwable>()
            val afterCommit = {
                committed.countDown()
                check(releaseManager.await(5, TimeUnit.SECONDS))
            }
            val waitObserver = {
                if (observerCalls.incrementAndGet() == 2) {
                    effectReserved.countDown()
                    check(releaseEffect.await(5, TimeUnit.SECONDS))
                    throw observerFailure
                }
            }
            val caller = Thread.ofPlatform().start {
                try {
                    method.invoke(
                        fixture.runtime,
                        (fixture.reviewed.document.policy as CanonicalPolicyArtifact.Worker).policy,
                        DomainLimits(1, 1),
                        ready.value,
                        scopingEffects(waitFailureObserver = waitObserver, afterDomainCommit = afterCommit),
                    )
                    outcome.complete(AssertionError("prepare unexpectedly returned"))
                } catch (failure: InvocationTargetException) {
                    outcome.complete(failure.targetException)
                }
            }
            try {
                assertTrue(committed.await(5, TimeUnit.SECONDS))
                val owned = assertIs<io.mazewall.enforcer.internal.execution.ScopingPreparation.State.DomainOwned>(association.state)
                assertSame(originalReady.frozen, owned.domain.scoping)
                assertTrue(effectReserved.await(5, TimeUnit.SECONDS), "actual timed-out caller must reserve exact-domain failure")
                val reserved = assertIs<io.mazewall.enforcer.internal.execution.ScopingPreparation.State.DomainOwned>(association.state)
                assertSame(owned.domain, reserved.domain)
                val timeoutFailure = assertIs<java.util.concurrent.TimeoutException>(reserved.history)
                releaseManager.countDown()
                val first = assertIs<DrainReport.Incomplete>(fixture.runtime.drain(timeout))
                assertSame(timeoutFailure, first.cleanupFailure)
                val settled = assertIs<io.mazewall.enforcer.internal.execution.ScopingPreparation.State.TransferredSettled>(association.state)
                assertSame(owned.domain, settled.domain)
                assertTrue(settled.domain.retired())
                assertSame(timeoutFailure, settled.history)
                assertTrue(timeoutFailure.suppressed.any { it is UnsupportedOperationException })
                val nativeCalls = recording.retireCalls.get()
                ready.value.close()
                releaseEffect.countDown()
                assertSame(observerFailure, outcome.get(5, TimeUnit.SECONDS))
                assertTrue(observerFailure.suppressed.any { it === timeoutFailure })
                val finalState = assertIs<io.mazewall.enforcer.internal.execution.ScopingPreparation.State.TransferredSettled>(association.state)
                assertSame(observerFailure, finalState.history)
                val duplicate = io.mazewall.enforcer.internal.execution.ScopingPreparation.evaluate(
                    finalState,
                    io.mazewall.enforcer.internal.execution.ScopingPreparation.Event.PrepareWaitFailed(
                        io.mazewall.enforcer.internal.execution.ScopingPreparation.WaitObservation
                            .Initial(timeoutFailure),
                    ),
                )
                assertSame(finalState, duplicate.state)
                assertTrue(duplicate.effects.isEmpty())
                val wrongOrigin = io.mazewall.enforcer.internal.execution.ScopingPreparation.evaluate(
                    finalState,
                    io.mazewall.enforcer.internal.execution.ScopingPreparation.Event.PrepareWaitFailed(
                        io.mazewall.enforcer.internal.execution.ScopingPreparation.WaitObservation.HistoryObservation(
                            timeoutFailure,
                            observerFailure,
                            io.mazewall.enforcer.internal.execution.ScopingPreparation.ObservationOrigin
                                .Claim(Any()),
                        ),
                    ),
                )
                assertSame(finalState, wrongOrigin.state)
                assertIs<io.mazewall.enforcer.internal.execution.ScopingPreparation.Effect.Reject>(wrongOrigin.effects.single())
                val cycleA = IllegalStateException("cycle A")
                val cycleB = IllegalStateException("cycle B")
                cycleA.addSuppressed(cycleB)
                cycleB.addSuppressed(cycleA)
                val cyclicState = finalState.copy(history = cycleA)
                val cyclicDuplicate = io.mazewall.enforcer.internal.execution.ScopingPreparation.evaluate(
                    cyclicState,
                    io.mazewall.enforcer.internal.execution.ScopingPreparation.Event.PrepareWaitFailed(
                        io.mazewall.enforcer.internal.execution.ScopingPreparation.WaitObservation
                            .Initial(cycleB),
                    ),
                )
                assertSame(cyclicState, cyclicDuplicate.state)
                assertTrue(cyclicDuplicate.effects.isEmpty())
                assertEquals(2, observerCalls.get())
                assertSame(observerFailure, assertIs<DrainReport.Incomplete>(fixture.runtime.drain(timeout)).cleanupFailure)
                assertEquals(nativeCalls, recording.retireCalls.get())
                assertEquals(1, installs.get())
                ready.value.close()
            } finally {
                releaseManager.countDown()
                releaseEffect.countDown()
                caller.join(6000)
                assertFalse(caller.isAlive)
                runCatching { ready.value.close() }
            }
        }

    @Test
    fun `distinct waiter failure never invokes retained throwable cause under runtime gate`() =
        withRuntime(preparationTimeout = Duration.ofSeconds(1)) { fixture ->
            val recording = RecordingCapture(completeCapture = true)
            val ready = assertIs<LiveSetup.Ready<PreparedStackScoping>>(
                captureSynthetic(fixture.runtime, fixture.reviewed, fixture.resources, recording) {},
            )
            val association = checkNotNull(runtimeState(fixture.runtime).scopingPreparation)
            val gate = runtimeState(fixture.runtime).lock
            val getterCalledUnderGate = java.util.concurrent.atomic
                .AtomicBoolean()
            val retained = object : Throwable("retained custom throwable") {
                override val cause: Throwable?
                    get() {
                        if (Thread.holdsLock(gate)) {
                            getterCalledUnderGate.set(true)
                            throw AssertionError("custom cause getter ran under runtime gate")
                        }
                        return null
                    }
            }
            val committed = CountDownLatch(1)
            val releaseManager = CountDownLatch(1)
            val waitObserved = CountDownLatch(1)
            val releaseObserver = CountDownLatch(1)
            val result = CompletableFuture<Throwable>()
            val caller = Thread.ofPlatform().start {
                try {
                    scopingMethod().invoke(
                        fixture.runtime,
                        (fixture.reviewed.document.policy as CanonicalPolicyArtifact.Worker).policy,
                        DomainLimits(1, 1),
                        ready.value,
                        scopingEffects(
                            afterDomainCommit = {
                                committed.countDown()
                                check(releaseManager.await(5, TimeUnit.SECONDS))
                                throw retained
                            },
                            waitFailureObserver = {
                                waitObserved.countDown()
                                check(releaseObserver.await(5, TimeUnit.SECONDS))
                            },
                        ),
                    )
                    result.complete(AssertionError("prepare unexpectedly succeeded"))
                } catch (failure: InvocationTargetException) {
                    result.complete(failure.targetException)
                }
            }
            try {
                assertTrue(committed.await(5, TimeUnit.SECONDS))
                assertTrue(waitObserved.await(5, TimeUnit.SECONDS))
                releaseManager.countDown()
                association.claimFinished.get(5, TimeUnit.SECONDS)
                val owned = assertIs<io.mazewall.enforcer.internal.execution.ScopingPreparation.State.DomainOwned>(association.state)
                assertSame(retained, owned.history)
                releaseObserver.countDown()
                val observedFailure = result.get(5, TimeUnit.SECONDS)
                assertFalse(getterCalledUnderGate.get(), "retained cause getter must not run under runtime gate")
                val timeoutFailure = assertIs<java.util.concurrent.TimeoutException>(observedFailure)
                val report = assertIs<DrainReport.Incomplete>(fixture.runtime.drain(timeout))
                assertSame(retained, report.cleanupFailure)
                assertTrue(retained.suppressed.any { it === timeoutFailure })
            } finally {
                releaseManager.countDown()
                releaseObserver.countDown()
                caller.join(6000)
                assertFalse(caller.isAlive)
                runCatching { ready.value.close() }
            }
        }

    @Test
    fun `postcommit observer failure retains original and retires exact domain`() =
        withRuntime { fixture ->
            val recording = RecordingCapture(completeCapture = true)
            val ready = assertIs<LiveSetup.Ready<PreparedStackScoping>>(captureSynthetic(fixture.runtime, fixture.reviewed, fixture.resources, recording) {})
            val association = checkNotNull(runtimeState(fixture.runtime).scopingPreparation)
            val original = LinkageError("postcommit observer")
            val method = scopingMethod()
            try {
                val failure = assertFailsWith<InvocationTargetException> {
                    method.invoke(
                        fixture.runtime,
                        (fixture.reviewed.document.policy as CanonicalPolicyArtifact.Worker).policy,
                        DomainLimits(1, 1),
                        ready.value,
                        scopingEffects(afterDomainCommit = { throw original }),
                    )
                }
                assertSame(original, failure.targetException)
                val transferred = assertIs<io.mazewall.enforcer.internal.execution.ScopingPreparation.State.DomainOwned>(association.state)
                val domain = transferred.domain
                val first = assertIs<DrainReport.Incomplete>(fixture.runtime.drain(timeout))
                assertSame(original, first.cleanupFailure)
                val settled = assertIs<io.mazewall.enforcer.internal.execution.ScopingPreparation.State.TransferredSettled>(association.state)
                assertSame(domain, settled.domain)
                assertTrue(domain.retired())
                ready.value.close()
                assertEquals(1, installs.get())
            } finally {
                runCatching { ready.value.close() }
            }
        }

    @Test
    fun `wrong live wrapper and runtime cannot consume ready`() =
        withRuntime { fixture ->
            val recording = RecordingCapture(completeCapture = true)
            val ready = assertIs<LiveSetup.Ready<PreparedStackScoping>>(captureSynthetic(fixture.runtime, fixture.reviewed, fixture.resources, recording) {})
            val association = checkNotNull(runtimeState(fixture.runtime).scopingPreparation)
            val original = assertIs<ScopingPreparation.State.Ready>(association.state)
            val otherWrapper = PreparedStackScoping(original.frozen.bootstrap)
            val policy = (fixture.reviewed.document.policy as CanonicalPolicyArtifact.Worker).policy
            val other = ManagedRuntime.open(RuntimeProfile.HOTSPOT_JIT, Policy.NO_EXEC_HOTSPOT, timeout, timeout)
            try {
                assertFailsWith<IllegalArgumentException> { fixture.runtime.prepare(policy, DomainLimits(1, 1), otherWrapper) }
                assertSame(original, association.state)
                assertFailsWith<IllegalArgumentException> { other.prepare(policy, DomainLimits(1, 1), ready.value) }
                assertSame(original, association.state)
                assertSame(ready, original.result)
                fixture.resources.validate()
                assertEquals(0, recording.retireCalls.get())
                assertIs<DrainReport.Complete>(other.drain(timeout))
            } finally {
                other.drain(timeout)
                ready.value.close()
            }
        }

    @Test
    fun `ordinary reserved effect observer failure still fails exact domain`() = reservedEffectObserverFailureProbe(false)

    @Test
    fun `fatal reserved effect observer failure still fails exact domain`() = reservedEffectObserverFailureProbe(true)

    @Test
    fun `direct throwable reserved effect observer failure still fails exact domain`() = reservedEffectObserverFailureProbe(false, true)

    private fun reservedEffectObserverFailureProbe(
        fatal: Boolean,
        direct: Boolean = false,
    ) = withRuntime(preparationTimeout = Duration.ofSeconds(1)) { fixture ->
            val recording = RecordingCapture(completeCapture = true)
            val ready = assertIs<LiveSetup.Ready<PreparedStackScoping>>(captureSynthetic(fixture.runtime, fixture.reviewed, fixture.resources, recording) {})
            val association = checkNotNull(runtimeState(fixture.runtime).scopingPreparation)
            val method = scopingMethod()
            val committed = CountDownLatch(1)
            val releaseManager = CountDownLatch(1)
            val observerCalls = AtomicInteger()
            val observerFailure: Throwable = when {
                fatal -> LinkageError("reserved effect observer fatal")
                direct -> object : Throwable("reserved effect observer direct throwable") {}
                else -> IllegalStateException("reserved effect observer ordinary")
            }
            val outcome = CompletableFuture<Throwable>()
            val afterCommit = {
                committed.countDown()
                check(releaseManager.await(5, TimeUnit.SECONDS))
            }
            val observer = { if (observerCalls.incrementAndGet() == 2) throw observerFailure }
            val caller = Thread.ofPlatform().start {
                try {
                    method.invoke(
                        fixture.runtime,
                        (fixture.reviewed.document.policy as CanonicalPolicyArtifact.Worker).policy,
                        DomainLimits(1, 1),
                        ready.value,
                        scopingEffects(waitFailureObserver = observer, afterDomainCommit = afterCommit),
                    )
                    outcome.complete(AssertionError("prepare unexpectedly returned"))
                } catch (failure: InvocationTargetException) {
                    outcome.complete(failure.targetException)
                }
            }
            try {
                assertTrue(committed.await(5, TimeUnit.SECONDS))
                val thrown = outcome.get(4, TimeUnit.SECONDS)
                val state = assertIs<io.mazewall.enforcer.internal.execution.ScopingPreparation.State.DomainOwned>(association.state)
                val timeoutFailure = if (fatal) {
                    assertSame(observerFailure, state.history)
                    assertIs<java.util.concurrent.TimeoutException>(observerFailure.suppressed.single { it is java.util.concurrent.TimeoutException })
                } else {
                    assertIs<java.util.concurrent.TimeoutException>(state.history)
                }
                assertEquals(2, observerCalls.get())
                if (fatal) {
                    assertSame(observerFailure, thrown)
                    assertTrue(thrown.suppressed.any { it === timeoutFailure })
                } else {
                    assertSame(timeoutFailure, thrown)
                    assertTrue(thrown.suppressed.any { it === observerFailure })
                }
                releaseManager.countDown()
                val report = assertIs<DrainReport.Incomplete>(fixture.runtime.drain(timeout))
                assertSame(if (fatal) observerFailure else timeoutFailure, report.cleanupFailure)
                assertSame(report.cleanupFailure, assertIs<DrainReport.Incomplete>(fixture.runtime.drain(timeout)).cleanupFailure)
                assertTrue(state.domain.retired())
                val settled = assertIs<io.mazewall.enforcer.internal.execution.ScopingPreparation.State.TransferredSettled>(association.state)
                assertSame(state.domain, settled.domain)
                val nativeCalls = recording.retireCalls.get()
                ready.value.close()
                assertEquals(nativeCalls, recording.retireCalls.get())
            } finally {
                releaseManager.countDown()
                caller.join(6000)
                assertFalse(caller.isAlive)
                runCatching { ready.value.close() }
            }
        }

    @Test
    fun `concurrent close and drain observe active claim without queuing a sweep`() =
        withRuntime { fixture ->
            val recording = RecordingCapture(completeCapture = true)
            val ready = assertIs<LiveSetup.Ready<PreparedStackScoping>>(captureSynthetic(fixture.runtime, fixture.reviewed, fixture.resources, recording) {})
            val association = checkNotNull(runtimeState(fixture.runtime).scopingPreparation)
            val method = scopingMethod()
            val entered = CountDownLatch(1)
            val release = CountDownLatch(1)
            val closeStarted = CountDownLatch(1)
            val callerDone = CompletableFuture<Throwable>()
            val closeDone = CompletableFuture<Throwable?>()
            val hook = {
                entered.countDown()
                check(release.await(5, TimeUnit.SECONDS))
                Unit
            }
            val caller = Thread.ofPlatform().start {
                try {
                    method.invoke(fixture.runtime, (fixture.reviewed.document.policy as CanonicalPolicyArtifact.Worker).policy, DomainLimits(1, 1), ready.value, scopingEffects(afterTypedStore = hook))
                    callerDone.complete(AssertionError("prepare unexpectedly returned"))
                } catch (failure: InvocationTargetException) {
                    callerDone.complete(failure.targetException)
                }
            }
            var closer: Thread? = null
            try {
                assertTrue(entered.await(5, TimeUnit.SECONDS))
                assertIs<io.mazewall.enforcer.internal.execution.ScopingPreparation.State.Claiming>(association.state)
                closer = Thread.ofPlatform().start {
                    closeStarted.countDown()
                    closeDone.complete(runCatching { ready.value.close() }.exceptionOrNull())
                }
                assertTrue(closeStarted.await(5, TimeUnit.SECONDS))
                assertIs<DrainReport.Incomplete>(fixture.runtime.drain(Duration.ofMillis(100)))
                assertFalse(closeDone.isDone)
                assertTrue(runtimeManager(fixture.runtime).queue.isEmpty(), "no sweep may queue ahead of the active claimant")
                assertEquals(0, recording.retireCalls.get())
                fixture.resources.validate()
                release.countDown()
                assertIs<java.util.concurrent.RejectedExecutionException>(callerDone.get(5, TimeUnit.SECONDS))
                assertNotNull(closeDone.get(5, TimeUnit.SECONDS))
                assertTrue(association.claimFinished.isDone)
                assertEquals(1, installs.get())
            } finally {
                release.countDown()
                caller.join(6000)
                closer?.join(6000)
                assertFalse(caller.isAlive)
                assertFalse(closer?.isAlive == true)
                runCatching { ready.value.close() }
            }
        }

    @Test
    fun `foreign captured native engine refuses before consuming ready or generation`() =
        withRuntime { fixture ->
            val originalEngine = LinuxNative.engineIdentity as NativeEngine
            val otherEngine = object : NativeEngine by originalEngine {}
            val policy = (fixture.reviewed.document.policy as CanonicalPolicyArtifact.Worker).policy
            val foreign = try {
                LinuxNative.setEngine(otherEngine)
                PreparedOperationResources.resolve(RuntimeProfile.HOTSPOT_JIT, policy, fixture.resources.implementationClass, emptySet())
            } finally {
                LinuxNative.setEngine(originalEngine)
            }
            val recording = RecordingCapture(completeCapture = true)
            val ready = assertIs<LiveSetup.Ready<PreparedStackScoping>>(captureSynthetic(fixture.runtime, fixture.reviewed, foreign, recording) {})
            val association = checkNotNull(runtimeState(fixture.runtime).scopingPreparation)
            val original = assertIs<io.mazewall.enforcer.internal.execution.ScopingPreparation.State.Ready>(association.state)
            val before = runtimeState(fixture.runtime).nextGeneration
            try {
                assertFailsWith<IllegalArgumentException> { fixture.runtime.prepare(policy, DomainLimits(1, 1), ready.value) }
                assertSame(original, association.state)
                assertEquals(before, runtimeState(fixture.runtime).nextGeneration, "mismatch must not reserve a generation")
                assertEquals(0, recording.retireCalls.get())
                foreign.validate()
            } finally {
                ready.value.close()
            }
        }

    @Test
    fun `claim validation failure retains available owner and never creates a ruleset`() =
        withRuntime { fixture ->
            val recording = RecordingCapture(completeCapture = true)
            val ready = assertIs<LiveSetup.Ready<PreparedStackScoping>>(
                captureSynthetic(fixture.runtime, fixture.reviewed, fixture.resources, recording) {},
            )
            val association = checkNotNull(runtimeState(fixture.runtime).scopingPreparation)
            val entered = CountDownLatch(1)
            val release = CountDownLatch(1)
            val creates = AtomicInteger()
            beforeNative = { nr ->
                if (Thread.currentThread() === fixture.managerThread && nr == NativeConstants.LANDLOCK_CREATE_RULESET_NR) creates.incrementAndGet()
            }
            recording.beforeInvalidate = {
                entered.countDown()
                check(release.await(5, TimeUnit.SECONDS))
            }
            Files.write(directory.resolve("operation.jar"), byteArrayOf(1, 2, 3))
            try {
                val failure = assertFailsWith<java.util.zip.ZipException> {
                    fixture.runtime.prepare((fixture.reviewed.document.policy as CanonicalPolicyArtifact.Worker).policy, DomainLimits(1, 1), ready.value)
                }
                assertTrue(entered.await(5, TimeUnit.SECONDS))
                val retained = assertIs<io.mazewall.enforcer.internal.execution.ScopingPreparation.State.Retiring>(association.state).retained
                assertSame(failure, retained.failure)
                assertEquals(io.mazewall.enforcer.internal.execution.ScopingPreparation.ResourceDisposition.AvailableOwned, retained.disposition)
                assertEquals(
                    "AVAILABLE",
                    fixture.resources.javaClass.getDeclaredField("phase").let {
                    it.isAccessible = true
                    it.get(fixture.resources).toString()
                },
                )
                assertEquals(0, creates.get())
                assertTrue((runtimeState(fixture.runtime) as ManagedRuntime.RuntimeState).domains.isEmpty())
                release.countDown()
                assertSame(failure, assertIs<DrainReport.Incomplete>(fixture.runtime.drain(timeout)).cleanupFailure)
                assertEquals(0, creates.get())
            } finally {
                release.countDown()
                beforeNative = {}
                runCatching { ready.value.close() }
            }
        }

    @Test
    fun `second live claimant cannot consume active claim carrier`() =
        withRuntime { fixture ->
            val recording = RecordingCapture(completeCapture = true)
            val ready = assertIs<LiveSetup.Ready<PreparedStackScoping>>(captureSynthetic(fixture.runtime, fixture.reviewed, fixture.resources, recording) {})
            val association = checkNotNull(runtimeState(fixture.runtime).scopingPreparation)
            val original = assertIs<ScopingPreparation.State.Ready>(association.state)
            val method = scopingMethod()
            val entered = CountDownLatch(1)
            val release = CountDownLatch(1)
            val calls = AtomicInteger()
            val managerCarrier = java.util.concurrent.atomic
                .AtomicReference<io.mazewall.enforcer.internal.execution.ScopingPreparation.ClaimProgress>()
            val result = CompletableFuture<Throwable>()
            beforeNative = { nr -> if (Thread.currentThread() === fixture.managerThread && nr == NativeConstants.LANDLOCK_CREATE_RULESET_NR) calls.incrementAndGet() }
            val hook = {
                managerCarrier.set(assertIs<io.mazewall.enforcer.internal.execution.ScopingPreparation.State.Claiming>(association.state).acquisition)
                entered.countDown()
                check(release.await(5, TimeUnit.SECONDS))
                Unit
            }
            val policy = (fixture.reviewed.document.policy as CanonicalPolicyArtifact.Worker).policy
            val caller = Thread.ofPlatform().start {
                try {
                    method.invoke(fixture.runtime, policy, DomainLimits(1, 1), ready.value, scopingEffects(afterTypedStore = hook))
                    result.complete(AssertionError("prepare unexpectedly returned"))
                } catch (failure: InvocationTargetException) {
                    result.complete(failure.targetException)
                }
            }
            try {
                assertTrue(entered.await(5, TimeUnit.SECONDS))
                val first = assertIs<io.mazewall.enforcer.internal.execution.ScopingPreparation.State.Claiming>(association.state)
                assertSame(original, first.acquisition.ready)
                assertSame(first.acquisition, managerCarrier.get())
                assertSame(original.frozen, first.acquisition.scoping)
                assertTrue(first.acquisition.generation > 0)
                assertFailsWith<IllegalArgumentException> { fixture.runtime.prepare(policy, DomainLimits(1, 1), ready.value) }
                val again = assertIs<io.mazewall.enforcer.internal.execution.ScopingPreparation.State.Claiming>(association.state)
                assertSame(first.acquisition, again.acquisition)
                assertEquals(1, calls.get(), "the competing caller must not cause another ruleset acquisition")
                release.countDown()
                assertIs<UnsupportedOperationException>(result.get(5, TimeUnit.SECONDS))
                assertEquals(1, calls.get())
            } finally {
                release.countDown()
                caller.join(6000)
                assertFalse(caller.isAlive)
                beforeNative = {}
                runCatching { ready.value.close() }
            }
        }

    @Test
    fun `close wins while live policy snapshot is still outside gate`() =
        withRuntime { fixture ->
            val recording = RecordingCapture(completeCapture = true)
            val ready = assertIs<LiveSetup.Ready<PreparedStackScoping>>(captureSynthetic(fixture.runtime, fixture.reviewed, fixture.resources, recording) {})
            val worker = fixture.reviewed.document.policy as CanonicalPolicyArtifact.Worker
            val entered = CountDownLatch(1)
            val release = CountDownLatch(1)
            val originalPaths = worker.policy.definition.allowedFsReadPaths
            val blocked = object : AbstractSet<io.mazewall.platform.lifecycle.SandboxedPath>() {
                override val size: Int get() = originalPaths.size

                override fun iterator(): Iterator<io.mazewall.platform.lifecycle.SandboxedPath> {
                    entered.countDown()
                    check(release.await(10, TimeUnit.SECONDS))
                    return originalPaths.iterator()
                }
            }
            val definition = worker.policy.definition.copy()
            PolicyDefinition::class.java
                .getDeclaredField("allowedFsReadPaths")
                .apply { isAccessible = true }
                .set(definition, blocked)
            val policy = Policy<PolicyScope.ThreadLocalOnly, Uncompiled>(definition)
            val before = runtimeState(fixture.runtime).nextGeneration
            val result = CompletableFuture<Throwable>()
            val caller = Thread.ofPlatform().start {
                try {
                    fixture.runtime.prepare(policy, DomainLimits(1, 1), ready.value)
                    result.complete(AssertionError("prepare unexpectedly returned"))
                } catch (failure: Throwable) {
                    result.complete(failure)
                }
            }
            try {
                assertTrue(entered.await(5, TimeUnit.SECONDS))
                ready.value.close()
                val nativeCalls = recording.retireCalls.get()
                release.countDown()
                assertIs<IllegalStateException>(result.get(5, TimeUnit.SECONDS))
                assertEquals(before, runtimeState(fixture.runtime).nextGeneration)
                assertEquals(nativeCalls, recording.retireCalls.get())
                val domains = (runtimeState(fixture.runtime) as ManagedRuntime.RuntimeState).domains
                assertTrue(domains.isEmpty())
            } finally {
                release.countDown()
                caller.join(6000)
                assertFalse(caller.isAlive)
                runCatching { ready.value.close() }
            }
        }

    @Test
    fun `actual origin gate rejects forged claim carrier provenance`() =
        withRuntime { fixture ->
            val recording = RecordingCapture(completeCapture = true)
            val ready = assertIs<LiveSetup.Ready<PreparedStackScoping>>(captureSynthetic(fixture.runtime, fixture.reviewed, fixture.resources, recording) {})
            val association = checkNotNull(runtimeState(fixture.runtime).scopingPreparation)
            val original = assertIs<ScopingPreparation.State.Ready>(association.state)
            val gate = runtimeState(fixture.runtime).lock
            val before = runtimeState(fixture.runtime).nextGeneration
            val worker = fixture.reviewed.document.policy as CanonicalPolicyArtifact.Worker
            val shell = io.mazewall.landlock.PreparedLandlock
                .allocateRetained(fixture.resources.resources, association.environment)
            val otherShell = io.mazewall.landlock.PreparedLandlock
                .allocateRetained(fixture.resources.resources, association.environment)

            fun attempt(
                carrierReady: io.mazewall.enforcer.internal.execution.ScopingPreparation.State.Ready,
                eventShell: io.mazewall.landlock.PreparedLandlock,
                eventGeneration: Long,
            ) {
                val carrier = io.mazewall.enforcer.internal.execution.ScopingPreparation
                    .ClaimProgress(carrierReady, shell, original.frozen)
                synchronized(gate) {
                    carrier.bindGeneration(before + 1)
                    val event = io.mazewall.enforcer.internal.execution.ScopingPreparation.Event.ClaimRequested(
                        fixture.runtime,
                        worker.definition,
                        DomainLimits(1, 1),
                        association.environment.native,
                        true,
                        eventGeneration,
                        eventShell,
                        original.frozen,
                        carrier,
                    )
                    assertFailsWith<IllegalStateException> { transitionScoping(association, association, event) }
                    assertSame(original, association.state)
                }
            }
            try {
                attempt(original.copy(), shell, before + 1)
                attempt(original, otherShell, before + 1)
                attempt(original, shell, before + 2)
                assertEquals(before, runtimeState(fixture.runtime).nextGeneration)
                assertEquals(0, recording.retireCalls.get())
                fixture.resources.validate()
            } finally {
                ready.value.close()
            }
        }

    @Test
    fun `interrupted live prepare retains original cause and does not cancel manager`() =
        withRuntime { fixture ->
            val recording = RecordingCapture(completeCapture = true)
            val ready = assertIs<LiveSetup.Ready<PreparedStackScoping>>(captureSynthetic(fixture.runtime, fixture.reviewed, fixture.resources, recording) {})
            val association = checkNotNull(runtimeState(fixture.runtime).scopingPreparation)
            val entered = CountDownLatch(1)
            val release = CountDownLatch(1)
            val managerInterrupted = java.util.concurrent.atomic
                .AtomicBoolean()
            val result = CompletableFuture<Pair<Throwable, Boolean>>()
            beforeNative = { nr ->
                if (Thread.currentThread() === fixture.managerThread && nr == NativeConstants.LANDLOCK_CREATE_RULESET_NR) {
                    entered.countDown()
                    check(release.await(5, TimeUnit.SECONDS))
                    managerInterrupted.set(Thread.currentThread().isInterrupted)
                }
            }
            val caller = Thread.ofPlatform().start {
                try {
                    fixture.runtime.prepare((fixture.reviewed.document.policy as CanonicalPolicyArtifact.Worker).policy, DomainLimits(1, 1), ready.value)
                    result.complete(AssertionError("prepare unexpectedly returned") to Thread.currentThread().isInterrupted)
                } catch (failure: Throwable) {
                    result.complete(failure to Thread.currentThread().isInterrupted)
                }
            }
            try {
                assertTrue(entered.await(5, TimeUnit.SECONDS))
                caller.interrupt()
                val (failure, interruptRestored) = result.get(4, TimeUnit.SECONDS)
                assertIs<InterruptedException>(failure)
                assertTrue(interruptRestored)
                val claiming = assertIs<io.mazewall.enforcer.internal.execution.ScopingPreparation.State.Claiming>(association.state)
                assertSame(failure, assertIs<io.mazewall.enforcer.internal.execution.ScopingPreparation.PrepareRequest.Failed>(claiming.request).cause)
                assertFalse(association.claimFinished.isDone)
                fixture.resources.validate()
                release.countDown()
                association.claimFinished.get(5, TimeUnit.SECONDS)
                assertFalse(managerInterrupted.get())
                val domains = (runtimeState(fixture.runtime) as ManagedRuntime.RuntimeState).domains
                assertTrue(domains.isEmpty())
                assertSame(failure, assertIs<DrainReport.Incomplete>(fixture.runtime.drain(timeout)).cleanupFailure)
            } finally {
                release.countDown()
                caller.join(6000)
                assertFalse(caller.isAlive)
                beforeNative = {}
                runCatching { ready.value.close() }
            }
        }

    @Test
    fun `timed out queued live claim never consumes original resources`() =
        withRuntime(preparationTimeout = Duration.ofSeconds(1)) { fixture ->
            val recording = RecordingCapture(completeCapture = true)
            val ready = assertIs<LiveSetup.Ready<PreparedStackScoping>>(captureSynthetic(fixture.runtime, fixture.reviewed, fixture.resources, recording) {})
            val association = checkNotNull(runtimeState(fixture.runtime).scopingPreparation)
            val busy = CountDownLatch(1)
            val releaseManager = CountDownLatch(1)
            val cleanup = CountDownLatch(1)
            val releaseCleanup = CountDownLatch(1)
            val result = CompletableFuture<Throwable>()
            recording.beforeInvalidate = {
                cleanup.countDown()
                check(releaseCleanup.await(5, TimeUnit.SECONDS))
            }
            runtimeManager(fixture.runtime).execute {
                busy.countDown()
                check(releaseManager.await(5, TimeUnit.SECONDS))
            }
            assertTrue(busy.await(5, TimeUnit.SECONDS))
            val caller = Thread.ofPlatform().start {
                try {
                    fixture.runtime.prepare((fixture.reviewed.document.policy as CanonicalPolicyArtifact.Worker).policy, DomainLimits(1, 1), ready.value)
                    result.complete(AssertionError("prepare unexpectedly returned"))
                } catch (failure: Throwable) {
                    result.complete(failure)
                }
            }
            try {
                val failure = assertIs<java.util.concurrent.TimeoutException>(result.get(4, TimeUnit.SECONDS))
                val claiming = assertIs<io.mazewall.enforcer.internal.execution.ScopingPreparation.State.Claiming>(association.state)
                assertSame(failure, assertIs<io.mazewall.enforcer.internal.execution.ScopingPreparation.PrepareRequest.Failed>(claiming.request).cause)
                assertEquals(io.mazewall.enforcer.internal.execution.ScopingPreparation.ResourceDisposition.AvailableOwned, claiming.disposition)
                assertFalse(association.claimFinished.isDone)
                releaseManager.countDown()
                assertTrue(cleanup.await(5, TimeUnit.SECONDS))
                val retiring = assertIs<io.mazewall.enforcer.internal.execution.ScopingPreparation.State.Retiring>(association.state)
                assertSame(failure, retiring.retained.failure)
                assertEquals(
                    io.mazewall.enforcer.internal.execution.ScopingPreparation.ResourceDisposition.AvailableOwned,
                    retiring.retained.disposition,
                    "failed queued waiter must prevent the sole resource claim",
                )
                fixture.resources.validate()
            } finally {
                releaseManager.countDown()
                releaseCleanup.countDown()
                caller.join(6000)
                assertFalse(caller.isAlive)
                runCatching { ready.value.close() }
            }
        }

    @Test
    fun `observational close timeout does not fail or cancel active live claim`() =
        withRuntime(preparationTimeout = Duration.ofSeconds(15)) { fixture ->
            val recording = RecordingCapture(completeCapture = true)
            val ready = assertIs<LiveSetup.Ready<PreparedStackScoping>>(captureSynthetic(fixture.runtime, fixture.reviewed, fixture.resources, recording) {})
            val association = checkNotNull(runtimeState(fixture.runtime).scopingPreparation)
            val method = scopingMethod()
            val entered = CountDownLatch(1)
            val release = CountDownLatch(1)
            val result = CompletableFuture<Throwable>()
            val hook = {
                entered.countDown()
                check(release.await(12, TimeUnit.SECONDS))
                Unit
            }
            val caller = Thread.ofPlatform().start {
                try {
                    method.invoke(fixture.runtime, (fixture.reviewed.document.policy as CanonicalPolicyArtifact.Worker).policy, DomainLimits(1, 1), ready.value, scopingEffects(afterTypedStore = hook))
                    result.complete(AssertionError("prepare unexpectedly returned"))
                } catch (failure: InvocationTargetException) {
                    result.complete(failure.targetException)
                }
            }
            try {
                assertTrue(entered.await(5, TimeUnit.SECONDS))
                assertFailsWith<IllegalStateException> { ready.value.close() }
                val claiming = assertIs<io.mazewall.enforcer.internal.execution.ScopingPreparation.State.Claiming>(association.state)
                assertIs<io.mazewall.enforcer.internal.execution.ScopingPreparation.PrepareRequest.Awaiting>(claiming.request)
                assertFalse(association.claimFinished.isDone)
                assertEquals(0, recording.retireCalls.get())
                fixture.resources.validate()
                release.countDown()
                assertIs<UnsupportedOperationException>(result.get(5, TimeUnit.SECONDS))
                assertTrue(
                    association.state is io.mazewall.enforcer.internal.execution.ScopingPreparation.State.DomainOwned ||
                        association.state is io.mazewall.enforcer.internal.execution.ScopingPreparation.State.TransferredSettled,
                )
            } finally {
                release.countDown()
                caller.join(6000)
                assertFalse(caller.isAlive)
                runCatching { ready.value.close() }
            }
        }

    @Test
    fun `drain reserved before native pending cannot retry that pending in same pass`() =
        withRuntime(preparationTimeout = Duration.ofSeconds(1)) { fixture ->
            val recording = RecordingCapture(completeCapture = true)
            recording.pendingRetire.set(1)
            val ready = assertIs<LiveSetup.Ready<PreparedStackScoping>>(captureSynthetic(fixture.runtime, fixture.reviewed, fixture.resources, recording) {})
            val association = checkNotNull(runtimeState(fixture.runtime).scopingPreparation)
            val method = scopingMethod()
            val commitEntered = CountDownLatch(1)
            val releaseManager = CountDownLatch(1)
            val nativeEntered = CountDownLatch(1)
            val releaseNative = CountDownLatch(1)
            val callerResult = CompletableFuture<Throwable>()
            val drainResult = CompletableFuture<DrainReport>()
            recording.beforeInvalidate = {
                nativeEntered.countDown()
                check(releaseNative.await(8, TimeUnit.SECONDS))
            }
            val afterCommit = {
                commitEntered.countDown()
                check(releaseManager.await(8, TimeUnit.SECONDS))
                Unit
            }
            val caller = Thread.ofPlatform().start {
                try {
                    method.invoke(
                        fixture.runtime,
                        (fixture.reviewed.document.policy as CanonicalPolicyArtifact.Worker).policy,
                        DomainLimits(1, 1),
                        ready.value,
                        scopingEffects(afterDomainCommit = afterCommit),
                    )
                    callerResult.complete(AssertionError("prepare unexpectedly returned"))
                } catch (failure: InvocationTargetException) {
                    callerResult.complete(failure.targetException)
                }
            }
            var drainer: Thread? = null
            try {
                assertTrue(commitEntered.await(5, TimeUnit.SECONDS))
                val original = assertIs<java.util.concurrent.TimeoutException>(callerResult.get(4, TimeUnit.SECONDS))
                assertTrue(nativeEntered.await(5, TimeUnit.SECONDS))
                val domain = assertIs<io.mazewall.enforcer.internal.execution.ScopingPreparation.State.DomainOwned>(association.state).domain
                drainer = Thread.ofPlatform().start { drainResult.complete(fixture.runtime.drain(timeout)) }
                val manager = runtimeManager(fixture.runtime)
                val queueDeadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(3)
                while (manager.queue.isEmpty() && System.nanoTime() < queueDeadline) Thread.yield()
                assertFalse(manager.queue.isEmpty(), "the first drain must reserve its sweep before Pending")
                releaseNative.countDown()
                val retirementDeadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(3)
                while (!domain.initialConfinedRetirementEnded() && System.nanoTime() < retirementDeadline) Thread.yield()
                assertTrue(domain.initialConfinedRetirementEnded())
                assertEquals(2, recording.retireCalls.get())
                releaseManager.countDown()
                assertSame(original, assertIs<DrainReport.Incomplete>(drainResult.get(6, TimeUnit.SECONDS)).cleanupFailure)
                assertFalse(domain.retired(), "a pass reserved before Pending cannot retry it")
                assertEquals(2, recording.retireCalls.get())
                assertSame(original, assertIs<DrainReport.Incomplete>(fixture.runtime.drain(timeout)).cleanupFailure)
                assertTrue(domain.retired())
                assertEquals(3, recording.retireCalls.get())
            } finally {
                releaseNative.countDown()
                releaseManager.countDown()
                caller.join(6000)
                drainer?.join(6000)
                assertFalse(caller.isAlive)
                assertFalse(drainer?.isAlive == true)
                runCatching { ready.value.close() }
            }
        }

    @Test
    fun `fatal preawait while queued retains available owner and skips claim`() = fatalPreawaitProbe(false)

    @Test
    fun `fatal preawait during actual claim retains claimed owner until quiescent`() = fatalPreawaitProbe(true)

    @Test
    fun `direct throwable preawait retains actual queued claim`() = fatalPreawaitProbe(false, true)

    private fun fatalPreawaitProbe(
        inFlight: Boolean,
        direct: Boolean = false,
    ) = withRuntime { fixture ->
            val recording = RecordingCapture(completeCapture = true)
            val ready = assertIs<LiveSetup.Ready<PreparedStackScoping>>(captureSynthetic(fixture.runtime, fixture.reviewed, fixture.resources, recording) {})
            val association = checkNotNull(runtimeState(fixture.runtime).scopingPreparation)
            val method = scopingMethod()
            val busy = CountDownLatch(1)
            val releaseManager = CountDownLatch(1)
            val nativeEntered = CountDownLatch(1)
            val releaseNative = CountDownLatch(1)
            val cleanupEntered = CountDownLatch(1)
            val releaseCleanup = CountDownLatch(1)
            val fatal: Throwable = if (direct) object : Throwable("direct pre-await failure") {} else LinkageError("controlled pre-await failure")
            val result = CompletableFuture<Throwable>()
            recording.beforeInvalidate = {
                cleanupEntered.countDown()
                check(releaseCleanup.await(5, TimeUnit.SECONDS))
            }
            if (inFlight) {
                beforeNative = { nr ->
                    if (Thread.currentThread() === fixture.managerThread && nr == NativeConstants.LANDLOCK_CREATE_RULESET_NR) {
                        nativeEntered.countDown()
                        check(releaseNative.await(5, TimeUnit.SECONDS))
                    }
                }
            } else {
                runtimeManager(fixture.runtime).execute {
                    busy.countDown()
                    check(releaseManager.await(5, TimeUnit.SECONDS))
                }
                assertTrue(busy.await(5, TimeUnit.SECONDS))
            }
            val beforeWait = {
                if (inFlight) check(nativeEntered.await(5, TimeUnit.SECONDS))
                throw fatal
            }
            val effects = scopingEffects(beforeWait = beforeWait)
            val caller = Thread.ofPlatform().start {
                try {
                    method.invoke(fixture.runtime, (fixture.reviewed.document.policy as CanonicalPolicyArtifact.Worker).policy, DomainLimits(1, 1), ready.value, effects)
                    result.complete(AssertionError("prepare unexpectedly returned"))
                } catch (failure: InvocationTargetException) {
                    result.complete(failure.targetException)
                }
            }
            try {
                assertSame(fatal, result.get(5, TimeUnit.SECONDS))
                val claiming = assertIs<io.mazewall.enforcer.internal.execution.ScopingPreparation.State.Claiming>(association.state)
                assertSame(fatal, assertIs<io.mazewall.enforcer.internal.execution.ScopingPreparation.PrepareRequest.Failed>(claiming.request).cause)
                assertEquals(
                    if (inFlight) {
                        io.mazewall.enforcer.internal.execution.ScopingPreparation.ResourceDisposition.ClaimedOwned
                    } else {
                        io.mazewall.enforcer.internal.execution.ScopingPreparation.ResourceDisposition.AvailableOwned
                    },
                    claiming.disposition,
                )
                assertFalse(association.claimFinished.isDone)
                assertEquals(0, recording.retireCalls.get())
                fixture.resources.validate()
                releaseNative.countDown()
                releaseManager.countDown()
                assertTrue(cleanupEntered.await(5, TimeUnit.SECONDS))
                val retiring = assertIs<io.mazewall.enforcer.internal.execution.ScopingPreparation.State.Retiring>(association.state)
                assertSame(fatal, retiring.retained.failure)
                assertEquals(
                    if (inFlight) {
                        io.mazewall.enforcer.internal.execution.ScopingPreparation.ResourceDisposition.ClaimedOwned
                    } else {
                        io.mazewall.enforcer.internal.execution.ScopingPreparation.ResourceDisposition.AvailableOwned
                    },
                    retiring.retained.disposition,
                )
                val domains = (runtimeState(fixture.runtime) as ManagedRuntime.RuntimeState).domains
                assertTrue(domains.isEmpty())
                assertFalse(fixture.managerThread.isInterrupted)
            } finally {
                releaseManager.countDown()
                releaseNative.countDown()
                releaseCleanup.countDown()
                caller.join(6000)
                assertFalse(caller.isAlive)
                beforeNative = {}
                runCatching { ready.value.close() }
            }
        }

    @Test
    fun `direct throwable after typed store retains exact original through retirement`() =
        withRuntime { fixture ->
            val recording = RecordingCapture(completeCapture = true)
            val ready = assertIs<LiveSetup.Ready<PreparedStackScoping>>(captureSynthetic(fixture.runtime, fixture.reviewed, fixture.resources, recording) {})
            val original = object : Throwable("direct post-store failure") {}
            val entered = CountDownLatch(1)
            val release = CountDownLatch(1)
            recording.beforeInvalidate = {
                entered.countDown()
                check(release.await(5, TimeUnit.SECONDS))
            }
            val association = checkNotNull(runtimeState(fixture.runtime).scopingPreparation)
            try {
                val thrown = assertFailsWith<InvocationTargetException> {
                    scopingMethod().invoke(
                        fixture.runtime,
                        (fixture.reviewed.document.policy as CanonicalPolicyArtifact.Worker).policy,
                        DomainLimits(
                        1,
                        1,
                    ),
                        ready.value,
                            scopingEffects(afterTypedStore = {
                        throw original
                    }),
                    )
                }
                assertSame(original, thrown.targetException)
                assertTrue(entered.await(5, TimeUnit.SECONDS))
                val retiring = assertIs<io.mazewall.enforcer.internal.execution.ScopingPreparation.State.Retiring>(association.state)
                assertSame(original, retiring.retained.failure)
                assertNotNull(retiring.retained.landlock)
                assertEquals(io.mazewall.enforcer.internal.execution.ScopingPreparation.ResourceDisposition.ClaimedOwned, retiring.retained.disposition)
                fixture.resources.validate()
                release.countDown()
                assertSame(original, assertIs<DrainReport.Incomplete>(fixture.runtime.drain(timeout)).cleanupFailure)
            } finally {
                release.countDown()
                runCatching { ready.value.close() }
            }
        }

    @Test
    fun `manager interrupted exception does not interrupt waiting caller`() =
        withRuntime { fixture ->
            val recording = RecordingCapture(completeCapture = true)
            val ready = assertIs<LiveSetup.Ready<PreparedStackScoping>>(
                captureSynthetic(fixture.runtime, fixture.reviewed, fixture.resources, recording) {},
            )
            val original = InterruptedException("manager post-store failure")
            val entered = CountDownLatch(1)
            val release = CountDownLatch(1)
            recording.beforeInvalidate = {
                entered.countDown()
                check(release.await(5, TimeUnit.SECONDS))
            }
            try {
                assertFalse(Thread.currentThread().isInterrupted)
                val thrown = assertFailsWith<InvocationTargetException> {
                    scopingMethod().invoke(
                        fixture.runtime,
                        (fixture.reviewed.document.policy as CanonicalPolicyArtifact.Worker).policy,
                        DomainLimits(1, 1),
                        ready.value,
                        scopingEffects(afterTypedStore = { throw original }),
                    )
                }
                assertSame(original, thrown.targetException)
                assertFalse(Thread.currentThread().isInterrupted)
                assertTrue(entered.await(5, TimeUnit.SECONDS))
                release.countDown()
                assertSame(original, assertIs<DrainReport.Incomplete>(fixture.runtime.drain(timeout)).cleanupFailure)
            } finally {
                release.countDown()
                runCatching { ready.value.close() }
            }
        }

    @Test
    fun `preparedClosePendingRetainsOwnerOnSameManager`() =
        withRuntime { fixture ->
            val recording = RecordingCapture(completeCapture = true)
            recording.pendingRetire.set(1)
            val ready = assertIs<LiveSetup.Ready<PreparedStackScoping>>(captureSynthetic(fixture.runtime, fixture.reviewed, fixture.resources, recording) {})
            assertFailsWith<IllegalStateException> { ready.value.close() }
            assertFalse(runtimeManager(fixture.runtime).isShutdown)
            assertSame(recording.reserved.get(), recording.retiredOwner.get())
            fixture.resources.validate()
            ready.value.close()
            assertEquals(3, recording.retireCalls.get())
            assertFails { fixture.resources.validate() }
            ready.value.close()
            assertEquals(3, recording.retireCalls.get())
        }

    @Test
    fun `queueFullCloseRetainsOwnerWithoutCallerRuns`() =
        withRuntime { fixture ->
            val recording = RecordingCapture(completeCapture = true)
            val ready = assertIs<LiveSetup.Ready<PreparedStackScoping>>(captureSynthetic(fixture.runtime, fixture.reviewed, fixture.resources, recording) {})
            val entered = CountDownLatch(1)
            val release = CountDownLatch(1)
            val manager = runtimeManager(fixture.runtime)
            val running = manager.submit {
                entered.countDown()
                check(release.await(5, TimeUnit.SECONDS))
            }
            assertTrue(entered.await(5, TimeUnit.SECONDS))
            val queued = manager.submit { }
            try {
                assertFailsWith<IllegalStateException> { ready.value.close() }
                assertEquals(0, recording.retireCalls.get())
                assertFalse(manager.isShutdown)
                fixture.resources.validate()
            } finally {
                release.countDown()
                running.get(5, TimeUnit.SECONDS)
                queued.get(5, TimeUnit.SECONDS)
            }
            ready.value.close()
            assertEquals(2, recording.retireCalls.get())
        }

    @Test
    fun `interruptedCloseDoesNotCancelAcceptedManagerRelease`() =
        withRuntime { fixture ->
            val recording = RecordingCapture(completeCapture = true)
            val ready = assertIs<LiveSetup.Ready<PreparedStackScoping>>(captureSynthetic(fixture.runtime, fixture.reviewed, fixture.resources, recording) {})
            val entered = CountDownLatch(1)
            val release = CountDownLatch(1)
            val running = runtimeManager(fixture.runtime).submit {
                entered.countDown()
                check(release.await(5, TimeUnit.SECONDS))
            }
            assertTrue(entered.await(5, TimeUnit.SECONDS))
            val result = CompletableFuture<Boolean>()
            val caller = Thread.ofPlatform().start {
                Thread.currentThread().interrupt()
                try {
                    ready.value.close()
                    result.complete(false)
                } catch (failure: IllegalStateException) {
                    result.complete(Thread.currentThread().isInterrupted && failure.cause is InterruptedException)
                }
            }
            try {
                assertTrue(result.get(5, TimeUnit.SECONDS))
                assertEquals(0, recording.retireCalls.get())
            } finally {
                release.countDown()
                running.get(5, TimeUnit.SECONDS)
                caller.join(5000)
                assertFalse(caller.isAlive)
            }
            assertIs<DrainReport.Complete>(fixture.runtime.drain(timeout))
            assertEquals(2, recording.retireCalls.get())
        }

    @Test
    fun `producerGetterFailureRetainsOriginalHistoryAndBorrowedResources`() =
        withRuntime { fixture ->
            val original = LinkageError("controlled handler getter failure")
            val caller = Thread.currentThread()
            val getterCalls = AtomicInteger()
            val policy = object : StacktraceScopingPolicy {
                override val handlers: Map<Syscall, ScopingHandler>
                    get() {
                        assertSame(caller, Thread.currentThread())
                        getterCalls.incrementAndGet()
                        throw original
                    }
            }
            val baselineInstalls = installs.get()
            assertSame(
                original,
                assertFailsWith<LinkageError> {
                captureWithMissingAgent(fixture.runtime, fixture.reviewed, fixture.resources, scopingPolicy = policy)
            },
            )
            assertEquals(1, getterCalls.get())
            assertEquals(baselineInstalls, installs.get())
            val report = assertIs<DrainReport.Incomplete>(fixture.runtime.drain(timeout))
            assertSame(original, report.cleanupFailure)
            assertTrue(runtimeManager(fixture.runtime).isTerminated)
            fixture.resources.validate()
        }

    @Test
    fun `drainDuringEnrollKeepsOwnerUntilConstructionEnds`() = drainDuringCapture(false)

    @Test
    fun `drainDuringSealKeepsOwnerUntilConstructionEnds`() = drainDuringCapture(true)

    private fun drainDuringCapture(pauseSeal: Boolean) {
            withRuntime { fixture ->
                val recording = RecordingCapture(completeCapture = true)
                val entered = CountDownLatch(1)
                val release = CountDownLatch(1)
                val barrier = {
                    entered.countDown()
                    check(release.await(5, TimeUnit.SECONDS))
                    Unit
                }
                if (pauseSeal) recording.beforeSeal = barrier else recording.beforeEnroll = barrier
                val result = CompletableFuture<Any>()
                val caller = Thread.ofPlatform().start {
                    try {
                        result.complete(captureSynthetic(fixture.runtime, fixture.reviewed, fixture.resources, recording) {})
                    } catch (failure: Throwable) {
                        result.completeExceptionally(failure)
                    }
                }
                try {
                    assertTrue(entered.await(5, TimeUnit.SECONDS))
                    assertIs<DrainReport.Incomplete>(fixture.runtime.drain(Duration.ofMillis(100)))
                    assertFalse(runtimeManager(fixture.runtime).isShutdown)
                    assertEquals(0, recording.retireCalls.get())
                } finally {
                    release.countDown()
                    caller.join(6000)
                    assertFalse(caller.isAlive)
                }
                assertEquals(LiveFailureReason.Shutdown, assertIs<LiveSetup.Refused>(result.get(5, TimeUnit.SECONDS)).failure.reason)
                assertIs<DrainReport.Complete>(fixture.runtime.drain(timeout))
                assertSame(recording.reserved.get(), recording.retiredOwner.get())
                fixture.resources.validate()
            }
    }

    @Test
    fun `aggregateCloseFailureRemainsUnknownWithoutRepeat`() =
        withRuntime { fixture ->
            val recording = RecordingCapture(completeCapture = true)
            val ready = assertIs<LiveSetup.Ready<PreparedStackScoping>>(captureSynthetic(fixture.runtime, fixture.reviewed, fixture.resources, recording) {})
            countOwnedCloses.set(true)
            injectOwnedCloseError.set(true)
            val manager = runtimeManager(fixture.runtime)
            try {
                val first = assertFailsWith<IllegalStateException> { ready.value.close() }
                assertFalse(injectOwnedCloseError.get(), "the real owned close was not exercised")
                skipFixtureResourceClose = true
                val attempts = ownedCloseCalls.get()
                assertTrue(attempts > 0)
                val report = assertIs<DrainReport.Incomplete>(fixture.runtime.drain(timeout))
                assertSame(first.cause, report.cleanupFailure)
                assertFalse(manager.isShutdown, "Unknown aggregate must remain retained")
                assertFailsWith<IllegalStateException> { ready.value.close() }
                assertEquals(attempts, ownedCloseCalls.get(), "Unknown aggregate must not be closed again")
            } finally {
                if (!injectOwnedCloseError.get()) skipFixtureResourceClose = true
                countOwnedCloses.set(false)
                injectOwnedCloseError.set(false)
                // Artificial test-only retirement after assertions; Unknown is not clean settlement.
                if (!manager.isShutdown) {
                    manager.submit { }.get(5, TimeUnit.SECONDS)
                    manager.shutdown()
                }
                assertTrue(manager.awaitTermination(5, TimeUnit.SECONDS))
            }
        }

    @Test
    fun `timedOutCloseDoesNotCancelAcceptedManagerRelease`() =
        withRuntime { fixture ->
            val recording = RecordingCapture(completeCapture = true)
            val ready = assertIs<LiveSetup.Ready<PreparedStackScoping>>(captureSynthetic(fixture.runtime, fixture.reviewed, fixture.resources, recording) {})
            val entered = CountDownLatch(1)
            val release = CountDownLatch(1)
            val running = runtimeManager(fixture.runtime).submit {
                entered.countDown()
                check(release.await(10, TimeUnit.SECONDS))
            }
            assertTrue(entered.await(5, TimeUnit.SECONDS))
            try {
                val failure = assertFailsWith<IllegalStateException> { ready.value.close() }
                assertIs<java.util.concurrent.TimeoutException>(failure.cause)
                assertEquals(0, recording.retireCalls.get())
                fixture.resources.validate()
            } finally {
                release.countDown()
                running.get(5, TimeUnit.SECONDS)
            }
            ready.value.close()
            assertEquals(2, recording.retireCalls.get())
            assertIs<DrainReport.Complete>(fixture.runtime.drain(timeout))
        }

    @Test
    fun `late fatal wait history survives in flight pending release snapshot`() =
        withRuntime { fixture ->
            val recording = RecordingCapture(completeCapture = true)
            recording.pendingInvalidate.set(1)
            val ready = assertIs<LiveSetup.Ready<PreparedStackScoping>>(
                captureSynthetic(fixture.runtime, fixture.reviewed, fixture.resources, recording) {},
            )
            val association = checkNotNull(runtimeState(fixture.runtime).scopingPreparation)
            val entered = CountDownLatch(1)
            val release = CountDownLatch(1)
            val claimFailure = IllegalStateException("post-store claim failure before release")
            val waitFailure = LinkageError("late wait failure during native release")
            recording.beforeInvalidate = {
                entered.countDown()
                check(release.await(5, TimeUnit.SECONDS))
            }
            try {
                val thrown = assertFailsWith<InvocationTargetException> {
                    scopingMethod().invoke(
                        fixture.runtime,
                        (fixture.reviewed.document.policy as CanonicalPolicyArtifact.Worker).policy,
                        DomainLimits(1, 1),
                        ready.value,
                        scopingEffects(
                            afterTypedStore = { throw claimFailure },
                            beforeWait = {
                                check(entered.await(5, TimeUnit.SECONDS))
                                throw waitFailure
                            },
                        ),
                    )
                }
                assertSame(waitFailure, thrown.targetException)
                val inFlight = assertIs<io.mazewall.enforcer.internal.execution.ScopingPreparation.State.Retiring>(association.state)
                assertSame(waitFailure, inFlight.retained.failure)
                assertTrue(waitFailure.suppressed.any { it === claimFailure })
                assertEquals(0, recording.retireCalls.get())
                release.countDown()
                runtimeManager(fixture.runtime).submit { }.get(5, TimeUnit.SECONDS)
                val retained = assertIs<io.mazewall.enforcer.internal.execution.ScopingPreparation.State.Retiring>(association.state)
                assertSame(waitFailure, retained.retained.failure)
                assertSame(recording.pendingInvalidateOutcome, retained.retained.nativeOutcome)
                assertEquals(1, recording.retireCalls.get())
                assertSame(waitFailure, assertIs<DrainReport.Incomplete>(fixture.runtime.drain(timeout)).cleanupFailure)
                assertSame(waitFailure, assertIs<DrainReport.Incomplete>(fixture.runtime.drain(timeout)).cleanupFailure)
                assertEquals(3, recording.retireCalls.get())
            } finally {
                release.countDown()
                runCatching { ready.value.close() }
            }
        }

    @Test
    fun `late fatal wait history survives in flight complete release snapshot`() =
        withRuntime { fixture ->
            val recording = RecordingCapture(completeCapture = true)
            val ready = assertIs<LiveSetup.Ready<PreparedStackScoping>>(
                captureSynthetic(fixture.runtime, fixture.reviewed, fixture.resources, recording) {},
            )
            val association = checkNotNull(runtimeState(fixture.runtime).scopingPreparation)
            val entered = CountDownLatch(1)
            val release = CountDownLatch(1)
            val claimFailure = IllegalStateException("post-store claim failure before release")
            val waitFailure = LinkageError("late wait failure during native release")
            recording.beforeInvalidate = {
                entered.countDown()
                check(release.await(5, TimeUnit.SECONDS))
            }
            try {
                val thrown = assertFailsWith<InvocationTargetException> {
                    scopingMethod().invoke(
                        fixture.runtime,
                        (fixture.reviewed.document.policy as CanonicalPolicyArtifact.Worker).policy,
                        DomainLimits(1, 1),
                        ready.value,
                        scopingEffects(
                            afterTypedStore = { throw claimFailure },
                            beforeWait = {
                                check(entered.await(5, TimeUnit.SECONDS))
                                throw waitFailure
                            },
                        ),
                    )
                }
                assertSame(waitFailure, thrown.targetException)
                val inFlight = assertIs<io.mazewall.enforcer.internal.execution.ScopingPreparation.State.Retiring>(association.state)
                assertSame(waitFailure, inFlight.retained.failure)
                assertTrue(waitFailure.suppressed.any { it === claimFailure })
                assertEquals(0, recording.retireCalls.get())
                release.countDown()
                runtimeManager(fixture.runtime).submit { }.get(5, TimeUnit.SECONDS)
                val retained = assertIs<io.mazewall.enforcer.internal.execution.ScopingPreparation.State.PreparedSettled>(association.state)
                assertSame(waitFailure, retained.failure)
                assertEquals(2, recording.retireCalls.get())
                assertSame(waitFailure, assertIs<DrainReport.Incomplete>(fixture.runtime.drain(timeout)).cleanupFailure)
                assertSame(waitFailure, assertIs<DrainReport.Incomplete>(fixture.runtime.drain(timeout)).cleanupFailure)
                assertEquals(2, recording.retireCalls.get())
            } finally {
                release.countDown()
                runCatching { ready.value.close() }
            }
        }

    @Test
    fun `thrownNativeCleanupRemainsUnknownWithoutRetry`() =
        withRuntime { fixture ->
            val recording = RecordingCapture(completeCapture = true)
            val original = IllegalStateException("controlled unknown native result")
            recording.invalidateFailure.set(original)
            val ready = assertIs<LiveSetup.Ready<PreparedStackScoping>>(captureSynthetic(fixture.runtime, fixture.reviewed, fixture.resources, recording) {})
            val manager = runtimeManager(fixture.runtime)
            try {
                assertSame(original, assertFailsWith<IllegalStateException> { ready.value.close() }.cause)
                assertEquals(1, recording.retireCalls.get())
                assertSame(original, assertFailsWith<IllegalStateException> { ready.value.close() }.cause)
                assertEquals(1, recording.retireCalls.get(), "Unknown native effect must not be retried")
                val report = assertIs<DrainReport.Incomplete>(fixture.runtime.drain(timeout))
                assertSame(original, report.cleanupFailure)
                assertFalse(manager.isShutdown)
                assertEquals(1, recording.retireCalls.get())
                fixture.resources.validate()
            } finally {
                // Test-only shutdown after the synthetic effect is quiescent; no clean settlement is claimed.
                if (!manager.isShutdown) {
                    manager.submit { }.get(5, TimeUnit.SECONDS)
                    manager.shutdown()
                }
                assertTrue(manager.awaitTermination(5, TimeUnit.SECONDS))
            }
        }

    @Test
    fun `callbacksAndNativeReleaseRunOutsideRuntimeGate`() =
        withRuntime { fixture ->
            val lock = runtimeState(fixture.runtime).lock
            val recording = RecordingCapture(completeCapture = true)
            recording.beforeInvalidate = { assertFalse(Thread.holdsLock(lock)) }
            val ready = assertIs<LiveSetup.Ready<PreparedStackScoping>>(
                captureSynthetic(
                    fixture.runtime,
                    fixture.reviewed,
                    fixture.resources,
                    recording,
                    { assertFalse(Thread.holdsLock(lock)) },
                    { assertFalse(Thread.holdsLock(lock)) },
                ),
            )
            ready.value.close()
            assertEquals(2, recording.retireCalls.get())
        }

    @Test
    fun `concurrentDrainsShareConstructionCompletion`() =
        withRuntime { fixture ->
            val arrived = CountDownLatch(1)
            val release = CountDownLatch(1)
            val recording = RecordingCapture()
            val capture = CompletableFuture<Any>()
            val caller = Thread.ofPlatform().start {
                try {
                    capture.complete(
                        captureSynthetic(fixture.runtime, fixture.reviewed, fixture.resources, recording) {
                        arrived.countDown()
                        check(release.await(5, TimeUnit.SECONDS))
                    },
                    )
                } catch (failure: Throwable) {
                    capture.completeExceptionally(failure)
                }
            }
            val first = CompletableFuture<DrainReport>()
            val second = CompletableFuture<DrainReport>()
            var one: Thread? = null
            var two: Thread? = null
            try {
                assertTrue(arrived.await(5, TimeUnit.SECONDS))

                fun startDrain(result: CompletableFuture<DrainReport>): Thread =
                    Thread.ofPlatform().start {
                    try {
                        result.complete(fixture.runtime.drain(Duration.ofSeconds(4)))
                    } catch (failure: Throwable) {
                        result.completeExceptionally(failure)
                    }
                }
                val control = runtimeLegacyControl(fixture.runtime)
                val lock = runtimeState(fixture.runtime).lock
                val participants = control.javaClass.getDeclaredField("participants").apply { isAccessible = true }

                one = startDrain(first)
                two = startDrain(second)
                val until = System.nanoTime() + TimeUnit.SECONDS.toNanos(3)
                while (synchronized(lock) { participants.getInt(control) } < 2 && System.nanoTime() < until && !first.isDone && !second.isDone) {
                    Thread.yield()
                }
                assertFalse(first.isDone || second.isDone, "A drain exited before both callers joined")
                assertEquals(
                    2,
                    synchronized(lock) { participants.getInt(control) },
                    "Both original callers must join before construction is released",
                )
                assertFailsWith<java.util.concurrent.TimeoutException> { first.get(100, TimeUnit.MILLISECONDS) }
                assertFailsWith<java.util.concurrent.TimeoutException> { second.get(100, TimeUnit.MILLISECONDS) }
                release.countDown()
                assertIs<LiveSetup.Refused>(capture.get(5, TimeUnit.SECONDS))
                assertIs<DrainReport.Complete>(first.get(5, TimeUnit.SECONDS))
                assertIs<DrainReport.Complete>(second.get(5, TimeUnit.SECONDS))
                assertEquals(2, recording.retireCalls.get())
            } finally {
                release.countDown()
                caller.join(6000)
                one?.join(6000)
                two?.join(6000)
                assertFalse(caller.isAlive || one?.isAlive == true || two?.isAlive == true)
            }
        }

    private fun withClosedDrainBoundary(
        body: (
            ManagedRuntime,
            ManagedRuntime.RuntimeOperations,
            Any,
            RuntimeLegacyControl,
            ScopingPreparation,
            RecordingCapture,
            RuntimeFixture,
        ) -> Unit,
    ) = withRuntime { fixture ->
        val recording = RecordingCapture(completeCapture = true)
        val ready = assertIs<LiveSetup.Ready<PreparedStackScoping>>(
            captureSynthetic(fixture.runtime, fixture.reviewed, fixture.resources, recording) {},
        )
        val shared = runtimeState(fixture.runtime)
        val preparation = checkNotNull(shared.scopingPreparation)
        ready.value.close()
        assertIs<DrainReport.Complete>(fixture.runtime.drain(timeout))
        body(
            fixture.runtime,
            runtimeOperations(fixture.runtime),
            runtimeOperationsPermit(fixture.runtime),
            runtimeLegacyControl(fixture.runtime),
            preparation,
            recording,
            fixture,
        )
    }

    @Test
    fun `closed original scoping release boundary observes without effects`() =
        withClosedDrainBoundary { runtime, operations, permit, control, preparation, recording, fixture ->
            val manager = runtimeManager(fixture.runtime)
            val before = recording.retireCalls.get()
            val reaps = fixture.relay.reaps.get()
            val tasks = manager.taskCount
            operations.awaitScopingDrainRelease(permit, control, preparation, Deadline(timeout))
            assertIs<DrainReport.Complete>(runtime.drain(timeout))
            assertEquals(before, recording.retireCalls.get())
            assertEquals(reaps, fixture.relay.reaps.get())
            assertEquals(tasks, manager.taskCount)
        }

    @Test
    fun `closed original confined sweep boundary observes without effects`() =
        withClosedDrainBoundary { runtime, operations, permit, control, _, recording, fixture ->
            val manager = runtimeManager(fixture.runtime)
            val before = recording.retireCalls.get()
            val reaps = fixture.relay.reaps.get()
            val tasks = manager.taskCount
            operations.awaitConfinedSweep(permit, control, Deadline(timeout))
            assertIs<DrainReport.Complete>(runtime.drain(timeout))
            assertEquals(before, recording.retireCalls.get())
            assertEquals(reaps, fixture.relay.reaps.get())
            assertEquals(tasks, manager.taskCount)
        }

    @Test
    fun `closed original helper sweep boundary observes without effects`() =
        withClosedDrainBoundary { runtime, _, _, control, _, recording, fixture ->
            val manager = runtimeManager(fixture.runtime)
            val before = recording.retireCalls.get()
            val reaps = fixture.relay.reaps.get()
            val tasks = manager.taskCount
            awaitHelperSweepMethod().invoke(runtime, control, Deadline(timeout))
            assertIs<DrainReport.Complete>(runtime.drain(timeout))
            assertEquals(before, recording.retireCalls.get())
            assertEquals(reaps, fixture.relay.reaps.get())
            assertEquals(tasks, manager.taskCount)
        }

    @Test
    fun `closed drain boundaries reject real foreign ownership`() =
        withClosedDrainBoundary { runtime, operations, permit, control, preparation, recording, fixture ->
            val originalDirectory = directory
            directory = Files.createTempDirectory(originalDirectory, "foreign-drain-fixture-")
            try {
                withRuntime { foreignFixture ->
                    val foreignRecording = RecordingCapture(completeCapture = true)
                    val foreignReady = assertIs<LiveSetup.Ready<PreparedStackScoping>>(
                        captureSynthetic(foreignFixture.runtime, foreignFixture.reviewed, foreignFixture.resources, foreignRecording) {},
                    )
                    try {
                        val foreignState = runtimeState(foreignFixture.runtime)
                        val foreignPreparation = checkNotNull(foreignState.scopingPreparation)
                        val foreignControl = runtimeLegacyControl(foreignFixture.runtime)
                        val deadline = Deadline(timeout)
                        val manager = runtimeManager(fixture.runtime)
                        val before = recording.retireCalls.get()
                        val reaps = fixture.relay.reaps.get()
                        val tasks = manager.taskCount
                        for (call in listOf<() -> Unit>(
                            { operations.awaitConfinedSweep(Any(), control, deadline) },
                            { operations.awaitConfinedSweep(permit, foreignControl, deadline) },
                            { operations.awaitScopingDrainRelease(permit, foreignControl, preparation, deadline) },
                            { operations.awaitScopingDrainRelease(permit, control, foreignPreparation, deadline) },
                            { operations.awaitScopingDrainRelease(Any(), control, preparation, deadline) },
                        )) {
                            assertFailsWith<IllegalStateException> { call() }
                        }
                        val helper = awaitHelperSweepMethod()
                        assertIs<IllegalStateException>(
                            assertFailsWith<InvocationTargetException> { helper.invoke(runtime, foreignControl, deadline) }.targetException,
                        )
                        assertIs<DrainReport.Complete>(runtime.drain(timeout))
                        assertEquals(before, recording.retireCalls.get())
                        assertEquals(reaps, fixture.relay.reaps.get())
                        assertEquals(tasks, manager.taskCount)
                    } finally {
                        foreignReady.value.close()
                    }
                }
            } finally {
                directory = originalDirectory
            }
        }

    @Test
    fun `closed drain preserves retained unknown failure`() =
        withClosedDrainBoundary { runtime, _, _, _, _, recording, fixture ->
            val state = runtimeState(runtime)
            val lock = state.lock
            val failure = IllegalStateException("retained unknown observation")
            val before = recording.retireCalls.get()
            val manager = runtimeManager(fixture.runtime)
            val tasks = manager.taskCount
            try {
                synchronized(lock) {
                    state.checkedUnknown = true
                    state.checkedRawFailure = failure
                }
                assertSame(failure, assertIs<DrainReport.Incomplete>(runtime.drain(timeout)).cleanupFailure)
                assertEquals(before, recording.retireCalls.get())
                assertEquals(tasks, manager.taskCount)
            } finally {
                synchronized(lock) {
                    state.checkedUnknown = false
                    state.checkedRawFailure = null
                }
            }
        }

    @Test
    fun `fatalAggregateClosePropagatesAndRemainsUnknownWithoutRepeat`() =
        withRuntime { fixture ->
            val recording = RecordingCapture(completeCapture = true)
            val ready = assertIs<LiveSetup.Ready<PreparedStackScoping>>(captureSynthetic(fixture.runtime, fixture.reviewed, fixture.resources, recording) {})
            val original = OutOfMemoryError("controlled real owned-close fatal")
            countOwnedCloses.set(true)
            fatalOwnedClose.set(original)
            val manager = runtimeManager(fixture.runtime)
            try {
                assertSame(original, assertFailsWith<OutOfMemoryError> { ready.value.close() })
                assertTrue(fatalOwnedCloseObserved.get())
                skipFixtureResourceClose = true
                val attempts = ownedCloseCalls.get()
                val report = assertIs<DrainReport.Incomplete>(fixture.runtime.drain(timeout))
                assertSame(original, report.cleanupFailure)
                assertFalse(manager.isShutdown)
                assertSame(original, assertFailsWith<IllegalStateException> { ready.value.close() }.cause)
                assertEquals(attempts, ownedCloseCalls.get())
            } finally {
                if (fatalOwnedCloseObserved.get()) skipFixtureResourceClose = true
                fatalOwnedClose.set(null)
                countOwnedCloses.set(false)
                if (!manager.isShutdown) {
                    manager.submit { }.get(5, TimeUnit.SECONDS)
                    manager.shutdown()
                }
                assertTrue(manager.awaitTermination(5, TimeUnit.SECONDS))
            }
        }

    @Test
    fun `laterFatalNativeFailurePreservesEarlierFatalHistory`() =
        withRuntime { fixture ->
            val recording = RecordingCapture(completeCapture = true)
            val original = OutOfMemoryError("earlier construction fatal")
            val later = LinkageError("later native fatal")
            val wrapper = java.util.concurrent.atomic
                .AtomicReference<PreparedStackScoping>()
            assertSame(
                original,
                assertFailsWith<OutOfMemoryError> {
                captureSynthetic(fixture.runtime, fixture.reviewed, fixture.resources, recording, {
                    wrapper.set(assertIs<LiveSetup.Ready<PreparedStackScoping>>(it).value)
                    throw original
                }, {})
            },
            )
            recording.invalidateFailure.set(later)
            val manager = runtimeManager(fixture.runtime)
            try {
                assertSame(original, assertFailsWith<OutOfMemoryError> { wrapper.get().close() })
                assertTrue(original.suppressed.any { it === later })
                assertEquals(1, recording.retireCalls.get())
                assertIs<DrainReport.Incomplete>(fixture.runtime.drain(timeout))
                assertEquals(1, recording.retireCalls.get())
                fixture.resources.validate()
            } finally {
                if (!manager.isShutdown) {
                    manager.submit { }.get(5, TimeUnit.SECONDS)
                    manager.shutdown()
                }
                assertTrue(manager.awaitTermination(5, TimeUnit.SECONDS))
            }
        }

    @Test
    fun `interrupted drain retains fatal retry sweep failure and original retirement failure`() =
        withRuntime { f ->
        f.startPreparation()
        f.completeSetup()
        f.relay.failReap.set(true)
        val first = assertIs<DrainReport.Incomplete>(f.runtime.drain(timeout))
        val original = assertNotNull(first.cleanupFailure)
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        val fatal = LinkageError("controlled retry clock failure")
        beforeNative = { nr ->
            if (Thread.currentThread() === f.managerThread && nr == Arch.current().clock_gettime.toLong()) {
                entered.countDown()
                check(release.await(5, TimeUnit.SECONDS))
                throw fatal
            }
        }
        val result = CompletableFuture<Pair<DrainReport, Boolean>>()
        val caller = Thread.ofPlatform().start {
            result.complete(f.runtime.drain(timeout) to Thread.currentThread().isInterrupted)
        }
        try {
            check(entered.await(2, TimeUnit.SECONDS))
            caller.interrupt()
            caller.join(2000)
            assertFalse(caller.isAlive)
            val interrupted = result.get(1, TimeUnit.SECONDS)
            assertIs<DrainReport.Incomplete>(interrupted.first)
            assertTrue(interrupted.second)
        } finally {
            release.countDown()
            caller.join(6000)
            beforeNative = {}
        }
        val manager = runtimeManager(f.runtime)
        manager.submit {}.get(2, TimeUnit.SECONDS)
        f.relay.failReap.set(false)
        val later = assertIs<DrainReport.Incomplete>(f.runtime.drain(timeout))
        assertEquals(0, later.liveWorkers)
        assertFalse(f.managerThread.isAlive)
        assertFails { f.resources.validate() }
        assertSame(fatal, later.cleanupFailure)
        assertTrue(fatal.suppressed.any { it === original })
        assertEquals(later, f.runtime.drain(timeout))
    }

    @Test
    fun `cancelled queued helper preparation cannot strand the retained manager admission`() =
        withRuntime { f ->
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        val manager = runtimeManager(f.runtime)
        val blocked = manager.submit {
            entered.countDown()
            check(release.await(5, TimeUnit.SECONDS))
        }
        lateinit var quiescence: CountDownLatch
        try {
            check(entered.await(2, TimeUnit.SECONDS))
            f.startPreparation()
            val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(2)
            while (manager.queue.isEmpty() && System.nanoTime() < deadline) Thread.yield()
            assertEquals(1, manager.queue.size)
            assertEquals(0, manager.queue.remainingCapacity())
            val queued = manager.queue.single()
            quiescence = queuedPreparationQuiescence(f, queued)
            assertIs<DrainReport.Incomplete>(f.runtime.drain(Duration.ofMillis(30)))
            assertTrue(f.managerThread.isAlive)
            assertFalse(manager.isShutdown, "Queue-full drain must retain the original manager")
            requireNotNull(f.preparing).interrupt()
            assertIs<InterruptedException>(assertFailsWith<ExecutionException> { f.prepared.get(2, TimeUnit.SECONDS) }.cause)
        } finally {
            release.countDown()
        }
        blocked.get(2, TimeUnit.SECONDS)
        assertTrue(quiescence.await(2, TimeUnit.SECONDS))
        assertTrue(manager.queue.isEmpty(), "cancelled preparation must leave the bounded queue")
        assertEquals(DrainReport.Complete, f.runtime.drain(timeout))
        assertFalse(f.managerThread.isAlive)
        f.resources.validate()
        assertEquals(1, installs.get())
    }

    @Test
    fun `healthy helper first drain closes originals and joins owners before Complete`() =
        withRuntime { f ->
        f.startPreparation()
        val domain = f.completeSetup()
        val worker = f.runtime
            .submit(domain, Callable { Thread.currentThread() })
            .result()
            .toCompletableFuture()
            .get(2, TimeUnit.SECONDS)
        val manager = runtimeManager(f.runtime)
        val submitted = manager.taskCount
        assertEquals(DrainReport.Complete, f.runtime.drain(timeout))
        assertFalse(worker.isAlive || f.managerThread.isAlive)
        assertFails { f.resources.validate() }
        assertEquals(1, f.relay.reaps.get())
        assertEquals(submitted + 1, manager.taskCount)
        assertEquals(DrainReport.Complete, f.runtime.drain(timeout))
        assertEquals(submitted + 1, manager.taskCount)
    }

    @Test
    fun `drain before domain publication waits for claimed preparation rollback on the original manager`() =
        withRuntime { f ->
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        beforeNative = { nr ->
            if (Thread.currentThread() === f.managerThread && nr == NativeConstants.LANDLOCK_CREATE_RULESET_NR) {
                entered.countDown()
                check(release.await(5, TimeUnit.SECONDS))
            }
        }
        try {
            f.startPreparation()
            check(entered.await(2, TimeUnit.SECONDS))
            assertIs<DrainReport.Incomplete>(f.runtime.drain(Duration.ofMillis(30)))
            assertTrue(f.managerThread.isAlive)
            assertFalse(runtimeManager(f.runtime).isShutdown)
            f.resources.validate()
        } finally {
            release.countDown()
        }
        assertIs<java.util.concurrent.RejectedExecutionException>(assertFailsWith<ExecutionException> { f.prepared.get(2, TimeUnit.SECONDS) }.cause)
        assertEquals(DrainReport.Complete, f.runtime.drain(timeout))
        assertFalse(f.managerThread.isAlive)
        assertFails { f.resources.validate() }
        assertEquals(1, installs.get(), "Unpublished rejected preparation must not install a worker")
    }

    @Test
    fun `timeout and interrupted callers reuse the same in flight drain without cancelling its owner`() =
        withRuntime { f ->
        f.startPreparation()
        f.completeSetup()
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        f.relay.beforeReap = {
            entered.countDown()
            check(release.await(5, TimeUnit.SECONDS))
        }
        val result = CompletableFuture<DrainReport>()
        val draining = Thread.ofPlatform().start { result.complete(f.runtime.drain(timeout)) }
        try {
            check(entered.await(2, TimeUnit.SECONDS))
            val manager = runtimeManager(f.runtime)
            val submitted = manager.taskCount
            assertIs<DrainReport.Incomplete>(f.runtime.drain(Duration.ofMillis(30)))
            assertEquals(submitted, manager.taskCount)
            val interrupted = CompletableFuture<Pair<DrainReport, Boolean>>()
            val caller = Thread.ofPlatform().start {
                Thread.currentThread().interrupt()
                interrupted.complete(f.runtime.drain(timeout) to Thread.currentThread().isInterrupted)
            }
            caller.join(2000)
            assertFalse(caller.isAlive)
            val observed = interrupted.get(1, TimeUnit.SECONDS)
            assertIs<DrainReport.Incomplete>(observed.first)
            assertTrue(observed.second)
            assertEquals(submitted, manager.taskCount)
            assertFalse(manager.isShutdown)
            f.resources.validate()
        } finally {
            release.countDown()
            draining.join(6000)
            assertFalse(draining.isAlive)
        }
        assertEquals(DrainReport.Complete, result.get(1, TimeUnit.SECONDS))
        assertFalse(f.managerThread.isAlive)
        assertEquals(1, f.relay.reaps.get())
    }

    @Test
    fun `drain during shutdown waits for queued manager work and never resubmits or recloses`() =
        withRuntime { f ->
        f.startPreparation()
        f.completeSetup()
        val reapEntered = CountDownLatch(1)
        val allowReap = CountDownLatch(1)
        val queuedEntered = CountDownLatch(1)
        val allowTermination = CountDownLatch(1)
        f.relay.beforeReap = {
            reapEntered.countDown()
            check(allowReap.await(5, TimeUnit.SECONDS))
        }
        val result = CompletableFuture<DrainReport>()
        val draining = Thread.ofPlatform().start { result.complete(f.runtime.drain(timeout)) }
        try {
            check(reapEntered.await(2, TimeUnit.SECONDS))
            val manager = runtimeManager(f.runtime)
            manager.submit {
                queuedEntered.countDown()
                check(allowTermination.await(5, TimeUnit.SECONDS))
            }
            allowReap.countDown()
            check(queuedEntered.await(2, TimeUnit.SECONDS))
            assertTrue(manager.isShutdown)
            assertFalse(manager.isTerminated)
            val submitted = manager.taskCount
            val report = assertIs<DrainReport.Incomplete>(f.runtime.drain(Duration.ofMillis(30)))
            assertEquals(1, report.liveWorkers)
            assertEquals(submitted, manager.taskCount)
            assertEquals(1, f.relay.reaps.get())
            assertFails { f.resources.validate() }
        } finally {
            allowReap.countDown()
            allowTermination.countDown()
            draining.join(6000)
            assertFalse(draining.isAlive)
        }
        assertEquals(DrainReport.Complete, result.get(1, TimeUnit.SECONDS))
        assertFalse(f.managerThread.isAlive)
        assertEquals(DrainReport.Complete, f.runtime.drain(timeout))
    }

    @Test
    fun `helper admission rejects concurrent and mixed preparation before acquiring another generation`() =
        withRuntime { f ->
        f.startPreparation()
        val cap = ConfinedDeadline.mint(f.relay.native) { 5_000_000_000 }
        val helper = f.relay.helper
        assertIs<Frame.Setup>(helper.receiveFrame(cap).frame)
        val manager = runtimeManager(f.runtime)
        val tasks = manager.taskCount
        assertFailsWith<IllegalStateException> { f.prepare() }
        assertFailsWith<IllegalStateException> { f.runtime.prepare(Policy.NO_EXEC_HOTSPOT, DomainLimits(1, 1)) }
        assertEquals(tasks, manager.taskCount)
        assertEquals(1, installs.get())
        requireNotNull(f.preparing).interrupt()
        assertIs<InterruptedException>(assertFailsWith<ExecutionException> { f.prepared.get(2, TimeUnit.SECONDS) }.cause)
        f.runtime.drain(timeout)
        f.runtime.drain(timeout)
        assertFalse(f.managerThread.isAlive)
        assertFails { f.resources.validate() }
        assertEquals(1, installs.get())
    }
}
