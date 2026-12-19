package io.mazewall.enforcer.api.execution

import io.mazewall.enforcer.api.*
import io.mazewall.enforcer.internal.execution.LiveValidationTransport
import io.mazewall.enforcer.internal.execution.LiveWorkerSlot
import io.mazewall.enforcer.internal.execution.LiveWorkers
import io.mazewall.enforcer.internal.execution.OwnedDomain
import io.mazewall.enforcer.internal.execution.PreparedHelperReadPlan
import io.mazewall.enforcer.internal.execution.RuntimeWorkerContext
import io.mazewall.enforcer.internal.execution.ScopingPreparation
import io.mazewall.enforcer.internal.supervisor.ConfinedHelperPreparation
import io.mazewall.enforcer.internal.supervisor.ConfinedHelperSession
import io.mazewall.enforcer.internal.supervisor.LiveInstallationLifetime
import io.mazewall.enforcer.internal.supervisor.SupervisorInstaller
import io.mazewall.ffi.enforcer.internal.HelperSecurityObservation
import io.mazewall.ffi.enforcer.networking.ConfinedDeadline
import io.mazewall.ffi.internal.RecordingCapture
import io.mazewall.ffi.internal.captureSyntheticWithSupport
import io.mazewall.ffi.memory.ManagedSegment
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.engine.LiveAbsentReason
import io.mazewall.platform.engine.LiveRead
import io.mazewall.platform.engine.LiveSetup
import io.mazewall.platform.engine.NativeEngine
import io.mazewall.platform.engine.WorkerOwner
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.lifecycle.Tid
import java.time.Duration
import java.util.concurrent.Callable
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.assertEquals
import kotlin.test.assertFails
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue

/** Standalone probes for live validation receiver retirement and unprepared transport rejections. */
internal class LiveReceiverAndStandaloneTransportProbe : ConfinedHelperRuntimeWhiteBoxHarness() {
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
                    prepareScoping(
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
                    state.closeFailure.complete(failure)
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

    internal fun receiverRetirementProbe() =
        withRuntime { fixture ->
            skipFixtureResourceClose = true
            val recording = RecordingCapture(completeCapture = true)
            val invalidations = AtomicInteger()
            recording.beforeInvalidate = { invalidations.incrementAndGet() }
            val ready = assertIs<LiveSetup.Ready<PreparedStackScoping>>(
                captureSyntheticWithSupport(fixture.runtime, fixture.reviewed, fixture.resources, recording, helperContext = fixture.endpoint.context) {},
            )
            val preparation = checkNotNull(runtimeState(fixture.runtime).scoping.preparation)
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

    internal fun standaloneTransportProbe(mode: String) {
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
            val preparation = checkNotNull(runtimeState(fixture.runtime).scoping.preparation)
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
}
