package io.mazewall.enforcer.api.execution

import io.mazewall.enforcer.api.*
import io.mazewall.enforcer.internal.execution.LiveValidationTransport
import io.mazewall.enforcer.internal.execution.OwnedDomain
import io.mazewall.enforcer.internal.execution.PreparedHelperReadPlan
import io.mazewall.enforcer.internal.execution.RuntimeWorkerContext
import io.mazewall.enforcer.internal.execution.ScopingPreparation
import io.mazewall.enforcer.internal.seccomp.BpfFilter
import io.mazewall.enforcer.internal.supervisor.ConfinedHelperControl
import io.mazewall.enforcer.internal.supervisor.ConfinedHelperPreparation
import io.mazewall.enforcer.internal.supervisor.ConfinedHelperSession
import io.mazewall.enforcer.internal.supervisor.LiveInstallationLifetime
import io.mazewall.enforcer.internal.supervisor.LiveListenerHandler
import io.mazewall.enforcer.internal.supervisor.SupervisorExecRewriteExchange
import io.mazewall.enforcer.internal.supervisor.SupervisorInstaller
import io.mazewall.enforcer.internal.supervisor.SupervisorReplyInterpreter
import io.mazewall.enforcer.internal.supervisor.TraceeDescriptorImporter
import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.enforcer.networking.ConfinedDeadline
import io.mazewall.ffi.enforcer.networking.SeccompInstallationGate
import io.mazewall.ffi.enforcer.networking.SupervisorSeccompNotifInstaller
import io.mazewall.ffi.internal.RecordingCapture
import io.mazewall.ffi.internal.captureSyntheticWithPreparation
import io.mazewall.ffi.memory.ManagedSegment
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.ffi.memory.PollFdSegment
import io.mazewall.ffi.memory.readInt
import io.mazewall.ffi.memory.writeInt
import io.mazewall.ffi.memory.writeLong
import io.mazewall.ffi.networking.ConfinedHelperControlTest
import io.mazewall.platform.engine.InvocationId
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.engine.LiveAbsentReason
import io.mazewall.platform.engine.LiveIncompleteReason
import io.mazewall.platform.engine.LiveRead
import io.mazewall.platform.engine.LiveSetup
import io.mazewall.platform.engine.LiveStaleReason
import io.mazewall.platform.engine.LiveUnsupportedReason
import io.mazewall.platform.engine.NativeEngine
import io.mazewall.platform.engine.PublicationId
import io.mazewall.platform.engine.RawSyscallOperations
import io.mazewall.platform.engine.TaskId
import io.mazewall.platform.engine.TaskLease
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.fd.retireAfter
import io.mazewall.platform.lifecycle.Deadline
import io.mazewall.platform.seccomp.daemon.SeccompSessionHandler
import io.mazewall.platform.syscall.Arch
import io.mazewall.platform.syscall.NativeArg
import java.util.concurrent.Callable
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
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
import kotlin.test.assertSame
import kotlin.test.assertTrue

/** Child-JVM probes for confined live listener handoff, frame framing, and task observation. */
internal class LiveHandshakeAndObservationProbe : ConfinedHelperRuntimeWhiteBoxHarness() {
    internal fun liveHandshakeProbe(mode: String) =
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
                        prepareScoping(
                            fixture.runtime,
                            (fixture.reviewed.document.policy as CanonicalPolicyArtifact.Worker).policy,
                            DomainLimits(1, 1),
                            assertIs<PreparedStackScoping>((captured.result as LiveSetup.Ready<*>).value),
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
                val actual = failure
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
        registerDomainThread(domain, worker)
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
                onUnsupportedUserNotif = { msg -> throw UnsupportedKernelFeatureException(msg) },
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
                check(lifetime.awaitReactorExitForTest(5000)) { "Original receiver did not physically exit" }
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
        lifetime.retire()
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
        lifetime.retire()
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
            "b6_handshake_observe_task_copy_loss" -> lifetime.retire()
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
        val observation = notificationWorkObservation(work)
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
                override fun <P : io.mazewall.ffi.IoctlPayload> ioctl(
                    fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                    command: io.mazewall.ffi.IoctlCommand<P>,
                    arg: io.mazewall.ffi.TypedSegment<P>,
                ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                    assertSame(received, fd)
                    val buffer = arg.segment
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
            val replies = SupervisorReplyInterpreter(native, received, SupervisorExecRewriteExchange(native, live.accepted))
            val actual = LiveListenerHandler(received, replies, native, liveAdmission)
            val capturedWork = AtomicReference<io.mazewall.platform.seccomp.daemon.NotificationWork>()
            val handler = object : io.mazewall.platform.seccomp.daemon.SeccompNotifHandler by actual {
                context(arena: NativeArena)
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
            SeccompSessionHandler(live.accepted, received, handler, engine = native, nanoTime = { now }).retireAfter { reactor ->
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
}
