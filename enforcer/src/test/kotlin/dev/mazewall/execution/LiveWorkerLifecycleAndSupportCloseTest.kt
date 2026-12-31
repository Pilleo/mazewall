package dev.mazewall.enforcer.api.execution

import dev.mazewall.enforcer.api.CanonicalPolicyArtifact
import dev.mazewall.enforcer.internal.execution.OwnedDomain
import dev.mazewall.enforcer.internal.execution.ReviewedHelperSupport
import dev.mazewall.enforcer.internal.supervisor.ConfinedHelperProtocol
import dev.mazewall.enforcer.internal.supervisor.ConfinedHelperProtocol.Frame
import dev.mazewall.enforcer.internal.supervisor.ConfinedHelperRejection
import dev.mazewall.ffi.enforcer.networking.ConfinedDeadline
import dev.mazewall.ffi.internal.RecordingCapture
import dev.mazewall.ffi.internal.captureSyntheticWithSupport
import dev.mazewall.platform.engine.LiveCompletion
import dev.mazewall.platform.engine.LivePendingReason
import dev.mazewall.platform.engine.LiveSetup
import dev.mazewall.platform.fd.NativeCloseFailure
import dev.mazewall.platform.fd.retireAfter
import dev.mazewall.platform.seccomp.daemon.SeccompCleanupOutcome
import org.junit.jupiter.api.Test
import java.nio.file.Files
import java.nio.file.Path
import java.security.MessageDigest
import java.time.Duration
import java.util.HexFormat
import java.util.concurrent.Callable
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CountDownLatch
import java.util.concurrent.ExecutionException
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

/** Zero-reflection tests and child-JVM probes for live-worker lifecycle and helper support close settlement. */
internal class LiveWorkerLifecycleAndSupportCloseTest : ConfinedHelperRuntimeHarness() {
    @Test
    fun `reserved live registration remains counted across drain until worker joins`() =
        withRuntime(canonical = true) { fixture ->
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
            recording.beforeRegister = {
                entered.countDown()
                check(release.await(5, TimeUnit.SECONDS))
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
            try {
                completeLiveRelaySetup(fixture)
                assertTrue(entered.await(5, TimeUnit.SECONDS))
                assertIs<DrainReport.Incomplete>(fixture.runtime.drain(Duration.ofMillis(100)))
                assertFalse(fixture.helperPhysicallyRetired())
                assertEquals(1, recording.registerCalls.get())
                assertEquals(0, recording.workerRetireCalls.get())
                assertEquals(0, recording.retireCalls.get())
                assertEquals(0, fixture.relay.reaps.get())
                fixture.resources.validate()
                assertEquals(1, installs.get())
            } finally {
                release.countDown()
                caller.join(6000)
            }
            assertFalse(caller.isAlive)
            assertNotNull(outcome.get(1, TimeUnit.SECONDS))
            fixture.runtime.drain(timeout)
            assertEquals(1, recording.workerRetireCalls.get())
            assertFalse(recording.workerThread.get().isAlive)
            assertTrue(recording.lifecycle.indexOf("worker") < recording.lifecycle.indexOf("installation"))
            assertEquals(1, fixture.relay.reaps.get())
        }

    @Test
    fun `drain before live worker prestart prevents registration`() =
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
            val checks = AtomicInteger()
            beforePeerCredentials = {
                if (Thread.currentThread() === fixture.managerThread && checks.incrementAndGet() == 2) {
                    entered.countDown()
                    check(release.await(5, TimeUnit.SECONDS))
                }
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
            try {
                completeLiveRelaySetup(fixture)
                assertTrue(entered.await(5, TimeUnit.SECONDS))
                assertIs<DrainReport.Incomplete>(fixture.runtime.drain(Duration.ofMillis(100)))
                assertEquals(0, recording.registerCalls.get())
                assertEquals(0, recording.retireCalls.get())
                fixture.resources.validate()
                assertEquals(1, installs.get())
            } finally {
                beforePeerCredentials = {}
                release.countDown()
                caller.join(6000)
            }
            assertFalse(caller.isAlive)
            assertNotNull(outcome.get(1, TimeUnit.SECONDS))
            fixture.runtime.drain(timeout)
            assertEquals(0, recording.registerCalls.get())
            assertEquals(0, recording.workerRetireCalls.get())
            assertEquals(1, installs.get())
        }

    internal fun refusedWorkerRegistrationProbe(wrongIdentity: Boolean) =
        withRuntime { fixture ->
            skipFixtureResourceClose = true
            val recording = RecordingCapture(completeCapture = true)
            recording.refuseRegister.set(!wrongIdentity)
            recording.wrongWorkerTid.set(wrongIdentity)
            val ready = assertIs<LiveSetup.Ready<PreparedStackScoping>>(
                captureSyntheticWithSupport(
                    fixture.runtime,
                    fixture.reviewed,
                    fixture.resources,
                    recording,
                    helperContext = fixture.endpoint.context,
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
                completeLiveRelaySetup(fixture)
                assertNotNull(outcome.get(5, TimeUnit.SECONDS))
                val first = assertIs<DrainReport.Incomplete>(fixture.runtime.drain(timeout))
                val failure = assertNotNull(first.cleanupFailure)
                assertEquals(1, recording.registerCalls.get())
                if (wrongIdentity) assertNotNull(recording.workerOwner.get()) else assertNull(recording.workerOwner.get())
                assertEquals(1, recording.recoverWorkerCalls.get())
                assertEquals(0, recording.workerRetireCalls.get())
                assertFalse(recording.lifecycle.contains("installation"))
                assertEquals(0, fixture.relay.reaps.get())
                fixture.resources.validate()
                val second = assertIs<DrainReport.Incomplete>(fixture.runtime.drain(timeout))
                assertSame(failure, second.cleanupFailure)
                assertEquals(1, recording.registerCalls.get())
                assertEquals(1, recording.recoverWorkerCalls.get())
                assertEquals(0, recording.workerRetireCalls.get())
                assertEquals(1, installs.get())
            } finally {
                caller.join(6000)
                assertFalse(caller.isAlive)
            }
        }

    internal fun workerRetirementIncompleteProbe(mode: String) =
        withRuntime(canonical = true) { fixture ->
            skipFixtureResourceClose = true
            val recording = RecordingCapture(completeCapture = true)
            recording.workerRetirement.set(
                if (mode == "worker_retire_pending") {
                    LiveCompletion.Pending(LivePendingReason.NotPhysicallyRetired)
                } else {
                    recording.refusedOutcome
                },
            )
            val ready = assertIs<LiveSetup.Ready<PreparedStackScoping>>(
                captureSyntheticWithSupport(
                    fixture.runtime,
                    fixture.reviewed,
                    fixture.resources,
                    recording,
                    helperContext = fixture.endpoint.context,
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
                completeLiveRelaySetup(fixture)
                assertIs<UnsupportedOperationException>(outcome.get(5, TimeUnit.SECONDS))
                assertIs<DrainReport.Incomplete>(fixture.runtime.drain(timeout))
                assertFalse(fixture.helperPhysicallyRetired())
                assertEquals(1, recording.registerCalls.get())
                assertEquals(1, recording.workerRetireCalls.get())
                assertFalse(recording.workerThread.get().isAlive)
                assertFalse(recording.lifecycle.contains("installation"))
                assertEquals(0, fixture.relay.reaps.get())
                fixture.resources.validate()
                assertIs<DrainReport.Incomplete>(fixture.runtime.drain(timeout))
                assertEquals(1, recording.workerRetireCalls.get())
                assertEquals(0, fixture.relay.reaps.get())
                fixture.resources.validate()
            } finally {
                caller.join(6000)
                assertFalse(caller.isAlive)
            }
        }

    @Test
    fun `fatal live registration after attachment recovers exact worker after join`() =
        withRuntime { fixture ->
            val recording = RecordingCapture(completeCapture = true)
            val fatal = AssertionError("controlled post-attachment failure")
            recording.afterRegisterFailure.set(fatal)
            val ready = assertIs<LiveSetup.Ready<PreparedStackScoping>>(
                captureSyntheticWithSupport(
                    fixture.runtime,
                    fixture.reviewed,
                    fixture.resources,
                    recording,
                    helperContext = fixture.endpoint.context,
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
                completeLiveRelaySetup(fixture)
                assertSame(fatal, outcome.get(5, TimeUnit.SECONDS))
                fixture.runtime.drain(timeout)
                assertEquals(1, recording.registerCalls.get())
                assertNotNull(recording.workerOwner.get())
                assertEquals(1, recording.recoverWorkerCalls.get())
                assertEquals(1, recording.workerRetireCalls.get())
                assertFalse(recording.workerThread.get().isAlive)
                assertTrue(recording.lifecycle.indexOf("worker") < recording.lifecycle.indexOf("installation"))
                assertEquals(1, fixture.relay.reaps.get())
                assertEquals(1, installs.get())
            } finally {
                caller.join(6000)
                assertFalse(caller.isAlive)
            }
        }

    @Test
    fun `transferred live plan rejects Ready for another binding before worker startup`() =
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
                val deadline = ConfinedDeadline.mint(fixture.relay.native) { 5_000_000_000 }
                val helper = fixture.relay.helper
                val setup = assertIs<Frame.Setup>(helper.receiveFrame(deadline).frame)
                helper.sendFrame(Frame.Control(ConfinedHelperProtocol.ControlTag.SetupAccepted, setup.binding, setup.deadline))
                setup.manifest.capabilities.forEachIndexed { index, capability ->
                    assertEquals(Frame.Root(ConfinedHelperProtocol.RootTag.Offer, setup.binding, index, setup.deadline), helper.receiveFrame(deadline).frame)
                    helper.sendFrame(Frame.Root(ConfinedHelperProtocol.RootTag.Expected, setup.binding, index, setup.deadline))
                    helper.receiveDescriptor(deadline).retireAfter { assertEquals(capability.identity, fixture.relay.observations.observeRoot(it.handle)) }
                    helper.sendFrame(Frame.Root(ConfinedHelperProtocol.RootTag.Received, setup.binding, index, setup.deadline))
                }
                assertEquals(Frame.Root(ConfinedHelperProtocol.RootTag.Complete, setup.binding, 2, setup.deadline), helper.receiveFrame(deadline).frame)
                val wrong = setup.binding.copy(manifestDigest = "0".repeat(64))
                helper.sendFrame(Frame.Control(ConfinedHelperProtocol.ControlTag.Ready, wrong, setup.deadline))
                assertIs<ConfinedHelperRejection>(outcome.get(5, TimeUnit.SECONDS))
                assertEquals(1, installs.get(), "wrong Ready must not start a worker")
            } finally {
                caller.join(6000)
                assertFalse(caller.isAlive)
            }
        }

    private data class SupportCloseSpec(
        val multiple: Boolean,
        val postCapture: Boolean,
        val interruptRetry: Boolean,
        val thrown: Throwable?,
    )

    private fun parseSupportCloseSpec(mode: String): SupportCloseSpec {
        val thrown = when (mode) {
            "error", "postcapture", "multiple", "live_multiple" -> null
            "throw" -> IllegalStateException("controlled support close throw")
            "fatal" -> LinkageError("controlled support close fatal")
            "interrupt" -> InterruptedException("controlled support close interrupt")
            else -> error("Unknown support close probe")
        }
        return SupportCloseSpec(
            multiple = mode == "multiple" || mode == "live_multiple",
            postCapture = mode == "postcapture" || mode == "interrupt",
            interruptRetry = mode == "interrupt",
            thrown = thrown,
        )
    }

    private fun triggerPreCaptureSupportCloseFailure(
        f: RuntimeFixture,
        liveMultiple: Boolean,
        multiple: Boolean,
        secondSupport: Path,
    ) {
        val incorrect = if (multiple) {
            f.support + ReviewedHelperSupport(secondSupport, "0".repeat(64))
        } else {
            f.support.map { it.copy(sha256 = "0".repeat(64)) }
        }
        val failure = if (liveMultiple) {
            val recording = RecordingCapture(completeCapture = true)
            val ready = assertIs<LiveSetup.Ready<PreparedStackScoping>>(
                captureSyntheticWithSupport(f.runtime, f.reviewed, f.resources, recording, helperSupport = incorrect) {},
            )
            assertFails {
                f.runtime.prepare((f.reviewed.document.policy as CanonicalPolicyArtifact.Worker).policy, DomainLimits(1, 1), ready.value)
            }
        } else {
            assertFails { f.prepare(incorrect) }
        }
        assertTrue(failure.message.orEmpty().contains("reviewed bytes"), failure.toString())
    }

    private fun assertMultipleSupportCloseOrder() {
        assertEquals(1, otherSupportCloseCalls.get())
        assertTrue(otherSupportCloseSucceeded.get())
        assertEquals(listOf("target", "other"), supportCloseOrder.toList())
    }

    private fun assertInterruptedSupportCloseRetry(
        f: RuntimeFixture,
        domain: OwnedDomain,
        thrown: Throwable?,
    ) {
        assertTrue(domain.initialConfinedRetirementEnded())
        val observation = CompletableFuture<Pair<Throwable?, Boolean>>()
        val retry = Thread.ofPlatform().start {
            val problem = runCatching {
                domain.retryConfinedRetirement(ConfinedDeadline.mint(f.relay.native) { 5_000_000_000 })
            }.exceptionOrNull()
            observation.complete(problem to Thread.currentThread().isInterrupted)
        }
        retry.join(6000)
        assertFalse(retry.isAlive)
        val observed = observation.get(1, TimeUnit.SECONDS)
        assertSame(thrown, observed.first)
        assertFalse(observed.second, "historical interruption must not interrupt a later cleanup actor")
    }

    internal fun failedSupportCloseProbe(mode: String) =
        withRuntime { f ->
            skipFixtureResourceClose = true
            val spec = parseSupportCloseSpec(mode)
            val firstSupport = f.support
                .single()
                .path
                .toRealPath()
            val secondSupport = directory.resolve("operation.jar").toRealPath()
            if (spec.multiple) {
                otherSupportOpenPath.set(firstSupport.toString())
                supportOpenPath.set(secondSupport.toString())
            } else {
                supportOpenPath.set(firstSupport.toString())
            }
            val domain = if (spec.postCapture) {
                f.startPreparation()
                f.completeSetup().resource
            } else {
                null
            }
            if (spec.thrown == null) injectSupportCloseError.set(true) else supportCloseThrow.set(spec.thrown)
            if (domain == null) {
                triggerPreCaptureSupportCloseFailure(f, mode == "live_multiple", spec.multiple, secondSupport)
            }
            val first = assertIs<DrainReport.Incomplete>(f.runtime.drain(timeout))
            assertFalse(injectSupportCloseError.get(), "target support close was not injected")
            assertEquals(null, supportCloseThrow.get(), "target support throw was not injected")
            assertEquals(1, supportCloseCalls.get())
            if (spec.multiple) assertMultipleSupportCloseOrder()
            val cleanup = assertNotNull(first.cleanupFailure)
            if (spec.thrown is Error) assertSame(spec.thrown, cleanup)
            assertTrue(cleanup.toString().contains("close") || cleanup.suppressed.any { it.toString().contains("close") }, cleanup.toString())
            assertTrue(f.managerThread.isAlive, "unknown support close must keep its manager counted")
            f.resources.validate()
            if (spec.interruptRetry) assertInterruptedSupportCloseRetry(f, checkNotNull(domain), spec.thrown)
            assertIs<DrainReport.Incomplete>(f.runtime.drain(timeout))
            assertEquals(1, supportCloseCalls.get())
            if (spec.multiple) assertMultipleSupportCloseOrder()
            f.resources.validate()
        }

    @Test
    fun `drain waits for in flight second support open before closing first owner`() =
        withRuntime { f ->
            val firstPath = f.support
                .single()
                .path
                .toRealPath()
            val secondPath = directory.resolve("operation.jar").toRealPath()
            val secondDigest = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(secondPath)))
            val arrived = CountDownLatch(1)
            val release = CountDownLatch(1)
            val result = CompletableFuture<Throwable?>()
            supportOpenPath.set(firstPath.toString())
            beforeSupportOpen = { path ->
                if (path == secondPath.toString()) {
                    arrived.countDown()
                    check(release.await(5, TimeUnit.SECONDS))
                }
            }
            val caller = Thread.ofPlatform().start {
                result.complete(runCatching { f.prepare(f.support + ReviewedHelperSupport(secondPath, secondDigest)) }.exceptionOrNull())
            }
            try {
                assertTrue(arrived.await(5, TimeUnit.SECONDS))
                assertTrue(supportFd.get() >= 0)
                assertIs<DrainReport.Incomplete>(f.runtime.drain(Duration.ofMillis(100)))
                assertEquals(0, supportCloseCalls.get())
            } finally {
                release.countDown()
                caller.join(6000)
                beforeSupportOpen = {}
            }
            assertFalse(caller.isAlive)
            assertNotNull(result.get(1, TimeUnit.SECONDS))
            f.runtime.drain(timeout)
            assertEquals(1, supportCloseCalls.get())
            assertEquals(1, installs.get())
        }

    @Test
    fun `live carrier retains in flight support until drain can retire both pins`() =
        withRuntime { fixture ->
            val firstPath = fixture.support
                .single()
                .path
                .toRealPath()
            val secondPath = directory.resolve("operation.jar").toRealPath()
            val secondDigest = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(secondPath)))
            val recording = RecordingCapture(completeCapture = true)
            val support = fixture.support + ReviewedHelperSupport(secondPath, secondDigest)
            val ready = assertIs<LiveSetup.Ready<PreparedStackScoping>>(captureSyntheticWithSupport(fixture.runtime, fixture.reviewed, fixture.resources, recording, helperSupport = support) {})
            val arrived = CountDownLatch(1)
            val release = CountDownLatch(1)
            val result = CompletableFuture<Throwable?>()
            supportOpenPath.set(firstPath.toString())
            otherSupportOpenPath.set(secondPath.toString())
            beforeSupportOpen = { path ->
                if (path == secondPath.toString()) {
                    arrived.countDown()
                    check(release.await(5, TimeUnit.SECONDS))
                }
            }
            val caller = Thread.ofPlatform().start {
                result.complete(
                    runCatching {
                        fixture.runtime.prepare((fixture.reviewed.document.policy as CanonicalPolicyArtifact.Worker).policy, DomainLimits(1, 1), ready.value)
                    }.exceptionOrNull(),
                )
            }
            try {
                assertTrue(arrived.await(5, TimeUnit.SECONDS))
                assertTrue(supportFd.get() >= 0)
                assertIs<DrainReport.Incomplete>(fixture.runtime.drain(Duration.ofMillis(100)))
                assertEquals(0, supportCloseCalls.get())
                assertEquals(0, otherSupportCloseCalls.get())
                fixture.resources.validate()
            } finally {
                release.countDown()
                caller.join(6000)
                beforeSupportOpen = {}
            }
            assertFalse(caller.isAlive)
            assertNotNull(result.get(1, TimeUnit.SECONDS))
            val drained = assertIs<DrainReport.Incomplete>(fixture.runtime.drain(timeout))
            assertNotNull(drained.cleanupFailure)
            assertFalse(fixture.managerThread.isAlive)
            assertFails { fixture.resources.validate() }
            assertEquals(1, supportCloseCalls.get())
            assertEquals(1, otherSupportCloseCalls.get())
            assertTrue(otherSupportCloseSucceeded.get())
            assertEquals(listOf("other", "target"), supportCloseOrder.toList())
        }

    @Test
    fun `terminal accepted socket close failure permits later runtime retirement without native reclose`() =
        withRuntime { f ->
            val terminal = NativeCloseFailure("controlled terminal accepted close")
            val closes = AtomicInteger()
            f.endpoint.afterSocketClose = { fd ->
                if (fd === f.endpoint.firstAccepted.getNow(null)) {
                    closes.incrementAndGet()
                    throw terminal
                }
            }
            f.startPreparation()
            val cap = ConfinedDeadline.mint(f.relay.native) { 5_000_000_000 }
            val helper = f.relay.helper
            val setup = assertIs<Frame.Setup>(helper.receiveFrame(cap).frame)
            helper.sendFrame(Frame.Control(ConfinedHelperProtocol.ControlTag.Ready, setup.binding, setup.deadline))
            assertFailsWith<ExecutionException> { f.prepared.get(3, TimeUnit.SECONDS) }
            val disposed = assertIs<SeccompCleanupOutcome.Incomplete>(f.endpoint.firstCleanup.get(2, TimeUnit.SECONDS))
            assertEquals(emptyList(), disposed.retryableOwnership)
            assertSame(terminal, disposed.failures.single())
            val first = assertIs<DrainReport.Incomplete>(f.runtime.drain(timeout))
            val failure = assertNotNull(first.cleanupFailure)
            assertTrue(f.managerThread.isAlive)
            f.resources.validate()
            val second = assertIs<DrainReport.Incomplete>(f.runtime.drain(timeout))
            assertSame(failure, second.cleanupFailure)
            assertEquals(0, second.liveWorkers)
            assertFalse(f.managerThread.isAlive)
            assertFails { f.resources.validate() }
            assertEquals(1, closes.get())
            assertEquals(second, f.runtime.drain(timeout))
            assertEquals(1, closes.get())
            assertEquals(1, installs.get())
        }

    @Test
    fun `actual drain retains failed helper retirement then retries on the same manager and retains original failure`() =
        withRuntime { f ->
            f.startPreparation()
            val domain = f.completeSetup()
            val worker = f.runtime
                .submit(domain, Callable { Thread.currentThread() })
                .result()
                .toCompletableFuture()
                .get(2, TimeUnit.SECONDS)
            val initial = Thread.getAllStackTraces().keys.single { it.name.endsWith("resource-retirement") && it.isAlive }
            f.relay.failReap.set(true)
            val first = assertIs<DrainReport.Incomplete>(f.runtime.drain(timeout))
            val firstFailure = assertNotNull(first.cleanupFailure)
            assertFalse(worker.isAlive)
            assertFalse(initial.isAlive)
            assertTrue(f.managerThread.isAlive)
            f.resources.validate()
            val grants = f.resources.resources.grants
            assertTrue(grants.all { it.path.descriptor.isLiveForIo() })
            f.relay.failReap.set(false)
            val second = assertIs<DrainReport.Incomplete>(f.runtime.drain(timeout))
            assertSame(firstFailure, second.cleanupFailure)
            assertEquals(0, second.liveWorkers)
            assertFalse(f.managerThread.isAlive)
            assertFails { f.resources.validate() }
            val reaps = f.relay.reaps.get()
            assertEquals(second, f.runtime.drain(timeout))
            assertEquals(reaps, f.relay.reaps.get())
            assertFalse(worker.isAlive || initial.isAlive || f.managerThread.isAlive)
        }
}
