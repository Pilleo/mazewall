package dev.mazewall.enforcer.api.execution

import dev.mazewall.enforcer.api.*
import dev.mazewall.enforcer.internal.execution.OwnedDomain
import dev.mazewall.enforcer.internal.execution.ScopingPreparation
import dev.mazewall.enforcer.internal.supervisor.ConfinedHelperPreparation
import dev.mazewall.enforcer.internal.supervisor.ConfinedHelperProtocol
import dev.mazewall.enforcer.internal.supervisor.ConfinedHelperProtocol.Frame
import dev.mazewall.enforcer.internal.supervisor.SupervisorInstaller
import dev.mazewall.ffi.enforcer.networking.ConfinedDeadline
import dev.mazewall.ffi.internal.RecordingCapture
import dev.mazewall.ffi.internal.captureSynthetic
import dev.mazewall.ffi.internal.captureSyntheticWithSupport
import dev.mazewall.platform.engine.LiveSetup
import dev.mazewall.platform.fd.retireAfter
import org.junit.jupiter.api.Test
import java.time.Duration
import java.util.concurrent.Callable
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import kotlin.test.assertEquals
import kotlin.test.assertFails
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertSame
import kotlin.test.assertTrue

/** Tests and probes for live helper session retirement and retained native outcome settlement. */
internal class LiveSessionRetirementAndNativeRetentionTest : ConfinedHelperRuntimeWhiteBoxHarness() {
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
                    helper.receiveDescriptor(deadline).retireAfter { assertEquals(capability.identity, fixture.relay.observations.observeRoot(it.handle)) }
                    helper.sendFrame(Frame.Root(ConfinedHelperProtocol.RootTag.Received, setup.binding, index, setup.deadline))
                }
                assertEquals(Frame.Root(ConfinedHelperProtocol.RootTag.Complete, setup.binding, 2, setup.deadline), helper.receiveFrame(deadline).frame)
                helper.sendFrame(Frame.Control(ConfinedHelperProtocol.ControlTag.Ready, setup.binding, setup.deadline))
                val rejected = assertIs<dev.mazewall.enforcer.internal.supervisor.ConfinedHelperRejection>(outcome.get(5, TimeUnit.SECONDS))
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
            val domainRef = AtomicReference<dev.mazewall.enforcer.internal.execution.OwnedDomain>()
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
                        prepareScoping(
                            fixture.runtime,
                            (fixture.reviewed.document.policy as CanonicalPolicyArtifact.Worker).policy,
                            DomainLimits(1, 1),
                            ready.value,
                            scopingEffects(afterDomainCommit = {
                                val association = checkNotNull(runtimeState(fixture.runtime).scoping.preparation)
                                domainRef.set(assertIs<dev.mazewall.enforcer.internal.execution.ScopingPreparation.State.DomainOwned>(association.state).domain)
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
            val thrown = assertFails {
                prepareScoping(
                    fixture.runtime,
                    (fixture.reviewed.document.policy as CanonicalPolicyArtifact.Worker).policy,
                    DomainLimits(1, 1),
                    ready.value,
                    scopingEffects(afterDomainCommit = { throw failure }),
                )
            }
            assertSame(failure, thrown)
            fixture.runtime.drain(timeout)
            assertFalse(fixture.managerThread.isAlive)
            assertEquals(0, fixture.relay.reaps.get())
        }

    internal fun liveSessionRetirementProbe(mode: String) =
        withRuntime { fixture ->
            skipFixtureResourceClose = true
            val recording = RecordingCapture(completeCapture = true)
            val ready = assertIs<LiveSetup.Ready<PreparedStackScoping>>(captureSynthetic(fixture.runtime, fixture.reviewed, fixture.resources, recording) {})
            val association = checkNotNull(runtimeState(fixture.runtime).scoping.preparation)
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
                        prepareScoping(
                            fixture.runtime,
                            (fixture.reviewed.document.policy as CanonicalPolicyArtifact.Worker).policy,
                            DomainLimits(1, 1),
                            ready.value,
                            scopingEffects(afterDomainCommit = {
                                val domain = assertIs<dev.mazewall.enforcer.internal.execution.ScopingPreparation.State.DomainOwned>(association.state).domain
                                val plan = domainHelperPlan(domain)
                                val prepared = dev.mazewall.enforcer.internal.supervisor.SupervisorInstaller.prepareConfinedHelper(
                                    plan,
                                    fixture.endpoint.context,
                                    fixture.resources.native,
                                    ConfinedDeadline.mint(fixture.relay.native) { 5_000_000_000 },
                                    retain = { session -> setDomainHelperSession(domain, session) },
                                    observations = observations(parent = true),
                                )
                                assertIs<dev.mazewall.enforcer.internal.supervisor.ConfinedHelperPreparation.Ready>(prepared)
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
                    helper.receiveDescriptor(deadline).retireAfter { assertEquals(capability.identity, fixture.relay.observations.observeRoot(it.handle)) }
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
            assertNotNull(outcome.get(2, TimeUnit.SECONDS))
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
        assertFailsWith<IllegalStateException> { plan.retire() }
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
        expected: dev.mazewall.platform.engine.LiveCompletion,
    ) {
        val association = checkNotNull(runtimeState(fixture.runtime).scoping.preparation)
        val state = assertIs<ScopingPreparation.State.Retiring>(association.state)
        assertSame(expected, state.progress.nativeOutcome, "actual native outcome was not retained")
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
            val association = checkNotNull(runtimeState(fixture.runtime).scoping.preparation)
            val retiring = assertIs<ScopingPreparation.State.Retiring>(association.state)
            val target = assertIs<ScopingPreparation.RetirementTarget.ConstructionOnly>(retiring.target)
            assertSame(preallocated.get(), target.result)
            val wrapper = assertIs<PreparedStackScoping>(assertIs<LiveSetup.Ready<*>>(preallocated.get()).value)
            assertTrue(wrapper.wrapsBootstrapForTest(target.frozen?.bootstrap))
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
                val association = checkNotNull(runtimeState(fixture.runtime).scoping.preparation)
                val readyState = assertIs<ScopingPreparation.State.Ready>(association.state)
                assertSame(actualReady.get(), readyState.result)
                val wrapper = assertIs<PreparedStackScoping>(assertIs<LiveSetup.Ready<*>>(actualReady.get()).value)
                assertTrue(wrapper.wrapsBootstrapForTest(readyState.frozen.bootstrap))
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
}
