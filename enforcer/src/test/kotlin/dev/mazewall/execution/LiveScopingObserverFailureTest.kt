package dev.mazewall.enforcer.api.execution

import dev.mazewall.enforcer.api.*
import dev.mazewall.enforcer.internal.execution.ScopingObservationToken
import dev.mazewall.enforcer.internal.execution.ScopingPreparation
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.internal.RecordingCapture
import dev.mazewall.ffi.internal.captureSynthetic
import dev.mazewall.platform.engine.LiveSetup
import org.junit.jupiter.api.Test
import java.time.Duration
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.assertEquals
import kotlin.test.assertFails
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertSame
import kotlin.test.assertTrue

/** Tests for wait, post-commit, and reserved-effect observer failure preservation under live scoping. */
internal class LiveScopingObserverFailureTest : ConfinedHelperRuntimeWhiteBoxHarness() {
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
            val association = checkNotNull(runtimeState(fixture.runtime).scoping.preparation)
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
                    prepareScoping(
                        fixture.runtime,
                        (fixture.reviewed.document.policy as CanonicalPolicyArtifact.Worker).policy,
                        DomainLimits(1, 1),
                        ready.value,
                        scopingEffects(waitFailureObserver = {
                        throw observerFailure
                    }),
                    )
                    outcome.complete(AssertionError("prepare unexpectedly returned"))
                } catch (failure: Throwable) {
                    outcome.complete(failure)
                }
            }
            try {
                assertTrue(entered.await(5, TimeUnit.SECONDS))
                val thrown = outcome.get(4, TimeUnit.SECONDS)
                val claiming = assertIs<dev.mazewall.enforcer.internal.execution.ScopingPreparation.State.Claiming>(association.state)
                val timeoutFailure =
                    assertIs<java.util.concurrent.TimeoutException>(assertIs<dev.mazewall.enforcer.internal.execution.ScopingPreparation.PrepareRequest.Failed>(claiming.request).cause)
                if (fatal) {
                    assertSame(observerFailure, thrown)
                    assertTrue(thrown.suppressed.any { it === timeoutFailure })
                } else {
                    assertSame(timeoutFailure, thrown)
                    assertTrue(thrown.suppressed.any { it === observerFailure })
                }
                assertSame(if (fatal) observerFailure else timeoutFailure, claiming.history)
                val forged = dev.mazewall.enforcer.internal.execution.ScopingPreparation.evaluate(
                    claiming,
                    dev.mazewall.enforcer.internal.execution.ScopingPreparation.Event.PrepareWaitFailed(
                        dev.mazewall.enforcer.internal.execution.ScopingPreparation.WaitObservation.HistoryObservation(
                            timeoutFailure,
                            observerFailure,
                            dev.mazewall.enforcer.internal.execution.ScopingPreparation.ObservationOrigin
                                .Claim(ScopingObservationToken()),
                        ),
                    ),
                )
                assertSame(claiming, forged.state)
                assertIs<dev.mazewall.enforcer.internal.execution.ScopingPreparation.Effect.Reject>(forged.effects.single())
                assertFalse(association.claimFinished.isDone)
                release.countDown()
                association.claimFinished.get(5, TimeUnit.SECONDS)
                val domains = runtimeState(fixture.runtime).domains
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
            val association = checkNotNull(runtimeState(fixture.runtime).scoping.preparation)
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
                    prepareScoping(
                        fixture.runtime,
                        (fixture.reviewed.document.policy as CanonicalPolicyArtifact.Worker).policy,
                        DomainLimits(1, 1),
                        ready.value,
                        scopingEffects(waitFailureObserver = observer),
                    )
                    outcome.complete(AssertionError("prepare unexpectedly returned"))
                } catch (failure: Throwable) {
                    outcome.complete(failure)
                }
            }
            try {
                assertTrue(observed.await(5, TimeUnit.SECONDS))
                val owned = assertIs<dev.mazewall.enforcer.internal.execution.ScopingPreparation.State.DomainOwned>(association.state)
                val original = assertIs<UnsupportedOperationException>(owned.history)
                val first = assertIs<DrainReport.Incomplete>(fixture.runtime.drain(timeout))
                assertSame(original, first.cleanupFailure)
                val settled = assertIs<dev.mazewall.enforcer.internal.execution.ScopingPreparation.State.TransferredSettled>(association.state)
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
            val association = checkNotNull(runtimeState(fixture.runtime).scoping.preparation)
            val originalReady = assertIs<dev.mazewall.enforcer.internal.execution.ScopingPreparation.State.Ready>(association.state)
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
                    prepareScoping(
                        fixture.runtime,
                        (fixture.reviewed.document.policy as CanonicalPolicyArtifact.Worker).policy,
                        DomainLimits(1, 1),
                        ready.value,
                        scopingEffects(waitFailureObserver = waitObserver, afterDomainCommit = afterCommit),
                    )
                    outcome.complete(AssertionError("prepare unexpectedly returned"))
                } catch (failure: Throwable) {
                    outcome.complete(failure)
                }
            }
            try {
                assertTrue(committed.await(5, TimeUnit.SECONDS))
                val owned = assertIs<dev.mazewall.enforcer.internal.execution.ScopingPreparation.State.DomainOwned>(association.state)
                assertSame(originalReady.frozen, owned.domain.scoping)
                assertTrue(effectReserved.await(5, TimeUnit.SECONDS), "actual timed-out caller must reserve exact-domain failure")
                val reserved = assertIs<dev.mazewall.enforcer.internal.execution.ScopingPreparation.State.DomainOwned>(association.state)
                assertSame(owned.domain, reserved.domain)
                val timeoutFailure = assertIs<java.util.concurrent.TimeoutException>(reserved.history)
                releaseManager.countDown()
                val first = assertIs<DrainReport.Incomplete>(fixture.runtime.drain(timeout))
                assertSame(timeoutFailure, first.cleanupFailure)
                val settled = assertIs<dev.mazewall.enforcer.internal.execution.ScopingPreparation.State.TransferredSettled>(association.state)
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
            val association = checkNotNull(runtimeState(fixture.runtime).scoping.preparation)
            val originalReady = assertIs<dev.mazewall.enforcer.internal.execution.ScopingPreparation.State.Ready>(association.state)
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
                    prepareScoping(
                        fixture.runtime,
                        (fixture.reviewed.document.policy as CanonicalPolicyArtifact.Worker).policy,
                        DomainLimits(1, 1),
                        ready.value,
                        scopingEffects(waitFailureObserver = waitObserver, afterDomainCommit = afterCommit),
                    )
                    outcome.complete(AssertionError("prepare unexpectedly returned"))
                } catch (failure: Throwable) {
                    outcome.complete(failure)
                }
            }
            try {
                assertTrue(committed.await(5, TimeUnit.SECONDS))
                val owned = assertIs<dev.mazewall.enforcer.internal.execution.ScopingPreparation.State.DomainOwned>(association.state)
                assertSame(originalReady.frozen, owned.domain.scoping)
                assertTrue(effectReserved.await(5, TimeUnit.SECONDS), "actual timed-out caller must reserve exact-domain failure")
                val reserved = assertIs<dev.mazewall.enforcer.internal.execution.ScopingPreparation.State.DomainOwned>(association.state)
                assertSame(owned.domain, reserved.domain)
                val timeoutFailure = assertIs<java.util.concurrent.TimeoutException>(reserved.history)
                releaseManager.countDown()
                val first = assertIs<DrainReport.Incomplete>(fixture.runtime.drain(timeout))
                assertSame(timeoutFailure, first.cleanupFailure)
                val settled = assertIs<dev.mazewall.enforcer.internal.execution.ScopingPreparation.State.TransferredSettled>(association.state)
                assertSame(owned.domain, settled.domain)
                assertTrue(settled.domain.retired())
                assertSame(timeoutFailure, settled.history)
                assertTrue(timeoutFailure.suppressed.any { it is UnsupportedOperationException })
                val nativeCalls = recording.retireCalls.get()
                ready.value.close()
                releaseEffect.countDown()
                assertSame(observerFailure, outcome.get(5, TimeUnit.SECONDS))
                assertTrue(observerFailure.suppressed.any { it === timeoutFailure })
                val finalState = assertIs<dev.mazewall.enforcer.internal.execution.ScopingPreparation.State.TransferredSettled>(association.state)
                assertSame(observerFailure, finalState.history)
                val duplicate = dev.mazewall.enforcer.internal.execution.ScopingPreparation.evaluate(
                    finalState,
                    dev.mazewall.enforcer.internal.execution.ScopingPreparation.Event.PrepareWaitFailed(
                        dev.mazewall.enforcer.internal.execution.ScopingPreparation.WaitObservation
                            .Initial(timeoutFailure),
                    ),
                )
                assertSame(finalState, duplicate.state)
                assertTrue(duplicate.effects.isEmpty())
                val wrongOrigin = dev.mazewall.enforcer.internal.execution.ScopingPreparation.evaluate(
                    finalState,
                    dev.mazewall.enforcer.internal.execution.ScopingPreparation.Event.PrepareWaitFailed(
                        dev.mazewall.enforcer.internal.execution.ScopingPreparation.WaitObservation.HistoryObservation(
                            timeoutFailure,
                            observerFailure,
                            dev.mazewall.enforcer.internal.execution.ScopingPreparation.ObservationOrigin
                                .Claim(ScopingObservationToken()),
                        ),
                    ),
                )
                assertSame(finalState, wrongOrigin.state)
                assertIs<dev.mazewall.enforcer.internal.execution.ScopingPreparation.Effect.Reject>(wrongOrigin.effects.single())
                val cycleA = IllegalStateException("cycle A")
                val cycleB = IllegalStateException("cycle B")
                cycleA.addSuppressed(cycleB)
                cycleB.addSuppressed(cycleA)
                val cyclicState = finalState.copy(history = cycleA)
                val cyclicDuplicate = dev.mazewall.enforcer.internal.execution.ScopingPreparation.evaluate(
                    cyclicState,
                    dev.mazewall.enforcer.internal.execution.ScopingPreparation.Event.PrepareWaitFailed(
                        dev.mazewall.enforcer.internal.execution.ScopingPreparation.WaitObservation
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
            val association = checkNotNull(runtimeState(fixture.runtime).scoping.preparation)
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
                    prepareScoping(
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
                } catch (failure: Throwable) {
                    result.complete(failure)
                }
            }
            try {
                assertTrue(committed.await(5, TimeUnit.SECONDS))
                assertTrue(waitObserved.await(5, TimeUnit.SECONDS))
                releaseManager.countDown()
                association.claimFinished.get(5, TimeUnit.SECONDS)
                val owned = assertIs<dev.mazewall.enforcer.internal.execution.ScopingPreparation.State.DomainOwned>(association.state)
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
            val association = checkNotNull(runtimeState(fixture.runtime).scoping.preparation)
            val original = LinkageError("postcommit observer")
            try {
                val failure = assertFails {
                    prepareScoping(
                        fixture.runtime,
                        (fixture.reviewed.document.policy as CanonicalPolicyArtifact.Worker).policy,
                        DomainLimits(1, 1),
                        ready.value,
                        scopingEffects(afterDomainCommit = { throw original }),
                    )
                }
                assertSame(original, failure)
                val transferred = assertIs<dev.mazewall.enforcer.internal.execution.ScopingPreparation.State.DomainOwned>(association.state)
                val domain = transferred.domain
                val first = assertIs<DrainReport.Incomplete>(fixture.runtime.drain(timeout))
                assertSame(original, first.cleanupFailure)
                val settled = assertIs<dev.mazewall.enforcer.internal.execution.ScopingPreparation.State.TransferredSettled>(association.state)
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
            val association = checkNotNull(runtimeState(fixture.runtime).scoping.preparation)
            val original = assertIs<ScopingPreparation.State.Ready>(association.state)
            val otherWrapper = PreparedStackScoping(original.frozen.bootstrap)
            val policy = (fixture.reviewed.document.policy as CanonicalPolicyArtifact.Worker).policy
            val other = ManagedRuntime.open(ProcessPolicyBuilder.denyList().blockProcessCreation().build(), timeout, timeout)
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
            val association = checkNotNull(runtimeState(fixture.runtime).scoping.preparation)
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
                    prepareScoping(
                        fixture.runtime,
                        (fixture.reviewed.document.policy as CanonicalPolicyArtifact.Worker).policy,
                        DomainLimits(1, 1),
                        ready.value,
                        scopingEffects(waitFailureObserver = observer, afterDomainCommit = afterCommit),
                    )
                    outcome.complete(AssertionError("prepare unexpectedly returned"))
                } catch (failure: Throwable) {
                    outcome.complete(failure)
                }
            }
            try {
                assertTrue(committed.await(5, TimeUnit.SECONDS))
                val thrown = outcome.get(4, TimeUnit.SECONDS)
                val state = assertIs<dev.mazewall.enforcer.internal.execution.ScopingPreparation.State.DomainOwned>(association.state)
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
                val settled = assertIs<dev.mazewall.enforcer.internal.execution.ScopingPreparation.State.TransferredSettled>(association.state)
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
}
