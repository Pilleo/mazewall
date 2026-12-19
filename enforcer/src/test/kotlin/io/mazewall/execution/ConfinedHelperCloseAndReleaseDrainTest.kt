package io.mazewall.enforcer.api.execution

import io.mazewall.enforcer.api.*
import io.mazewall.enforcer.internal.execution.ScopingPreparation
import io.mazewall.ffi.internal.RecordingCapture
import io.mazewall.ffi.internal.captureSynthetic
import io.mazewall.ffi.internal.captureWithMissingAgent
import io.mazewall.platform.engine.LiveFailureReason
import io.mazewall.platform.engine.LiveSetup
import io.mazewall.platform.syscall.Syscall
import org.junit.jupiter.api.Test
import java.time.Duration
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.assertEquals
import kotlin.test.assertFails
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertSame
import kotlin.test.assertTrue

/** Tests for prepared close, release snapshots, producer getter failures, and shared concurrent drains. */
internal class ConfinedHelperCloseAndReleaseDrainTest : ConfinedHelperRuntimeWhiteBoxHarness() {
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
            val association = checkNotNull(runtimeState(fixture.runtime).scoping.preparation)
            val entered = CountDownLatch(1)
            val release = CountDownLatch(1)
            val claimFailure = IllegalStateException("post-store claim failure before release")
            val waitFailure = LinkageError("late wait failure during native release")
            recording.beforeInvalidate = {
                entered.countDown()
                check(release.await(5, TimeUnit.SECONDS))
            }
            try {
                val thrown = assertFails {
                    prepareScoping(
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
                assertSame(waitFailure, thrown)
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
            val association = checkNotNull(runtimeState(fixture.runtime).scoping.preparation)
            val entered = CountDownLatch(1)
            val release = CountDownLatch(1)
            val claimFailure = IllegalStateException("post-store claim failure before release")
            val waitFailure = LinkageError("late wait failure during native release")
            recording.beforeInvalidate = {
                entered.countDown()
                check(release.await(5, TimeUnit.SECONDS))
            }
            try {
                val thrown = assertFails {
                    prepareScoping(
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
                assertSame(waitFailure, thrown)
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
                one = startDrain(first)
                two = startDrain(second)
                val until = System.nanoTime() + TimeUnit.SECONDS.toNanos(3)
                while (synchronized(lock) { legacyControlParticipants(control) } < 2 && System.nanoTime() < until && !first.isDone && !second.isDone) {
                    Thread.yield()
                }
                assertFalse(first.isDone || second.isDone, "A drain exited before both callers joined")
                assertEquals(
                    2,
                    synchronized(lock) { legacyControlParticipants(control) },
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
}
