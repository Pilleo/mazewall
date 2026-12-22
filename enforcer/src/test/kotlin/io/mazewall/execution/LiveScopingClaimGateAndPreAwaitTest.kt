package io.mazewall.enforcer.api.execution

import io.mazewall.enforcer.api.*
import io.mazewall.enforcer.internal.execution.ScopingPreparation
import io.mazewall.enforcer.internal.execution.transitionScoping
import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.internal.RecordingCapture
import io.mazewall.ffi.internal.captureSynthetic
import io.mazewall.landlock.PreparedLandlock
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.engine.LiveSetup
import io.mazewall.platform.engine.NativeEngine
import org.junit.jupiter.api.Test
import java.nio.file.Files
import java.time.Duration
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CountDownLatch
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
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
import kotlin.test.fail

/** Tests for concurrent scoping claim gates, origin provenance, interruption, and pre-await failure retention. */
internal class LiveScopingClaimGateAndPreAwaitTest : ConfinedHelperRuntimeWhiteBoxHarness() {
    @Test
    fun `concurrent close and drain observe active claim without queuing a sweep`() =
        withRuntime { fixture ->
            val recording = RecordingCapture(completeCapture = true)
            val ready = assertIs<LiveSetup.Ready<PreparedStackScoping>>(captureSynthetic(fixture.runtime, fixture.reviewed, fixture.resources, recording) {})
            val association = checkNotNull(runtimeState(fixture.runtime).scoping.preparation)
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
                    prepareScoping(
                        fixture.runtime,
                        (fixture.reviewed.document.policy as CanonicalPolicyArtifact.Worker).policy,
                        DomainLimits(1, 1),
                        ready.value,
                        scopingEffects(afterTypedStore = hook),
                    )
                    callerDone.complete(AssertionError("prepare unexpectedly returned"))
                } catch (failure: Throwable) {
                    callerDone.complete(failure)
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
            val association = checkNotNull(runtimeState(fixture.runtime).scoping.preparation)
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
            val association = checkNotNull(runtimeState(fixture.runtime).scoping.preparation)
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
                val retiring = assertIs<io.mazewall.enforcer.internal.execution.ScopingPreparation.State.Retiring>(association.state)
                assertSame(failure, retiring.progress.failure)
                assertEquals(io.mazewall.enforcer.internal.execution.ScopingPreparation.ResourceDisposition.AvailableOwned, retiring.disposition)
                assertEquals("AVAILABLE", preparedResourcesPhaseName(fixture.resources))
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
            val association = checkNotNull(runtimeState(fixture.runtime).scoping.preparation)
            val original = assertIs<ScopingPreparation.State.Ready>(association.state)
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
                    prepareScoping(fixture.runtime, policy, DomainLimits(1, 1), ready.value, scopingEffects(afterTypedStore = hook))
                    result.complete(AssertionError("prepare unexpectedly returned"))
                } catch (failure: Throwable) {
                    result.complete(failure)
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
            val before = runtimeState(fixture.runtime).nextGeneration
            val result = CompletableFuture<Throwable>()
            val caller = Thread.ofPlatform().start {
                try {
                    prepareScoping(
                        fixture.runtime,
                        worker.policy,
                        DomainLimits(1, 1),
                        ready.value,
                        scopingEffects(
                            beforePolicySnapshot = {
                                entered.countDown()
                                check(release.await(10, TimeUnit.SECONDS))
                            },
                        ),
                    )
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
            val association = checkNotNull(runtimeState(fixture.runtime).scoping.preparation)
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
                val duplicateReady =
                    ScopingPreparation.State.Ready(
                        owner = original.owner,
                        enrollment = original.enrollment,
                        sealed = original.sealed,
                        resources = original.resources,
                        frozen = original.frozen,
                        result = original.result,
                    )
                attempt(duplicateReady, shell, before + 1)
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
            val association = checkNotNull(runtimeState(fixture.runtime).scoping.preparation)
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
            val association = checkNotNull(runtimeState(fixture.runtime).scoping.preparation)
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
                assertSame(failure, retiring.progress.failure)
                assertEquals(
                    io.mazewall.enforcer.internal.execution.ScopingPreparation.ResourceDisposition.AvailableOwned,
                    retiring.disposition,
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
            val association = checkNotNull(runtimeState(fixture.runtime).scoping.preparation)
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
                    prepareScoping(
                        fixture.runtime,
                        (fixture.reviewed.document.policy as CanonicalPolicyArtifact.Worker).policy,
                        DomainLimits(1, 1),
                        ready.value,
                        scopingEffects(afterTypedStore = hook),
                    )
                    result.complete(AssertionError("prepare unexpectedly returned"))
                } catch (failure: Throwable) {
                    result.complete(failure)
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
            val association = checkNotNull(runtimeState(fixture.runtime).scoping.preparation)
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
                    prepareScoping(
                        fixture.runtime,
                        (fixture.reviewed.document.policy as CanonicalPolicyArtifact.Worker).policy,
                        DomainLimits(1, 1),
                        ready.value,
                        scopingEffects(afterDomainCommit = afterCommit),
                    )
                    callerResult.complete(AssertionError("prepare unexpectedly returned"))
                } catch (failure: Throwable) {
                    callerResult.complete(failure)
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
            val association = checkNotNull(runtimeState(fixture.runtime).scoping.preparation)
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
                    prepareScoping(fixture.runtime, (fixture.reviewed.document.policy as CanonicalPolicyArtifact.Worker).policy, DomainLimits(1, 1), ready.value, effects)
                    result.complete(AssertionError("prepare unexpectedly returned"))
                } catch (failure: Throwable) {
                    result.complete(failure)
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
                assertSame(fatal, retiring.progress.failure)
                assertEquals(
                    if (inFlight) {
                        io.mazewall.enforcer.internal.execution.ScopingPreparation.ResourceDisposition.ClaimedOwned
                    } else {
                        io.mazewall.enforcer.internal.execution.ScopingPreparation.ResourceDisposition.AvailableOwned
                    },
                    retiring.disposition,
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
            val association = checkNotNull(runtimeState(fixture.runtime).scoping.preparation)
            try {
                val thrown = assertFails {
                    prepareScoping(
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
                assertSame(original, thrown)
                assertTrue(entered.await(5, TimeUnit.SECONDS))
                val retiring = assertIs<io.mazewall.enforcer.internal.execution.ScopingPreparation.State.Retiring>(association.state)
                assertSame(original, retiring.progress.failure)
                assertNotNull(retiring.landlock)
                assertEquals(io.mazewall.enforcer.internal.execution.ScopingPreparation.ResourceDisposition.ClaimedOwned, retiring.disposition)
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
                val thrown = assertFails {
                    prepareScoping(
                        fixture.runtime,
                        (fixture.reviewed.document.policy as CanonicalPolicyArtifact.Worker).policy,
                        DomainLimits(1, 1),
                        ready.value,
                        scopingEffects(afterTypedStore = { throw original }),
                    )
                }
                assertSame(original, thrown)
                assertFalse(Thread.currentThread().isInterrupted)
                assertTrue(entered.await(5, TimeUnit.SECONDS))
                release.countDown()
                assertSame(original, assertIs<DrainReport.Incomplete>(fixture.runtime.drain(timeout)).cleanupFailure)
            } finally {
                release.countDown()
                runCatching { ready.value.close() }
            }
        }
}
