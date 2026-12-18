package io.mazewall.enforcer.api.execution

import io.mazewall.enforcer.api.CanonicalPolicyArtifact
import io.mazewall.enforcer.api.ContainedExecutors
import io.mazewall.enforcer.api.OperationPolicyDocument
import io.mazewall.enforcer.api.Policy
import io.mazewall.enforcer.api.PolicyScope
import io.mazewall.enforcer.api.ReviewedOperationArtifact
import io.mazewall.enforcer.api.RuntimeProfile
import io.mazewall.enforcer.api.ScopingHandler
import io.mazewall.enforcer.api.StacktraceScopingPolicy
import io.mazewall.enforcer.api.TrustedPolicyReview
import io.mazewall.enforcer.api.Uncompiled
import io.mazewall.enforcer.api.WorkerPolicyBuilder
import io.mazewall.enforcer.internal.execution.ScopingPreparation
import io.mazewall.enforcer.internal.seccomp.BpfFilter
import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.internal.RealNativeEngine
import io.mazewall.ffi.internal.RecordingCapture
import io.mazewall.ffi.internal.assertActualCaptureFreezesInputs
import io.mazewall.ffi.internal.captureSynthetic
import io.mazewall.ffi.internal.captureSynthetic257
import io.mazewall.ffi.internal.captureWithMissingAgent
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.engine.LiveFailureReason
import io.mazewall.platform.engine.LiveFailureStatus
import io.mazewall.platform.engine.LiveSetup
import io.mazewall.platform.engine.NativeEngine
import io.mazewall.platform.seccomp.BpfSimulator
import io.mazewall.platform.syscall.Arch
import io.mazewall.platform.syscall.SeccompAction
import io.mazewall.platform.syscall.Syscall
import org.junit.jupiter.api.Test
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.ValueSource
import java.time.Duration
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CountDownLatch
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertSame
import kotlin.test.assertTrue

/** Zero-reflection tests for live-scoping policy validation, planner invariants, capture provenance, and settle/close behavior. */
internal class LiveScopingPolicyAndProvenanceTest : ConfinedHelperRuntimeHarness() {
    @Test
    fun `drainWinsBeforeAdmissionRejectsWithoutEffects`() =
        withRuntime { fixture ->
            assertIs<DrainReport.Complete>(fixture.runtime.drain(timeout))
            assertFailsWith<RejectedExecutionException> {
                captureWithMissingAgent(fixture.runtime, fixture.reviewed, fixture.resources)
            }
        }

    @Test
    fun `throwingAfterReserveHookAttachesOwnerBeforeQuiescence`() =
        withRuntime { fixture ->
            val recording = RecordingCapture()
            val original = OutOfMemoryError("controlled reserve boundary")
            val failure = assertFailsWith<OutOfMemoryError> {
                captureSynthetic(fixture.runtime, fixture.reviewed, fixture.resources, recording) { throw original }
            }
            assertSame(original, failure)
            fixture.runtime.drain(timeout)
            assertSame(recording.reserved.get(), recording.retiredOwner.get())
            assertEquals(2, recording.retireCalls.get())
        }

    @Test
    fun `drainWinsAfterReadyAllocationBeforePublicationKeepsOriginalsBorrowed`() =
        withRuntime { fixture ->
            val arrived = CountDownLatch(1)
            val release = CountDownLatch(1)
            val recording = RecordingCapture(completeCapture = true)
            val finished = CompletableFuture<Any>()
            val caller = Thread.ofPlatform().start {
                try {
                    finished.complete(
                        captureSynthetic(fixture.runtime, fixture.reviewed, fixture.resources, recording, {
                            arrived.countDown()
                            check(release.await(5, TimeUnit.SECONDS))
                        }, {}),
                    )
                } catch (failure: Throwable) {
                    finished.completeExceptionally(failure)
                }
            }
            try {
                assertTrue(arrived.await(5, TimeUnit.SECONDS), "pre-publication hook was not reached")
                assertIs<DrainReport.Incomplete>(fixture.runtime.drain(Duration.ofMillis(100)))
                assertEquals(0, recording.retireCalls.get())
            } finally {
                release.countDown()
                caller.join(6000)
                assertFalse(caller.isAlive)
            }
            val failure = assertIs<LiveSetup.Refused>(finished.get(5, TimeUnit.SECONDS)).failure
            assertEquals(LiveFailureReason.Shutdown, failure.reason)
            fixture.runtime.drain(timeout)
            assertSame(recording.reserved.get(), recording.retiredOwner.get())
            fixture.resources.validate()
        }

    @Test
    fun `selected log policy rejects before checked bootstrap`() = assertSelectedActionRejected(SeccompAction.ACT_LOG)

    @Test
    fun `selected notify policy rejects before checked bootstrap`() = assertSelectedActionRejected(SeccompAction.ACT_NOTIFY)

    @Test
    fun `selected kill process policy rejects before checked bootstrap`() = assertSelectedActionRejected(SeccompAction.ACT_KILL_PROCESS)

    @Test
    fun `selected kill thread policy rejects before checked bootstrap`() = assertSelectedActionRejected(SeccompAction.ACT_KILL_THREAD)

    @Test
    fun `selected trap policy rejects before checked bootstrap`() = assertSelectedActionRejected(SeccompAction.ACT_TRAP)

    @Test
    fun `selected errno policy rejects before checked bootstrap`() = assertSelectedActionRejected(SeccompAction.ACT_ERRNO())

    @Test
    fun `selected trace policy rejects before checked bootstrap`() = assertSelectedActionRejected(SeccompAction.ACT_TRACE(1))

    @ParameterizedTest
    @ValueSource(strings = ["kill", "trap", "errno", "trace", "log", "notify"])
    fun `selected default action rejects before checked bootstrap`(kind: String) =
        withRuntime { fixture ->
            val action = when (kind) {
                "kill" -> SeccompAction.ACT_KILL_PROCESS
                "trap" -> SeccompAction.ACT_TRAP
                "errno" -> SeccompAction.ACT_ERRNO()
                "trace" -> SeccompAction.ACT_TRACE(1)
                "log" -> SeccompAction.ACT_LOG
                "notify" -> SeccompAction.ACT_NOTIFY
                else -> error("unexpected action")
            }
            val base = (fixture.reviewed.document.policy as CanonicalPolicyArtifact.Worker).policy.definition
            val changed = Policy<PolicyScope.ThreadLocalOnly, Uncompiled>(base.copy(defaultAction = action, syscallActions = base.syscallActions - Syscall.OPEN))
            val document = OperationPolicyDocument(fixture.reviewed.document.binding, CanonicalPolicyArtifact.worker(RuntimeProfile.HOTSPOT_JIT, changed), emptySet(), emptyMap())
            val reviewed = ReviewedOperationArtifact.load(document.toJson(), TrustedPolicyReview("operator", document.sha256(), emptySet()), document.binding)
            val calls = AtomicInteger()
            val baselineInstalls = installs.get()
            beforeNative = { calls.incrementAndGet() }
            try {
                val failure = assertFailsWith<IllegalArgumentException> { captureWithMissingAgent(fixture.runtime, reviewed, fixture.resources) }
                assertTrue(failure.message.orEmpty().contains("Static policy"))
                assertEquals(0, calls.get())
                assertEquals(baselineInstalls, installs.get())
                fixture.resources.validate()
            } finally {
                beforeNative = {}
            }
        }

    @Test
    fun `selected explicit allow overrides denied default before checked bootstrap`() =
        withRuntime { fixture ->
            val base = (fixture.reviewed.document.policy as CanonicalPolicyArtifact.Worker).policy.definition
            val changed = Policy<PolicyScope.ThreadLocalOnly, Uncompiled>(
                base.copy(
                    defaultAction = SeccompAction.ACT_KILL_PROCESS,
                    syscallActions = base.syscallActions + (Syscall.OPEN to SeccompAction.ACT_ALLOW),
                ),
            )
            val document = OperationPolicyDocument(fixture.reviewed.document.binding, CanonicalPolicyArtifact.worker(RuntimeProfile.HOTSPOT_JIT, changed), emptySet(), emptyMap())
            val reviewed = ReviewedOperationArtifact.load(document.toJson(), TrustedPolicyReview("operator", document.sha256(), emptySet()), document.binding)
            assertIs<LiveSetup.Refused>(captureWithMissingAgent(fixture.runtime, reviewed, fixture.resources))
            fixture.resources.validate()
        }

    private fun assertSelectedActionRejected(action: SeccompAction) {
        withRuntime { fixture ->
            val policy = WorkerPolicyBuilder.denyList(RuntimeProfile.HOTSPOT_JIT).addAction(action, Syscall.OPEN).build()
            val document = OperationPolicyDocument(
                fixture.reviewed.document.binding,
                CanonicalPolicyArtifact.worker(RuntimeProfile.HOTSPOT_JIT, policy),
                emptySet(),
                emptyMap(),
            )
            val reviewed = ReviewedOperationArtifact.load(document.toJson(), TrustedPolicyReview("operator", document.sha256(), emptySet()), document.binding)
            val calls = AtomicInteger()
            val baselineInstalls = installs.get()
            beforeNative = { calls.incrementAndGet() }
            try {
                val failure = assertFailsWith<IllegalArgumentException> {
                    captureWithMissingAgent(fixture.runtime, reviewed, fixture.resources)
                }
                assertTrue(failure.message.orEmpty().contains("Static policy"))
                assertEquals(0, calls.get())
                assertEquals(baselineInstalls, installs.get())
                fixture.resources.validate()
            } finally {
                beforeNative = {}
            }
        }
    }

    @Test
    fun `live planner 257 route notifies openat and denies open and openat2`() =
        withRuntime { fixture ->
            val recording = RecordingCapture(completeCapture = true)
            val (preparation, ready) = captureSynthetic257(fixture.runtime, fixture.reviewed, fixture.resources, recording)
            try {
                val frozen = assertIs<ScopingPreparation.State.Ready>(preparation.state).frozen
                val original = (fixture.reviewed.document.policy as CanonicalPolicyArtifact.Worker).policy.definition
                val planned = ContainedExecutors.augmentForScoping(original, frozen)
                val program = BpfFilter.build(Arch.AMD64, planned).instructions

                fun verdict(syscall: Syscall) = BpfSimulator.simulate(program, syscall.numberFor(Arch.AMD64), Arch.AMD64)
                assertEquals(NativeConstants.SECCOMP_RET_USER_NOTIF, verdict(Syscall.OPENAT))
                assertEquals(NativeConstants.SECCOMP_RET_ERRNO or NativeConstants.EPERM, verdict(Syscall.OPEN))
                assertEquals(NativeConstants.SECCOMP_RET_ERRNO or NativeConstants.EPERM, verdict(Syscall.OPENAT2))
                assertEquals(original.argumentRules, planned.argumentRules)
                val baseProgram = BpfFilter.build(Arch.AMD64, original).instructions
                for ((syscall, args) in listOf(
                    Syscall.MMAP to longArrayOf(0, 0, 4, 0, 0, 0),
                    Syscall.MPROTECT to longArrayOf(0, 0, 4, 0, 0, 0),
                    Syscall.CLONE to longArrayOf(0x10000, 0, 0, 0, 0, 0),
                    Syscall.CLONE to LongArray(6),
                    Syscall.PRCTL to longArrayOf(15, 0, 0, 0, 0, 0),
                    Syscall.PRCTL to longArrayOf(0x7fffffff, 0, 0, 0, 0, 0),
                    Syscall.FUTEX to LongArray(6),
                )) {
                    val nr = syscall.numberFor(Arch.AMD64)
                    assertEquals(
                        BpfSimulator.simulate(baseProgram, nr, Arch.AMD64.audit, args),
                        BpfSimulator.simulate(program, nr, Arch.AMD64.audit, args),
                    )
                }
            } finally {
                ready.close()
            }
        }

    @Test
    fun `historySurvivesSettlementWithoutDoubleRelease`() =
        withRuntime { fixture ->
            val recording = RecordingCapture()
            val original = OutOfMemoryError("controlled construction failure")
            recording.pendingRetire.set(1)
            assertSame(
                original,
                assertFailsWith<OutOfMemoryError> {
                    captureSynthetic(fixture.runtime, fixture.reviewed, fixture.resources, recording) { throw original }
                },
            )
            val first = assertIs<DrainReport.Incomplete>(fixture.runtime.drain(timeout))
            assertSame(original, first.cleanupFailure)
            assertEquals(2, recording.retireCalls.get())
            val second = assertIs<DrainReport.Incomplete>(fixture.runtime.drain(timeout))
            assertSame(original, second.cleanupFailure)
            assertEquals(3, recording.retireCalls.get())
            fixture.runtime.drain(timeout)
            assertEquals(3, recording.retireCalls.get())
            fixture.resources.validate()
        }

    @Test
    fun `captureFreezesIdentityRoutesCorridorsAndHandlersOnce`() =
        withRuntime { fixture ->
            assertActualCaptureFreezesInputs(fixture.reviewed, fixture.resources)
        }

    @Test
    fun `staticDenyRefusesBeforeNativeBootstrap`() =
        withRuntime { fixture ->
            val policy = WorkerPolicyBuilder.denyList(RuntimeProfile.HOTSPOT_JIT).block(Syscall.OPEN).build()
            val document = OperationPolicyDocument(fixture.reviewed.binding, CanonicalPolicyArtifact.worker(RuntimeProfile.HOTSPOT_JIT, policy), emptySet(), emptyMap())
            val denied = ReviewedOperationArtifact.load(document.toJson(), TrustedPolicyReview("operator", document.sha256(), emptySet()), fixture.reviewed.binding)
            assertFailsWith<IllegalArgumentException> {
                captureWithMissingAgent(fixture.runtime, denied, fixture.resources)
            }
            fixture.resources.validate()
        }

    @Test
    fun `emptyCorridorsRefuseBeforeNativeBootstrap`() =
        withRuntime { fixture ->
            assertFailsWith<IllegalArgumentException> {
                captureWithMissingAgent(fixture.runtime, fixture.reviewed, fixture.resources, omitCorridor = true)
            }
            fixture.resources.validate()
        }

    @Test
    fun `capturedNonRealIgnoresAmbientReal`() =
        withRuntime { fixture ->
            val previous = LinuxNative.engineIdentity as NativeEngine
            try {
                LinuxNative.setEngine(RealNativeEngine)
                val failure = assertIs<LiveSetup.Refused>(captureWithMissingAgent(fixture.runtime, fixture.reviewed, fixture.resources)).failure
                assertEquals(LiveFailureStatus.Unsupported, failure.status)
                assertEquals(LiveFailureReason.RuntimeMismatch, failure.reason)
            } finally {
                LinuxNative.setEngine(previous)
            }
        }

    @Test
    fun `activeConstructionRejectsSecondAdmission`() =
        withRuntime { fixture ->
            val arrived = CountDownLatch(1)
            val release = CountDownLatch(1)
            val finished = CompletableFuture<Any>()
            val recording = RecordingCapture()
            val caller = Thread.ofPlatform().start {
                try {
                    finished.complete(
                        captureSynthetic(fixture.runtime, fixture.reviewed, fixture.resources, recording) {
                            arrived.countDown()
                            check(release.await(5, TimeUnit.SECONDS))
                        },
                    )
                } catch (failure: Throwable) {
                    finished.completeExceptionally(failure)
                }
            }
            try {
                assertTrue(arrived.await(5, TimeUnit.SECONDS))
                assertFailsWith<RejectedExecutionException> { captureWithMissingAgent(fixture.runtime, fixture.reviewed, fixture.resources) }
                assertEquals(0, recording.retireCalls.get())
            } finally {
                release.countDown()
                caller.join(6000)
                assertFalse(caller.isAlive)
            }
            assertIs<LiveSetup.Refused>(finished.get(5, TimeUnit.SECONDS))
        }

    @Test
    fun `reviewedRuntimeMismatchRejectsBeforeNativeBootstrap`() =
        withRuntime { fixture ->
            val policy = WorkerPolicyBuilder.denyList(RuntimeProfile.NATIVE_IMAGE).build()
            val document = OperationPolicyDocument(fixture.reviewed.binding, CanonicalPolicyArtifact.worker(RuntimeProfile.NATIVE_IMAGE, policy), emptySet(), emptyMap())
            val other = ReviewedOperationArtifact.load(document.toJson(), TrustedPolicyReview("operator", document.sha256(), emptySet()), fixture.reviewed.binding)
            assertFailsWith<IllegalArgumentException> {
                captureWithMissingAgent(fixture.runtime, other, fixture.resources)
            }
            fixture.resources.validate()
        }

    @Test
    fun `reserveOwnerCapabilityMismatchIsRetainedAndRejected`() =
        withRuntime { fixture ->
            val recording = RecordingCapture(completeCapture = true, wrongOwner = true)
            assertFailsWith<IllegalArgumentException> {
                captureSynthetic(fixture.runtime, fixture.reviewed, fixture.resources, recording) {}
            }
            assertIs<DrainReport.Incomplete>(fixture.runtime.drain(timeout))
            assertSame(recording.reserved.get(), recording.retiredOwner.get())
            assertEquals(2, recording.retireCalls.get())
            fixture.resources.validate()
        }

    @Test
    fun `reserveCapacityMismatchRetainsExactOwner`() =
        withRuntime { fixture ->
            val recording = RecordingCapture(completeCapture = true, wrongCapacity = true)
            assertFailsWith<IllegalArgumentException> {
                captureSynthetic(fixture.runtime, fixture.reviewed, fixture.resources, recording) {}
            }
            assertIs<DrainReport.Incomplete>(fixture.runtime.drain(timeout))
            assertSame(recording.reserved.get(), recording.retiredOwner.get())
            assertEquals(2, recording.retireCalls.get())
            fixture.resources.validate()
        }

    @Test
    fun `foreignEnrollmentRetainsExactStagingOwner`() =
        withRuntime { fixture ->
            val recording = RecordingCapture(completeCapture = true, wrongEnrollment = true)
            assertFailsWith<IllegalArgumentException> {
                captureSynthetic(fixture.runtime, fixture.reviewed, fixture.resources, recording) {}
            }
            assertIs<DrainReport.Incomplete>(fixture.runtime.drain(timeout))
            assertSame(recording.reserved.get(), recording.retiredOwner.get())
            assertEquals(2, recording.retireCalls.get())
            fixture.resources.validate()
        }

    @Test
    fun `drainWaitsForConstructionQuiescenceWithinDeadline`() =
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
            val drain = CompletableFuture<DrainReport>()
            var drainer: Thread? = null
            try {
                assertTrue(arrived.await(5, TimeUnit.SECONDS))
                drainer = Thread.ofPlatform().start { drain.complete(fixture.runtime.drain(Duration.ofSeconds(4))) }
                assertFailsWith<TimeoutException> { drain.get(100, TimeUnit.MILLISECONDS) }
                assertEquals(0, recording.retireCalls.get())
                release.countDown()
                assertIs<LiveSetup.Refused>(capture.get(5, TimeUnit.SECONDS))
                assertIs<DrainReport.Complete>(drain.get(5, TimeUnit.SECONDS))
                assertSame(recording.reserved.get(), recording.retiredOwner.get())
            } finally {
                release.countDown()
                caller.join(6000)
                drainer?.join(6000)
                assertFalse(caller.isAlive)
                assertFalse(drainer?.isAlive == true)
            }
        }

    @Test
    fun `singleRouteRejectsOppositeHandlerWithCompleteBindingMetadata`() =
        withRuntime { fixture ->
            val policy = object : StacktraceScopingPolicy {
                override val handlers: Map<Syscall, ScopingHandler> = mapOf(Syscall.OPENAT to { _, _, _ -> true })
            }
            val failure = assertFailsWith<IllegalArgumentException> {
                captureWithMissingAgent(fixture.runtime, fixture.reviewed, fixture.resources, scopingPolicy = policy)
            }
            assertEquals("Handlers must be limited to reviewed routes", failure.message)
            fixture.resources.validate()
        }

    @Test
    fun `foreignEnrollmentMembershipRetainsOriginalOwner`() =
        withRuntime { fixture ->
            val recording = RecordingCapture(completeCapture = true, wrongMembership = true)
            assertFailsWith<IllegalArgumentException> {
                captureSynthetic(fixture.runtime, fixture.reviewed, fixture.resources, recording) {}
            }
            assertIs<DrainReport.Incomplete>(fixture.runtime.drain(timeout))
            assertSame(recording.reserved.get(), recording.retiredOwner.get())
            fixture.resources.validate()
        }

    @Test
    fun `foreignSealedInstallationRetainsOriginalOwner`() =
        withRuntime { fixture ->
            val recording = RecordingCapture(completeCapture = true, wrongSealed = true)
            assertFailsWith<IllegalArgumentException> {
                captureSynthetic(fixture.runtime, fixture.reviewed, fixture.resources, recording) {}
            }
            assertIs<DrainReport.Incomplete>(fixture.runtime.drain(timeout))
            assertSame(recording.reserved.get(), recording.retiredOwner.get())
            fixture.resources.validate()
        }

    @Test
    fun `settledCloseRethrowsOriginalConstructionHistory`() =
        withRuntime { fixture ->
            val recording = RecordingCapture(completeCapture = true)
            recording.pendingRetire.set(1)
            val original = OutOfMemoryError("controlled pre-publication error")
            val wrapper = AtomicReference<PreparedStackScoping>()
            assertSame(
                original,
                assertFailsWith<OutOfMemoryError> {
                    captureSynthetic(fixture.runtime, fixture.reviewed, fixture.resources, recording, {
                        wrapper.set(assertIs<LiveSetup.Ready<PreparedStackScoping>>(it).value)
                        throw original
                    }, {})
                },
            )
            assertSame(original, assertFailsWith<IllegalStateException> { wrapper.get().close() }.cause)
            assertSame(original, assertFailsWith<OutOfMemoryError> { wrapper.get().close() })
            assertEquals(3, recording.retireCalls.get())
            fixture.resources.validate()
        }

    @Test
    fun `interruptedClosePreservesPriorHistoryAndInterruptObservation`() =
        withRuntime { fixture ->
            val recording = RecordingCapture(completeCapture = true)
            val original = IllegalStateException("controlled pre-publication history")
            val wrapper = AtomicReference<PreparedStackScoping>()
            assertSame(
                original,
                assertFailsWith<IllegalStateException> {
                    captureSynthetic(fixture.runtime, fixture.reviewed, fixture.resources, recording, {
                        wrapper.set(assertIs<LiveSetup.Ready<PreparedStackScoping>>(it).value)
                        throw original
                    }, {})
                },
            )
            val entered = CountDownLatch(1)
            val release = CountDownLatch(1)
            recording.beforeInvalidate = {
                entered.countDown()
                check(release.await(5, TimeUnit.SECONDS))
            }
            val first = CompletableFuture<Throwable>()
            val firstCaller = Thread.ofPlatform().start {
                try {
                    wrapper.get().close()
                    first.complete(AssertionError("close unexpectedly succeeded"))
                } catch (failure: Throwable) {
                    first.complete(failure)
                }
            }
            val interrupted = CompletableFuture<Pair<Throwable, Boolean>>()
            var secondCaller: Thread? = null
            try {
                assertTrue(entered.await(5, TimeUnit.SECONDS))
                secondCaller = Thread.ofPlatform().start {
                    Thread.currentThread().interrupt()
                    try {
                        wrapper.get().close()
                        interrupted.complete(AssertionError("close unexpectedly succeeded") to false)
                    } catch (failure: Throwable) {
                        interrupted.complete(failure to Thread.currentThread().isInterrupted)
                    }
                }
                val (failure, flag) = interrupted.get(5, TimeUnit.SECONDS)
                assertTrue(flag)
                assertSame(original, failure.cause)
                assertTrue(original.suppressed.any { it is InterruptedException })
            } finally {
                release.countDown()
                firstCaller.join(6000)
                secondCaller?.join(6000)
                assertFalse(firstCaller.isAlive || secondCaller?.isAlive == true)
            }
            assertSame(original, first.get(5, TimeUnit.SECONDS))
            fixture.resources.validate()
        }

    private fun assertRejectedProvenance(recording: RecordingCapture) =
        withRuntime { fixture ->
            assertFailsWith<IllegalArgumentException> { captureSynthetic(fixture.runtime, fixture.reviewed, fixture.resources, recording) {} }
            assertIs<DrainReport.Incomplete>(fixture.runtime.drain(timeout))
            assertSame(recording.reserved.get(), recording.retiredOwner.get())
            fixture.resources.validate()
        }

    @Test
    fun `extraEnrollmentClassIsRejected`() = assertRejectedProvenance(RecordingCapture(completeCapture = true, extraClass = true))

    @Test
    fun `missingEnrollmentMethodIsRejected`() = assertRejectedProvenance(RecordingCapture(completeCapture = true, missingMethod = true))

    @Test
    fun `foreignSealedProcessIsRejected`() = assertRejectedProvenance(RecordingCapture(completeCapture = true, wrongSealedProcess = true))

    @Test
    fun `foreignSealedCapacityIsRejected`() = assertRejectedProvenance(RecordingCapture(completeCapture = true, wrongSealedCapacity = true))

    @Test
    fun `secondAndSpentAdmissionRejectWithoutEffects`() =
        withRuntime { fixture ->
            assertIs<LiveSetup.Refused>(captureWithMissingAgent(fixture.runtime, fixture.reviewed, fixture.resources))
            assertFailsWith<RejectedExecutionException> {
                captureWithMissingAgent(fixture.runtime, fixture.reviewed, fixture.resources)
            }
        }

    @Test
    fun `actualProducerNonRealRefusesBeforeJniPathAndReserve`() =
        withRuntime { fixture ->
            val result = captureWithMissingAgent(fixture.runtime, fixture.reviewed, fixture.resources)
            val failure = assertIs<LiveSetup.Refused>(result).failure
            assertEquals(LiveFailureStatus.Unsupported, failure.status)
            assertEquals(LiveFailureReason.RuntimeMismatch, failure.reason)
        }
}
