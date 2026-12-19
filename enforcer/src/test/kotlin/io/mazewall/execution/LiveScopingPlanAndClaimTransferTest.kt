package io.mazewall.enforcer.api.execution

import io.mazewall.enforcer.api.*
import io.mazewall.enforcer.internal.execution.DirectResolutionCapture
import io.mazewall.enforcer.internal.execution.HelperSupportLifetime
import io.mazewall.enforcer.internal.execution.ScopingPreparation
import io.mazewall.enforcer.internal.seccomp.BpfFilter
import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.internal.RecordingCapture
import io.mazewall.ffi.internal.captureSynthetic
import io.mazewall.ffi.internal.captureSyntheticWithSupport
import io.mazewall.ffi.internal.captureWithMissingAgent
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.engine.LiveSetup
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.syscall.Arch
import io.mazewall.platform.syscall.Syscall
import org.junit.jupiter.api.Test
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
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue
import kotlin.test.fail

/** Tests and probes for live scoping plan authorization, carrier claim transfer, and native failure retention. */
internal class LiveScopingPlanAndClaimTransferTest : ConfinedHelperRuntimeWhiteBoxHarness() {
    @Test
    fun `wrong live limits refuse without consuming exact ready or resources`() =
        withRuntime { fixture ->
            val recording = RecordingCapture(completeCapture = true)
            val ready = assertIs<LiveSetup.Ready<PreparedStackScoping>>(captureSynthetic(fixture.runtime, fixture.reviewed, fixture.resources, recording) {})
            val association = checkNotNull(runtimeState(fixture.runtime).scoping.preparation)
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
            val association = checkNotNull(runtimeState(fixture.runtime).scoping.preparation)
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
                assertNull(runtimeState(fixture.runtime).scoping.preparation)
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
                assertFalse(runtimeHelperSweep(fixture.runtime).mode)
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
            val association = checkNotNull(runtimeState(fixture.runtime).scoping.preparation)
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
        val association = checkNotNull(runtimeState(fixture.runtime).scoping.preparation)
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
        val association = checkNotNull(runtimeState(fixture.runtime).scoping.preparation)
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
            val association = checkNotNull(runtimeState(fixture.runtime).scoping.preparation)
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
            val association = checkNotNull(runtimeState(fixture.runtime).scoping.preparation)
            val supportPath = fixture.support
                .single()
                .path
                .toRealPath()
            supportOpenPath.set(supportPath.toString())
            val extraPath = directory.resolve("operation.jar").toRealPath()
            val extraOpens = AtomicInteger()
            beforeSupportOpen = { path -> if (path == extraPath.toString()) extraOpens.incrementAndGet() }
            try {
                val failure = assertFails {
                    prepareScoping(
                        fixture.runtime,
                        (fixture.reviewed.document.policy as CanonicalPolicyArtifact.Worker).policy,
                        DomainLimits(1, 1),
                        ready.value,
                        scopingEffects(afterDomainCommit = {
                            val domain = assertIs<io.mazewall.enforcer.internal.execution.ScopingPreparation.State.DomainOwned>(association.state).domain
                            val capture = domainHelperCapture(domain)
                            val owner = helperCaptureOwner(capture)
                            val carrier = helperCaptureClaimCarrier(capture)
                            assertFailsWith<IllegalStateException> { capture.prepareTransfer(carrier, domain) }
                            val foreignResult = CompletableFuture<Throwable?>()
                            val foreign = Thread.ofPlatform().start {
                                foreignResult.complete(runCatching { capture.prepareTransfer(carrier, domain) }.exceptionOrNull())
                            }
                            foreign.join(6000)
                            assertFalse(foreign.isAlive)
                            assertIs<IllegalStateException>(foreignResult.get(1, TimeUnit.SECONDS))
                            assertSame(owner, helperCaptureOwner(capture))
                            assertEquals(0, supportCloseCalls.get())
                            assertFailsWith<IllegalStateException> { capture.open(extraPath) }
                        }),
                    )
                }
                assertIs<UnsupportedOperationException>(failure)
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
            val association = checkNotNull(runtimeState(fixture.runtime).scoping.preparation)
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
                val planOwner = helperPlanSupportOwner(helperPlan)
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
            val association = checkNotNull(runtimeState(fixture.runtime).scoping.preparation)
            val hook = {
                val claiming = assertIs<ScopingPreparation.State.Claiming>(association.state)
                val shell = claiming.acquisition.landlock
                val fd = preparedLandlockRuleset(shell)
                observedShell.set(shell)
                observedFd.set(checkNotNull(fd))
                throw original
            }
            try {
                val thrown = assertFails {
                    prepareScoping(
                        fixture.runtime,
                        (fixture.reviewed.document.policy as CanonicalPolicyArtifact.Worker).policy,
                        DomainLimits(1, 1),
                        ready.value,
                        scopingEffects(afterTypedStore = hook),
                    )
                }
                assertSame(original, thrown)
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
            val association = checkNotNull(runtimeState(fixture.runtime).scoping.preparation)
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
            val association = checkNotNull(runtimeState(fixture.runtime).scoping.preparation)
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
            val association = checkNotNull(runtimeState(fixture.runtime).scoping.preparation)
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
            val association = checkNotNull(runtimeState(fixture.runtime).scoping.preparation)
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
            val association = checkNotNull(runtimeState(fixture.runtime).scoping.preparation)
            if (rulesetFailure) {
                val hook = {
                    val claiming = assertIs<io.mazewall.enforcer.internal.execution.ScopingPreparation.State.Claiming>(association.state)
                    val shell = claiming.acquisition.landlock
                    val fd = preparedLandlockRuleset(shell)
                    targetRuleset.set(checkNotNull(fd))
                    rulesetCloseFailure.set(closeFailure)
                    Unit
                }
                val thrown = assertFails {
                    prepareScoping(
                        fixture.runtime,
                        (fixture.reviewed.document.policy as CanonicalPolicyArtifact.Worker).policy,
                        DomainLimits(1, 1),
                        ready.value,
                        scopingEffects(afterTypedStore = hook),
                    )
                }
                assertIs<UnsupportedOperationException>(thrown)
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
            val association = checkNotNull(runtimeState(fixture.runtime).scoping.preparation)
            assertFailsWith<UnsupportedOperationException> {
                fixture.runtime.prepare((fixture.reviewed.document.policy as CanonicalPolicyArtifact.Worker).policy, DomainLimits(1, 1), ready.value)
            }
            val domain = assertIs<io.mazewall.enforcer.internal.execution.ScopingPreparation.State.DomainOwned>(association.state).domain
            val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5)
            while (!domain.initialConfinedRetirementEnded() && System.nanoTime() < deadline) Thread.yield()
            assertTrue(domain.initialConfinedRetirementEnded())
            assertFalse(domain.retired())
            val release = domainLiveRelease(domain)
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
            val association = checkNotNull(runtimeState(fixture.runtime).scoping.preparation)
            val claimFailure = IllegalStateException("post-store claim failure")
            val closeFailure = OutOfMemoryError("actual manager ruleset close failure")
            val entered = CountDownLatch(1)
            val release = CountDownLatch(1)
            recording.beforeInvalidate = {
                entered.countDown()
                check(release.await(5, TimeUnit.SECONDS))
            }
            skipFixtureResourceClose = true
            val thrown = assertFails {
                prepareScoping(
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
            assertSame(claimFailure, thrown)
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
}
