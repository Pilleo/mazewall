package dev.mazewall.enforcer.api.execution

import dev.mazewall.enforcer.api.ContainmentViolationException
import dev.mazewall.enforcer.api.DefaultStacktraceScopingPolicy
import dev.mazewall.enforcer.api.InstallationEnvironment
import dev.mazewall.enforcer.api.MockNativeEngine
import dev.mazewall.enforcer.api.MockProcess
import dev.mazewall.enforcer.api.MockProcessLauncher
import dev.mazewall.enforcer.api.MockSocketManager
import dev.mazewall.enforcer.api.PartialInstallationException
import dev.mazewall.enforcer.api.Policy
import dev.mazewall.enforcer.api.ProcessPolicyBuilder
import dev.mazewall.enforcer.internal.execution.FrozenStackScoping
import dev.mazewall.enforcer.internal.execution.OwnedDomain
import dev.mazewall.enforcer.internal.execution.RuntimeWorkerContext
import dev.mazewall.enforcer.internal.supervisor.SupervisorDaemon
import dev.mazewall.enforcer.internal.supervisor.SupervisorDaemonManager
import dev.mazewall.ffi.internal.OwnedStackScopingPackagedBridge
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.lifecycle.Deadline
import dev.mazewall.platform.syscall.PrctlCommand
import org.junit.jupiter.api.Assertions.assertTimeoutPreemptively
import org.junit.jupiter.api.Test
import java.nio.file.AccessDeniedException
import java.time.Duration
import java.util.concurrent.Callable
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
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue

class OwnedRuntimeLifecycleAndAcquisitionTest : OwnedRuntimeTestBase() {
    @Test
    fun `canonical synchronous entry nests inline on the exact active worker`() {
        open().use { runtime ->
            val domain = runtime.prepare(policy(), DomainLimits(1, 1))
            assertEquals(
                42,
                domain.call(
                    Callable {
                        val worker = Thread.currentThread()
                        checkNotNull(
                            dev.mazewall.enforcer.api.execution.InProcessDomain
                            .currentInvocationEvidence(),
                        )
                        domain.call(
                            Callable {
                                assertTrue(Thread.currentThread() === worker)
                                42
                            },
                        )
                    },
                ),
            )
            assertNull(
                dev.mazewall.enforcer.api.execution.InProcessDomain
                .currentInvocationEvidence(),
            )
        }
    }

    @Test
    fun `caught nested containment failure remains unsuccessful and evidence is not reused`() {
        open().use { runtime ->
            // Result delivery precedes admission release; queue the follow-up on the same worker.
            val domain = runtime.prepare(policy(), DomainLimits(1, 2))
            assertFailsWith<ContainmentViolationException> {
                domain.call(
                    Callable {
                        assertFailsWith<ContainmentViolationException> {
                            domain.call(Callable<Int> { throw AccessDeniedException("private-resource") })
                        }
                        assertTrue(
                            dev.mazewall.enforcer.api.execution.InProcessDomain
                            .currentInvocationEvidence()
                            ?.observedFailure is ContainmentViolationException,
                        )
                        42
                    },
                )
            }
            assertEquals(
                43,
                domain.call(
                    Callable {
                        assertNull(
                            dev.mazewall.enforcer.api.execution.InProcessDomain
                            .currentInvocationEvidence()
                            ?.observedFailure,
                        )
                        43
                    },
                ),
            )
        }
    }

    @Test
    fun `different prepared domain cannot run inline or widen a caught transition`() {
        open().use { runtime ->
            val first = runtime.prepare(policy(), DomainLimits(1, 1))
            val second = runtime.prepare(policy(), DomainLimits(1, 1))
            val entered = AtomicInteger()
            assertFailsWith<ExecutionTransitionException> {
                first.call(
                    Callable {
                        assertFailsWith<ExecutionTransitionException> {
                            second.call(Callable { entered.incrementAndGet() })
                        }
                        42
                    },
                )
            }
            assertEquals(0, entered.get())
        }
    }

    @Test
    fun `open fails closed on HotSpot when baseline denies executable mappings`() {
        var opened: ManagedRuntime? = null
        try {
            assertFailsWith<UnsupportedOperationException> {
                ManagedRuntime
                    .open(
                        ProcessPolicyBuilder
                    .denyList()
                    .blockProcessCreation()
                    .denyExecutableMappings()
                    .build(),
                        timeout,
                        timeout,
                    ).also { opened = it }
            }
        } finally {
            opened?.close()
        }
    }

    @Test
    fun `worker startup preserves original fatal identity and retires all owned threads`() {
        open().use { runtime ->
            val fatal = AssertionError("native startup fatal")
            engine.process.onPrctl = { command ->
                if (command is PrctlCommand.SetNoNewPrivs) throw fatal
                LinuxNative.SyscallResult.Success(2L)
            }
            val failure = assertFailsWith<AssertionError> { runtime.prepare(policy(), DomainLimits(2, 2)) }
            assertTrue(failure === fatal)
            assertFalse(Thread.getAllStackTraces().keys.any { it.isAlive && it.name.startsWith("mazewall-domain-") })
        }
    }

    @Test
    fun `foreign domains and unsupported nested dispatch cannot enter application work`() {
        open().use { first ->
            open().use { second ->
                val domain = first.prepare(policy(), DomainLimits(1, 1))
                val calls = AtomicInteger()
                assertFailsWith<IllegalArgumentException> { second.submit(domain, Callable { calls.incrementAndGet() }) }
                assertEquals(
                    42,
                    first
                        .submit(
                            domain,
                            Callable {
                                assertFailsWith<RejectedExecutionException> { first.submit(domain, Callable { calls.incrementAndGet() }) }
                                assertFailsWith<IllegalStateException> { first.prepare(policy(), DomainLimits(1, 1)) }
                                42
                            },
                        ).result()
                        .toCompletableFuture()
                        .get(5, TimeUnit.SECONDS),
                )
                assertEquals(0, calls.get())
            }
        }
    }

    @Test
    fun `ordinary business failure preserves a healthy installed worker`() {
        open().use { runtime ->
            val domain = runtime.prepare(policy(), DomainLimits(1, 1))
            val business = IllegalArgumentException("business failure")
            val failed = runtime.submit(domain, Callable<Int> { throw business })
            val ended = assertIs<ExecutionEnd.Finished>(failed.executionEnd().toCompletableFuture().get(5, TimeUnit.SECONDS))
            assertTrue(ended.failure === business)
            assertEquals(
                42,
                runtime
                    .submit(domain, Callable { 42 })
                    .result()
                    .toCompletableFuture()
                    .get(5, TimeUnit.SECONDS),
            )
        }
    }

    @Test
    fun `preparation timeout cancels bootstrap without hiding its live workers`() {
        ManagedRuntime.open(ProcessPolicyBuilder.denyList().blockProcessCreation().build(), Duration.ofSeconds(1), timeout).use { runtime ->
            val entered = CountDownLatch(1)
            val release = CountDownLatch(1)
            engine.process.onPrctl = { command ->
                if (command is PrctlCommand.SetNoNewPrivs && Thread.currentThread().name.startsWith("mazewall-domain-")) {
                    entered.countDown()
                    while (release.count > 0) {
                        try {
                            release.await()
                        } catch (_: InterruptedException) {
                            // native startup deliberately remains live
                        }
                    }
                }
                LinuxNative.SyscallResult.Success(if (command is PrctlCommand.GetSeccomp) 2L else 0L)
            }
            try {
                assertFailsWith<TimeoutException> { runtime.prepare(policy(), DomainLimits(1, 1)) }
                check(entered.await(5, TimeUnit.SECONDS))
                assertFailsWith<IllegalStateException> { runtime.prepare(policy(), DomainLimits(1, 1)) }
                assertIs<DrainReport.Incomplete>(runtime.drain(Duration.ZERO))
                release.countDown()
                assertEquals(DrainReport.Complete, runtime.drain(timeout))
            } finally {
                release.countDown()
            }
        }
    }

    @Test
    fun `failed live generation cannot be hidden by preparing replacement capacity`() {
        open().use { runtime ->
            val domain = runtime.prepare(policy(), DomainLimits(2, 2))
            val entered = CountDownLatch(1)
            val interrupted = CountDownLatch(1)
            val release = CountDownLatch(1)
            try {
                val survivor = runtime.submit(
                    domain,
                    Callable {
                        entered.countDown()
                        while (release.count > 0) {
                            try {
                                release.await()
                            } catch (_: InterruptedException) {
                                interrupted.countDown()
                            }
                        }
                        1
                    },
                )
                check(entered.await(5, TimeUnit.SECONDS))
                val failed = runtime.submit(domain, Callable<Int> { throw AssertionError("generation failure") })
                assertIs<ExecutionEnd.Finished>(failed.executionEnd().toCompletableFuture().get(5, TimeUnit.SECONDS))
                check(interrupted.await(5, TimeUnit.SECONDS))
                assertFalse(survivor.executionEnd().toCompletableFuture().isDone)
                assertFailsWith<IllegalStateException> { runtime.prepare(policy(), DomainLimits(1, 1)) }
                release.countDown()
                survivor.executionEnd().toCompletableFuture().get(5, TimeUnit.SECONDS)
            } finally {
                release.countDown()
            }
        }
    }

    @Test
    fun `caller future mutation cannot retire physical work or cancel internal delivery`() {
        open().use { runtime ->
            val domain = runtime.prepare(policy(), DomainLimits(1, 1))
            val entered = CountDownLatch(1)
            val release = CountDownLatch(1)
            try {
                val handle = runtime.submit(
                    domain,
                    Callable {
                        entered.countDown()
                        check(release.await(5, TimeUnit.SECONDS))
                        42
                    },
                )
                check(entered.await(5, TimeUnit.SECONDS))
                handle.result().toCompletableFuture().cancel(true)
                assertFalse(handle.executionEnd().toCompletableFuture().isDone)
                assertFailsWith<RejectedExecutionException> { runtime.submit(domain, Callable { 0 }) }
                release.countDown()
                assertEquals(42, handle.result().toCompletableFuture().get(5, TimeUnit.SECONDS))
            } finally {
                release.countDown()
            }
        }
    }

    @Test
    fun `owned workers retain prepared native authority and refuse caller execution on overload`() {
        open().use { runtime ->
            val foreignCalls = AtomicInteger()
            LinuxNative.setEngine(
                MockNativeEngine().apply {
                    process.onPrctl = {
                        foreignCalls.incrementAndGet()
                        LinuxNative.SyscallResult.Error(1, -1L)
                    }
                },
            )
            val domain = runtime.prepare(policy(), DomainLimits(1, 2))
            val entered = CountDownLatch(1)
            val release = CountDownLatch(1)
            val caller = Thread.currentThread()
            try {
                val first = runtime.submit(
                    domain,
                    Callable {
                        assertFalse(Thread.currentThread().isVirtual)
                        assertTrue(Thread.currentThread() !== caller)
                        entered.countDown()
                        check(release.await(5, TimeUnit.SECONDS))
                        42
                    },
                )
                check(entered.await(5, TimeUnit.SECONDS))
                val second = runtime.submit(domain, Callable { 43 })
                assertFailsWith<RejectedExecutionException> { runtime.submit(domain, Callable { error("must not run on caller") }) }
                release.countDown()
                assertEquals(42, first.result().toCompletableFuture().get(5, TimeUnit.SECONDS))
                assertEquals(43, second.result().toCompletableFuture().get(5, TimeUnit.SECONDS))
                assertIs<ExecutionEnd.Finished>(first.executionEnd().toCompletableFuture().get(5, TimeUnit.SECONDS))
                assertEquals(0, foreignCalls.get())
            } finally {
                release.countDown()
            }
        }
    }

    @Test
    fun `successful result delivery can retain admission until execution end`() {
        val releaseBody = CountDownLatch(1)
        val callbackEntered = CountDownLatch(1)
        val releaseCallback = CountDownLatch(1)
        val worker = AtomicReference<Thread>()
        val secondEntries = AtomicInteger()
        open().use { runtime ->
            val domain = runtime.prepare(policy(), DomainLimits(1, 1))
            try {
                val first = runtime.submit(
                    domain,
                    Callable {
                        worker.set(Thread.currentThread())
                        check(releaseBody.await(5, TimeUnit.SECONDS))
                        42
                    },
                )
                val callback = first.result().whenComplete { value, failure ->
                    assertSame(worker.get(), Thread.currentThread())
                    assertNull(failure)
                    assertEquals(42, value)
                    assertNull(RuntimeWorkerContext.invocation)
                    assertFailsWith<ExecutionTransitionException> {
                        domain.call(Callable { secondEntries.incrementAndGet() })
                    }
                    callbackEntered.countDown()
                    check(releaseCallback.await(5, TimeUnit.SECONDS))
                }
                releaseBody.countDown()
                assertTrue(callbackEntered.await(5, TimeUnit.SECONDS))
                assertEquals(42, first.result().toCompletableFuture().get(5, TimeUnit.SECONDS))
                assertFalse(first.executionEnd().toCompletableFuture().isDone)
                assertFailsWith<RejectedExecutionException> {
                    runtime.submit(domain, Callable { secondEntries.incrementAndGet() })
                }
                assertEquals(0, secondEntries.get())

                releaseCallback.countDown()
                assertEquals(42, callback.toCompletableFuture().get(5, TimeUnit.SECONDS))
                assertNull(assertIs<ExecutionEnd.Finished>(first.executionEnd().toCompletableFuture().get(5, TimeUnit.SECONDS)).failure)
                val second = runtime.submit(
                    domain,
                    Callable {
                        secondEntries.incrementAndGet()
                        43
                    },
                )
                assertEquals(43, second.result().toCompletableFuture().get(5, TimeUnit.SECONDS))
                assertNull(assertIs<ExecutionEnd.Finished>(second.executionEnd().toCompletableFuture().get(5, TimeUnit.SECONDS)).failure)
                assertEquals(1, secondEntries.get())
                assertEquals(DrainReport.Complete, runtime.drain(timeout))
                assertFalse(checkNotNull(worker.get()).isAlive)
            } finally {
                releaseBody.countDown()
                releaseCallback.countDown()
            }
        }
    }

    @Test
    fun `running cancellation retains admission until physical completion`() {
        open().use { runtime ->
            val domain = runtime.prepare(policy(), DomainLimits(1, 1))
            val entered = CountDownLatch(1)
            val interrupted = CountDownLatch(1)
            val release = CountDownLatch(1)
            try {
                val handle = runtime.submit(
                    domain,
                    Callable {
                        entered.countDown()
                        while (release.count > 0) {
                            try {
                                release.await()
                            } catch (_: InterruptedException) {
                                interrupted.countDown()
                            }
                        }
                        42
                    },
                )
                check(entered.await(5, TimeUnit.SECONDS))
                assertEquals(CancellationDisposition.REQUESTED, handle.requestCancellation())
                check(interrupted.await(5, TimeUnit.SECONDS))
                assertTrue(handle.result().toCompletableFuture().isCompletedExceptionally)
                assertFalse(handle.executionEnd().toCompletableFuture().isDone)
                assertFailsWith<RejectedExecutionException> { runtime.submit(domain, Callable { 1 }) }
                release.countDown()
                assertIs<ExecutionEnd.Finished>(handle.executionEnd().toCompletableFuture().get(5, TimeUnit.SECONDS))
                assertEquals(CancellationDisposition.ALREADY_ENDED, handle.requestCancellation())
                assertFalse(
                    runtime
                        .submit(domain, Callable { Thread.currentThread().isInterrupted })
                        .result()
                        .toCompletableFuture()
                        .get(5, TimeUnit.SECONDS),
                )
            } finally {
                release.countDown()
            }
        }
    }

    @Test
    fun `queued cancellation never enters the body and frees bounded admission`() {
        open().use { runtime ->
            val domain = runtime.prepare(policy(), DomainLimits(1, 2))
            val entered = CountDownLatch(1)
            val release = CountDownLatch(1)
            val calls = AtomicInteger()
            try {
                val first = runtime.submit(
                    domain,
                    Callable {
                        entered.countDown()
                        check(release.await(5, TimeUnit.SECONDS))
                        1
                    },
                )
                check(entered.await(5, TimeUnit.SECONDS))
                val queued = runtime.submit(domain, Callable { calls.incrementAndGet() })
                assertEquals(CancellationDisposition.REQUESTED, queued.requestCancellation())
                assertIs<ExecutionEnd.NotStarted>(queued.executionEnd().toCompletableFuture().get(5, TimeUnit.SECONDS))
                val next = runtime.submit(domain, Callable { 3 })
                release.countDown()
                assertEquals(1, first.result().toCompletableFuture().get(5, TimeUnit.SECONDS))
                assertEquals(3, next.result().toCompletableFuture().get(5, TimeUnit.SECONDS))
                assertEquals(0, calls.get())
            } finally {
                release.countDown()
            }
        }
    }

    @Test
    fun `drain reports live execution and stops admission until actual retirement`() {
        open().use { runtime ->
            val domain = runtime.prepare(policy(), DomainLimits(1, 1))
            val entered = CountDownLatch(1)
            val release = CountDownLatch(1)
            try {
                val handle = runtime.submit(
                    domain,
                    Callable {
                        entered.countDown()
                        check(release.await(5, TimeUnit.SECONDS))
                        42
                    },
                )
                check(entered.await(5, TimeUnit.SECONDS))
                assertIs<DrainReport.Incomplete>(runtime.drain(Duration.ZERO))
                assertFalse(handle.executionEnd().toCompletableFuture().isDone)
                assertFailsWith<RejectedExecutionException> { runtime.submit(domain, Callable { 1 }) }
                release.countDown()
                assertEquals(42, handle.result().toCompletableFuture().get(5, TimeUnit.SECONDS))
                assertEquals(DrainReport.Complete, runtime.drain(timeout))
            } finally {
                release.countDown()
            }
        }
    }

    @Test
    fun `failed worker preparation retires its generation before any application entry`() {
        open().use { runtime ->
            engine.process.onPrctl = { LinuxNative.SyscallResult.Success(0L) }
            assertFailsWith<PartialInstallationException> { runtime.prepare(policy(), DomainLimits(2, 2)) }
            assertFalse(Thread.getAllStackTraces().keys.any { it.isAlive && it.name.startsWith("mazewall-domain-") })
        }
    }

    @Test
    fun `failed generation does not await workers that were never started`() {
        val domain = OwnedDomain(
            1,
            DomainLimits(2, 2),
            policy().definition,
            InstallationEnvironment.capture(),
            null,
            null,
            "unstarted-preparation-",
            FrozenStackScoping.Legacy(DefaultStacktraceScopingPolicy),
        )
        val failure = IllegalStateException("startup already failed")
        domain.fail(failure)
        assertTimeoutPreemptively(Duration.ofSeconds(5)) {
            val actual = assertFailsWith<IllegalStateException> {
                domain.prepare(Deadline.afterDuration(Duration.ofSeconds(30)))
            }
            assertSame(failure, actual)
        }
        assertTrue(domain.drainSnapshot().retired)
    }

    @Test
    fun `runtime acquisition rejects invalid duration without reserving`() {
        val owner = ManagedRuntimeAcquisitionOwner.create()
        assertFailsWith<IllegalArgumentException> { owner.start(Duration.ZERO, timeout) }
        assertIs<ManagedRuntimeAcquisitionStatus.NotStarted>(owner.status())
        owner.start(timeout, timeout)
        assertFailsWith<IllegalStateException> { owner.start(timeout, timeout) }
        assertIs<ManagedRuntimeAcquisitionStatus.Complete>(owner.retire(timeout))
    }

    @Test
    fun `runtime acquisition keeps unknown installation after original manager exits`() {
        val failure = AssertionError("native dispatch failed")
        val calls = AtomicInteger()
        val physicalManager = AtomicReference<Thread>()
        engine.process.onPrctl = { command ->
            if (command is PrctlCommand.SetNoNewPrivs) {
                calls.incrementAndGet()
                physicalManager.set(Thread.currentThread())
                throw failure
            }
            LinuxNative.SyscallResult.Success(if (command is PrctlCommand.GetSeccomp) 2L else 0L)
        }
        val owner = ManagedRuntimeAcquisitionOwner.create()
        assertSame(failure, assertFailsWith<AssertionError> { owner.start(timeout, timeout) })
        val status = assertIs<ManagedRuntimeAcquisitionStatus.Unknown>(owner.retire(timeout))
        assertSame(failure, status.history)
        assertFalse(physicalManager.get().isAlive)
        assertIs<ManagedRuntimeAcquisitionStatus.Unknown>(owner.retire(timeout))
        assertEquals(1, calls.get())
        assertSame(failure, assertFailsWith<RuntimeAcquisitionUnknownException> { owner.close() }.cause)
    }

    @Test
    fun `runtime acquisition use preserves original fatal without self suppression`() {
        val failure = AssertionError("installation failed")
        engine.process.onPrctl = { command ->
            if (command is PrctlCommand.SetNoNewPrivs) throw failure
            LinuxNative.SyscallResult.Success(if (command is PrctlCommand.GetSeccomp) 2L else 0L)
        }
        val owner = ManagedRuntimeAcquisitionOwner.create()
        var originalSuppressed = 0
        val actual = assertFailsWith<AssertionError> {
            owner.use {
                try {
                    it.start(timeout, timeout)
                } catch (problem: AssertionError) {
                    originalSuppressed = problem.suppressed.size
                    throw problem
                }
            }
        }
        assertSame(failure, actual)
        assertEquals(originalSuppressed + 1, actual.suppressed.size)
        assertFalse(actual.suppressed.any { it === failure })
        val unknown = actual.suppressed.filterIsInstance<RuntimeAcquisitionUnknownException>().single()
        assertSame(failure, unknown.cause)
        repeat(2) {
            val repeated = assertFailsWith<RuntimeAcquisitionUnknownException> { owner.close() }
            assertSame(failure, repeated.cause)
            assertEquals(originalSuppressed + 1, failure.suppressed.size)
        }
    }

    @Test
    fun `owner remains pending while its worker lives and registry is private`() {
        val owner = ManagedRuntimeAcquisitionOwner.create()
        val runtime = owner.start(timeout, timeout)
        val domain = runtime.prepare(policy(), DomainLimits(1, 1))
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        try {
            runtime.submit(
                domain,
                Callable {
                    entered.countDown()
                    while (release.count > 0) {
                        try {
                            release.await()
                        } catch (_: InterruptedException) {
                        }
                    }
                },
            )
            assertTrue(entered.await(5, TimeUnit.SECONDS))
            assertNull(ManagedRuntime::class.java.methods.singleOrNull { it.name == "access\$getDomains\$p" })
            assertIs<ManagedRuntimeAcquisitionStatus.Pending>(owner.retire(Duration.ofMillis(100)))
        } finally {
            release.countDown()
            domain.resource.beginDrain()
            domain.resource.awaitRetirement(Deadline.afterDuration(timeout))
        }
    }

    @Test
    fun `late startup fatal preserves earlier timeout and is delivered only once`() {
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        val failure = AssertionError("late installation failure")
        engine.process.onPrctl = { command ->
            if (command is PrctlCommand.SetNoNewPrivs) {
                entered.countDown()
                while (release.count > 0) {
                    try {
                        release.await()
                    } catch (_: InterruptedException) {
                    }
                }
                throw failure
            }
            LinuxNative.SyscallResult.Success(if (command is PrctlCommand.GetSeccomp) 2L else 0L)
        }
        val owner = ManagedRuntimeAcquisitionOwner.create()
        try {
            val timeoutFailure = assertFailsWith<TimeoutException> { owner.start(Duration.ofMillis(100), timeout) }
            assertTrue(entered.await(5, TimeUnit.SECONDS))
            release.countDown()
            val unknown = assertIs<ManagedRuntimeAcquisitionStatus.Unknown>(owner.retire(timeout))
            assertSame(failure, unknown.history)
            assertTrue(failure.suppressed.any { it === timeoutFailure })
            assertSame(failure, assertFailsWith<AssertionError> { owner.close() })
            assertSame(failure, assertFailsWith<RuntimeAcquisitionUnknownException> { owner.close() }.cause)
        } finally {
            release.countDown()
        }
    }

    @Test
    fun `runtime acquisition owner closes inertly before start`() {
        val owner = ManagedRuntimeAcquisitionOwner.create()
        assertIs<ManagedRuntimeAcquisitionStatus.NotStarted>(owner.status())
        owner.close()
        assertIs<ManagedRuntimeAcquisitionStatus.Complete>(owner.status())
        assertFailsWith<IllegalStateException> { owner.start(timeout, timeout) }
    }

    @Test
    fun `runtime acquisition owner retains actual started runtime until physical retirement`() {
        val owner = ManagedRuntimeAcquisitionOwner.create()
        val runtime = owner.start(timeout, timeout)
        assertIs<ManagedRuntimeAcquisitionStatus.Active>(owner.status())
        assertEquals(DrainReport.Complete, runtime.drain(timeout))
        assertIs<ManagedRuntimeAcquisitionStatus.Complete>(owner.retire(timeout))
        owner.close()
    }

    @Test
    fun `runtime acquisition timeout retains physically running original manager`() {
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        engine.process.onPrctl = { command ->
            if (command is PrctlCommand.SetNoNewPrivs && Thread.currentThread().name.startsWith("mazewall-manager-")) {
                entered.countDown()
                while (release.count > 0) {
                    try {
                        release.await()
                    } catch (_: InterruptedException) {
                        // The delegated native operation is still physically in progress.
                    }
                }
            }
            LinuxNative.SyscallResult.Success(if (command is PrctlCommand.GetSeccomp) 2L else 0L)
        }
        val owner = ManagedRuntimeAcquisitionOwner.create()
        try {
            assertFailsWith<TimeoutException> { owner.start(Duration.ofMillis(100), Duration.ofMillis(100)) }
            assertTrue(entered.await(5, TimeUnit.SECONDS))
            assertIs<ManagedRuntimeAcquisitionStatus.Pending>(owner.retire(Duration.ofMillis(100)))
        } finally {
            release.countDown()
        }
        assertIs<ManagedRuntimeAcquisitionStatus.Complete>(owner.retire(timeout))
    }

    @Test
    fun `runtime acquisition owner reconciles concurrent same runtime drain`() {
        val owner = ManagedRuntimeAcquisitionOwner.create()
        val runtime = owner.start(timeout, timeout)
        val domain = runtime.prepare(policy(), DomainLimits(1, 1))
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        val drained = AtomicReference<DrainReport>()
        val started = CountDownLatch(1)
        try {
            runtime.submit(
                domain,
                Callable {
                    entered.countDown()
                    while (release.count > 0) {
                        try {
                            release.await()
                        } catch (_: InterruptedException) {
                        }
                    }
                    42
                },
            )
            assertTrue(entered.await(5, TimeUnit.SECONDS))
            val thread = Thread.ofPlatform().start {
                started.countDown()
                drained.set(runtime.drain(timeout))
            }
            assertTrue(started.await(5, TimeUnit.SECONDS))
            assertIs<ManagedRuntimeAcquisitionStatus.Pending>(owner.retire(Duration.ofMillis(100)))
            release.countDown()
            thread.join(timeout.toMillis())
            assertFalse(thread.isAlive)
            assertEquals(DrainReport.Complete, drained.get())
            assertIs<ManagedRuntimeAcquisitionStatus.Complete>(owner.retire(timeout))
        } finally {
            release.countDown()
        }
    }

    @Test
    fun `checked runtime request validation is inert until the original owner starts`() {
        val calls = AtomicInteger()
        engine.process.onPrctl = { command ->
            calls.incrementAndGet()
            LinuxNative.SyscallResult.Success(if (command is PrctlCommand.GetSeccomp) 2L else 0L)
        }
        OwnedStackScopingPackagedBridge.run(arrayOf("canonical-request-validation"))
        assertEquals(0, calls.get())
    }

    @Test
    fun `runtime owner identity observes only the retained original`() {
        val calls = AtomicInteger()
        engine.process.onPrctl = { command ->
            calls.incrementAndGet()
            LinuxNative.SyscallResult.Success(if (command is PrctlCommand.GetSeccomp) 2L else 0L)
        }
        val first = ManagedRuntimeAcquisitionOwner.create()
        val second = ManagedRuntimeAcquisitionOwner.create()
        val fresh = ManagedRuntimeAcquisitionOwner.create()
        var marker: ManagedRuntime? = null
        try {
            val firstRuntime = first.start(timeout, timeout)
            val secondRuntime = second.start(timeout, timeout)
            marker = ManagedRuntime::class.java
                .getConstructor(
                    Boolean::class.javaPrimitiveType,
                    Duration::class.java,
                    Duration::class.java,
                    kotlin.jvm.internal.DefaultConstructorMarker::class.java,
                ).newInstance(true, timeout, timeout, null)
            val firstStatus = first.status()
            val secondStatus = second.status()
            val freshStatus = fresh.status()
            val before = calls.get()
            repeat(3) {
                assertTrue(first.ownsRuntime(firstRuntime))
                assertFalse(first.ownsRuntime(secondRuntime))
                assertFalse(first.ownsRuntime(marker))
                assertFalse(first.ownsRuntime(null))
                assertTrue(second.ownsRuntime(secondRuntime))
                assertFalse(second.ownsRuntime(firstRuntime))
                assertFalse(fresh.ownsRuntime(firstRuntime))
                assertFalse(fresh.ownsRuntime(null))
            }
            val method = ManagedRuntimeAcquisitionOwner::class.java.getMethod("ownsRuntime", ManagedRuntime::class.java)
            assertEquals(false, method.invoke(first, null))
            assertEquals(firstStatus, first.status())
            assertEquals(secondStatus, second.status())
            assertEquals(freshStatus, fresh.status())
            assertEquals(before, calls.get())
            assertIs<ManagedRuntimeAcquisitionStatus.Complete>(first.retire(timeout))
            assertTrue(first.ownsRuntime(firstRuntime))
            assertFalse(first.ownsRuntime(secondRuntime))
            assertFalse(first.ownsRuntime(null))
            first.close()
            assertTrue(first.ownsRuntime(firstRuntime))
        } finally {
            try {
                first.retire(timeout)
            } finally {
                try {
                    second.retire(timeout)
                } finally {
                    try {
                        fresh.close()
                    } finally {
                        marker?.drain(timeout)
                    }
                }
            }
        }
    }

    @Test
    fun `retire racing in-flight helper spawn never marks physical complete or orphans helper`() {
        val child = MockProcess(777, SupervisorDaemon.DAEMON_READY_SENTINEL + "\n")
        val stopHookRemovals = AtomicInteger()
        val launcher = object : MockProcessLauncher(child) {
            override fun removeShutdownHook(hook: Thread) {
                stopHookRemovals.incrementAndGet()
                super.removeShutdownHook(hook)
            }
        }
        val helperManager = SupervisorDaemonManager(
            engine = engine,
            socketManager = MockSocketManager(),
            processLauncher = launcher,
        )
        val spawnEntered = CountDownLatch(1)
        val releaseSpawn = CountDownLatch(1)
        val startFailure = AtomicReference<Throwable?>()
        val owner = ManagedRuntimeAcquisitionOwner.create()
        owner.helperSpawnForTest = {
            spawnEntered.countDown()
            check(releaseSpawn.await(5, TimeUnit.SECONDS))
            val context = helperManager.getOrSpawnSharedDaemon(engine)
            helperManager to context
        }
        val starter = Thread.ofPlatform().name("test-owner-start-race").start {
            try {
                owner.start(timeout, timeout)
            } catch (failure: Throwable) {
                startFailure.set(failure)
            }
        }
        try {
            assertTrue(spawnEntered.await(5, TimeUnit.SECONDS))
            // retire() runs while helper spawn is in flight: must NOT mark physicalComplete = true.
            val midStatus = owner.retire(Duration.ofMillis(100))
            assertIs<ManagedRuntimeAcquisitionStatus.Pending>(midStatus)
            assertFalse(owner.isPhysicalCompleteForTest())

            releaseSpawn.countDown()
            starter.join(timeout.toMillis())
            assertFalse(starter.isAlive)
            val failure = assertIs<IllegalStateException>(startFailure.get())
            assertTrue(failure.message?.contains("retired during helper startup") == true)
            // Helper daemon must have been stopped unconditionally (zero orphan).
            assertTrue(stopHookRemovals.get() >= 1)
            assertFalse(child.isAlive)
            val settled = owner.retire(timeout)
            assertFalse(settled is ManagedRuntimeAcquisitionStatus.Pending)
            assertTrue(owner.isPhysicalCompleteForTest())
        } finally {
            releaseSpawn.countDown()
            starter.join(timeout.toMillis())
            helperManager.stop()
        }
    }

    @Test
    fun `start failure after helper spawn retires helper daemon even when install outcome is unknown`() {
        val child = MockProcess(778, SupervisorDaemon.DAEMON_READY_SENTINEL + "\n")
        val stopHookRemovals = AtomicInteger()
        val launcher = object : MockProcessLauncher(child) {
            override fun removeShutdownHook(hook: Thread) {
                stopHookRemovals.incrementAndGet()
                super.removeShutdownHook(hook)
            }
        }
        val helperManager = SupervisorDaemonManager(
            engine = engine,
            socketManager = MockSocketManager(),
            processLauncher = launcher,
        )
        val boom = AssertionError("post-helper install failure")
        engine.process.onPrctl = { command ->
            if (command is PrctlCommand.SetNoNewPrivs) throw boom
            LinuxNative.SyscallResult.Success(if (command is PrctlCommand.GetSeccomp) 2L else 0L)
        }
        val owner = ManagedRuntimeAcquisitionOwner.create()
        owner.helperSpawnForTest = {
            val context = helperManager.getOrSpawnSharedDaemon(engine)
            helperManager to context
        }
        try {
            val actual = assertFailsWith<AssertionError> { owner.start(timeout, timeout) }
            assertSame(boom, actual)
            assertIs<ManagedRuntimeAcquisitionStatus.Unknown>(owner.status())
            assertTrue(stopHookRemovals.get() >= 1)
            assertFalse(child.isAlive)
        } finally {
            helperManager.stop()
        }
    }
}
