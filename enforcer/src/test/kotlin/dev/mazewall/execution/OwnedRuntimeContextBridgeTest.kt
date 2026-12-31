package dev.mazewall.enforcer.api.execution

import dev.mazewall.enforcer.api.CanonicalPolicyArtifact
import dev.mazewall.enforcer.api.ContainmentViolationException
import dev.mazewall.enforcer.api.KernelCapability
import dev.mazewall.enforcer.api.MockNativeEngine
import dev.mazewall.enforcer.api.OperationAdapter
import dev.mazewall.enforcer.api.OperationBinding
import dev.mazewall.enforcer.api.OperationPolicyDocument
import dev.mazewall.enforcer.api.Platform
import dev.mazewall.enforcer.api.PlatformProvider
import dev.mazewall.enforcer.api.Policy
import dev.mazewall.enforcer.api.PolicyScope
import dev.mazewall.enforcer.api.ProcessPolicyBuilder
import dev.mazewall.enforcer.api.ReviewedOperationArtifact
import dev.mazewall.enforcer.api.ScopingHandler
import dev.mazewall.enforcer.api.StacktraceScopingPolicy
import dev.mazewall.enforcer.api.TrustedPolicyReview
import dev.mazewall.enforcer.api.Uncompiled
import dev.mazewall.enforcer.api.WorkerPolicyBuilder
import dev.mazewall.enforcer.internal.ffi.RealPlatformProvider
import dev.mazewall.enforcer.state.ContainerState
import dev.mazewall.enforcer.state.ContainmentStateRegistry
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.engine.NativeFileSystem
import dev.mazewall.platform.engine.NativeProcess
import dev.mazewall.platform.engine.RawSyscallOperations
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.lifecycle.MmapFlags
import dev.mazewall.platform.lifecycle.MmapProt
import dev.mazewall.platform.lifecycle.OpenFlags
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.NativeArg
import dev.mazewall.platform.syscall.PrctlCommand
import dev.mazewall.platform.syscall.Syscall
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.AccessDeniedException
import java.nio.file.Files
import java.nio.file.Path
import java.time.Duration
import java.util.Collections
import java.util.concurrent.Callable
import java.util.concurrent.CountDownLatch
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream
import javax.tools.ToolProvider
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue

class OwnedRuntimeContextBridgeTest : OwnedRuntimeTestBase() {
    private val declared = ThreadLocal<Map<String, String>>()

    @Test
    fun `diagnostics retain physical lifetime after cancellation and never advance retirement`() {
        val entered = CountDownLatch(1)
        val cleanupEntered = CountDownLatch(1)
        val release = CountDownLatch(1)
        val worker = AtomicReference<Thread>()
        open().use { runtime ->
            val domain = runtime.prepare(policy(), DomainLimits(1, 1))
            val initial = domain.diagnostics()
            assertEquals(ExecutionDiagnosticState.READY, initial.state)
            assertEquals(domain.generation, assertIs<ExecutionGeneration.InProcess>(initial.generation).generation)
            assertEquals(0L, initial.invocations.admitted)
            try {
                val handle = runtime.submit(
                    domain,
                    Callable {
                        worker.set(Thread.currentThread())
                        entered.countDown()
                        try {
                            CountDownLatch(1).await()
                        } finally {
                            cleanupEntered.countDown()
                            check(release.await(5, TimeUnit.SECONDS))
                        }
                    },
                )
                assertTrue(entered.await(5, TimeUnit.SECONDS))
                assertFailsWith<RejectedExecutionException> { runtime.submit(domain, Callable { error("capacity rejection entered") }) }
                assertEquals(CancellationDisposition.REQUESTED, handle.requestCancellation())
                assertTrue(cleanupEntered.await(5, TimeUnit.SECONDS))
                assertTrue(handle.result().toCompletableFuture().isCompletedExceptionally)
                assertFalse(handle.executionEnd().toCompletableFuture().isDone)
                assertIs<DrainReport.Incomplete>(runtime.drain(Duration.ofMillis(20)))
                val held = domain.diagnostics()
                assertEquals(ExecutionDiagnosticState.DRAINING, held.state)
                assertEquals(1, held.unfinishedInvocations)
                assertTrue(held.liveWorkers > 0)
                assertFalse(held.retirementComplete)
                assertEquals(1L, held.invocations.admitted)
                assertEquals(1L, held.invocations.rejected)
                assertEquals(1L, held.invocations.cancellationRequests)
                assertEquals(1L, held.invocations.delivered)
                assertEquals(0L, held.invocations.ended)
                assertEquals(held, domain.diagnostics(), "polling must not drain or advance the owner")
                assertFailsWith<RejectedExecutionException> { runtime.submit(domain, Callable { error("draining owner admitted") }) }
                release.countDown()
                worker.get().join(5_000)
                assertFalse(worker.get().isAlive)
                assertFalse(domain.diagnostics().retirementComplete, "only the existing drain boundary may publish complete retirement")
                assertEquals(DrainReport.Complete, runtime.drain(timeout))
                val ended = domain.diagnostics()
                assertEquals(ExecutionDiagnosticState.CLOSED, ended.state)
                assertTrue(ended.retirementComplete)
                assertEquals(0, ended.liveWorkers)
                assertEquals(0, ended.unfinishedInvocations)
                assertEquals(2L, ended.invocations.rejected)
                assertEquals(1L, ended.invocations.ended)
                assertEquals(0L, initial.invocations.admitted, "captured snapshots must remain immutable")
                assertFalse(held.retirementComplete, "later retirement cannot upgrade a captured pending snapshot")
            } finally {
                release.countDown()
            }
        }
    }

    @Test
    fun `queued work does not enter after the held generation fails`() {
        open().use { runtime ->
            val domain = runtime.prepare(policy(), DomainLimits(1, 2))
            val entered = CountDownLatch(1)
            val release = CountDownLatch(1)
            val entries = AtomicInteger()
            val first = runtime.submit(
                domain,
                Callable {
                    entries.incrementAndGet()
                    entered.countDown()
                    check(release.await(5, TimeUnit.SECONDS))
                    1
                },
            )
            assertTrue(entered.await(5, TimeUnit.SECONDS))
            val second = runtime.submit(domain, Callable { entries.incrementAndGet() })
            val listener = IllegalStateException("listener failed")
            domain.resource.fail(listener)
            val queued = assertIs<ExecutionEnd.NotStarted>(second.executionEnd().toCompletableFuture().get(5, TimeUnit.SECONDS))
            assertSame(listener, queued.failure)
            assertEquals(1, entries.get())
            assertFailsWith<RejectedExecutionException> { runtime.submit(domain, Callable { entries.incrementAndGet() }) }
            assertFailsWith<RejectedExecutionException> {
                domain.call(Callable { entries.incrementAndGet() })
            }
            assertIs<DrainReport.Incomplete>(runtime.drain(Duration.ofMillis(50)))
            release.countDown()
            assertEquals(1, entries.get())
            first.executionEnd().toCompletableFuture().get(5, TimeUnit.SECONDS)
            assertEquals(DrainReport.Complete, runtime.drain(timeout))
        }
    }

    @Test
    fun `diagnostics retain failed generation identity after fatal delivery`() {
        open().use { runtime ->
            val domain = runtime.prepare(policy(), DomainLimits(1, 1))
            val fatal = LinkageError("diagnostic failed-generation control")
            val handle = runtime.submit(domain, Callable<Int> { throw fatal })
            assertSame(
                fatal,
                assertFailsWith<java.util.concurrent.ExecutionException> {
                    handle.result().toCompletableFuture().get(5, TimeUnit.SECONDS)
                }.cause,
            )
            assertEquals(ExecutionDiagnosticState.FAILED, domain.diagnostics().state)
            assertEquals(domain.generation, assertIs<ExecutionGeneration.InProcess>(domain.diagnostics().generation).generation)
            assertEquals(DrainReport.Complete, runtime.drain(timeout))
            val snapshot = domain.diagnostics()
            assertEquals(ExecutionDiagnosticState.FAILED, snapshot.state)
            assertTrue(snapshot.retirementComplete)
            assertEquals(1L, snapshot.invocations.delivered)
            assertEquals(1L, snapshot.invocations.ended)
        }
    }

    @Test
    fun `custom capture failure preserves original ordinary and fatal identity with zero entry`() {
        open().use { runtime ->
            val entries = AtomicInteger()
            for (failure in listOf(IllegalArgumentException("capture failure"), LinkageError("capture fatal"))) {
                val scoping = object : StacktraceScopingPolicy {
                    override val handlers: Map<Syscall, ScopingHandler>
                        get() = throw failure
                }
                val observed = assertFailsWith<Throwable> {
                    val domain = runtime.prepare(policy(), DomainLimits(1, 1), scoping)
                    runtime.submit(domain, Callable { entries.incrementAndGet() })
                }
                assertTrue(observed === failure)
            }
            assertEquals(0, entries.get())
            assertEquals(42, runtime.prepare(policy(), DomainLimits(1, 1)).call(Callable { 42 }))
        }
    }

    @Test
    fun `required custom supervision without bootstrap prevents body entry and retires generation`() {
        open().use { runtime ->
            val entries = AtomicInteger()
            val scoping = object : StacktraceScopingPolicy {
                override val handlers = mapOf<Syscall, ScopingHandler>(Syscall.CONNECT to { _, _, _ -> true })
            }
            val failure = assertFailsWith<dev.mazewall.enforcer.api.ContainmentChildLaunchRefusedException> {
                val allowedConnect = WorkerPolicyBuilder.denyList().allow(Syscall.CONNECT).build()
                val domain = runtime.prepare(allowedConnect, DomainLimits(1, 1), scoping)
                runtime.submit(domain, Callable { entries.incrementAndGet() })
            }
            assertTrue(failure.message.orEmpty().contains("Cannot spawn SupervisorDaemon"))
            assertEquals(0, entries.get())
            assertEquals(DrainReport.Complete, runtime.drain(timeout))
        }
    }

    private fun bridge(
        applied: AtomicInteger = AtomicInteger(),
        restore: () -> Unit = {},
    ): InvocationContextBridge =
        InvocationContextBridge {
            val caller = Thread.currentThread()
            check(!caller.name.startsWith("mazewall-manager-"))
            InvocationContextSnapshot(declared.get() ?: emptyMap()) { metadata ->
                applied.incrementAndGet()
                val previous = declared.get()
                declared.set(metadata)
                AutoCloseable {
                    restore()
                    if (previous == null) declared.remove() else declared.set(previous)
                }
            }
        }

    @Test
    fun `captured immutable metadata alternates on exact worker and restores nested one permit`() {
        val unrelated = ThreadLocal<String>()
        open().use { runtime ->
            val domain = runtime.prepare(policy(), DomainLimits(1, 1))
            val caller = Thread.currentThread()
            val worker = AtomicReference<Thread>()
            unrelated.set("never-transfer")
            try {
                for (name in listOf("A", "B", "A")) {
                    val mutable = mutableMapOf("name" to name)
                    declared.set(mutable)
                    val captured = runtime.captureInvocation(
                        domain,
                        bridge(),
                        Callable {
                            val current = Thread.currentThread()
                            assertTrue(current !== caller && !current.isVirtual)
                            assertTrue(worker.compareAndSet(null, current) || worker.get() === current)
                            assertNull(unrelated.get())
                            assertEquals(name, declared.get()["name"])
                            assertFailsWith<UnsupportedOperationException> { (declared.get() as MutableMap)["name"] = "mutation" }
                            declared.set(mapOf("name" to "inner"))
                            val inner = runtime.captureInvocation(
                                domain,
                                bridge(),
                                Callable {
                                    assertTrue(Thread.currentThread() === current)
                                    assertEquals("inner", declared.get()["name"])
                                    42
                                },
                            )
                            declared.set(mapOf("name" to name))
                            assertEquals(42, domain.call(inner))
                            assertEquals(name, declared.get()["name"])
                            name
                        },
                    )
                    mutable["name"] = "caller-change"
                    val invocation = runtime.submit(domain, captured)
                    assertEquals(name, invocation.result().toCompletableFuture().get(5, TimeUnit.SECONDS))
                    assertNull(assertIs<ExecutionEnd.Finished>(invocation.executionEnd().toCompletableFuture().get(5, TimeUnit.SECONDS)).failure)
                    assertEquals("caller-change", declared.get()["name"])
                    val clean = runtime.submit(domain, Callable { declared.get() })
                    assertNull(clean.result().toCompletableFuture().get(5, TimeUnit.SECONDS))
                    assertNull(assertIs<ExecutionEnd.Finished>(clean.executionEnd().toCompletableFuture().get(5, TimeUnit.SECONDS)).failure)
                }
            } finally {
                unrelated.remove()
                declared.remove()
            }
        }
    }

    @Test
    fun `queued capture precedes caller changes and queued cancellation never applies context`() {
        open().use { runtime ->
            val domain = runtime.prepare(policy(), DomainLimits(1, 2))
            val entered = CountDownLatch(1)
            val release = CountDownLatch(1)
            val applied = AtomicInteger()
            val calls = AtomicInteger()
            try {
                val held = runtime.submit(
                    domain,
                    Callable {
                        entered.countDown()
                        check(release.await(5, TimeUnit.SECONDS))
                        1
                    },
                )
                check(entered.await(5, TimeUnit.SECONDS))
                declared.set(mapOf("name" to "queued"))
                val queued = runtime.submit(domain, runtime.captureInvocation(domain, bridge(applied), Callable { calls.incrementAndGet() }))
                assertEquals(CancellationDisposition.REQUESTED, queued.requestCancellation())
                assertIs<ExecutionEnd.NotStarted>(queued.executionEnd().toCompletableFuture().get(5, TimeUnit.SECONDS))
                val next = runtime.submit(domain, runtime.captureInvocation(domain, bridge(applied), Callable { declared.get()["name"] }))
                declared.set(mapOf("name" to "changed"))
                assertEquals(0, applied.get())
                release.countDown()
                held.executionEnd().toCompletableFuture().get(5, TimeUnit.SECONDS)
                assertEquals("queued", next.result().toCompletableFuture().get(5, TimeUnit.SECONDS))
                next.executionEnd().toCompletableFuture().get(5, TimeUnit.SECONDS)
                assertEquals(1, applied.get())
                assertEquals(0, calls.get())
                assertNull(domain.call(Callable { declared.get() }))
            } finally {
                release.countDown()
                declared.remove()
            }
        }
    }

    @Test
    fun `held restoration keeps physical end and admission after cooperative cancellation`() {
        open().use { runtime ->
            val domain = runtime.prepare(policy(), DomainLimits(1, 1))
            val entered = CountDownLatch(1)
            val restoring = CountDownLatch(1)
            val release = CountDownLatch(1)
            try {
                declared.set(mapOf("name" to "cancelled"))
                val captured = runtime.captureInvocation(
                    domain,
                    bridge(restore = {
                        restoring.countDown()
                        while (release.count > 0) {
                            try {
                                check(release.await(5, TimeUnit.SECONDS))
                            } catch (_: InterruptedException) {
                                // restoration still owns context
                            }
                        }
                    }),
                    Callable {
                        assertEquals("cancelled", declared.get()["name"])
                        entered.countDown()
                        CountDownLatch(1).await()
                    },
                )
                val handle = runtime.submit(domain, captured)
                check(entered.await(5, TimeUnit.SECONDS))
                handle.requestCancellation()
                check(restoring.await(5, TimeUnit.SECONDS))
                assertTrue(handle.result().toCompletableFuture().isCompletedExceptionally)
                assertFalse(handle.executionEnd().toCompletableFuture().isDone)
                assertFailsWith<RejectedExecutionException> { runtime.submit(domain, Callable { 0 }) }
                release.countDown()
                assertIs<ExecutionEnd.Finished>(handle.executionEnd().toCompletableFuture().get(5, TimeUnit.SECONDS))
                assertNull(domain.call(Callable { declared.get() }))
            } finally {
                release.countDown()
                declared.remove()
            }
        }
    }

    @Test
    fun `restoration failure quarantines generation and preserves fatal primary identity`() {
        for (fatal in listOf(false, true)) {
            open().use { runtime ->
                val domain = runtime.prepare(policy(), DomainLimits(1, 1))
                val primary: Throwable = if (fatal) LinkageError("body fatal") else IllegalArgumentException("body failure")
                val cleanup = IllegalStateException("restore unproved")
                val handle = runtime.submit(domain, runtime.captureInvocation(domain, bridge(restore = { throw cleanup }), Callable<Int> { throw primary }))
                val delivered = assertFailsWith<java.util.concurrent.ExecutionException> { handle.result().toCompletableFuture().get(5, TimeUnit.SECONDS) }.cause
                assertTrue(delivered === primary)
                assertTrue(primary.suppressed.any { it === cleanup })
                assertTrue(assertIs<ExecutionEnd.Finished>(handle.executionEnd().toCompletableFuture().get(5, TimeUnit.SECONDS)).failure === primary)
                assertFailsWith<RejectedExecutionException> { runtime.submit(domain, Callable { error("unsafe reuse") }) }
            }
        }
    }

    @Test
    fun `restoration quarantine preserves canonical containment delivery and original denied cause`() {
        open().use { runtime ->
            val domain = runtime.prepare(policy(), DomainLimits(1, 1))
            val denied = AccessDeniedException("declared body denial")
            val cleanup = IllegalStateException("unproved restore")
            val handle = runtime.submit(domain, runtime.captureInvocation(domain, bridge(restore = { throw cleanup }), Callable<Int> { throw denied }))
            val delivered = assertIs<ContainmentViolationException>(
                assertFailsWith<java.util.concurrent.ExecutionException> {
                    handle.result().toCompletableFuture().get(5, TimeUnit.SECONDS)
                }.cause,
            )
            assertTrue(delivered.cause === denied)
            assertTrue(denied.suppressed.any { it === cleanup })
            assertTrue(assertIs<ExecutionEnd.Finished>(handle.executionEnd().toCompletableFuture().get(5, TimeUnit.SECONDS)).failure === delivered)
            assertFailsWith<RejectedExecutionException> { runtime.submit(domain, Callable { 0 }) }
        }
    }

    @Test
    fun `caught nested restoration failure cannot become successful outer evidence`() {
        open().use { runtime ->
            val domain = runtime.prepare(policy(), DomainLimits(1, 1))
            val cleanup = IllegalStateException("nested restore")
            val handle = runtime.submit(
                domain,
                Callable {
                    val nested = runtime.captureInvocation(domain, bridge(restore = { throw cleanup }), Callable { 1 })
                    assertTrue(assertFailsWith<IllegalStateException> { domain.call(nested) } === cleanup)
                    assertTrue(
                        dev.mazewall.enforcer.api.execution.InProcessDomain
                        .currentInvocationEvidence()
                        ?.observedFailure === cleanup,
                    )
                    42
                },
            )
            assertTrue(assertFailsWith<java.util.concurrent.ExecutionException> { handle.result().toCompletableFuture().get(5, TimeUnit.SECONDS) }.cause === cleanup)
            handle.executionEnd().toCompletableFuture().get(5, TimeUnit.SECONDS)
            assertFailsWith<RejectedExecutionException> { runtime.submit(domain, Callable { 0 }) }
        }
    }

    @Test
    fun `caught plain nested fatal cannot return success or reuse the worker`() {
        open().use { runtime ->
            val domain = runtime.prepare(policy(), DomainLimits(1, 1))
            val fatal = LinkageError("plain nested")
            val later = IllegalArgumentException("later business")
            val ordinary = AccessDeniedException("earlier ordinary")
            val handle = runtime.submit(
                domain,
                Callable {
                    assertFailsWith<ContainmentViolationException> {
                        domain.call(Callable<Int> { throw ordinary })
                    }
                    try {
                        domain.call(Callable<Int> { throw fatal })
                    } catch (caught: LinkageError) {
                        assertSame(fatal, caught)
                    }
                    throw later
                },
            )
            val delivered = assertFailsWith<java.util.concurrent.ExecutionException> {
                handle.result().toCompletableFuture().get(5, TimeUnit.SECONDS)
            }.cause
            assertSame(fatal, delivered)
            assertTrue(fatal.suppressed.any { it === ordinary || it === later })
            assertTrue(assertIs<ExecutionEnd.Finished>(handle.executionEnd().toCompletableFuture().get(5, TimeUnit.SECONDS)).failure === fatal)
            assertFailsWith<RejectedExecutionException> { runtime.submit(domain, Callable { 0 }) }
        }
    }

    @Test
    fun `caught nested fatal with clean restoration still retires generation and retains original evidence`() {
        open().use { runtime ->
            val domain = runtime.prepare(policy(), DomainLimits(1, 1))
            val fatal = LinkageError("nested fatal")
            val restored = AtomicInteger()
            val handle = runtime.submit(
                domain,
                Callable {
                    val nested = runtime.captureInvocation(domain, bridge(restore = { restored.incrementAndGet() }), Callable<Int> { throw fatal })
                    assertTrue(assertFailsWith<LinkageError> { domain.call(nested) } === fatal)
                    assertTrue(
                        dev.mazewall.enforcer.api.execution.InProcessDomain
                        .currentInvocationEvidence()
                        ?.observedFailure === fatal,
                    )
                    42
                },
            )
            assertTrue(assertFailsWith<java.util.concurrent.ExecutionException> { handle.result().toCompletableFuture().get(5, TimeUnit.SECONDS) }.cause === fatal)
            assertTrue(assertIs<ExecutionEnd.Finished>(handle.executionEnd().toCompletableFuture().get(5, TimeUnit.SECONDS)).failure === fatal)
            assertEquals(1, restored.get())
            assertFailsWith<RejectedExecutionException> { runtime.submit(domain, Callable { 0 }) }
        }
    }

    @Test
    fun `recorded nested fatal remains terminal when plain or captured outer throws a later failure`() {
        for (capturedOuter in listOf(false, true)) {
            for (outerFailure in listOf(IllegalArgumentException("later business"), LinkageError("later fatal"))) {
                assertNestedFatalTerminal(capturedOuter, outerFailure)
            }
        }
    }

    @Test
    fun `recorded nested fatal remains terminal through captured outer business failure and cleanup fatal`() {
        assertNestedFatalTerminal(true, IllegalArgumentException("later business"), LinkageError("later cleanup fatal"))
    }

    private fun assertNestedFatalTerminal(
        capturedOuter: Boolean,
        outerFailure: Throwable,
        cleanupFatal: Error? = null,
    ) {
        open().use { runtime ->
            val domain = runtime.prepare(policy(), DomainLimits(1, 1))
            val fatal = LinkageError("original nested fatal")
            val innerRestored = AtomicInteger()
            val outerRestored = AtomicInteger()
            val caller = Thread.currentThread()
            val outer = Callable<Int> {
                val worker = Thread.currentThread()
                assertTrue(worker !== caller && !worker.isVirtual)
                if (!capturedOuter) declared.set(mapOf("name" to "outer"))
                val previous = declared.get()
                assertEquals("outer", previous["name"])
                declared.set(mapOf("name" to "inner"))
                val inner = runtime.captureInvocation(
                    domain,
                    bridge(restore = {
                        assertEquals("inner", declared.get()["name"])
                        innerRestored.incrementAndGet()
                    }),
                    Callable<Int> {
                        assertTrue(Thread.currentThread() === worker)
                        assertEquals("inner", declared.get()["name"])
                        throw fatal
                    },
                )
                declared.set(previous)
                assertTrue(assertFailsWith<LinkageError> { domain.call(inner) } === fatal)
                assertTrue(declared.get() === previous)
                assertTrue(
                    dev.mazewall.enforcer.api.execution.InProcessDomain
                    .currentInvocationEvidence()
                    ?.observedFailure === fatal,
                )
                throw outerFailure
            }
            val contexts = InvocationContextBridge {
                InvocationContextSnapshot(mapOf("name" to "outer")) { metadata ->
                    val previous = declared.get()
                    declared.set(metadata)
                    AutoCloseable {
                        assertEquals("outer", declared.get()["name"])
                        if (previous == null) declared.remove() else declared.set(previous)
                        assertTrue(declared.get() === previous)
                        outerRestored.incrementAndGet()
                        cleanupFatal?.let { throw it }
                    }
                }
            }
            val handle = runtime.submit(domain, if (capturedOuter) runtime.captureInvocation(domain, contexts, outer) else outer)
            val delivered = assertFailsWith<java.util.concurrent.ExecutionException> { handle.result().toCompletableFuture().get(5, TimeUnit.SECONDS) }.cause
            assertTrue(delivered === fatal)
            assertTrue(assertIs<ExecutionEnd.Finished>(handle.executionEnd().toCompletableFuture().get(5, TimeUnit.SECONDS)).failure === fatal)
            assertEquals(1, innerRestored.get())
            assertEquals(if (capturedOuter) 1 else 0, outerRestored.get())
            if (cleanupFatal == null) {
                assertEquals(listOf(outerFailure), fatal.suppressed.toList())
            } else {
                assertEquals(listOf(cleanupFatal), fatal.suppressed.toList())
                assertEquals(listOf(outerFailure), cleanupFatal.suppressed.toList())
            }
            assertFailsWith<RejectedExecutionException> { runtime.submit(domain, Callable { 0 }) }
        }
    }

    @Test
    fun `ordinary body failure restores and capture failure consumes no admission`() {
        open().use { runtime ->
            val domain = runtime.prepare(policy(), DomainLimits(1, 1))
            val caller = Thread.currentThread()
            val captureFailure = IllegalArgumentException("caller capture")
            val failing = InvocationContextBridge {
                assertTrue(Thread.currentThread() === caller)
                throw captureFailure
            }
            assertTrue(assertFailsWith<IllegalArgumentException> { runtime.captureInvocation(domain, failing, Callable { 0 }) } === captureFailure)
            declared.set(mapOf("name" to "business"))
            try {
                val business = IllegalArgumentException("business")
                val handle = runtime.submit(domain, runtime.captureInvocation(domain, bridge(), Callable<Int> { throw business }))
                assertTrue(assertFailsWith<java.util.concurrent.ExecutionException> { handle.result().toCompletableFuture().get(5, TimeUnit.SECONDS) }.cause === business)
                handle.executionEnd().toCompletableFuture().get(5, TimeUnit.SECONDS)
                assertNull(domain.call(Callable { declared.get() }))
                val captured = runtime.captureInvocation(domain, bridge(), Callable { 1 })
                assertFailsWith<IllegalStateException> { captured.call() }
                assertEquals("business", declared.get()["name"])
            } finally {
                declared.remove()
            }
        }
    }

    @Test
    fun `application failure has zero body entry and quarantines unproved worker context`() {
        open().use { runtime ->
            val domain = runtime.prepare(policy(), DomainLimits(1, 1))
            val calls = AtomicInteger()
            val applicationFailure = IllegalStateException("partially applied")
            val context = InvocationContextBridge { InvocationContextSnapshot(emptyMap()) { throw applicationFailure } }
            val handle = runtime.submit(domain, runtime.captureInvocation(domain, context, Callable { calls.incrementAndGet() }))
            assertTrue(assertFailsWith<java.util.concurrent.ExecutionException> { handle.result().toCompletableFuture().get(5, TimeUnit.SECONDS) }.cause === applicationFailure)
            assertTrue(assertIs<ExecutionEnd.Finished>(handle.executionEnd().toCompletableFuture().get(5, TimeUnit.SECONDS)).failure === applicationFailure)
            assertEquals(0, calls.get())
            assertFailsWith<RejectedExecutionException> { runtime.submit(domain, Callable { 0 }) }
        }
    }

    @Test
    fun `fatal restoration promotes over business failure and clean restoration preserves body fatal`() {
        for (restoreFatal in listOf(false, true)) {
            open().use { runtime ->
                val domain = runtime.prepare(policy(), DomainLimits(1, 1))
                val fatal = LinkageError("original fatal")
                val business = IllegalArgumentException("original business")
                val restored = CountDownLatch(1)
                val captured = runtime.captureInvocation(
                    domain,
                    bridge(restore = {
                        restored.countDown()
                        if (restoreFatal) throw fatal
                    }),
                    Callable<Int> { if (restoreFatal) throw business else throw fatal },
                )
                val handle = runtime.submit(domain, captured)
                assertTrue(assertFailsWith<java.util.concurrent.ExecutionException> { handle.result().toCompletableFuture().get(5, TimeUnit.SECONDS) }.cause === fatal)
                assertTrue(assertIs<ExecutionEnd.Finished>(handle.executionEnd().toCompletableFuture().get(5, TimeUnit.SECONDS)).failure === fatal)
                assertEquals(0L, restored.count)
                if (restoreFatal) assertTrue(fatal.suppressed.any { it === business })
                assertFailsWith<RejectedExecutionException> { runtime.submit(domain, Callable { 0 }) }
            }
        }
    }

    @Test
    fun `missing required read resource rejects preparation before any domain can admit`() {
        val root = Files.createTempDirectory("missing-prepared-resource-")
        try {
            open().use { runtime ->
                val policy = WorkerPolicyBuilder.denyList().allowFsRead(root.resolve("missing")).build()
                assertFailsWith<java.nio.file.NoSuchFileException> { runtime.prepare(policy, DomainLimits(1, 1)) }
            }
        } finally {
            Files.delete(root)
        }
    }

    @Test
    fun `missing writable leaf never implicitly grants its parent`() {
        val root = Files.createTempDirectory("missing-prepared-output-")
        try {
            open().use { runtime ->
                val policy = WorkerPolicyBuilder.denyList().allowFsReadWrite(root.resolve("future-output")).build()
                assertFailsWith<java.nio.file.NoSuchFileException> { runtime.prepare(policy, DomainLimits(1, 1)) }
            }
        } finally {
            Files.delete(root)
        }
    }
}
