package dev.mazewall.portal

import dev.mazewall.enforcer.api.execution.CancellationDisposition
import dev.mazewall.enforcer.api.execution.ExecutionEnd
import dev.mazewall.platform.lifecycle.Deadline
import dev.mazewall.portal.internal.PortalInvocationEvent
import dev.mazewall.portal.internal.PortalInvocationLifecycle
import dev.mazewall.portal.internal.PortalInvocationPhase
import dev.mazewall.portal.internal.PortalInvocationRetirement
import dev.mazewall.portal.internal.PortalOperationOwner
import dev.mazewall.portal.wire.PortalCodec
import dev.mazewall.portal.wire.PortalRequestWriter
import org.junit.jupiter.api.Test
import java.time.Duration
import java.util.concurrent.Callable
import java.util.concurrent.CancellationException
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CountDownLatch
import java.util.concurrent.ExecutionException
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertSame
import kotlin.test.assertTrue

class PreparedPortalOperationTest {
    @Test
    fun `queued snapshot retains copied bytes and releases admission when dispatched`() {
        val identity = Any()
        val owner = PortalOperationOwner(identity, PortalRuntimeLimits(workers = 1, maxAdmissions = 2))
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        val retired = AtomicBoolean()
        try {
            owner.submit(
                Callable {
                PortalInvocationRetirement.dispatched(identity)
                entered.countDown()
                check(release.await(5, TimeUnit.SECONDS))
            },
            )
            assertTrue(entered.await(5, TimeUnit.SECONDS))
            val input = byteArrayOf(42)
            val invocation = owner.submitSnapshot({ AutoCloseable { retired.set(true) } }, Duration.ofSeconds(5)) {
                val writer = PortalRequestWriter(maxBytes = 16)
                writer.bytes(input)
                val payload = writer.toByteArray()
                Callable {
                    PortalInvocationRetirement.dispatched(identity)
                    PortalCodec
                        .Reader(payload, "test")
                        .bytes()
                        .single()
                        .toInt()
                }
            }
            input[0] = 0
            assertFalse(retired.get())
            val attemptedReservation = AtomicBoolean()
            val rejected = owner.submitSnapshot<Unit, AutoCloseable>({
                attemptedReservation.set(true)
                AutoCloseable {}
            }) {
                error("overloaded invocation must not encode")
            }
            assertIs<ExecutionEnd.NotStarted>(rejected.executionEnd().toCompletableFuture().get(5, TimeUnit.SECONDS))
            assertFalse(attemptedReservation.get())
            release.countDown()
            assertEquals(42, invocation.result().toCompletableFuture().get(5, TimeUnit.SECONDS))
            assertIs<ExecutionEnd.Finished>(invocation.executionEnd().toCompletableFuture().get(5, TimeUnit.SECONDS))
            assertTrue(retired.get())
        } finally {
            release.countDown()
            owner.stop()
            assertTrue(owner.await(Deadline.afterMillis(5_000)))
        }
    }

    @Test
    fun `closing retains a blocked snapshot until it returns and prevents dispatch`() {
        val owner = PortalOperationOwner(Any(), PortalRuntimeLimits(maxAdmissions = 1))
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        val retired = AtomicBoolean()
        val submitted = CompletableFuture.supplyAsync {
            owner.submitSnapshot({ AutoCloseable { retired.set(true) } }) {
                entered.countDown()
                check(release.await(5, TimeUnit.SECONDS))
                Callable<Unit> { error("cancelled snapshot was dispatched") }
            }
        }
        try {
            assertTrue(entered.await(5, TimeUnit.SECONDS))
            owner.stop()
            assertFalse(owner.await(Deadline.afterMillis(25)))
            assertEquals(1, owner.unfinishedInvocations())
            assertFalse(retired.get())
        } finally {
            release.countDown()
            owner.stop()
        }
        val handle = submitted.get(5, TimeUnit.SECONDS)
        assertIs<ExecutionEnd.NotStarted>(handle.executionEnd().toCompletableFuture().get(5, TimeUnit.SECONDS))
        assertTrue(owner.await(Deadline.afterMillis(5_000)))
        assertTrue(retired.get())
    }

    @Test
    fun `cancellation transitions never erase running body or pending retirement`() {
        assertEquals(PortalInvocationPhase.ENDED, PortalInvocationLifecycle.evaluate(PortalInvocationPhase.QUEUED, PortalInvocationEvent.CANCEL))
        assertEquals(PortalInvocationPhase.RUNNING, PortalInvocationLifecycle.evaluate(PortalInvocationPhase.RUNNING, PortalInvocationEvent.CANCEL))
        assertEquals(PortalInvocationPhase.RETIRING, PortalInvocationLifecycle.evaluate(PortalInvocationPhase.RETIRING, PortalInvocationEvent.CANCEL))
        assertEquals(PortalInvocationPhase.ENDED, PortalInvocationLifecycle.evaluate(PortalInvocationPhase.RETIRING, PortalInvocationEvent.RETIREMENT_ENDED))
        assertEquals(PortalInvocationPhase.ENDED, PortalInvocationLifecycle.evaluate(PortalInvocationPhase.ENDED, PortalInvocationEvent.START))
    }

    @Test
    fun `delivery failure retains admission until exact physical retirement`() {
        val identity = Any()
        val owner = PortalOperationOwner(identity, PortalRuntimeLimits(maxAdmissions = 1))
        val initial = owner.diagnostics()
        val retirement = CompletableFuture<Unit>()
        try {
            val failed = owner.submit(
                Callable<String> {
                PortalInvocationRetirement.dispatched(identity)
                PortalInvocationRetirement.retain(retirement)
                throw PortalCallException("ambiguous worker loss")
            },
            )
            runCatching { failed.result().toCompletableFuture().get(5, TimeUnit.SECONDS) }
            failed.executionEnd().toCompletableFuture().complete(ExecutionEnd.Finished(null))
            assertFalse(failed.executionEnd().toCompletableFuture().isDone)
            assertEquals(1, owner.unfinishedInvocations())
            val rejected = owner.submit(Callable { error("overloaded body must not run") })
            assertIs<ExecutionEnd.NotStarted>(rejected.executionEnd().toCompletableFuture().get(5, TimeUnit.SECONDS))
            assertEquals(1L, owner.diagnostics().admitted)
            assertEquals(1L, owner.diagnostics().rejected)
            assertEquals(1, owner.unfinishedInvocations(), "delivery and rejected delivery cannot retire the held invocation")
            retirement.complete(Unit)
            assertIs<ExecutionEnd.Finished>(failed.executionEnd().toCompletableFuture().get(5, TimeUnit.SECONDS))
            assertEquals(CancellationDisposition.ALREADY_ENDED, failed.requestCancellation())
        } finally {
            retirement.complete(Unit)
            owner.stop()
            assertTrue(
                owner.await(
                    dev.mazewall.platform.lifecycle.Deadline
                .afterMillis(5_000),
                ),
            )
            assertEquals(0, owner.unfinishedInvocations())
            assertEquals(2L, owner.diagnostics().delivered)
            assertEquals(2L, owner.diagnostics().ended)
            assertEquals(0L, initial.admitted, "captured counter snapshots must not change")
        }
    }

    @Test
    fun `retained fatal wins in both observation orders when mapping returns`() {
        verifyRetainedFatal(fatalFirst = false, mappingThrows = false)
        verifyRetainedFatal(fatalFirst = true, mappingThrows = false)
    }

    @Test
    fun `retained fatal wins when mapping throws after catching the call failure`() {
        verifyRetainedFatal(fatalFirst = true, mappingThrows = true)
    }

    private fun verifyRetainedFatal(
        fatalFirst: Boolean,
        mappingThrows: Boolean,
    ) {
        val identity = Any()
        val owner = PortalOperationOwner(identity, PortalRuntimeLimits(maxAdmissions = 1))
        val retirement = CompletableFuture<Unit>()
        val fatal = AssertionError("fatal broker failure")
        val ordinary = PortalCallException("ordinary broker failure")
        val mappingFailure = IllegalStateException("mapping failed")
        val observations = if (fatalFirst) listOf(fatal, ordinary) else listOf(ordinary, fatal)
        try {
            val invocation = owner.submit(
                Callable {
                    PortalInvocationRetirement.dispatched(identity)
                    observations.forEach { PortalInvocationRetirement.retain(retirement, it) }
                    if (mappingThrows) throw mappingFailure
                    "mapping returned"
                },
            )
            val delivery = assertFailsWith<ExecutionException> { invocation.result().toCompletableFuture().get(5, TimeUnit.SECONDS) }
            assertSame(fatal, delivery.cause)
            assertEquals(if (mappingThrows) listOf(ordinary, mappingFailure) else listOf(ordinary), fatal.suppressed.toList())
            assertFalse(invocation.executionEnd().toCompletableFuture().isDone)
            assertEquals(1, owner.unfinishedInvocations())
            val rejected = owner.submit(Callable { error("held admission must refuse another call") })
            assertIs<ExecutionEnd.NotStarted>(rejected.executionEnd().toCompletableFuture().get(5, TimeUnit.SECONDS))
            retirement.complete(Unit)
            val end = assertIs<ExecutionEnd.Finished>(invocation.executionEnd().toCompletableFuture().get(5, TimeUnit.SECONDS))
            assertSame(fatal, end.failure)
        } finally {
            retirement.complete(Unit)
            owner.stop()
            assertTrue(owner.await(Deadline.afterMillis(5_000)))
        }
    }

    @Test
    fun `cancelled result still exposes single retained fatal at physical end`() {
        val identity = Any()
        val owner = PortalOperationOwner(identity, PortalRuntimeLimits(maxAdmissions = 1))
        val retirement = CompletableFuture<Unit>()
        val mappingEntered = CountDownLatch(1)
        val releaseMapping = CompletableFuture<Unit>()
        val fatal = AssertionError("retained broker failure")
        try {
            val invocation = owner.submit(
                Callable {
                    PortalInvocationRetirement.dispatched(identity)
                    PortalInvocationRetirement.retain(retirement, fatal)
                    mappingEntered.countDown()
                    releaseMapping.join()
                },
            )
            assertTrue(mappingEntered.await(5, TimeUnit.SECONDS))
            assertEquals(CancellationDisposition.REQUESTED, invocation.requestCancellation())
            val delivery = assertFailsWith<ExecutionException> { invocation.result().toCompletableFuture().get(5, TimeUnit.SECONDS) }
            assertIs<CancellationException>(delivery.cause)
            releaseMapping.complete(Unit)
            assertFalse(invocation.executionEnd().toCompletableFuture().isDone)
            assertEquals(1, owner.unfinishedInvocations())
            retirement.complete(Unit)
            val end = assertIs<ExecutionEnd.Finished>(invocation.executionEnd().toCompletableFuture().get(5, TimeUnit.SECONDS))
            assertSame(fatal, end.failure)
        } finally {
            releaseMapping.complete(Unit)
            retirement.complete(Unit)
            owner.stop()
            assertTrue(owner.await(Deadline.afterMillis(5_000)))
        }
    }

    @Test
    fun `running cancellation interrupts only the body and retirement retains admission`() {
        val identity = Any()
        val owner = PortalOperationOwner(identity, PortalRuntimeLimits(maxAdmissions = 1))
        val entered = CountDownLatch(1)
        val bodyInterrupted = CountDownLatch(1)
        val awaitingRetirement = CountDownLatch(1)
        val retirementInterrupted = AtomicBoolean()
        val retirement = object : CompletableFuture<Unit>() {
            override fun get(
                timeout: Long,
                unit: TimeUnit,
            ) {
                awaitingRetirement.countDown()
                try {
                    super.get(timeout, unit)
                } catch (failure: InterruptedException) {
                    retirementInterrupted.set(true)
                    throw failure
                } finally {
                    if (Thread.currentThread().isInterrupted) retirementInterrupted.set(true)
                }
            }
        }
        try {
            val invocation = owner.submit(
                Callable {
                    PortalInvocationRetirement.dispatched(identity)
                    PortalInvocationRetirement.retain(retirement)
                    entered.countDown()
                    try {
                        check(bodyInterrupted.await(5, TimeUnit.SECONDS)) { "Running worker was never interrupted" }
                    } catch (_: InterruptedException) {
                        bodyInterrupted.countDown()
                    }
                    "body retired"
                },
            )
            assertTrue(entered.await(5, TimeUnit.SECONDS))
            assertEquals(CancellationDisposition.REQUESTED, invocation.requestCancellation())
            assertTrue(bodyInterrupted.await(5, TimeUnit.SECONDS))
            assertTrue(awaitingRetirement.await(5, TimeUnit.SECONDS))
            assertEquals(CancellationDisposition.REQUESTED, invocation.requestCancellation())
            assertFalse(invocation.executionEnd().toCompletableFuture().isDone)
            assertEquals(1, owner.unfinishedInvocations())
            retirement.complete(Unit)
            val end = assertIs<ExecutionEnd.Finished>(invocation.executionEnd().toCompletableFuture().get(5, TimeUnit.SECONDS))
            assertFalse(retirementInterrupted.get())
            assertEquals(null, end.failure)
            assertEquals(CancellationDisposition.ALREADY_ENDED, invocation.requestCancellation())
        } finally {
            retirement.complete(Unit)
            owner.stop()
            assertTrue(owner.await(Deadline.afterMillis(5_000)))
        }
    }

    @Test
    fun `queued cancellation never enters mapping and releases its admission`() {
        val identity = Any()
        val owner = PortalOperationOwner(identity, PortalRuntimeLimits(workers = 1, maxAdmissions = 2))
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        val mapped = AtomicInteger()
        try {
            val active = owner.submit(
                Callable {
                PortalInvocationRetirement.dispatched(identity)
                entered.countDown()
                check(release.await(5, TimeUnit.SECONDS))
                "active"
            },
            )
            assertTrue(entered.await(5, TimeUnit.SECONDS))
            val queued = owner.submit(Callable { mapped.incrementAndGet() })
            assertEquals(CancellationDisposition.REQUESTED, queued.requestCancellation())
            assertIs<ExecutionEnd.NotStarted>(queued.executionEnd().toCompletableFuture().get(5, TimeUnit.SECONDS))
            assertEquals(0, mapped.get())
            assertEquals(1L, owner.diagnostics().cancellationRequests)
            val next = owner.submit(
                Callable {
                PortalInvocationRetirement.dispatched(identity)
                "next"
            },
            )
            release.countDown()
            assertEquals("active", active.result().toCompletableFuture().get(5, TimeUnit.SECONDS))
            assertEquals("next", next.result().toCompletableFuture().get(5, TimeUnit.SECONDS))
            assertEquals(0, mapped.get())
        } finally {
            release.countDown()
            owner.stop()
            assertTrue(
                owner.await(
                    dev.mazewall.platform.lifecycle.Deadline
                .afterMillis(5_000),
                ),
            )
            assertEquals(3L, owner.diagnostics().admitted)
            assertEquals(3L, owner.diagnostics().ended)
        }
    }

    @Test
    fun `mapping cannot substitute a different prepared broker or return local fallback`() {
        val owner = PortalOperationOwner(Any(), PortalRuntimeLimits())
        try {
            val foreign = owner.submit(
                Callable {
                PortalInvocationRetirement.dispatched(Any())
                "foreign"
            },
            )
            val local = owner.submit(Callable { "local fallback" })
            assertTrue(runCatching { foreign.result().toCompletableFuture().get(5, TimeUnit.SECONDS) }.exceptionOrNull() is ExecutionException)
            assertTrue(runCatching { local.result().toCompletableFuture().get(5, TimeUnit.SECONDS) }.exceptionOrNull() is ExecutionException)
            assertIs<ExecutionEnd.NotStarted>(foreign.executionEnd().toCompletableFuture().get(5, TimeUnit.SECONDS))
            assertIs<ExecutionEnd.NotStarted>(local.executionEnd().toCompletableFuture().get(5, TimeUnit.SECONDS))
        } finally {
            owner.stop()
            assertTrue(
                owner.await(
                    dev.mazewall.platform.lifecycle.Deadline
                .afterMillis(5_000),
                ),
            )
        }
    }
}
