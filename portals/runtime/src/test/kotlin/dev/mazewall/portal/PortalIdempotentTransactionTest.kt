package dev.mazewall.portal

import dev.mazewall.platform.lifecycle.Deadline
import dev.mazewall.portal.internal.PortalCallDeadline
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertSame
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.io.IOException
import java.time.Duration
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.function.Function
import java.util.function.Supplier

internal class PortalIdempotentTransactionTest {
    private class TrackedHandle(
        val attempt: Int,
        private val onClose: () -> Unit = {},
    ) : AutoCloseable {
        val closeCount = AtomicInteger(0)

        override fun close() {
            closeCount.incrementAndGet()
            onClose()
        }
    }

    @Test
    fun `builder defaults validation and equality work for Kotlin and Java`() {
        val defaults = PortalIdempotentTransaction.defaults()
        assertEquals(2, defaults.maxRetries)
        assertEquals(Duration.ofSeconds(30), defaults.totalDeadline)
        assertFalse(defaults.retryOnUnknownCompletion)
        assertEquals(Duration.ofMillis(25), defaults.initialBackoff)
        assertEquals(Duration.ofMillis(500), defaults.maxBackoff)
        assertEquals(defaults, defaults.toBuilder().build())
        assertEquals(defaults.hashCode(), defaults.toBuilder().build().hashCode())
        assertTrue(defaults.toString().contains("maxRetries=2"))

        val built =
            PortalIdempotentTransaction
                .builder()
                .maxRetries(4)
                .totalDeadline(Duration.ofSeconds(5))
                .retryOnUnknownCompletion(true)
                .initialBackoff(Duration.ofMillis(10))
                .maxBackoff(Duration.ofMillis(80))
                .build()
        assertEquals(4, built.maxRetries)
        assertEquals(Duration.ofSeconds(5), built.totalDeadline)
        assertTrue(built.retryOnUnknownCompletion)
        assertEquals(Duration.ofMillis(10), built.initialBackoff)
        assertEquals(Duration.ofMillis(80), built.maxBackoff)
        assertEquals(built, built.toBuilder().build())

        assertThrows(IllegalArgumentException::class.java) { PortalIdempotentTransaction(maxRetries = -1) }
        assertThrows(IllegalArgumentException::class.java) { PortalIdempotentTransaction(maxRetries = 17) }
        assertThrows(IllegalArgumentException::class.java) { PortalIdempotentTransaction(totalDeadline = Duration.ZERO) }
        assertThrows(IllegalArgumentException::class.java) { PortalIdempotentTransaction(totalDeadline = Duration.ofMillis(-5)) }
        assertThrows(IllegalArgumentException::class.java) { PortalIdempotentTransaction(initialBackoff = Duration.ofMillis(-1)) }
        assertThrows(IllegalArgumentException::class.java) {
            PortalIdempotentTransaction(initialBackoff = Duration.ofMillis(100), maxBackoff = Duration.ofMillis(50))
        }
    }

    @Test
    fun `retries PortalStateLostException and closes every handle between attempts`() {
        val opened = mutableListOf<TrackedHandle>()
        val sleeps = mutableListOf<Long>()
        val tx =
            PortalIdempotentTransaction
                .builder()
                .maxRetries(3)
                .totalDeadline(Duration.ofSeconds(10))
                .initialBackoff(Duration.ofMillis(20))
                .maxBackoff(Duration.ofMillis(100))
                .build()

        val result =
            tx.executeForTest(
                init = {
                    val handle = TrackedHandle(opened.size + 1)
                    opened += handle
                    handle
                },
                action = { handle ->
                    if (handle.attempt < 3) {
                        throw PortalStateLostException("svc.Archive", "worker died", handle.attempt, null)
                    }
                    "ok-attempt-${handle.attempt}"
                },
                sleeper = { sleeps += it },
                jitterFraction = { 1.0 },
            )

        assertEquals("ok-attempt-3", result)
        assertEquals(3, opened.size)
        opened.forEach { handle -> assertEquals(1, handle.closeCount.get()) }
        assertEquals(listOf(20L, 40L), sleeps)
    }

    @Test
    fun `classifies retryable vs non-retryable failures strictly by typed contract`() {
        val defaultTx = PortalIdempotentTransaction.defaults()
        val unknownOkTx = PortalIdempotentTransaction.builder().retryOnUnknownCompletion(true).build()

        // Retryable by default
        assertTrue(defaultTx.isRetryable(PortalStateLostException("g", "died", 1, null)))
        assertTrue(defaultTx.isRetryable(PortalWorkerStartupException(PortalServiceId("svc"), IOException("transient"))))
        val retryableNotStarted = PortalCallException("cooldown", PortalInvocationEvidence.NOT_STARTED).also { it.retryableNotStarted = true }
        assertTrue(defaultTx.isRetryable(retryableNotStarted))

        // Non-retryable ALWAYS
        assertFalse(defaultTx.isRetryable(PortalCallException("tenant mismatch", PortalInvocationEvidence.NOT_STARTED)))
        assertFalse(defaultTx.isRetryable(PortalCallException("completed", PortalInvocationEvidence.COMPLETED)))
        assertFalse(defaultTx.isRetryable(PortalRemoteCallException("java.lang.IllegalStateException", "boom")))
        assertFalse(defaultTx.isRetryable(PortalMalformedPayloadException("corrupt")))
        assertFalse(defaultTx.isRetryable(PortalTimeoutException("timed out", PortalInvocationEvidence.NOT_STARTED)))
        assertFalse(defaultTx.isRetryable(PortalTimeoutException("timed out", PortalInvocationEvidence.UNKNOWN_COMPLETION)))
        assertFalse(unknownOkTx.isRetryable(PortalTimeoutException("timed out", PortalInvocationEvidence.UNKNOWN_COMPLETION)))
        assertFalse(defaultTx.isRetryable(PortalRuntimeClosedException()))
        assertFalse(defaultTx.isRetryable(PortalWorkerStartupException(PortalServiceId("svc"), PortalRuntimeClosedException())))
        assertFalse(defaultTx.isRetryable(IllegalStateException("business failure")))
        assertFalse(defaultTx.isRetryable(InterruptedException("interrupted")))
        assertFalse(defaultTx.isRetryable(AssertionError("fatal")))

        val budgetDenial =
            PortalCallException("reply budget denied", PortalInvocationEvidence.NOT_STARTED).also {
                it.isHostBudgetDenial = true
                it.retryableNotStarted = true
            }
        assertFalse(defaultTx.isRetryable(budgetDenial))

        // UNKNOWN_COMPLETION requires explicit opt-in
        val unknownCrash = PortalCallException("worker crashed mid-call", PortalInvocationEvidence.UNKNOWN_COMPLETION)
        assertFalse(defaultTx.isRetryable(unknownCrash))
        assertTrue(unknownOkTx.isRetryable(unknownCrash))
    }

    @Test
    fun `never retries non-retryable errors and attaches suppressed failures when retries exhaust`() {
        val attempts = AtomicInteger(0)
        val tx =
            PortalIdempotentTransaction
                .builder()
                .maxRetries(2)
                .initialBackoff(Duration.ZERO)
                .maxBackoff(Duration.ZERO)
                .build()

        assertThrows(PortalRemoteCallException::class.java) {
            tx.executeActionForTest(
                action = {
                    attempts.incrementAndGet()
                    throw PortalRemoteCallException("java.lang.IllegalArgumentException", "bad arg")
                },
                sleeper = {},
            )
        }
        assertEquals(1, attempts.get())

        val exhausted = AtomicInteger(0)
        val thrown =
            assertThrows(PortalStateLostException::class.java) {
                tx.executeActionForTest(
                    action = {
                        val n = exhausted.incrementAndGet()
                        throw PortalStateLostException("svc", "attempt-$n", n, null)
                    },
                    sleeper = {},
                )
            }
        assertEquals(3, exhausted.get())
        assertEquals(3, thrown.workerEpoch)
        assertEquals(2, thrown.suppressed.size)
        assertEquals(1, (thrown.suppressed[0] as PortalStateLostException).workerEpoch)
        assertEquals(2, (thrown.suppressed[1] as PortalStateLostException).workerEpoch)
    }

    @Test
    fun `enforces a single non-resetting monotonic totalDeadline clamped to tighter outer deadline`() {
        val seenDeadlines = mutableListOf<Long>()
        val tx =
            PortalIdempotentTransaction
                .builder()
                .maxRetries(2)
                .totalDeadline(Duration.ofSeconds(10))
                .initialBackoff(Duration.ofMillis(10))
                .maxBackoff(Duration.ofMillis(10))
                .build()

        val result =
            tx.executeActionForTest(
                action = {
                    seenDeadlines += PortalCallDeadline.effectiveDeadline(60_000L).remainingMillis().toLong()
                    if (seenDeadlines.size == 1) {
                        pauseMillis(25L)
                        throw PortalStateLostException("svc", "lost", 1, null)
                    }
                    "done"
                },
                sleeper = ::pauseMillis,
            )
        assertEquals("done", result)
        assertEquals(2, seenDeadlines.size)
        assertTrue(seenDeadlines[1] < seenDeadlines[0], "deadline must strictly decrease: $seenDeadlines")
        assertTrue(seenDeadlines[0] <= 10_000L)

        // Tighter outer PortalCallDeadline clamps inner transaction deadline
        val tightOuter = Deadline.afterMillis(120L)
        PortalCallDeadline.withDeadline(tightOuter) {
            val observed =
                tx.execute {
                    PortalCallDeadline.effectiveDeadline(60_000L).remainingMillis().toLong()
                }
            assertTrue(observed <= 120L, "expected inner deadline clamped to <= 120ms, got $observed")
        }

        // Expired totalDeadline stops retries immediately without sleeping past deadline
        val shortTx =
            PortalIdempotentTransaction
                .builder()
                .maxRetries(5)
                .totalDeadline(Duration.ofMillis(35))
                .initialBackoff(Duration.ofMillis(50))
                .maxBackoff(Duration.ofMillis(50))
                .build()
        val calls = AtomicInteger(0)
        assertThrows(PortalStateLostException::class.java) {
            shortTx.execute {
                calls.incrementAndGet()
                pauseMillis(45L)
                throw PortalStateLostException("svc", "late", calls.get(), null)
            }
        }
        assertEquals(1, calls.get())
    }

    private fun pauseMillis(millis: Long) {
        CountDownLatch(1).await(millis, TimeUnit.MILLISECONDS)
    }

    @Test
    fun `propagates fatal Error from handle close without retry and supports Java Supplier and Function overloads`() {
        val tx =
            PortalIdempotentTransaction
                .builder()
                .maxRetries(3)
                .initialBackoff(Duration.ZERO)
                .maxBackoff(Duration.ZERO)
                .build()

        // Secondary non-fatal close exception attaches as suppressed and still allows retry
        val secondaryAttempts = AtomicInteger(0)
        val recovered =
            tx.execute(
                init = {
                    val n = secondaryAttempts.incrementAndGet()
                    TrackedHandle(n) {
                        if (n == 1) throw IllegalStateException("close failed")
                    }
                },
                action = { handle ->
                    if (handle.attempt == 1) {
                        throw PortalStateLostException("svc", "lost", 1, null)
                    }
                    "recovered-${handle.attempt}"
                },
            )
        assertEquals("recovered-2", recovered)

        // Fatal Error during handle close is promoted and never retried
        val fatalAttempts = AtomicInteger(0)
        val fatalError = AssertionError("fatal close")
        val thrownFatal =
            assertThrows(AssertionError::class.java) {
                tx.execute(
                    init = {
                        fatalAttempts.incrementAndGet()
                        TrackedHandle(1) { throw fatalError }
                    },
                    action = { throw PortalStateLostException("svc", "lost", 1, null) },
                )
            }
        assertSame(fatalError, thrownFatal)
        assertEquals(1, fatalAttempts.get())

        // Java Supplier / Function overloads
        val javaHandles = AtomicInteger(0)
        val javaClosed = AtomicInteger(0)
        val javaResult =
            tx.execute(
                Supplier {
                    val attempt = javaHandles.incrementAndGet()
                    TrackedHandle(attempt) { javaClosed.incrementAndGet() }
                },
                Function { handle ->
                    if (handle.attempt == 1) {
                        throw PortalStateLostException("java.svc", "died", 1, null)
                    }
                    "java-ok-${handle.attempt}"
                },
            )
        assertEquals("java-ok-2", javaResult)
        assertEquals(2, javaHandles.get())
        assertEquals(2, javaClosed.get())

        val supplierAttempts = AtomicInteger(0)
        val supplierResult =
            tx.execute(
                Supplier {
                    if (supplierAttempts.incrementAndGet() == 1) {
                        throw PortalStateLostException("java.svc", "died", 1, null)
                    }
                    "java-supplier-ok"
                },
            )
        assertEquals("java-supplier-ok", supplierResult)
    }
}
