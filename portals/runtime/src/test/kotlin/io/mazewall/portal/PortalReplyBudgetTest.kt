package io.mazewall.portal

import io.mazewall.platform.lifecycle.Deadline
import io.mazewall.portal.internal.InFlightCall
import io.mazewall.portal.spi.PortalFrame
import io.mazewall.portal.spi.PortalKind
import io.mazewall.portal.spi.PortalPayload
import io.mazewall.portal.wire.PortalCodec
import io.mazewall.portal.wire.PortalMethod
import io.mazewall.portal.wire.PortalReplyBudget
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

class PortalReplyBudgetTest {
    @Test
    fun `receive capacity is shared across groups and returns on failure`() {
        val budget = PortalReplyBudget(runtimeLimit = 256L * 1024 * 1024)
        val first = budget.group()
        val second = budget.group()
        val third = budget.group()
        val responseLimit = PortalFrame.MAX_PAYLOAD
        val failed = assertThrows(IllegalStateException::class.java) {
            first.withReservation(responseLimit) {
                second.withReservation(responseLimit) {
                    val rejection = assertThrows(PortalCallException::class.java) {
                        third.withReservation(responseLimit) { error("must reject before dispatch") }
                    }
                    assertEquals(PortalInvocationEvidence.NOT_STARTED, rejection.evidence)
                    error("materialization failed")
                }
            }
        }
        assertEquals("materialization failed", failed.message)
        third.withReservation(responseLimit) { assertTrue(PortalReplyBudget.current() != null) }
    }

    @Test
    fun `a concurrent call cannot use capacity until decoding ends`() {
        val group = PortalReplyBudget(groupLimit = 128L * 1024 * 1024).group()
        val entered = CountDownLatch(1)
        val leave = CountDownLatch(1)
        Executors.newVirtualThreadPerTaskExecutor().use { threads ->
            val first = threads.submit {
                group.withReservation(PortalFrame.MAX_PAYLOAD) {
                    entered.countDown()
                    check(leave.await(10, TimeUnit.SECONDS))
                }
            }
            try {
                assertTrue(entered.await(10, TimeUnit.SECONDS))
                val rejection = assertThrows(PortalCallException::class.java) {
                    group.withReservation(PortalFrame.MAX_PAYLOAD) { error("must reject before dispatch") }
                }
                assertEquals(PortalInvocationEvidence.NOT_STARTED, rejection.evidence)
            } finally {
                leave.countDown()
            }
            first.get(10, TimeUnit.SECONDS)
        }
        group.withReservation(PortalFrame.MAX_PAYLOAD) { assertTrue(PortalReplyBudget.current() != null) }
    }

    @Test
    fun `collection charges can reject before the aggregate element ceiling`() {
        val count = PortalCodec.encodeInt(PortalCodec.MAX_COLLECTION_ELEMENTS)
        val payload = PortalCodec.concat(List(12) { count })
        val group = PortalReplyBudget().group()
        val failure = assertThrows(PortalMalformedPayloadException::class.java) {
            group.withReservation(payload.size) {
                val reader = PortalCodec.Reader(payload)
                repeat(12) { reader.collectionCount() }
            }
        }
        assertTrue(failure.message.orEmpty().contains("reply decode budget"))
        group.withReservation(PortalFrame.MAX_PAYLOAD) { assertTrue(PortalReplyBudget.current() != null) }
    }

    @Test
    fun `interruption returns reply capacity when decode unwinds`() {
        val group = PortalReplyBudget(groupLimit = 128L * 1024 * 1024).group()
        val entered = CountDownLatch(1)
        val interrupted = AtomicBoolean()
        val thread = Thread.ofVirtual().start {
            try {
                group.withReservation(PortalFrame.MAX_PAYLOAD) {
                    entered.countDown()
                    check(CountDownLatch(1).await(10, TimeUnit.SECONDS))
                }
            } catch (_: InterruptedException) {
                interrupted.set(true)
            }
        }
        try {
            assertTrue(entered.await(10, TimeUnit.SECONDS))
        } finally {
            thread.interrupt()
            thread.join(10_000)
        }
        assertTrue(interrupted.get())
        group.withReservation(PortalFrame.MAX_PAYLOAD) { assertTrue(PortalReplyBudget.current() != null) }
    }

    @Test
    fun `decoder rejects an expensive decimal before parsing it`() {
        val budget = PortalReplyBudget().group()
        budget.withReservation(8_192) {
            assertEquals("1.25", PortalCodec.Reader(PortalCodec.encodeString("1.25")).bigDecimal().toString())
            val payload = PortalCodec.encodeString("9".repeat(4_097))
            val failure = assertThrows(PortalMalformedPayloadException::class.java) {
                PortalCodec.Reader(payload, "fixture.decimal.return").bigDecimal()
            }
            assertEquals("fixture.decimal.return", failure.context)
            assertTrue(failure.message.orEmpty().contains("decimal"))
        }
    }

    @Test
    fun `InFlightCall markCallerFinished wakes blocked acquireReplyLease promptly without waiting for deadline`() {
        assertInFlightCallWakesBlockedAcquire { call -> call.markCallerFinished() }
    }

    @Test
    fun `InFlightCall abort wakes blocked acquireReplyLease promptly without waiting for deadline`() {
        assertInFlightCallWakesBlockedAcquire { call -> call.abort(IllegalStateException("slot failed"), null) }
    }

    private fun assertInFlightCallWakesBlockedAcquire(triggerWake: (InFlightCall) -> Unit) {
        val budget = PortalReplyBudget(groupLimit = 1024L, runtimeLimit = 1024L)
        val group = budget.group()
        val held = group.acquire(payloadBytes = 1024, raw = true)
        val deadline = Deadline.afterMillis(10_000L)
        val lease = group.newLease(raw = true, deadline = deadline)
        val request = PortalFrame(PortalKind.Request, 1, PortalMethod.Echo, PortalPayload.wrapOwned(ByteArray(0)), 0)
        val call = InFlightCall(request, lease, deadline)
        val enteredAcquire = CountDownLatch(1)
        val outcome = CompletableFuture<Throwable?>()
        val reader =
            Thread.ofPlatform().start {
                val caught = runCatching {
                    call.acquireReplyLease(512) {
                        enteredAcquire.countDown()
                        false
                    }
                }.exceptionOrNull()
                outcome.complete(caught)
            }
        try {
            assertTrue(enteredAcquire.await(5, TimeUnit.SECONDS))
            val parkDeadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(2)
            while (reader.state != Thread.State.TIMED_WAITING && !outcome.isDone && System.nanoTime() < parkDeadline) {
                Thread.onSpinWait()
            }
            assertEquals(Thread.State.TIMED_WAITING, reader.state, "reader thread must be parked in ReplyLease.acquire")

            val wakeStart = System.nanoTime()
            triggerWake(call)
            val failure = outcome.get(1, TimeUnit.SECONDS)
            val elapsedMs = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - wakeStart)
            assertTrue(failure is PortalCallException, "expected PortalCallException, got: $failure")
            assertEquals(PortalInvocationEvidence.UNKNOWN_COMPLETION, (failure as PortalCallException).evidence)
            assertTrue(elapsedMs < 1_000L, "expected prompt wake (< 1000ms), took ${elapsedMs}ms")
        } finally {
            call.markCallerFinished()
            held.retire()
            reader.join(5_000L)
        }
        group.withReservation(1024, raw = true) { assertTrue(PortalReplyBudget.current() != null) }
    }
}
