package io.mazewall.portal

import io.mazewall.portal.spi.PortalFrame
import io.mazewall.portal.wire.PortalCodec
import io.mazewall.portal.wire.PortalReplyBudget
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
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
}
