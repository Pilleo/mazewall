package dev.mazewall.portal

import dev.mazewall.platform.lifecycle.Deadline
import dev.mazewall.portal.internal.InFlightCall
import dev.mazewall.portal.spi.PortalFrame
import dev.mazewall.portal.spi.PortalKind
import dev.mazewall.portal.spi.PortalPayload
import dev.mazewall.portal.spi.schema.RuntimeCodecClassGenerator
import dev.mazewall.portal.spi.schema.RuntimeSchemaCompiler
import dev.mazewall.portal.wire.PortalCodec
import dev.mazewall.portal.wire.PortalMethod
import dev.mazewall.portal.wire.PortalReplyBudget
import dev.mazewall.portal.wire.PortalRequestWriter
import dev.mazewall.portal.wire.PortalWireBroker
import dev.mazewall.portal.wire.ReplyBudgetProfile
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import unit.portal.budget.ProfiledDto
import unit.portal.budget.ProfiledReplyContract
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
        val held = group.acquire(payloadBytes = 1024, profile = ReplyBudgetProfile.RAW)
        val deadline = Deadline.afterMillis(10_000L)
        val lease = group.newLease(profile = ReplyBudgetProfile.RAW, deadline = deadline)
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
        group.withReservation(1024, profile = ReplyBudgetProfile.RAW) { assertTrue(PortalReplyBudget.current() != null) }
    }

    @Test
    fun `computeCost differentiates RAW, FLAT_SCALAR, and STRUCTURED profiles`() {
        val eightMib = 8 * 1024 * 1024
        val rawCost = PortalReplyBudget.computeCost(eightMib, ReplyBudgetProfile.RAW)
        assertEquals(eightMib.toLong(), rawCost.totalBytes)
        assertEquals(eightMib.toLong(), rawCost.decodeBytes)

        val wireBytesForEightMibArray = Int.SIZE_BYTES + eightMib
        val flatCost = PortalReplyBudget.computeCost(wireBytesForEightMibArray, ReplyBudgetProfile.FLAT_SCALAR)
        assertEquals(2L * wireBytesForEightMibArray + 4_096L, flatCost.totalBytes)
        assertEquals(wireBytesForEightMibArray + 4_096L, flatCost.decodeBytes)

        val structuredCost = PortalReplyBudget.computeCost(eightMib, ReplyBudgetProfile.STRUCTURED)
        assertEquals(12L * eightMib + 256L * 1024L, structuredCost.totalBytes)
        assertEquals(8L * eightMib + 256L * 1024L, structuredCost.decodeBytes)
    }

    @Test
    fun `8 MiB byte array reply fits FLAT_SCALAR inside 20 MiB budget while STRUCTURED rejects`() {
        val eightMib = ByteArray(8 * 1024 * 1024) { (it and 0xFF).toByte() }
        val encoded = PortalCodec.encodeBytes(eightMib)
        val twentyMib = 20L * 1024L * 1024L
        val group = PortalReplyBudget(groupLimit = twentyMib, runtimeLimit = twentyMib).group()

        val decoded =
            group.withReservation(encoded.size, profile = ReplyBudgetProfile.FLAT_SCALAR) {
                val reader = PortalCodec.Reader(encoded)
                reader.bytes().also { reader.requireExhausted() }
            }
        assertArrayEquals(eightMib, decoded)

        assertThrows(PortalCallException::class.java) {
            group.withReservation(encoded.size, profile = ReplyBudgetProfile.STRUCTURED) {
                error("96.25 MiB structured reservation must exceed 20 MiB budget")
            }
        }
    }

    @Test
    fun `synthesized runtime stubs propagate FLAT_SCALAR for byte array and primitives and STRUCTURED for DTOs, lists, and strings`() {
        val schema = RuntimeSchemaCompiler.compile(ProfiledReplyContract::class.java)
        val observedProfiles = mutableListOf<ReplyBudgetProfile>()
        val recordingBroker = object : PortalWireBroker {
            override fun <T> invokeValidated(
                method: PortalMethod,
                payload: ByteArray,
                vararg granted: Capability.ReadFd,
                decodeReply: (ByteArray) -> T,
            ): T = error("expected profiled overload")

            override fun <T> invokeValidated(
                method: PortalMethod,
                payload: ByteArray,
                vararg granted: Capability.ReadFd,
                replyProfile: ReplyBudgetProfile,
                decodeReply: (ByteArray) -> T,
            ): T {
                observedProfiles += replyProfile
                return decodeReply(replyBytesFor(method))
            }

            override fun <T> invokeEncoded(
                method: PortalMethod,
                vararg granted: Capability.ReadFd,
                encode: (PortalRequestWriter) -> Unit,
                decodeReply: (ByteArray) -> T,
            ): T = error("expected profiled overload")

            override fun <T> invokeEncoded(
                method: PortalMethod,
                vararg granted: Capability.ReadFd,
                replyProfile: ReplyBudgetProfile,
                encode: (PortalRequestWriter) -> Unit,
                decodeReply: (ByteArray) -> T,
            ): T {
                observedProfiles += replyProfile
                return decodeReply(replyBytesFor(method))
            }

            override fun <T> invokeReconstructed(
                method: PortalMethod,
                vararg granted: Capability.ReadFd,
                encode: ((PortalRequestWriter) -> Unit)?,
                decodeReply: (ByteArray) -> (() -> T),
            ): T {
                observedProfiles += ReplyBudgetProfile.STRUCTURED
                return decodeReply(replyBytesFor(method))()
            }

            private fun replyBytesFor(method: PortalMethod): ByteArray {
                val matched = schema.methods.single { it.id == method.wire }
                val writer = PortalRequestWriter()
                when (matched.method.name) {
                    "bytesReply" -> writer.bytes(byteArrayOf(1, 2, 3))
                    "intReply" -> writer.int(42)
                    "stringReply" -> writer.string("hello")
                    "listReply" -> {
                        writer.int(1)
                        writer.int(7)
                    }
                    "dtoReply" -> writer.string("ok")
                    else -> error("unexpected method ${matched.method.name}")
                }
                return writer.toByteArray()
            }
        }
        val stub = RuntimeCodecClassGenerator.instantiateStub(
            ProfiledReplyContract::class.java,
            RuntimeCodecClassGenerator.synthesizeStubConstructor(schema),
            recordingBroker,
        )
        assertArrayEquals(byteArrayOf(1, 2, 3), stub.bytesReply(byteArrayOf(9)))
        assertEquals(42, stub.intReply())
        assertEquals("hello", stub.stringReply())
        assertEquals(listOf(7), stub.listReply())
        assertEquals(ProfiledDto("ok"), stub.dtoReply())
        assertEquals(
            listOf(
                ReplyBudgetProfile.FLAT_SCALAR,
                ReplyBudgetProfile.FLAT_SCALAR,
                ReplyBudgetProfile.STRUCTURED,
                ReplyBudgetProfile.STRUCTURED,
                ReplyBudgetProfile.STRUCTURED,
            ),
            observedProfiles,
        )
    }

    @Test
    fun `exhaustion reports actual payload required bytes and replyGroupBytes replyRuntimeBytes limits`() {
        val group = PortalReplyBudget(groupLimit = 1024L, runtimeLimit = 2048L).group()
        val immediate =
            assertThrows(PortalCallException::class.java) {
                group.withReservation(2048, profile = ReplyBudgetProfile.RAW) {}
            }
        assertTrue(immediate.isHostBudgetDenial, "expected isHostBudgetDenial=true on immediate exhaustion")
        val immediateMsg = immediate.message.orEmpty()
        assertTrue("payloadBytes=2048" in immediateMsg, immediateMsg)
        assertTrue("requiredBytes=2048" in immediateMsg, immediateMsg)
        assertTrue("replyGroupBytes=1024" in immediateMsg, immediateMsg)
        assertTrue("replyRuntimeBytes=2048" in immediateMsg, immediateMsg)
        assertTrue("profile=RAW" in immediateMsg, immediateMsg)

        val held = group.acquire(1024, profile = ReplyBudgetProfile.RAW)
        try {
            val lease = group.newLease(profile = ReplyBudgetProfile.RAW, deadline = Deadline.afterMillis(1L))
            val timedOut =
                assertThrows(PortalCallException::class.java) {
                    lease.acquire(512) { false }
                }
            assertTrue(timedOut.isHostBudgetDenial, "expected isHostBudgetDenial=true on reply-wait exhaustion")
            val msg = timedOut.message.orEmpty()
            assertTrue("payloadBytes=512" in msg, msg)
            assertTrue("requiredBytes=512" in msg, msg)
            assertTrue("replyGroupBytes=1024" in msg, msg)
            assertTrue("replyRuntimeBytes=2048" in msg, msg)
        } finally {
            held.retire()
        }
    }
}
