@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.portal

import dev.mazewall.portal.internal.AuxiliaryDispatch
import dev.mazewall.portal.internal.BrokerCallContext
import dev.mazewall.portal.internal.CallAttemptHooks
import dev.mazewall.portal.internal.CallbackExchange
import dev.mazewall.portal.internal.CallbackWire
import dev.mazewall.portal.internal.MultiplexedPool
import dev.mazewall.portal.internal.PortalBrokerCallEffect
import dev.mazewall.portal.internal.PortalBrokerCallEvent
import dev.mazewall.portal.internal.PortalBrokerCallMachine
import dev.mazewall.portal.internal.PortalBrokerCallState
import dev.mazewall.portal.internal.PortalBrokerPolicy
import dev.mazewall.portal.internal.PortalDeathDispatcher
import dev.mazewall.portal.internal.PortalProtocolViolationContext
import dev.mazewall.portal.internal.PortalWorkerLaunchHandle
import dev.mazewall.portal.internal.PortalWorkerOutput
import dev.mazewall.portal.internal.RecycleReason
import dev.mazewall.portal.internal.WorkerSlot
import dev.mazewall.portal.internal.callMultiplexedFlow
import dev.mazewall.portal.internal.markSlotProtocolViolation
import dev.mazewall.portal.internal.runCallbackExchange
import dev.mazewall.portal.internal.validateCheckedOutReply
import dev.mazewall.portal.spi.PortalChannel
import dev.mazewall.portal.spi.PortalFrame
import dev.mazewall.portal.spi.PortalKind
import dev.mazewall.portal.spi.PortalPayload
import dev.mazewall.portal.wire.PortalCallbackDispatcher
import dev.mazewall.portal.wire.PortalCallbackOutcome
import dev.mazewall.portal.wire.PortalCallbackSpec
import dev.mazewall.portal.wire.PortalMethod
import dev.mazewall.portal.wire.PortalReplyBudget
import dev.mazewall.portal.wire.PortalRequestWriter
import org.junit.jupiter.api.Test
import java.io.InputStream
import java.time.Instant
import java.util.Collections
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import java.util.logging.Logger
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertSame
import kotlin.test.assertTrue

class PortalProtocolViolationAndDeathTest {
    @Test
    fun `report outside active broker frame fails closed`() {
        val failure =
            assertFailsWith<IllegalStateException> {
                PortalProtocolViolation.report("outside frame")
            }
        assertTrue(failure.message!!.contains("outside an active broker"))
    }

    @Test
    fun `report rejects blank reason`() {
        assertFailsWith<IllegalArgumentException> {
            PortalProtocolViolation.report("   ")
        }
    }

    @Test
    fun `report inside validateCheckedOutReply quarantines worker before release`() {
        val released = AtomicBoolean(false)
        val quarantined = AtomicReference<String?>()
        val request = PortalFrame(PortalKind.Request, 1, PortalMethod.Echo, PortalPayload.wrapOwned(ByteArray(0)), 0)
        var state: PortalBrokerCallState = PortalBrokerCallState.ValidatingReply(request)
        val slot = dummySlot(pid = 4242L)
        try {
            val failure =
                assertFailsWith<PortalMalformedPayloadException> {
                    validateCheckedOutReply(
                        payloadBytes = byteArrayOf(1, 2, 3),
                        decodeReply = {
                            PortalProtocolViolation.report("semantic invariant broken")
                            "should-not-release"
                        },
                        replyLease = null,
                        currentState = { state },
                        onStateChange = { state = it },
                        releaseWorker = { released.set(true) },
                        slot = slot,
                        onProtocolViolation = { s, reason ->
                            s.crash.retirementReason = SlotRetirementReason.PROTOCOL_VIOLATION
                            quarantined.set(reason)
                        },
                    )
                }

            assertEquals("semantic invariant broken", failure.message)
            assertEquals("semantic invariant broken", quarantined.get())
            assertEquals(SlotRetirementReason.PROTOCOL_VIOLATION, slot.crash.retirementReason)
            assertFalse(released.get(), "compromised worker must never be released back to the pool")
            assertEquals(PortalBrokerCallState.Failed, state)
        } finally {
            retireDummySlot(slot)
        }
    }

    @Test
    fun `validateCheckedOutReply wraps PortalCallException in PortalMalformedPayloadException when report was called`() {
        val released = AtomicBoolean(false)
        val request = PortalFrame(PortalKind.Request, 2, PortalMethod.Echo, PortalPayload.wrapOwned(ByteArray(0)), 0)
        var state: PortalBrokerCallState = PortalBrokerCallState.ValidatingReply(request)
        val slot = dummySlot(pid = 4243L)
        val inner = PortalCallException("not started decoy", PortalInvocationEvidence.NOT_STARTED)
        try {
            val failure =
                assertFailsWith<PortalMalformedPayloadException> {
                    validateCheckedOutReply(
                        payloadBytes = byteArrayOf(1),
                        decodeReply = {
                            PortalProtocolViolation.report("reported before PortalCallException")
                            throw inner
                        },
                        replyLease = null,
                        currentState = { state },
                        onStateChange = { state = it },
                        releaseWorker = { released.set(true) },
                        slot = slot,
                        onProtocolViolation = ::markSlotProtocolViolation,
                    )
                }
            assertEquals("reported before PortalCallException", failure.message)
            assertSame(inner, failure.cause)
            assertEquals(PortalInvocationEvidence.UNKNOWN_COMPLETION, failure.evidence)
            assertEquals(SlotRetirementReason.PROTOCOL_VIOLATION, slot.crash.retirementReason)
            assertFalse(released.get())
            assertEquals(PortalBrokerCallState.Failed, state)
        } finally {
            retireDummySlot(slot)
        }
    }

    @Test
    fun `AuxiliaryDispatch holds multiplexed permit through reply validation by default`() {
        assertTrue(AuxiliaryDispatch().holdPermitThroughReplyValidation)
    }

    @Test
    fun `callMultiplexedFlow quarantines worker on PortalProtocolViolation report and keeps healthy worker on ordinary HostFailure`() {
        val (slot1, peer1) = dummySlotPair(pid = 6001L)
        val (slot2, peer2) = dummySlotPair(pid = 6002L)
        val idle = ArrayBlockingQueue<WorkerSlot>(2)
        val tracked = Collections.newSetFromMap(ConcurrentHashMap<WorkerSlot, Boolean>())
        val recycled = CopyOnWriteArrayList<Pair<WorkerSlot, RecycleReason>>()
        val broker = ProcessBroker()
        val muxPool =
            MultiplexedPool(
                maxConcurrencyPerWorker = 2,
                idle = idle,
                trackedSlots = tracked,
                rejectFailedAdmission = {},
                isPoolDepletedInCooldown = { false },
                scheduleRecycle = { s, r -> recycled.add(s to r) },
                captureCrashReportNow = {},
            )
        val context =
            BrokerCallContext(
                broker = broker,
                policy = PortalBrokerPolicy(),
                nextId = AtomicInteger(1),
                checkoutWorker = { error("unused") },
                returnToPoolOrDestroy = {},
                scheduleRecycle = { s, r -> recycled.add(s to r) },
                destroySlotNow = { true },
                captureCrashReportNow = {},
                recordTiming = {},
                multiplexedPool = muxPool,
                onProtocolViolation = ::markSlotProtocolViolation,
            )
        try {
            // Slot 1: ordinary HostFailure without report() must keep worker healthy and not recycle.
            idle.add(slot1)
            tracked.add(slot1)
            muxPool.register(slot1)
            val responder1 =
                Thread.ofVirtual().start {
                    val (req, _) = peer1.receive(
                        dev.mazewall.platform.lifecycle.Deadline
                        .afterMillis(5_000L),
                    )
                    peer1.send(
                        PortalFrame(PortalKind.Response, req.requestId, req.method, PortalPayload.wrapOwned(byteArrayOf(7)), 0),
                        dev.mazewall.platform.lifecycle.Deadline
                        .afterMillis(5_000L),
                    )
                }
            val hostErr =
                assertFailsWith<IllegalStateException> {
                    callMultiplexedFlow(
                        context = context,
                        muxPool = muxPool,
                        method = PortalMethod.Echo,
                        payload = byteArrayOf(1),
                        fds = emptyList(),
                        decodeReply = { _, _ -> throw IllegalStateException("ordinary host exception") },
                        deadline = dev.mazewall.platform.lifecycle.Deadline
                            .afterMillis(5_000L),
                        replyLease = null,
                    )
                }
            responder1.join(5_000L)
            assertEquals("ordinary host exception", hostErr.message)
            assertTrue(recycled.isEmpty(), "ordinary host failure must not recycle healthy multiplexed worker")
            assertTrue(slot1 in tracked && slot1 in idle)

            // Slot 2: PortalProtocolViolation.report(...) inside decodeReply must immediately fail mux and quarantine.
            idle.clear()
            tracked.clear()
            idle.add(slot2)
            tracked.add(slot2)
            muxPool.register(slot2)
            val responder2 =
                Thread.ofVirtual().start {
                    val (req, _) = peer2.receive(
                        dev.mazewall.platform.lifecycle.Deadline
                        .afterMillis(5_000L),
                    )
                    peer2.send(
                        PortalFrame(PortalKind.Response, req.requestId, req.method, PortalPayload.wrapOwned(byteArrayOf(9)), 0),
                        dev.mazewall.platform.lifecycle.Deadline
                        .afterMillis(5_000L),
                    )
                }
            val violation =
                assertFailsWith<PortalMalformedPayloadException> {
                    callMultiplexedFlow(
                        context = context,
                        muxPool = muxPool,
                        method = PortalMethod.Echo,
                        payload = byteArrayOf(2),
                        fds = emptyList(),
                        decodeReply = { _, _ ->
                            PortalProtocolViolation.report("mux semantic violation")
                            "unreachable"
                        },
                        deadline = dev.mazewall.platform.lifecycle.Deadline
                            .afterMillis(5_000L),
                        replyLease = null,
                    )
                }
            responder2.join(5_000L)
            assertEquals("mux semantic violation", violation.message)
            assertEquals(SlotRetirementReason.PROTOCOL_VIOLATION, slot2.crash.retirementReason)
            assertEquals(1, recycled.size)
            assertSame(slot2, recycled.single().first)
            assertFalse(slot2 in idle)
            assertFalse(slot2 in tracked)
        } finally {
            muxPool.stopAll()
            peer1.retire()
            peer2.retire()
            retireDummySlot(slot1)
            retireDummySlot(slot2)
            broker.close()
        }
    }

    @Test
    fun `report inside callback yield fails closed with PortalMalformedPayloadException on return and on throw`() {
        for (alsoThrow in listOf(false, true)) {
            val quarantined = AtomicReference<String?>()
            val request = PortalFrame(PortalKind.Request, 7, PortalMethod.Echo, PortalPayload.wrapOwned(ByteArray(0)), 0)
            var state: PortalBrokerCallState = PortalBrokerCallState.AwaitingReply(request, maxCallbackHops = 4)
            val slot = dummySlot(pid = 9001L)
            val yieldPayload = PortalRequestWriter()
                .apply {
                varint(1)
                byte(42)
            }.toByteArray()
            try {
                val wire =
                    CallbackWire(
                        replyBudget = PortalReplyBudget().group(),
                        receive = {
                            PortalFrame(PortalKind.CallbackYield, 7, PortalMethod.Echo, PortalPayload.wrapOwned(yieldPayload), 0)
                        },
                        sendReply = { error("must not send callback reply after quarantine") },
                        isChannelClosed = { false },
                    )
                val exchange =
                    CallbackExchange<String>(
                        wire = wire,
                        request = request,
                        dispatch = AuxiliaryDispatch(),
                        decodeReply = { String(it) },
                        deadline = dev.mazewall.platform.lifecycle.Deadline
                            .afterMillis(1_000),
                        replyLease = null,
                        hooks = CallAttemptHooks({ state }, { state = it }, { error("must not release worker") }, null),
                        callbackSpec =
                            PortalCallbackSpec(
                                dispatcher =
                                    PortalCallbackDispatcher { reader, _ ->
                                        reader.byte()
                                        reader.requireExhausted()
                                        val thunk: () -> PortalCallbackOutcome = {
                                            PortalProtocolViolation.report("bad callback arg")
                                            if (alsoThrow) throw IllegalArgumentException("host rejected bad callback arg")
                                            PortalCallbackOutcome.Ok(ByteArray(0))
                                        }
                                        thunk
                                    },
                            ),
                        slot = slot,
                        onProtocolViolation = { s, reason ->
                            s.crash.retirementReason = SlotRetirementReason.PROTOCOL_VIOLATION
                            quarantined.set(reason)
                        },
                    )

                val thrown =
                    assertFailsWith<PortalMalformedPayloadException> {
                        runCallbackExchange(exchange)
                    }
                assertEquals("bad callback arg", quarantined.get())
                assertEquals(SlotRetirementReason.PROTOCOL_VIOLATION, slot.crash.retirementReason)
                if (alsoThrow) {
                    assertTrue(thrown.cause is IllegalArgumentException)
                }
            } finally {
                retireDummySlot(slot)
            }
        }
    }

    @Test
    fun `PortalDeathDispatcher delivers asynchronously, isolates listener exceptions, and unregisters cleanly`() {
        val dispatcher = PortalDeathDispatcher(Logger.getLogger("test-death-dispatcher"))
        try {
            val received = CopyOnWriteArrayList<PortalDeathEvent>()
            val latch = CountDownLatch(1)
            val badReg = dispatcher.register { throw IllegalStateException("listener boom") }
            val goodReg =
                dispatcher.register { event ->
                    received.add(event)
                    latch.countDown()
                }
            val event =
                PortalDeathEvent(
                    isolationGroup = "grp",
                    workerPid = 1234L,
                    workerEpoch = 5,
                    reason = SlotRetirementReason.WORKER_FAILURE,
                    exitCode = 137,
                    signal = 9,
                    oomKilled = false,
                    crashReport = null,
                    timestamp = Instant.now(),
                )
            assertEquals(event, event.copy())
            assertEquals(7, event.copy(workerEpoch = 7).workerEpoch)
            dispatcher.publish(event)
            assertTrue(latch.await(2, TimeUnit.SECONDS))
            assertEquals(listOf(event), received.toList())

            goodReg.close()
            badReg.close()
            dispatcher.publish(
                event.copy(
                    workerPid = 5678L,
                    workerEpoch = 6,
                    reason = SlotRetirementReason.SHUTDOWN,
                    exitCode = 0,
                    signal = null,
                ),
            )
            Thread.sleep(100)
            assertEquals(1, received.size)
        } finally {
            dispatcher.shutdown()
        }
    }

    private fun dummySlot(pid: Long): WorkerSlot {
        val (slot, peerChannel) = dummySlotPair(pid)
        peerChannel.retire()
        return slot
    }

    private fun dummySlotPair(pid: Long): Pair<WorkerSlot, PortalChannel> {
        val endpoint =
            dev.mazewall.platform.socket.PrivateUnixEndpoint.create(
                dev.mazewall.platform.process.RealProcessLauncher,
                "mw-pv-unit-",
                "portal.sock",
            )
        val server =
            dev.mazewall.platform.socket.RealSocketManager
                .createUnixServer(endpoint.path)
        val client =
            dev.mazewall.platform.socket.RealSocketManager
                .connect(endpoint.path)
        val peer =
            dev.mazewall.platform.socket.RealSocketManager
                .accept(server)
        val channel = PortalChannel(peer, dev.mazewall.platform.socket.RealSocketManager)
        val clientChannel = PortalChannel(client, dev.mazewall.platform.socket.RealSocketManager)
        val pump = PortalWorkerOutput(InputStream.nullInputStream())
        val handle =
            object : PortalWorkerLaunchHandle {
                override val brokerPid: Long = pid
                override val workerPid: Long = pid
                override val isolatedIdentity = null
                override val isAlive: Boolean = true
                override val output: InputStream = InputStream.nullInputStream()

                override fun exitCodeOrNull(): Int? = null

                override fun terminate(deadline: dev.mazewall.platform.lifecycle.Deadline?) {}

                override fun awaitExit(
                    timeout: Long,
                    unit: TimeUnit,
                ): Boolean = true
            }
        val slot =
            WorkerSlot(
                handle,
                channel,
                server,
                pump,
                dev.mazewall.portal.internal
                    .DirectWorkerResources(endpoint, null, null),
            )
        return slot to clientChannel
    }

    private fun retireDummySlot(slot: WorkerSlot) {
        slot.channel.retire()
        slot.retirement.retireServer(
            dev.mazewall.platform.fd
                .ResourceRetirement(),
            "test server",
            dev.mazewall.platform.socket.RealSocketManager,
            finalizeAbsent = true,
        )
        slot.pump.thread.join(1_000L)
        slot.direct?.endpoint?.retire()
    }
}
