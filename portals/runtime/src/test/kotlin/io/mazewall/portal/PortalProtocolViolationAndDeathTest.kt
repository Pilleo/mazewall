@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.portal

import io.mazewall.portal.internal.CallAttemptHooks
import io.mazewall.portal.internal.CallbackExchange
import io.mazewall.portal.internal.CallbackWire
import io.mazewall.portal.internal.PortalBrokerCallEffect
import io.mazewall.portal.internal.PortalBrokerCallEvent
import io.mazewall.portal.internal.PortalBrokerCallMachine
import io.mazewall.portal.internal.PortalBrokerCallState
import io.mazewall.portal.internal.PortalCallbackHandler
import io.mazewall.portal.internal.PortalDeathDispatcher
import io.mazewall.portal.internal.PortalProtocolViolationContext
import io.mazewall.portal.internal.PortalWorkerLaunchHandle
import io.mazewall.portal.internal.PortalWorkerOutput
import io.mazewall.portal.internal.WorkerSlot
import io.mazewall.portal.internal.runCallbackExchange
import io.mazewall.portal.internal.validateCheckedOutReply
import io.mazewall.portal.spi.PortalChannel
import io.mazewall.portal.spi.PortalFrame
import io.mazewall.portal.spi.PortalKind
import io.mazewall.portal.spi.PortalPayload
import io.mazewall.portal.wire.PortalMethod
import io.mazewall.portal.wire.PortalReplyBudget
import org.junit.jupiter.api.Test
import java.io.InputStream
import java.time.Instant
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference
import java.util.logging.Logger
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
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
    fun `report inside callback yield fails closed with PortalMalformedPayloadException`() {
        val quarantined = AtomicReference<String?>()
        val request = PortalFrame(PortalKind.Request, 7, PortalMethod.Echo, PortalPayload.wrapOwned(ByteArray(0)), 0)
        var state: PortalBrokerCallState = PortalBrokerCallState.AwaitingReply(request)
        val slot = dummySlot(pid = 9001L)
        try {
            val wire =
                CallbackWire(
                    replyBudget = PortalReplyBudget().group(),
                    receive = {
                        PortalFrame(PortalKind.CallbackYield, 7, PortalMethod.Echo, PortalPayload.wrapOwned(byteArrayOf(42)), 0)
                    },
                    sendReply = { error("must not send callback reply after quarantine") },
                    isChannelClosed = { false },
                )
            val exchange =
                CallbackExchange<String>(
                    wire = wire,
                    request = request,
                    dispatch = io.mazewall.portal.internal
                        .AuxiliaryDispatch(),
                    decodeReply = { String(it) },
                    deadline = io.mazewall.platform.lifecycle.Deadline
                        .afterMillis(1_000),
                    replyLease = null,
                    hooks = CallAttemptHooks({ state }, { state = it }, { error("must not release worker") }, null),
                    callbackHandler =
                        PortalCallbackHandler {
                            PortalProtocolViolation.report("bad callback arg")
                            ByteArray(0)
                        },
                    slot = slot,
                    onProtocolViolation = { s, reason ->
                        s.crash.retirementReason = SlotRetirementReason.PROTOCOL_VIOLATION
                        quarantined.set(reason)
                    },
                )

            assertFailsWith<PortalMalformedPayloadException> {
                runCallbackExchange(exchange)
            }
            assertEquals("bad callback arg", quarantined.get())
            assertEquals(SlotRetirementReason.PROTOCOL_VIOLATION, slot.crash.retirementReason)
        } finally {
            retireDummySlot(slot)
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
                    workerEpoch = 5L,
                    reason = SlotRetirementReason.WORKER_FAILURE,
                    exitCode = 137,
                    signal = 9,
                    oomKilled = false,
                    crashReport = null,
                    timestamp = Instant.now(),
                )
            dispatcher.publish(event)
            assertTrue(latch.await(2, TimeUnit.SECONDS))
            assertEquals(listOf(event), received.toList())

            goodReg.close()
            badReg.close()
            dispatcher.publish(
                PortalDeathEvent(
                    isolationGroup = "grp",
                    workerPid = 5678L,
                    workerEpoch = 6L,
                    reason = SlotRetirementReason.SHUTDOWN,
                    exitCode = 0,
                    signal = null,
                    oomKilled = false,
                    crashReport = null,
                    timestamp = Instant.now(),
                ),
            )
            Thread.sleep(100)
            assertEquals(1, received.size)
        } finally {
            dispatcher.shutdown()
        }
    }

    private fun dummySlot(pid: Long): WorkerSlot {
        val endpoint =
            io.mazewall.platform.socket.PrivateUnixEndpoint.create(
                io.mazewall.platform.process.RealProcessLauncher,
                "mw-pv-unit-",
                "portal.sock",
            )
        val server =
            io.mazewall.platform.socket.RealSocketManager
                .createUnixServer(endpoint.path)
        val client =
            io.mazewall.platform.socket.RealSocketManager
                .connect(endpoint.path)
        val peer =
            io.mazewall.platform.socket.RealSocketManager
                .accept(server)
        io.mazewall.platform.socket.RealSocketManager
            .close(client)
        val channel = PortalChannel(peer, io.mazewall.platform.socket.RealSocketManager)
        val pump = PortalWorkerOutput(InputStream.nullInputStream())
        val handle =
            object : PortalWorkerLaunchHandle {
                override val brokerPid: Long = pid
                override val workerPid: Long = pid
                override val isolatedIdentity = null
                override val isAlive: Boolean = true
                override val output: InputStream = InputStream.nullInputStream()

                override fun exitCodeOrNull(): Int? = null

                override fun terminate(deadline: io.mazewall.platform.lifecycle.Deadline?) {}

                override fun awaitExit(
                    timeout: Long,
                    unit: TimeUnit,
                ): Boolean = true
            }
        return WorkerSlot(
            handle,
            channel,
            server,
            pump,
            io.mazewall.portal.internal
                .DirectWorkerResources(endpoint, null, null),
        )
    }

    private fun retireDummySlot(slot: WorkerSlot) {
        slot.channel.retire()
        slot.retirement.retireServer(
            io.mazewall.platform.fd
                .ResourceRetirement(),
            "test server",
            io.mazewall.platform.socket.RealSocketManager,
            finalizeAbsent = true,
        )
        slot.pump.thread.join(1_000L)
        slot.direct?.endpoint?.retire()
    }
}
