package dev.mazewall.portal

import dev.mazewall.enforcer.api.MazewallExperimental
import dev.mazewall.platform.lifecycle.Deadline
import dev.mazewall.platform.lifecycle.MazewallInternal
import dev.mazewall.portal.internal.AuxiliaryDispatch
import dev.mazewall.portal.internal.BrokerHandleRegistry
import dev.mazewall.portal.internal.CallAttemptHooks
import dev.mazewall.portal.internal.CallbackExchange
import dev.mazewall.portal.internal.CallbackWire
import dev.mazewall.portal.internal.PortalBrokerCallEffect
import dev.mazewall.portal.internal.PortalBrokerCallEvent
import dev.mazewall.portal.internal.PortalBrokerCallMachine
import dev.mazewall.portal.internal.PortalBrokerCallState
import dev.mazewall.portal.internal.PortalBrokerGroups
import dev.mazewall.portal.internal.ResolvedCallbackBounds
import dev.mazewall.portal.internal.SlotSignalChannel
import dev.mazewall.portal.internal.runCallbackExchange
import dev.mazewall.portal.spi.PortalFrame
import dev.mazewall.portal.spi.PortalKind
import dev.mazewall.portal.spi.PortalPayload
import dev.mazewall.portal.spi.PortalRemoteFailure
import dev.mazewall.portal.spi.PortalRemoteFailureCodec
import dev.mazewall.portal.wire.PortalCallbackDispatcher
import dev.mazewall.portal.wire.PortalCallbackOutcome
import dev.mazewall.portal.wire.PortalCallbackScope
import dev.mazewall.portal.wire.PortalCallbackSpec
import dev.mazewall.portal.wire.PortalCallbackWire
import dev.mazewall.portal.wire.PortalHandleProxy
import dev.mazewall.portal.wire.PortalMethod
import dev.mazewall.portal.wire.PortalReplyBudget
import dev.mazewall.portal.wire.PortalRequestWriter
import dev.mazewall.portal.wire.ReplyBudgetProfile
import dev.mazewall.portal.wire.WorkerHandleTable
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotEquals
import org.junit.jupiter.api.Assertions.assertSame
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.nio.charset.StandardCharsets
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import java.util.logging.Logger

@OptIn(MazewallExperimental::class, MazewallInternal::class)
internal class PortalHandleAndCallbackTest {
    @PortalHandle
    interface SampleSession : AutoCloseable {
        fun read(index: Int): String
    }

    @PortalHandle
    interface NonCloseableHandle

    interface PlainCloseable : AutoCloseable

    @PortalHandle
    abstract class ClassHandle : AutoCloseable

    private class CloseTrackingResource(
        val id: String,
    ) : AutoCloseable {
        val closes = AtomicInteger(0)

        override fun close() {
            closes.incrementAndGet()
        }
    }

    @Test
    fun `PortalHandleToken packs and validates positive 64-bit epoch and slot pairs`() {
        val token = PortalHandleToken.pack(workerEpoch = 7, slotId = 42)
        assertEquals(7, token.workerEpoch)
        assertEquals(42, token.slotId)
        assertTrue(token.isSameEpoch(7))
        assertFalse(token.isSameEpoch(8))
        assertEquals(token, PortalHandleToken.fromRaw(token.raw))
        assertEquals(token.hashCode(), PortalHandleToken.fromRaw(token.raw).hashCode())
        assertEquals("PortalHandleToken(epoch=7, slot=42)", token.toString())

        val max = PortalHandleToken.pack(Int.MAX_VALUE, Int.MAX_VALUE)
        assertEquals(Int.MAX_VALUE, max.workerEpoch)
        assertEquals(Int.MAX_VALUE, max.slotId)

        assertThrows(IllegalArgumentException::class.java) { PortalHandleToken.pack(0, 1) }
        assertThrows(IllegalArgumentException::class.java) { PortalHandleToken.pack(1, 0) }
        assertThrows(IllegalArgumentException::class.java) { PortalHandleToken.pack(-1, 1) }
        assertThrows(IllegalArgumentException::class.java) { PortalHandleToken.pack(1, -1) }
        assertThrows(IllegalArgumentException::class.java) { PortalHandleToken.fromRaw(0L) }
        assertThrows(IllegalArgumentException::class.java) { PortalHandleToken.fromRaw(-1L) }
        assertThrows(IllegalArgumentException::class.java) { PortalHandleToken.fromRaw((1L shl 32) or 0xFFFF_FFFFL) }
        assertThrows(IllegalArgumentException::class.java) { PortalHandleToken.fromRaw(1L shl 32) }
    }

    @Test
    fun `PortalHandlePin enforces epoch, tenant, ref-counted close, callback-thread deferral, and PortalHandles inspection`() {
        val live = AtomicReference(true)
        val syncClosed = mutableListOf<PortalHandleToken>()
        val deferredClosed = mutableListOf<PortalHandleToken>()
        val token = PortalHandleToken.pack(workerEpoch = 3, slotId = 5)
        val pin =
            PortalHandlePin(
                token = token,
                isolationGroup = "demo.Service",
                contractName = "SampleSession",
                ownerTenantId = "tenant-a",
                isEpochLive = { live.get() },
                onReleaseSync = { syncClosed += it },
                onReleaseDeferred = { deferredClosed += it },
            )
        val proxy =
            object : SampleSession, PortalHandleProxy {
                override fun portalHandlePin(): PortalHandlePin = pin

                override fun read(index: Int): String = pin.withPinnedCall { tok -> "item-$index@${tok.slotId}" }

                override fun close() = pin.close()
            }

        assertTrue(PortalHandles.isLive(proxy))
        assertEquals(3, PortalHandles.workerEpoch(proxy))
        assertFalse(PortalHandles.isLive(CloseTrackingResource("not-a-proxy")))
        assertThrows(IllegalArgumentException::class.java) { PortalHandles.workerEpoch(CloseTrackingResource("not-a-proxy")) }

        // Tenant mismatch fails closed without starting call
        val wrongTenant =
            assertThrows(PortalCallException::class.java) {
                PortalTenantContext.withTenant("tenant-b") { proxy.read(1) }
            }
        assertEquals(PortalInvocationEvidence.NOT_STARTED, wrongTenant.evidence)
        assertFalse(wrongTenant.retryableNotStarted)

        // Matching tenant succeeds
        assertEquals("item-2@5", PortalTenantContext.withTenant("tenant-a") { proxy.read(2) })

        // Close while in-flight defers release until last in-flight exits, and stays idempotent
        val liveToken = PortalTenantContext.withTenant("tenant-a") { pin.enterCall() }
        assertEquals(token, liveToken)
        pin.close()
        pin.close()
        assertTrue(pin.isClosed)
        assertFalse(PortalHandles.isLive(proxy))
        assertTrue(syncClosed.isEmpty(), "release must wait for in-flight call to exit")
        pin.exitCall()
        assertEquals(listOf(token), syncClosed)
        assertTrue(deferredClosed.isEmpty())

        val afterClose =
            assertThrows(PortalCallException::class.java) {
                PortalTenantContext.withTenant("tenant-a") { proxy.read(3) }
            }
        assertEquals(PortalInvocationEvidence.NOT_STARTED, afterClose.evidence)
        assertFalse(afterClose.retryableNotStarted)

        // Dead epoch throws PortalStateLostException with group + workerEpoch and skips release on close()
        val staleSyncClosed = mutableListOf<PortalHandleToken>()
        val stalePin =
            PortalHandlePin(
                token = PortalHandleToken.pack(4, 8),
                isolationGroup = "demo.Service",
                contractName = "SampleSession",
                ownerTenantId = null,
                isEpochLive = { live.get() },
                onReleaseSync = { staleSyncClosed += it },
                onReleaseDeferred = { staleSyncClosed += it },
            )
        live.set(false)
        val lost = assertThrows(PortalStateLostException::class.java) { stalePin.enterCall() }
        assertEquals("demo.Service", lost.isolationGroup)
        assertEquals(4, lost.workerEpoch)
        stalePin.close()
        assertTrue(staleSyncClosed.isEmpty())

        // H-1: closing inside a host worker callback NEVER runs sync release; routes to deferred queue
        live.set(true)
        val cbToken = PortalHandleToken.pack(5, 11)
        val cbSync = mutableListOf<PortalHandleToken>()
        val cbDeferred = mutableListOf<PortalHandleToken>()
        val cbPin =
            PortalHandlePin(
                token = cbToken,
                isolationGroup = "demo.Service",
                contractName = "SampleSession",
                ownerTenantId = null,
                isEpochLive = { true },
                onReleaseSync = { cbSync += it },
                onReleaseDeferred = { cbDeferred += it },
            )
        PortalCallbackScope.withWorkerCallback {
            cbPin.close()
        }
        assertTrue(cbSync.isEmpty(), "H-1 violated: sync release invoked inside worker callback")
        assertEquals(listOf(cbToken), cbDeferred)
    }

    @Test
    fun `WorkerHandleTable enforces bounds type-id non-reuse close-outside-lock and capacity rollback`() {
        assertThrows(IllegalArgumentException::class.java) { WorkerHandleTable(maxEntries = 0) }
        assertThrows(IllegalArgumentException::class.java) { WorkerHandleTable(maxEntries = WorkerHandleTable.MAX_ENTRIES_LIMIT + 1) }

        val table = WorkerHandleTable(maxEntries = 2)
        val r1 = CloseTrackingResource("r1")
        val r2 = CloseTrackingResource("r2")
        val s1 = table.register(r1, handleTypeId = 101)
        val s2 = table.register(r2, handleTypeId = 102)
        assertTrue(s1 >= 1 && s2 > s1)
        assertEquals(2, table.activeCount())
        assertSame(r1, table.lookup(s1, expectedHandleTypeId = 101, expectedType = CloseTrackingResource::class.java))

        // Type confusion (wrong handleTypeId or wrong class) fails closed
        assertEquals(
            PortalInvocationEvidence.NOT_STARTED,
            assertThrows(PortalCallException::class.java) {
                table.lookup(s1, expectedHandleTypeId = 999, expectedType = CloseTrackingResource::class.java)
            }.evidence,
        )
        assertEquals(
            PortalInvocationEvidence.NOT_STARTED,
            assertThrows(PortalCallException::class.java) {
                table.lookup(s1, expectedHandleTypeId = 101, expectedType = String::class.java)
            }.evidence,
        )
        assertThrows(PortalCallException::class.java) {
            table.lookup(0, expectedHandleTypeId = 101, expectedType = CloseTrackingResource::class.java)
        }

        // Capacity exhaustion closes freshly created AutoCloseable immediately outside lock
        val overflow = CloseTrackingResource("r3")
        val full = assertThrows(PortalCallException::class.java) { table.register(overflow, handleTypeId = 101) }
        assertEquals(PortalInvocationEvidence.NOT_STARTED, full.evidence)
        assertEquals(1, overflow.closes.get())
        assertEquals(2, table.activeCount())

        // Batch release closes outside lock, ignores already-released slots, never reuses slotId
        table.releaseBatch(intArrayOf(s1, s1, 9999))
        assertEquals(1, r1.closes.get())
        assertEquals(1, table.activeCount())
        assertThrows(PortalCallException::class.java) {
            table.lookup(s1, expectedHandleTypeId = 101, expectedType = CloseTrackingResource::class.java)
        }

        val r4 = CloseTrackingResource("r4")
        val s4 = table.register(r4, handleTypeId = 101)
        assertNotEquals(s1, s4)
        assertTrue(s4 > s2)

        table.close()
        table.close()
        assertTrue(table.isRetired())
        assertEquals(0, table.activeCount())
        assertEquals(1, r2.closes.get())
        assertEquals(1, r4.closes.get())

        val afterClose = CloseTrackingResource("r5")
        assertEquals(
            PortalInvocationEvidence.NOT_STARTED,
            assertThrows(PortalCallException::class.java) { table.register(afterClose, handleTypeId = 101) }.evidence,
        )
        assertEquals(1, afterClose.closes.get())
        assertEquals(
            PortalInvocationEvidence.NOT_STARTED,
            assertThrows(PortalCallException::class.java) {
                table.lookup(s2, expectedHandleTypeId = 102, expectedType = CloseTrackingResource::class.java)
            }.evidence,
        )
    }

    @Test
    fun `PortalFrame enforces zero FDs on CallbackYield and CallbackReply`() {
        for (kind in listOf(PortalKind.CallbackYield, PortalKind.CallbackReply)) {
            val frame = PortalFrame(kind, 11, PortalMethod.Echo, byteArrayOf(1, 2), 0)
            val parsed = PortalFrame.parseHeader(frame.headerBytes())
            assertEquals(kind, parsed.kind)
            assertEquals(11, parsed.requestId)
            assertEquals(0, parsed.fdCount)
            assertThrows(IllegalArgumentException::class.java) {
                PortalFrame(kind, 11, PortalMethod.Echo, ByteArray(0), 1)
            }
            val header = PortalFrame(PortalKind.Request, 11, PortalMethod.Echo, ByteArray(0), 1).headerBytes()
            header[PortalFrame.MAGIC.size] = kind.wire
            assertThrows(IllegalArgumentException::class.java) {
                PortalFrame.parseHeader(header)
            }
        }
        assertEquals(PortalKind.CallbackYield, PortalKind.fromWire(4))
        assertEquals(PortalKind.CallbackReply, PortalKind.fromWire(5))
    }

    @Test
    fun `PortalBrokerCallMachine tracks CallbackYield hops exhaustively and rejects invalid kinds`() {
        val request = PortalFrame(PortalKind.Request, 7, PortalMethod.Echo, byteArrayOf(1), 0)
        assertThrows(IllegalArgumentException::class.java) { PortalBrokerCallState.AwaitingReply(request, callbackHops = -1) }
        assertThrows(IllegalArgumentException::class.java) { PortalBrokerCallState.AwaitingReply(request, maxCallbackHops = -1) }
        assertThrows(IllegalArgumentException::class.java) { PortalBrokerCallEvent.RequestSent(request, maxCallbackHops = -1) }

        val started = PortalBrokerCallMachine.evaluate(PortalBrokerCallState.Idle, PortalBrokerCallEvent.RequestSent(request, maxCallbackHops = 2))
        val hop1 =
            PortalBrokerCallMachine.evaluate(
                started.state,
                PortalBrokerCallEvent.ReplyReceived(PortalFrame(PortalKind.CallbackYield, 7, PortalMethod.Echo, byteArrayOf(9), 0)),
            )
        assertEquals(PortalBrokerCallEffect.ServiceCallback(PortalPayload(byteArrayOf(9)), 1), hop1.effect)
        val hop2 =
            PortalBrokerCallMachine.evaluate(
                hop1.state,
                PortalBrokerCallEvent.ReplyReceived(PortalFrame(PortalKind.CallbackYield, 7, PortalMethod.Echo, byteArrayOf(8), 0)),
            )
        assertEquals(PortalBrokerCallEffect.ServiceCallback(PortalPayload(byteArrayOf(8)), 2), hop2.effect)
        val exceeded =
            PortalBrokerCallMachine.evaluate(
                hop2.state,
                PortalBrokerCallEvent.ReplyReceived(PortalFrame(PortalKind.CallbackYield, 7, PortalMethod.Echo, byteArrayOf(7), 0)),
            )
        assertEquals(PortalBrokerCallState.Failed, exceeded.state)
        assertEquals(PortalBrokerCallEffect.ProtocolViolation("callback hop limit exceeded (2)"), exceeded.effect)

        val badKind =
            PortalBrokerCallMachine.evaluate(
                started.state,
                PortalBrokerCallEvent.ReplyReceived(PortalFrame(PortalKind.CallbackReply, 7, PortalMethod.Echo, ByteArray(0), 0)),
            )
        assertEquals(PortalBrokerCallEffect.ProtocolViolation("unexpected callback reply frame"), badKind.effect)

        val done =
            PortalBrokerCallMachine.evaluate(
                hop2.state,
                PortalBrokerCallEvent.ReplyReceived(PortalFrame(PortalKind.Response, 7, PortalMethod.Echo, byteArrayOf(5), 0)),
            )
        assertEquals(PortalBrokerCallState.ValidatingReply(request), done.state)
    }

    @Test
    fun `PortalCallbackScope guards same-group, cyclic, and depth-capped re-entrancy`() {
        ProcessBroker().use { brokerA ->
            ProcessBroker().use { brokerB ->
                val idA = PortalBrokerGroups.groupIdFor(brokerA)
                val idB = PortalBrokerGroups.groupIdFor(brokerB)
                assertEquals(idA, PortalBrokerGroups.groupIdFor(brokerA))
                assertNotEquals(idA, idB)

                assertFalse(PortalCallbackContext.isInsideWorkerCallback())
                assertEquals(0, PortalCallbackContext.currentCallbackDepth())
                PortalCallbackScope.withActivePortalCall(idA, portalMaxCallbackDepth = 1) {
                    val selfError = assertThrows(PortalCallException::class.java) { PortalCallbackScope.checkCallEntry(idA) }
                    assertEquals(PortalInvocationEvidence.NOT_STARTED, selfError.evidence)
                    PortalCallbackScope.withWorkerCallback {
                        assertTrue(PortalCallbackContext.isInsideWorkerCallback())
                        assertEquals(1, PortalCallbackContext.currentCallbackDepth())
                        val crossDenied = assertThrows(PortalCallException::class.java) { PortalCallbackScope.checkCallEntry(idB, 2) }
                        assertEquals(PortalInvocationEvidence.NOT_STARTED, crossDenied.evidence)
                    }
                }
                PortalCallbackScope.withActivePortalCall(idA, portalMaxCallbackDepth = 2) {
                    PortalCallbackScope.withWorkerCallback {
                        PortalCallbackScope.withActivePortalCall(idB, portalMaxCallbackDepth = 2) {
                            val cycleError = assertThrows(PortalCallException::class.java) { PortalCallbackScope.checkCallEntry(idA, 2) }
                            assertEquals(PortalInvocationEvidence.NOT_STARTED, cycleError.evidence)
                        }
                    }
                }
            }
        }
    }

    private fun headerOf(frame: PortalFrame): PortalFrame.ParsedHeader = PortalFrame.ParsedHeader(frame.kind, frame.requestId, frame.method, frame.payload.size, frame.fdCount)

    private fun callbackYieldPayload(
        seq: Int,
        text: String,
    ): ByteArray {
        val writer = PortalRequestWriter()
        writer.varint(seq)
        writer.string(text)
        return writer.toByteArray()
    }

    private fun stringCallbackSpec(handler: (String) -> String): PortalCallbackSpec =
        PortalCallbackSpec(
            dispatcher =
                PortalCallbackDispatcher { reader, _ ->
                    val arg = reader.string()
                    reader.requireExhausted()
                    val thunk: () -> PortalCallbackOutcome = {
                        val writer = PortalRequestWriter()
                        writer.string(handler(arg))
                        PortalCallbackOutcome.Ok(writer.toByteArray())
                    }
                    thunk
                },
        )

    @Test
    fun `runCallbackExchange serves multi-hop callbacks on caller thread and enforces budget deadline and zero FDs`() {
        val request = PortalFrame(PortalKind.Request, 15, PortalMethod.Echo, ByteArray(0), 0)
        val callerThread = Thread.currentThread()
        val seenThreads = mutableListOf<Thread>()
        val sentReplies = mutableListOf<PortalFrame>()
        val incoming =
            ArrayDeque(
                listOf(
                    PortalFrame(PortalKind.CallbackYield, 15, PortalMethod.Echo, callbackYieldPayload(1, "a"), 0),
                    PortalFrame(PortalKind.CallbackYield, 15, PortalMethod.Echo, callbackYieldPayload(2, "b"), 0),
                    PortalFrame(PortalKind.Response, 15, PortalMethod.Echo, "done".toByteArray(StandardCharsets.UTF_8), 0),
                ),
            )
        var state: PortalBrokerCallState = PortalBrokerCallState.AwaitingReply(request, maxCallbackHops = 4)
        var released = false
        val budget = PortalReplyBudget(groupLimit = 4L * 1024L * 1024L, runtimeLimit = 4L * 1024L * 1024L).group()
        val deadline = Deadline.afterMillis(5_000L)
        val lease = budget.newLease(profile = ReplyBudgetProfile.STRUCTURED, deadline = deadline)
        val outcome =
            runCallbackExchange(
                CallbackExchange(
                    wire =
                        CallbackWire(
                            replyBudget = budget,
                            receive = { onHeader ->
                                val frame = incoming.removeFirst()
                                onHeader(headerOf(frame))
                                frame
                            },
                            sendReply = { sentReplies += it },
                            isChannelClosed = { false },
                        ),
                    request = request,
                    dispatch = AuxiliaryDispatch(),
                    decodeReply = { String(it, StandardCharsets.UTF_8) },
                    deadline = deadline,
                    replyLease = lease,
                    hooks = CallAttemptHooks({ state }, { state = it }, { released = true }),
                    callbackSpec =
                        stringCallbackSpec { arg ->
                            seenThreads += Thread.currentThread()
                            "re:$arg"
                        },
                ),
            )
        lease.retire()
        assertEquals("done", outcome.valueOrThrow())
        assertTrue(released)
        assertEquals(listOf(callerThread, callerThread), seenThreads)
        assertEquals(2, sentReplies.size)
        assertTrue(sentReplies.all { it.kind == PortalKind.CallbackReply && it.requestId == 15 && it.method == PortalMethod.Echo && it.fdCount == 0 })
    }

    @Test
    fun `runCallbackExchange enforces remote error cleanup, per-hop reply budget retirement, and HOST_ABORT`() {
        val request = PortalFrame(PortalKind.Request, 15, PortalMethod.Echo, ByteArray(0), 0)
        val budget = PortalReplyBudget(groupLimit = 4L * 1024L * 1024L, runtimeLimit = 4L * 1024L * 1024L).group()
        val errorPayload = PortalRemoteFailureCodec.encode(PortalRemoteFailure("fixture.Boom", "nope"))
        val beforeRelease = AtomicInteger(0)
        val remoteState = AtomicReference<PortalBrokerCallState>(PortalBrokerCallState.AwaitingReply(request, maxCallbackHops = 4))
        var remoteReleased = false
        assertThrows(PortalRemoteCallException::class.java) {
            runCallbackExchange(
                CallbackExchange(
                    wire =
                        CallbackWire(
                            replyBudget = budget,
                            receive = { onHeader ->
                                val frame = PortalFrame(PortalKind.Error, 15, PortalMethod.Echo, errorPayload, 0)
                                onHeader(headerOf(frame))
                                frame
                            },
                            sendReply = {},
                            isChannelClosed = { false },
                        ),
                    request = request,
                    dispatch = AuxiliaryDispatch(beforeReleaseOnRemoteError = { beforeRelease.incrementAndGet() }),
                    decodeReply = { it },
                    deadline = Deadline.afterMillis(5_000L),
                    replyLease = null,
                    hooks = CallAttemptHooks({ remoteState.get() }, { remoteState.set(it) }, { remoteReleased = true }),
                    callbackSpec = stringCallbackSpec { it },
                ),
            )
        }
        assertEquals(1, beforeRelease.get())
        assertTrue(remoteReleased)

        // C-1: Per-hop PortalReplyBudget retirement lets 64 hops succeed inside a tight 512 KiB budget (zero O(N) accumulation).
        val tightBudget = PortalReplyBudget(groupLimit = 512L * 1024L, runtimeLimit = 512L * 1024L).group()
        val hopFrames = ArrayDeque<PortalFrame>()
        for (seq in 1..64) {
            hopFrames.addLast(PortalFrame(PortalKind.CallbackYield, 15, PortalMethod.Echo, callbackYieldPayload(seq, "x".repeat(512)), 0))
        }
        hopFrames.addLast(PortalFrame(PortalKind.Response, 15, PortalMethod.Echo, "ok64".toByteArray(StandardCharsets.UTF_8), 0))
        val budgetState = AtomicReference<PortalBrokerCallState>(PortalBrokerCallState.AwaitingReply(request, maxCallbackHops = 64))
        var seenHops = 0
        val sixtyFourOutcome =
            runCallbackExchange(
                CallbackExchange(
                    wire =
                        CallbackWire(
                            replyBudget = tightBudget,
                            receive = { onHeader ->
                                val frame = hopFrames.removeFirst()
                                onHeader(headerOf(frame))
                                frame
                            },
                            sendReply = {},
                            isChannelClosed = { false },
                        ),
                    request = request,
                    dispatch = AuxiliaryDispatch(),
                    decodeReply = { String(it, StandardCharsets.UTF_8) },
                    deadline = Deadline.afterMillis(5_000L),
                    replyLease = null,
                    hooks = CallAttemptHooks({ budgetState.get() }, { budgetState.set(it) }, {}),
                    callbackSpec =
                        stringCallbackSpec {
                            seenHops++
                            "ok"
                        },
                ),
            )
        assertEquals("ok64", sixtyFourOutcome.valueOrThrow())
        assertEquals(64, seenHops)

        val unexpectedKindState = AtomicReference<PortalBrokerCallState>(PortalBrokerCallState.AwaitingReply(request, maxCallbackHops = 4))
        val unexpectedKindFailure =
            assertThrows(PortalMalformedPayloadException::class.java) {
                runCallbackExchange(
                    CallbackExchange(
                        wire =
                            CallbackWire(
                                replyBudget = budget,
                                receive = { onHeader ->
                                    val frame = PortalFrame(PortalKind.Request, 15, PortalMethod.Echo, ByteArray(0), 0)
                                    onHeader(headerOf(frame))
                                    frame
                                },
                                sendReply = {},
                                isChannelClosed = { false },
                            ),
                        request = request,
                        dispatch = AuxiliaryDispatch(),
                        decodeReply = { it },
                        deadline = Deadline.afterMillis(5_000L),
                        replyLease = null,
                        hooks = CallAttemptHooks({ unexpectedKindState.get() }, { unexpectedKindState.set(it) }, {}),
                        callbackSpec = stringCallbackSpec { it },
                    ),
                )
            }
        assertEquals(PortalInvocationEvidence.UNKNOWN_COMPLETION, unexpectedKindFailure.evidence)

        val innerAbortFrames =
            ArrayDeque(
                listOf(
                    PortalFrame(PortalKind.CallbackYield, 15, PortalMethod.Echo, callbackYieldPayload(1, "go"), 0),
                    PortalFrame(PortalKind.Error, 15, PortalMethod.Echo, PortalRemoteFailureCodec.hostAbortAckPayload(), 0),
                ),
            )
        val abortReplies = mutableListOf<PortalFrame>()
        val innerErrorState = AtomicReference<PortalBrokerCallState>(PortalBrokerCallState.AwaitingReply(request, maxCallbackHops = 4))
        var abortReleased = false
        val innerErrorFailure =
            assertThrows(PortalCallException::class.java) {
                runCallbackExchange(
                    CallbackExchange(
                        wire =
                            CallbackWire(
                                replyBudget = budget,
                                receive = { onHeader ->
                                    val frame = innerAbortFrames.removeFirst()
                                    onHeader(headerOf(frame))
                                    frame
                                },
                                sendReply = { abortReplies += it },
                                isChannelClosed = { false },
                            ),
                        request = request,
                        dispatch = AuxiliaryDispatch(),
                        decodeReply = { it },
                        deadline = Deadline.afterMillis(5_000L),
                        replyLease = null,
                        hooks = CallAttemptHooks({ innerErrorState.get() }, { innerErrorState.set(it) }, { abortReleased = true }),
                        callbackSpec =
                            stringCallbackSpec {
                                throw PortalCallException("re-entrant", PortalInvocationEvidence.NOT_STARTED)
                            },
                        bounds = ResolvedCallbackBounds(),
                    ),
                )
            }
        assertTrue(abortReleased)
        assertEquals(1, abortReplies.size)
        assertEquals(
            PortalCallbackWire.encodeHostAbortReply(1).toList(),
            abortReplies
            .single()
            .payload
            .copyToByteArray()
            .toList(),
        )
        assertEquals(PortalInvocationEvidence.UNKNOWN_COMPLETION, innerErrorFailure.evidence)
        assertEquals(PortalInvocationEvidence.NOT_STARTED, (innerErrorFailure.cause as PortalCallException).evidence)
    }

    @Test
    fun `runCallbackExchange rejects expired deadline before callback execution`() {
        val request = PortalFrame(PortalKind.Request, 15, PortalMethod.Echo, ByteArray(0), 0)
        val budget = PortalReplyBudget(groupLimit = 4L * 1024L * 1024L, runtimeLimit = 4L * 1024L * 1024L).group()
        val expiredState = AtomicReference<PortalBrokerCallState>(PortalBrokerCallState.AwaitingReply(request, maxCallbackHops = 4))
        val expiredFailure =
            assertThrows(PortalCallException::class.java) {
                runCallbackExchange(
                    CallbackExchange(
                        wire =
                            CallbackWire(
                                replyBudget = budget,
                                receive = { onHeader ->
                                    val frame = PortalFrame(PortalKind.CallbackYield, 15, PortalMethod.Echo, callbackYieldPayload(1, "late"), 0)
                                    onHeader(headerOf(frame))
                                    frame
                                },
                                sendReply = {},
                                isChannelClosed = { false },
                            ),
                        request = request,
                        dispatch = AuxiliaryDispatch(),
                        decodeReply = { it },
                        deadline = Deadline.afterMillis(0L),
                        replyLease = null,
                        hooks = CallAttemptHooks({ expiredState.get() }, { expiredState.set(it) }, {}),
                        callbackSpec = stringCallbackSpec { it },
                    ),
                )
            }
        assertEquals(PortalInvocationEvidence.UNKNOWN_COMPLETION, expiredFailure.evidence)
    }

    @Test
    fun `BrokerHandleRegistry isolates PINNED put-back signals from POOL state-change signals`() {
        val registry = BrokerHandleRegistry(PortalRuntimeLimits(workers = 1), "unit-signal", Logger.getLogger("unit-signal"))
        val pinnedV0 = registry.currentSignalVersion(SlotSignalChannel.PINNED)
        val poolV0 = registry.currentSignalVersion(SlotSignalChannel.POOL)

        registry.signalSlotStateChanged(poolStateChanged = false)
        assertEquals(pinnedV0 + 1L, registry.currentSignalVersion(SlotSignalChannel.PINNED))
        assertEquals(poolV0, registry.currentSignalVersion(SlotSignalChannel.POOL))

        // Waiting on POOL with observed poolV0 does NOT return spuriously immediately on put-back signals
        val startNs = System.nanoTime()
        registry.awaitSlotSignal(poolV0, TimeUnit.MILLISECONDS.toNanos(40L), SlotSignalChannel.POOL)
        val waitedMs = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - startNs)
        assertTrue(waitedMs >= 20L, "expected POOL wait to park instead of spinning; waited ${waitedMs}ms")

        registry.signalSlotStateChanged(poolStateChanged = true)
        assertEquals(pinnedV0 + 2L, registry.currentSignalVersion(SlotSignalChannel.PINNED))
        assertEquals(poolV0 + 1L, registry.currentSignalVersion(SlotSignalChannel.POOL))
        registry.retireAllEpochs(Deadline.afterMillis(500L))
    }
}
