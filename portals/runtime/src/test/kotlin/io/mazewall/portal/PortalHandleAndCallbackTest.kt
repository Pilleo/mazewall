package io.mazewall.portal

import io.mazewall.enforcer.api.MazewallExperimental
import io.mazewall.platform.lifecycle.Deadline
import io.mazewall.platform.lifecycle.MazewallInternal
import io.mazewall.portal.internal.AuxiliaryDispatch
import io.mazewall.portal.internal.CallAttemptHooks
import io.mazewall.portal.internal.CallbackExchange
import io.mazewall.portal.internal.CallbackWire
import io.mazewall.portal.internal.PortalBrokerCallEffect
import io.mazewall.portal.internal.PortalBrokerCallEvent
import io.mazewall.portal.internal.PortalBrokerCallMachine
import io.mazewall.portal.internal.PortalBrokerCallState
import io.mazewall.portal.internal.PortalCallbackContext
import io.mazewall.portal.internal.PortalCallbackHandler
import io.mazewall.portal.internal.PortalHandleTable
import io.mazewall.portal.internal.runCallbackExchange
import io.mazewall.portal.spi.PortalFrame
import io.mazewall.portal.spi.PortalKind
import io.mazewall.portal.spi.PortalPayload
import io.mazewall.portal.spi.PortalRemoteFailure
import io.mazewall.portal.spi.PortalRemoteFailureCodec
import io.mazewall.portal.spi.openGrantedRead
import io.mazewall.portal.wire.PortalCallbackChannel
import io.mazewall.portal.wire.PortalMethod
import io.mazewall.portal.wire.PortalReplyBudget
import io.mazewall.portal.wire.ReplyBudgetProfile
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotEquals
import org.junit.jupiter.api.Assertions.assertSame
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference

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
    fun `PortalHandleToken packs and validates 64-bit epoch and slot pairs`() {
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

        assertThrows(IllegalArgumentException::class.java) { PortalHandleToken.pack(-1, 0) }
        assertThrows(IllegalArgumentException::class.java) { PortalHandleToken.pack(0, -1) }
        assertThrows(IllegalArgumentException::class.java) { PortalHandleToken.fromRaw(-1L) }
        assertThrows(IllegalArgumentException::class.java) { PortalHandleToken.fromRaw((1L shl 32) or 0xFFFF_FFFFL) }
    }

    @Test
    fun `PortalHandlePin and proxy validate epoch and guard close`() {
        val epoch = AtomicInteger(1)
        val closedTokens = mutableListOf<PortalHandleToken>()
        val token = PortalHandleToken.pack(1, 5)
        val pin = PortalHandlePin(token, epoch::get) { closedTokens += it }
        val invoked = mutableListOf<Int>()
        val proxy =
            PortalHandles.createProxy(SampleSession::class.java, pin) { tok, method, args ->
                assertEquals(token, tok)
                assertEquals("read", method.name)
                val index = args[0] as Int
                invoked += index
                "item-$index"
            }

        assertEquals(proxy, proxy)
        assertFalse(proxy.equals("other"))
        assertEquals(System.identityHashCode(proxy), proxy.hashCode())
        assertTrue(proxy.toString().contains("SampleSession"))
        assertEquals("item-3", proxy.read(3))
        assertEquals(listOf(3), invoked)

        epoch.set(2)
        val stale = assertThrows(PortalCallException::class.java) { proxy.read(4) }
        assertEquals(PortalInvocationEvidence.NOT_STARTED, stale.evidence)
        assertTrue(stale.message.orEmpty().contains("stale portal handle"))
        assertEquals(listOf(3), invoked)

        proxy.close()
        assertTrue(pin.isClosed)
        assertTrue(closedTokens.isEmpty())

        val liveEpoch = AtomicInteger(2)
        val liveToken = PortalHandleToken.pack(2, 9)
        val livePin = PortalHandlePin(liveToken, liveEpoch::get) { closedTokens += it }
        val liveProxy = PortalHandles.createProxy(SampleSession::class.java, livePin) { _, _, _ -> "ok" }
        liveProxy.close()
        liveProxy.close()
        assertEquals(listOf(liveToken), closedTokens)
        val afterClose = assertThrows(PortalCallException::class.java) { liveProxy.read(0) }
        assertEquals(PortalInvocationEvidence.NOT_STARTED, afterClose.evidence)

        assertThrows(IllegalArgumentException::class.java) {
            PortalHandles.createProxy(ClassHandle::class.java, livePin) { _, _, _ -> null }
        }
        assertThrows(IllegalArgumentException::class.java) {
            PortalHandles.createProxy(PlainCloseable::class.java, livePin) { _, _, _ -> null }
        }
        assertThrows(IllegalArgumentException::class.java) {
            @Suppress("UNCHECKED_CAST")
            PortalHandles.createProxy(NonCloseableHandle::class.java as Class<AutoCloseable>, livePin) { _, _, _ -> null }
        }
    }

    @Test
    fun `PortalHandleTable enforces bounds epoch non-reuse and release on close`() {
        assertThrows(IllegalArgumentException::class.java) { PortalHandleTable(-1) }
        assertThrows(IllegalArgumentException::class.java) { PortalHandleTable(1, maxEntries = 0) }
        assertThrows(IllegalArgumentException::class.java) { PortalHandleTable(1, maxEntries = PortalHandleTable.MAX_ENTRIES_LIMIT + 1) }

        val table = PortalHandleTable(workerEpoch = 3, maxEntries = 2)
        val r1 = CloseTrackingResource("r1")
        val r2 = CloseTrackingResource("r2")
        val t1 = table.register(r1)
        val t2 = table.register(r2)
        assertEquals(2, table.activeCount())
        assertNotEquals(t1.slotId, t2.slotId)
        assertSame(r1, table.lookupAs(t1, CloseTrackingResource::class.java))
        val wrongType = assertThrows(PortalCallException::class.java) { table.lookupAs(t1, String::class.java) }
        assertEquals(PortalInvocationEvidence.NOT_STARTED, wrongType.evidence)

        val full = assertThrows(PortalCallException::class.java) { table.register(CloseTrackingResource("r3")) }
        assertEquals(PortalInvocationEvidence.NOT_STARTED, full.evidence)

        val wrongEpoch = PortalHandleToken.pack(2, t1.slotId)
        assertEquals(PortalInvocationEvidence.NOT_STARTED, assertThrows(PortalCallException::class.java) { table.lookup(wrongEpoch) }.evidence)
        assertEquals(PortalInvocationEvidence.NOT_STARTED, assertThrows(PortalCallException::class.java) { table.release(wrongEpoch) }.evidence)

        assertTrue(table.release(t1))
        assertEquals(1, r1.closes.get())
        assertFalse(table.release(t1))
        assertEquals(PortalInvocationEvidence.NOT_STARTED, assertThrows(PortalCallException::class.java) { table.lookup(t1) }.evidence)

        val r4 = CloseTrackingResource("r4")
        val t4 = table.register(r4)
        assertNotEquals(t1.slotId, t4.slotId)

        table.close()
        table.close()
        assertTrue(table.isRetired())
        assertEquals(0, table.activeCount())
        assertEquals(1, r2.closes.get())
        assertEquals(1, r4.closes.get())
        assertFalse(table.release(t2))
        assertEquals(PortalInvocationEvidence.NOT_STARTED, assertThrows(PortalCallException::class.java) { table.register("x") }.evidence)
        assertEquals(PortalInvocationEvidence.NOT_STARTED, assertThrows(PortalCallException::class.java) { table.lookup(t2) }.evidence)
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
    fun `PortalCallbackContext guards same-group and cyclic re-entrancy and isolates handler`() {
        ProcessBroker().use { brokerA ->
            ProcessBroker().use { brokerB ->
                val idA = PortalCallbackContext.groupIdFor(brokerA)
                val idB = PortalCallbackContext.groupIdFor(brokerB)
                assertEquals(idA, PortalCallbackContext.groupIdFor(brokerA))
                assertNotEquals(idA, idB)

                assertThrows(IllegalArgumentException::class.java) { PortalCallbackHandler(maxCallbackHops = -1) { it } }
                val handler = PortalCallbackHandler { it }
                PortalCallbackContext.withCallbackHandler(handler) {
                    assertSame(handler, PortalCallbackContext.currentHandlerOrNull())
                    PortalCallbackContext.withoutHandler {
                        assertEquals(null, PortalCallbackContext.currentHandlerOrNull())
                    }
                    PortalCallbackContext.withActiveGroup(idA) {
                        val selfError = assertThrows(PortalCallException::class.java) { PortalCallbackContext.requireNotReentering(idA) }
                        assertEquals(PortalInvocationEvidence.NOT_STARTED, selfError.evidence)
                        PortalCallbackContext.withActiveGroup(idB) {
                            val cycleError = assertThrows(PortalCallException::class.java) { PortalCallbackContext.requireNotReentering(idA) }
                            assertEquals(PortalInvocationEvidence.NOT_STARTED, cycleError.evidence)
                        }
                    }
                }
            }
        }
        assertFalse(PortalCallbackChannel.isBound())
        assertThrows(IllegalStateException::class.java) { PortalCallbackChannel.invoke(ByteArray(0)) }
        assertArrayEquals(byteArrayOf(42), PortalCallbackChannel.withCallback({ byteArrayOf(42) }) { PortalCallbackChannel.invoke(byteArrayOf(1)) })
    }

    private fun headerOf(frame: PortalFrame): PortalFrame.ParsedHeader = PortalFrame.ParsedHeader(frame.kind, frame.requestId, frame.method, frame.payload.size, frame.fdCount)

    @Test
    fun `runCallbackExchange serves multi-hop callbacks on caller thread and enforces budget deadline and zero FDs`() {
        val request = PortalFrame(PortalKind.Request, 15, PortalMethod.Echo, ByteArray(0), 0)
        val callerThread = Thread.currentThread()
        val seenThreads = mutableListOf<Thread>()
        val sentReplies = mutableListOf<PortalFrame>()
        val incoming =
            ArrayDeque(
                listOf(
                    PortalFrame(PortalKind.CallbackYield, 15, PortalMethod.Echo, "a".toByteArray(StandardCharsets.UTF_8), 0),
                    PortalFrame(PortalKind.CallbackYield, 15, PortalMethod.Echo, "b".toByteArray(StandardCharsets.UTF_8), 0),
                    PortalFrame(PortalKind.Response, 15, PortalMethod.Echo, "done".toByteArray(StandardCharsets.UTF_8), 0),
                ),
            )
        var state: PortalBrokerCallState = PortalBrokerCallState.AwaitingReply(request)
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
                    callbackHandler =
                        PortalCallbackHandler { bytes ->
                            seenThreads += Thread.currentThread()
                            "re:${String(bytes, StandardCharsets.UTF_8)}".toByteArray(StandardCharsets.UTF_8)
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
    fun `runCallbackExchange enforces remote error cleanup and tight reply budget`() {
        val request = PortalFrame(PortalKind.Request, 15, PortalMethod.Echo, ByteArray(0), 0)
        val budget = PortalReplyBudget(groupLimit = 4L * 1024L * 1024L, runtimeLimit = 4L * 1024L * 1024L).group()
        val errorPayload = PortalRemoteFailureCodec.encode(PortalRemoteFailure("fixture.Boom", "nope"))
        val beforeRelease = AtomicInteger(0)
        val remoteState = AtomicReference<PortalBrokerCallState>(PortalBrokerCallState.AwaitingReply(request))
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
                    callbackHandler = PortalCallbackHandler { it },
                ),
            )
        }
        assertEquals(1, beforeRelease.get())
        assertTrue(remoteReleased)

        val tightBudget = PortalReplyBudget(groupLimit = 512L * 1024L, runtimeLimit = 512L * 1024L).group()
        val budgetIncoming =
            ArrayDeque(
                listOf(
                    PortalFrame(PortalKind.CallbackYield, 15, PortalMethod.Echo, ByteArray(1024), 0),
                    PortalFrame(PortalKind.CallbackYield, 15, PortalMethod.Echo, ByteArray(1024), 0),
                ),
            )
        val budgetState = AtomicReference<PortalBrokerCallState>(PortalBrokerCallState.AwaitingReply(request))
        val budgetFailure =
            assertThrows(PortalCallException::class.java) {
                runCallbackExchange(
                    CallbackExchange(
                        wire =
                            CallbackWire(
                                replyBudget = tightBudget,
                                receive = { onHeader ->
                                    val frame = budgetIncoming.removeFirst()
                                    onHeader(headerOf(frame))
                                    frame
                                },
                                sendReply = {},
                                isChannelClosed = { false },
                            ),
                        request = request,
                        dispatch = AuxiliaryDispatch(),
                        decodeReply = { it },
                        deadline = Deadline.afterMillis(100L),
                        replyLease = null,
                        hooks = CallAttemptHooks({ budgetState.get() }, { budgetState.set(it) }, {}),
                        callbackHandler = PortalCallbackHandler { ByteArray(0) },
                    ),
                )
            }
        assertEquals(PortalInvocationEvidence.UNKNOWN_COMPLETION, budgetFailure.evidence)

        val unexpectedKindState = AtomicReference<PortalBrokerCallState>(PortalBrokerCallState.AwaitingReply(request))
        val unexpectedKindFailure =
            assertThrows(PortalCallException::class.java) {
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
                        callbackHandler = PortalCallbackHandler { it },
                    ),
                )
            }
        assertEquals(PortalInvocationEvidence.UNKNOWN_COMPLETION, unexpectedKindFailure.evidence)

        val innerErrorState = AtomicReference<PortalBrokerCallState>(PortalBrokerCallState.AwaitingReply(request))
        val innerErrorFailure =
            assertThrows(PortalCallException::class.java) {
                runCallbackExchange(
                    CallbackExchange(
                        wire =
                            CallbackWire(
                                replyBudget = budget,
                                receive = { onHeader ->
                                    val frame = PortalFrame(PortalKind.CallbackYield, 15, PortalMethod.Echo, ByteArray(0), 0)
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
                        hooks = CallAttemptHooks({ innerErrorState.get() }, { innerErrorState.set(it) }, {}),
                        callbackHandler =
                            PortalCallbackHandler {
                                throw PortalCallException("re-entrant", PortalInvocationEvidence.NOT_STARTED)
                            },
                    ),
                )
            }
        assertEquals(PortalInvocationEvidence.UNKNOWN_COMPLETION, innerErrorFailure.evidence)
        assertEquals(PortalInvocationEvidence.NOT_STARTED, (innerErrorFailure.cause as PortalCallException).evidence)
    }

    @Test
    fun `runCallbackExchange rejects expired deadline before callback execution`() {
        val request = PortalFrame(PortalKind.Request, 15, PortalMethod.Echo, ByteArray(0), 0)
        val budget = PortalReplyBudget(groupLimit = 4L * 1024L * 1024L, runtimeLimit = 4L * 1024L * 1024L).group()
        val expiredState = AtomicReference<PortalBrokerCallState>(PortalBrokerCallState.AwaitingReply(request))
        val expiredFailure =
            assertThrows(PortalCallException::class.java) {
                runCallbackExchange(
                    CallbackExchange(
                        wire =
                            CallbackWire(
                                replyBudget = budget,
                                receive = { onHeader ->
                                    val frame = PortalFrame(PortalKind.CallbackYield, 15, PortalMethod.Echo, ByteArray(0), 0)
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
                        callbackHandler = PortalCallbackHandler { it },
                    ),
                )
            }
        assertEquals(PortalInvocationEvidence.UNKNOWN_COMPLETION, expiredFailure.evidence)
    }
}
