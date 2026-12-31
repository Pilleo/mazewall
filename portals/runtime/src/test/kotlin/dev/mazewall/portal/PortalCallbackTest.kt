@file:OptIn(
    dev.mazewall.enforcer.api.MazewallExperimental::class,
    dev.mazewall.platform.lifecycle.MazewallInternal::class,
)

package dev.mazewall.portal

import dev.mazewall.platform.lifecycle.Deadline
import dev.mazewall.portal.internal.AuxiliaryDispatch
import dev.mazewall.portal.internal.CallAttemptHooks
import dev.mazewall.portal.internal.CallbackExchange
import dev.mazewall.portal.internal.CallbackWire
import dev.mazewall.portal.internal.PortalBrokerCallState
import dev.mazewall.portal.internal.PortalCallDeadline
import dev.mazewall.portal.internal.ResolvedCallbackBounds
import dev.mazewall.portal.internal.runCallbackExchange
import dev.mazewall.portal.spi.PortalFrame
import dev.mazewall.portal.spi.PortalKind
import dev.mazewall.portal.spi.PortalPayload
import dev.mazewall.portal.spi.PortalRemoteFailureCodec
import dev.mazewall.portal.wire.PortalCallbackDispatcher
import dev.mazewall.portal.wire.PortalCallbackOutcome
import dev.mazewall.portal.wire.PortalCallbackScope
import dev.mazewall.portal.wire.PortalCallbackSpec
import dev.mazewall.portal.wire.PortalCallbackWire
import dev.mazewall.portal.wire.PortalMethod
import dev.mazewall.portal.wire.PortalReplyBudget
import dev.mazewall.portal.wire.PortalRequestWriter
import dev.mazewall.portal.wire.PortalSuspendBridge
import dev.mazewall.portal.wire.ReplyBudgetProfile
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertSame
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.nio.charset.StandardCharsets
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ExecutionException
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import kotlin.coroutines.Continuation
import kotlin.coroutines.EmptyCoroutineContext
import kotlin.coroutines.startCoroutine

internal class PortalCallbackTest {
    @Test
    fun `PortalCallbackLimits validates bounds and preserves values through PortalRuntimeLimits toBuilder`() {
        val defaults = PortalCallbackLimits.defaults()
        assertEquals(PortalCallbackLimits.DEFAULT_MAX_CALLBACKS_PER_CALL, defaults.maxCallbacksPerCall)
        assertEquals(PortalCallbackLimits.DEFAULT_MAX_CALLBACK_REQUEST_BYTES, defaults.maxCallbackRequestBytes)
        assertEquals(PortalCallbackLimits.DEFAULT_MAX_CALLBACK_RESPONSE_BYTES, defaults.maxCallbackResponseBytes)
        assertEquals(PortalCallbackLimits.DEFAULT_MAX_CALLBACK_DEPTH, defaults.maxCallbackDepth)

        val disabled = PortalCallbackLimits.disabled()
        assertEquals(0, disabled.maxCallbacksPerCall)

        val custom =
            PortalCallbackLimits
                .builder()
                .maxCallbacksPerCall(12)
                .maxCallbackRequestBytes(8_192)
                .maxCallbackResponseBytes(16_384)
                .maxCallbackDepth(3)
                .build()
        assertEquals(custom, custom.toBuilder().build())

        assertThrows(IllegalArgumentException::class.java) { PortalCallbackLimits(maxCallbacksPerCall = -1) }
        assertThrows(IllegalArgumentException::class.java) {
            PortalCallbackLimits(maxCallbacksPerCall = PortalCallbackLimits.MAX_ALLOWED_CALLBACKS_PER_CALL + 1)
        }
        assertThrows(IllegalArgumentException::class.java) { PortalCallbackLimits(maxCallbackRequestBytes = 0) }
        assertThrows(IllegalArgumentException::class.java) { PortalCallbackLimits(maxCallbackRequestBytes = PortalFrame.MAX_PAYLOAD + 1) }
        assertThrows(IllegalArgumentException::class.java) { PortalCallbackLimits(maxCallbackResponseBytes = 0) }
        assertThrows(IllegalArgumentException::class.java) { PortalCallbackLimits(maxCallbackResponseBytes = PortalFrame.MAX_PAYLOAD + 1) }
        assertThrows(IllegalArgumentException::class.java) { PortalCallbackLimits(maxCallbackDepth = 0) }
        assertThrows(IllegalArgumentException::class.java) {
            PortalCallbackLimits(maxCallbackDepth = PortalCallbackLimits.MAX_ALLOWED_CALLBACK_DEPTH + 1)
        }

        val runtimeLimits =
            PortalRuntimeLimits
                .builder()
                .workers(2)
                .callbackLimits(custom)
                .build()
        assertEquals(custom, runtimeLimits.callbackLimits)
        assertEquals(custom, runtimeLimits.toBuilder().build().callbackLimits)
        assertEquals(defaults, PortalRuntimeLimits(workers = 1).callbackLimits)
    }

    @Test
    fun `PortalCallbackScope enforces dual-consent depth matrix and unconditional acyclic guard`() {
        assertFalse(PortalCallbackContext.isInsideWorkerCallback())
        assertEquals(0, PortalCallbackContext.currentCallbackDepth())

        // Default maxCallbackDepth = 1 denies ALL cross-portal calls from inside a callback
        PortalCallbackScope.withActivePortalCall("group-A", portalMaxCallbackDepth = 1) {
            PortalCallbackScope.withWorkerCallback {
                assertTrue(PortalCallbackContext.isInsideWorkerCallback())
                assertEquals(1, PortalCallbackContext.currentCallbackDepth())
                val a1ToB1 = assertThrows(PortalCallException::class.java) { PortalCallbackScope.checkCallEntry("group-B", 1) }
                assertEquals(PortalInvocationEvidence.NOT_STARTED, a1ToB1.evidence)
                val a1ToB2 = assertThrows(PortalCallException::class.java) { PortalCallbackScope.checkCallEntry("group-B", 2) }
                assertEquals(PortalInvocationEvidence.NOT_STARTED, a1ToB2.evidence)
            }
        }

        // Dual consent: A(2) -> B(1) denied; A(2) -> B(2) allowed; A(2) -> B(2) -> A(2) cycle denied; A(2) -> B(2) -> C(2) at depth 2 denied
        PortalCallbackScope.withActivePortalCall("group-A", portalMaxCallbackDepth = 2) {
            PortalCallbackScope.withWorkerCallback {
                val a2ToB1 = assertThrows(PortalCallException::class.java) { PortalCallbackScope.checkCallEntry("group-B", 1) }
                assertEquals(PortalInvocationEvidence.NOT_STARTED, a2ToB1.evidence)

                PortalCallbackScope.withActivePortalCall("group-B", portalMaxCallbackDepth = 2) {
                    assertEquals(1, PortalCallbackContext.currentCallbackDepth())
                    PortalCallbackScope.withWorkerCallback {
                        assertEquals(2, PortalCallbackContext.currentCallbackDepth())
                        val cycle = assertThrows(PortalCallException::class.java) { PortalCallbackScope.checkCallEntry("group-A", 2) }
                        assertEquals(PortalInvocationEvidence.NOT_STARTED, cycle.evidence)
                        val depthExceeded = assertThrows(PortalCallException::class.java) { PortalCallbackScope.checkCallEntry("group-C", 2) }
                        assertEquals(PortalInvocationEvidence.NOT_STARTED, depthExceeded.evidence)
                    }
                }
            }
        }
        assertFalse(PortalCallbackContext.isInsideWorkerCallback())
        assertEquals(0, PortalCallbackContext.currentCallbackDepth())
    }

    @Test
    fun `PortalCallDeadline effectiveDeadline clamps monotonically and never extends outer deadline`() {
        val outerShort = Deadline.afterMillis(250L)
        PortalCallDeadline.withDeadline(outerShort) {
            val effective = PortalCallDeadline.effectiveDeadline(30_000L)
            assertEquals(outerShort, effective)
            assertTrue(effective.remainingNanos() <= TimeUnit.MILLISECONDS.toNanos(250L))
        }

        val outerLong = Deadline.afterMillis(30_000L)
        PortalCallDeadline.withDeadline(outerLong) {
            val effective = PortalCallDeadline.effectiveDeadline(150L)
            assertTrue(effective.remainingNanos() <= TimeUnit.MILLISECONDS.toNanos(200L))
        }
    }

    @Test
    fun `PortalSuspendBridge propagates PortalCallbackScope, PortalCallDeadline, and PortalTenantContext across virtual threads`() {
        val outerDeadline = Deadline.afterMillis(4_000L)
        val observedInside = AtomicBoolean(false)
        val observedDepth = AtomicInteger(-1)
        val observedDeadline = AtomicReference<Deadline?>()
        val observedTenant = AtomicReference<String?>()
        val observedReentrant = AtomicReference<PortalCallException?>()

        PortalTenantContext.withTenant("tenant-alpha") {
            PortalCallDeadline.withDeadline(outerDeadline) {
                PortalCallbackScope.withActivePortalCall("group-suspend", portalMaxCallbackDepth = 1) {
                    PortalCallbackScope.withWorkerCallback {
                        val result =
                            runSuspendBlocking {
                                suspendCancellableBridge {
                                    observedInside.set(PortalCallbackContext.isInsideWorkerCallback())
                                    observedDepth.set(PortalCallbackContext.currentCallbackDepth())
                                    observedDeadline.set(PortalCallDeadline.currentOrNull())
                                    observedTenant.set(PortalTenantContext.currentTenant())
                                    observedReentrant.set(
                                        assertThrows(PortalCallException::class.java) {
                                            PortalCallbackScope.checkCallEntry("group-suspend", 1)
                                        },
                                    )
                                    "propagated"
                                }
                            }
                        assertEquals("propagated", result)
                    }
                }
            }
        }

        assertTrue(observedInside.get())
        assertEquals(1, observedDepth.get())
        assertEquals(outerDeadline, observedDeadline.get())
        assertEquals("tenant-alpha", observedTenant.get())
        assertEquals(PortalInvocationEvidence.NOT_STARTED, observedReentrant.get()?.evidence)
    }

    @Suppress("UNCHECKED_CAST")
    private suspend fun <T> suspendCancellableBridge(block: () -> T): T =
        kotlin.coroutines.intrinsics.suspendCoroutineUninterceptedOrReturn { cont ->
            PortalSuspendBridge.submit(cont as Continuation<Any?>, null) { block() }
        }

    private fun <T> runSuspendBlocking(block: suspend () -> T): T {
        val future = CompletableFuture<T>()
        block.startCoroutine(
            object : Continuation<T> {
                override val context = EmptyCoroutineContext

                override fun resumeWith(result: Result<T>) {
                    result.fold(future::complete, future::completeExceptionally)
                }
            },
        )
        return try {
            future.get(10, TimeUnit.SECONDS)
        } catch (wrapped: ExecutionException) {
            throw (wrapped.cause ?: wrapped)
        }
    }

    @Test
    fun `PortalCallbackWire sanitizes control chars, truncates surrogates safely, and produces 0-extra-byte HOST_ABORT`() {
        assertEquals("", PortalCallbackWire.sanitizeDeclaredErrorMessage(null))
        assertEquals("ab", PortalCallbackWire.sanitizeDeclaredErrorMessage("a\r\n\u0000\u0007b"))

        val prefix = "x".repeat(PortalCallbackWire.MAX_DECLARED_ERROR_MESSAGE_CHARS - 1)
        val emoji = "\uD83D\uDE80"
        val truncated = PortalCallbackWire.sanitizeDeclaredErrorMessage(prefix + emoji + "tail")
        assertEquals(PortalCallbackWire.MAX_DECLARED_ERROR_MESSAGE_CHARS - 1, truncated.length)
        assertFalse(Character.isHighSurrogate(truncated.last()))

        val abort = PortalCallbackWire.encodeHostAbortReply(1)
        assertArrayEquals(byteArrayOf(1, PortalCallbackWire.STATUS_HOST_ABORT), abort)
        assertEquals(2, PortalCallbackWire.replyHeaderBytes(1))
        assertEquals(3, PortalCallbackWire.replyHeaderBytes(128))
    }

    @Test
    fun `C-1 retires per-hop PortalReplyBudget BEFORE invoking user callback and rejects quadratic decode bombs before invoke`() {
        val request = PortalFrame(PortalKind.Request, 21, PortalMethod.Echo, ByteArray(0), 0)
        // Budget fits ONE structured reservation (~268 KiB) but NOT two simultaneously.
        val tightBudget = PortalReplyBudget(groupLimit = 400L * 1024L, runtimeLimit = 400L * 1024L).group()
        val payload = PortalRequestWriter()
            .apply {
            varint(1)
            string("hello")
        }.toByteArray()
        val incoming =
            ArrayDeque(
                listOf(
                    PortalFrame(PortalKind.CallbackYield, 21, PortalMethod.Echo, payload, 0),
                    PortalFrame(PortalKind.Response, 21, PortalMethod.Echo, "ok".toByteArray(StandardCharsets.UTF_8), 0),
                ),
            )
        var state: PortalBrokerCallState = PortalBrokerCallState.AwaitingReply(request, maxCallbackHops = 2)
        val competingAcquiredInsideCallback = AtomicBoolean(false)
        val outcome =
            runCallbackExchange(
                CallbackExchange(
                    wire =
                        CallbackWire(
                            replyBudget = tightBudget,
                            receive = { onHeader ->
                                val frame = incoming.removeFirst()
                                onHeader(PortalFrame.ParsedHeader(frame.kind, frame.requestId, frame.method, frame.payload.size, frame.fdCount))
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
                    hooks = CallAttemptHooks({ state }, { state = it }, {}),
                    callbackSpec =
                        PortalCallbackSpec(
                            dispatcher =
                                PortalCallbackDispatcher { reader, _ ->
                                    assertNotNull(PortalReplyBudget.current(), "meter must be bound during untrusted argument decode")
                                    val arg = reader.string()
                                    reader.requireExhausted()
                                    val thunk: () -> PortalCallbackOutcome = {
                                        // C-1: Reservation MUST already be retired before user callback runs,
                                        // so acquiring a competing reservation inside the callback succeeds immediately!
                                        val competing =
                                            tightBudget.acquire(
                                                payloadBytes = 1024,
                                                profile = ReplyBudgetProfile.STRUCTURED,
                                                deadline = Deadline.afterMillis(1_000L),
                                            )
                                        competing.retire()
                                        competingAcquiredInsideCallback.set(true)
                                        val writer = PortalRequestWriter()
                                        writer.string("got:$arg")
                                        PortalCallbackOutcome.Ok(writer.toByteArray())
                                    }
                                    thunk
                                },
                        ),
                ),
            )
        assertEquals("ok", outcome.valueOrThrow())
        assertTrue(competingAcquiredInsideCallback.get())

        // Quadratic decode bomb (many nested empty lists in tiny wire payload) exceeds Meter BEFORE user callback runs!
        val bombWriter = PortalRequestWriter()
        bombWriter.varint(1) // callbackSeq
        bombWriter.varint(20_000) // 20,000 tiny elements
        repeat(20_000) { bombWriter.byte(0) }
        val bombPayload = bombWriter.toByteArray()
        val callbackInvoked = AtomicBoolean(false)
        val bombBudget = PortalReplyBudget(groupLimit = 4L * 1024L * 1024L, runtimeLimit = 4L * 1024L * 1024L).group()
        var bombState: PortalBrokerCallState = PortalBrokerCallState.AwaitingReply(request, maxCallbackHops = 2)
        val bombIncoming = ArrayDeque(listOf(PortalFrame(PortalKind.CallbackYield, 21, PortalMethod.Echo, bombPayload, 0)))
        assertThrows(PortalMalformedPayloadException::class.java) {
            runCallbackExchange(
                CallbackExchange(
                    wire =
                        CallbackWire(
                            replyBudget = bombBudget,
                            receive = { onHeader ->
                                val frame = bombIncoming.removeFirst()
                                onHeader(PortalFrame.ParsedHeader(frame.kind, frame.requestId, frame.method, frame.payload.size, frame.fdCount))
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
                    hooks = CallAttemptHooks({ bombState }, { bombState = it }, {}),
                    callbackSpec =
                        PortalCallbackSpec(
                            dispatcher =
                                PortalCallbackDispatcher { reader, _ ->
                                    val count = reader.collectionCount()
                                    val list = ArrayList<String>(count)
                                    repeat(count) {
                                        reader.byte()
                                        // Force meter charge per decoded element (simulating string/struct amplification)
                                        list.add(reader.string())
                                    }
                                    reader.requireExhausted()
                                    val thunk: () -> PortalCallbackOutcome = {
                                        callbackInvoked.set(true)
                                        PortalCallbackOutcome.Ok(ByteArray(0))
                                    }
                                    thunk
                                },
                            argumentBudgetProfile = ReplyBudgetProfile.FLAT_SCALAR,
                        ),
                ),
            )
        }
        assertFalse(callbackInvoked.get(), "user callback must never execute on malformed/bomb callback payload")
    }

    @Test
    fun `C-4 and C-5 reject seq mismatch, response overflow HOST_ABORT, Error over 64 KiB, and forged Response after HOST_ABORT`() {
        val request = PortalFrame(PortalKind.Request, 31, PortalMethod.Echo, ByteArray(0), 0)
        val budget = PortalReplyBudget(groupLimit = 4L * 1024L * 1024L, runtimeLimit = 4L * 1024L * 1024L).group()

        // 1. callbackSeq != hop -> PortalMalformedPayloadException
        var seqState: PortalBrokerCallState = PortalBrokerCallState.AwaitingReply(request, maxCallbackHops = 4)
        val badSeqPayload = PortalRequestWriter().apply { varint(99) }.toByteArray()
        assertThrows(PortalMalformedPayloadException::class.java) {
            runCallbackExchange(
                CallbackExchange(
                    wire =
                        CallbackWire(
                            replyBudget = budget,
                            receive = { onHeader ->
                                val frame = PortalFrame(PortalKind.CallbackYield, 31, PortalMethod.Echo, badSeqPayload, 0)
                                onHeader(PortalFrame.ParsedHeader(frame.kind, frame.requestId, frame.method, frame.payload.size, frame.fdCount))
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
                    hooks = CallAttemptHooks({ seqState }, { seqState = it }, {}),
                    callbackSpec = PortalCallbackSpec(PortalCallbackDispatcher { _, _ -> { PortalCallbackOutcome.Ok(ByteArray(0)) } }),
                ),
            )
        }

        // 2. Forged Response during AwaitingCallbackAbortAck -> PortalMalformedPayloadException with host exception suppressed!
        val hostSecretFailure = IllegalStateException("SECRET_HOST_FAILURE")
        val yield1 = PortalRequestWriter().apply { varint(1) }.toByteArray()
        val forgedIncoming =
            ArrayDeque(
                listOf(
                    PortalFrame(PortalKind.CallbackYield, 31, PortalMethod.Echo, yield1, 0),
                    PortalFrame(PortalKind.Response, 31, PortalMethod.Echo, "forged".toByteArray(StandardCharsets.UTF_8), 0),
                ),
            )
        var forgeState: PortalBrokerCallState = PortalBrokerCallState.AwaitingReply(request, maxCallbackHops = 4)
        val releasedAfterForgery = AtomicBoolean(false)
        val forgeryEx =
            assertThrows(PortalMalformedPayloadException::class.java) {
                runCallbackExchange(
                    CallbackExchange(
                        wire =
                            CallbackWire(
                                replyBudget = budget,
                                receive = { onHeader ->
                                    val frame = forgedIncoming.removeFirst()
                                    onHeader(PortalFrame.ParsedHeader(frame.kind, frame.requestId, frame.method, frame.payload.size, frame.fdCount))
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
                        hooks = CallAttemptHooks({ forgeState }, { forgeState = it }, { releasedAfterForgery.set(true) }),
                        callbackSpec =
                            PortalCallbackSpec(
                                PortalCallbackDispatcher { reader, _ ->
                                    reader.requireExhausted()
                                    val thunk: () -> PortalCallbackOutcome = { throw hostSecretFailure }
                                    thunk
                                },
                            ),
                    ),
                )
            }
        assertFalse(releasedAfterForgery.get(), "forging Response after HOST_ABORT must never release worker")
        assertEquals(1, forgeryEx.suppressed.size, "host abort exception must be attached exactly once (no duplication)")
        assertSame(hostSecretFailure, forgeryEx.suppressed.single(), "original host exception must be attached as suppressed")

        // 3. Host callback reply > maxCallbackResponseBytes -> 0-byte HOST_ABORT, honest worker acks & survives!
        val overflowIncoming =
            ArrayDeque(
                listOf(
                    PortalFrame(PortalKind.CallbackYield, 31, PortalMethod.Echo, yield1, 0),
                    PortalFrame(PortalKind.Error, 31, PortalMethod.Echo, PortalRemoteFailureCodec.hostAbortAckPayload(), 0),
                ),
            )
        val overflowReplies = mutableListOf<PortalFrame>()
        var overflowState: PortalBrokerCallState = PortalBrokerCallState.AwaitingReply(request, maxCallbackHops = 4)
        val overflowReleased = AtomicBoolean(false)
        assertThrows(PortalCallException::class.java) {
            runCallbackExchange(
                CallbackExchange(
                    wire =
                        CallbackWire(
                            replyBudget = budget,
                            receive = { onHeader ->
                                val frame = overflowIncoming.removeFirst()
                                onHeader(PortalFrame.ParsedHeader(frame.kind, frame.requestId, frame.method, frame.payload.size, frame.fdCount))
                                frame
                            },
                            sendReply = { overflowReplies += it },
                            isChannelClosed = { false },
                        ),
                    request = request,
                    dispatch = AuxiliaryDispatch(),
                    decodeReply = { it },
                    deadline = Deadline.afterMillis(5_000L),
                    replyLease = null,
                    hooks = CallAttemptHooks({ overflowState }, { overflowState = it }, { overflowReleased.set(true) }),
                    callbackSpec =
                        PortalCallbackSpec(
                            PortalCallbackDispatcher { reader, _ ->
                                reader.requireExhausted()
                                val thunk: () -> PortalCallbackOutcome = { PortalCallbackOutcome.Ok(ByteArray(200)) }
                                thunk
                            },
                        ),
                    bounds = ResolvedCallbackBounds(maxCallbackResponseBytes = 64),
                ),
            )
        }
        assertTrue(overflowReleased.get(), "honest worker acknowledging response-overflow HOST_ABORT must be released")
        assertArrayEquals(PortalCallbackWire.encodeHostAbortReply(1), overflowReplies.single().payload.copyToByteArray())

        // 4. Oversized PortalKind.Error > 64 KiB -> PortalMalformedPayloadException (C-4)
        var errState: PortalBrokerCallState = PortalBrokerCallState.AwaitingReply(request, maxCallbackHops = 4)
        assertThrows(PortalMalformedPayloadException::class.java) {
            runCallbackExchange(
                CallbackExchange(
                    wire =
                        CallbackWire(
                            replyBudget = budget,
                            receive = { onHeader ->
                                val frame = PortalFrame(PortalKind.Error, 31, PortalMethod.Echo, PortalPayload.wrapOwned(ByteArray(70 * 1024)), 0)
                                onHeader(PortalFrame.ParsedHeader(frame.kind, frame.requestId, frame.method, frame.payload.size, frame.fdCount))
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
                    hooks = CallAttemptHooks({ errState }, { errState = it }, {}),
                    callbackSpec = PortalCallbackSpec(PortalCallbackDispatcher { _, _ -> { PortalCallbackOutcome.Ok(ByteArray(0)) } }),
                ),
            )
        }
    }
}
