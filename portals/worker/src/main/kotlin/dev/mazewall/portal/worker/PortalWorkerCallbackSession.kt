// @ref: docs/architecture/portals.md
@file:OptIn(dev.mazewall.platform.lifecycle.MazewallInternal::class)

package dev.mazewall.portal.worker

import dev.mazewall.platform.lifecycle.MazewallInternal
import dev.mazewall.portal.PortalCallException
import dev.mazewall.portal.PortalCallbackLimits
import dev.mazewall.portal.PortalRemoteCallException
import dev.mazewall.portal.wire.PortalCallbackAbortedException
import dev.mazewall.portal.wire.PortalCallbackWire
import dev.mazewall.portal.wire.PortalCodec
import dev.mazewall.portal.wire.PortalDeclaredExceptionMapper
import dev.mazewall.portal.wire.PortalRequestWriter
import dev.mazewall.portal.wire.PortalWorkerCallbackSink
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

/**
 * Call-scoped worker-side `@PortalCallback` session implementing [PortalWorkerCallbackSink].
 *
 * Enforces:
 * - strict per-call serialization & monotonic `callbackSeq` (`1..N`) across concurrent guest threads;
 * - `PortalCallbackLimits` hop and payload byte ceilings;
 * - `callbackSeq == sentSeq` verification on every host `CallbackReply` (C-5);
 * - clean `HOST_ABORT` propagation even if guest code catches `Throwable`;
 * - permanent call-end invalidation via [closeIfIdle], defeating escaped/cached callback proxies;
 * - lock-ordering discipline: [onFatal] and [PortalDeclaredExceptionMapper.rethrow] are NEVER
 *   invoked while holding [stateLock], and `Active` spans through reply decode.
 */
@MazewallInternal
internal class PortalWorkerCallbackSession(
    private val maxCallbackHops: Int,
    private val maxCallbackRequestBytes: Int,
    private val maxCallbackResponseBytes: Int,
    private val exchangeWire: (yieldPayload: ByteArray) -> ByteArray,
    private val onFatal: (Throwable) -> Unit,
) : PortalWorkerCallbackSink {
    @MazewallInternal
    private sealed interface SessionPhase {
        @MazewallInternal
        data object Idle : SessionPhase

        @MazewallInternal
        data object Active : SessionPhase

        @MazewallInternal
        data class HostAborted(
            val closed: Boolean = false,
        ) : SessionPhase

        @MazewallInternal
        data object Closed : SessionPhase

        @MazewallInternal
        class Fatal(
            val failure: Throwable,
        ) : SessionPhase
    }

    private class SessionState {
        var hops: Int = 0
        var phase: SessionPhase = SessionPhase.Idle
    }

    private val stateLock = ReentrantLock()
    private val invokeLock = ReentrantLock()
    private val state = SessionState()

    val isHostAborted: Boolean
        get() = stateLock.withLock { state.phase is SessionPhase.HostAborted }

    val fatalFailure: Throwable?
        get() = stateLock.withLock { (state.phase as? SessionPhase.Fatal)?.failure }

    override fun newRequestWriter(
        slotIndex: Int,
        methodIndex: Int,
    ): PortalRequestWriter {
        val maxBodyBytes =
            stateLock.withLock {
                ensureCallableLocked()
                val nextSeq = state.hops + 1
                maxOf(0, maxCallbackRequestBytes - PortalCallbackWire.varintSize(nextSeq))
            }
        val writer = PortalRequestWriter(maxBytes = maxBodyBytes)
        writer.varint(slotIndex)
        writer.varint(methodIndex)
        return writer
    }

    override fun invoke(
        writer: PortalRequestWriter,
        declaredExceptions: Array<Class<out Throwable>>?,
    ): PortalCodec.Reader {
        val bodyBytes = writer.toByteArray()
        return invokeLock.withLock {
            var hopExceeded: PortalCallException? = null
            val prepared: Pair<Int, ByteArray>? =
                stateLock.withLock {
                    ensureCallableLocked()
                    if (state.hops >= maxCallbackHops) {
                        val failure = PortalCallException("callback hop limit exceeded ($maxCallbackHops)")
                        recordFatalLocked(failure)
                        hopExceeded = failure
                        null
                    } else {
                        val nextSeq = state.hops + 1
                        val payload = PortalCallbackWire.prependVarint(nextSeq, bodyBytes)
                        if (payload.size > maxCallbackRequestBytes) {
                            throw PortalCallException(
                                "portal callback request (${payload.size} bytes) exceeds maxCallbackRequestBytes ($maxCallbackRequestBytes)",
                            )
                        }
                        state.hops = nextSeq
                        state.phase = SessionPhase.Active
                        nextSeq to payload
                    }
                }
            hopExceeded?.let { failure ->
                onFatal(failure)
                throw failure
            }
            val (sentSeq, yieldPayload) = requireNotNull(prepared)
            try {
                val replyBytes = exchangeOrFailFatal(yieldPayload)
                decodeReply(replyBytes, sentSeq, declaredExceptions)
            } finally {
                stateLock.withLock {
                    if (state.phase == SessionPhase.Active) {
                        state.phase = SessionPhase.Idle
                    }
                }
            }
        }
    }

    /**
     * Closes this callback session when the originating RPC dispatch returns.
     *
     * Any subsequent invocation on a cached/escaped callback proxy fails with [IllegalStateException].
     * If a rogue background thread is still mid-callback (including reply decoding), returns a fatal
     * failure immediately without blocking on [invokeLock] and notifies [onFatal] after releasing
     * [stateLock], so the worker fails closed instead of racing `CallbackYield` with `Response`.
     */
    fun closeIfIdle(): Throwable? {
        var raceToNotify: Throwable? = null
        val result =
            stateLock.withLock {
                when (val current = state.phase) {
                    is SessionPhase.Fatal -> current.failure
                    SessionPhase.Active -> {
                        val race = PortalCallException("portal callback still active when originating RPC dispatch returned")
                        state.phase = SessionPhase.Fatal(race)
                        raceToNotify = race
                        race
                    }
                    is SessionPhase.HostAborted -> {
                        state.phase = SessionPhase.HostAborted(closed = true)
                        null
                    }
                    SessionPhase.Idle,
                    SessionPhase.Closed,
                    -> {
                        state.phase = SessionPhase.Closed
                        null
                    }
                }
            }
        raceToNotify?.let(onFatal)
        return result
    }

    // SUPPRESSION-RATIONALE: [worker-boundary] Transport failures during callback exchange are fatal; stateLock is never held during exchangeWire or onFatal.
    @Suppress("TooGenericExceptionCaught")
    private fun exchangeOrFailFatal(yieldPayload: ByteArray): ByteArray =
        try {
            exchangeWire(yieldPayload)
        } catch (fatal: Error) {
            recordFatalAndNotify(fatal)
        } catch (failure: Exception) {
            recordFatalAndNotify(failure)
        }

    // SUPPRESSION-RATIONALE: [worker-boundary] Any wire corruption on CallbackReply is a fatal protocol error; declared exceptions and HOST_ABORT are cleanly separated.
    @Suppress("TooGenericExceptionCaught")
    private fun decodeReply(
        replyBytes: ByteArray,
        sentSeq: Int,
        declaredExceptions: Array<Class<out Throwable>>?,
    ): PortalCodec.Reader {
        if (replyBytes.size > maxCallbackResponseBytes) {
            recordFatalAndNotify(
                PortalCallException(
                    "portal callback reply (${replyBytes.size} bytes) exceeds maxCallbackResponseBytes ($maxCallbackResponseBytes)",
                ),
            )
        }
        val reader = PortalCodec.Reader(replyBytes, "portal.callback.reply")
        val replySeq: Int
        val status: Byte
        try {
            replySeq = reader.varint()
            status = reader.byte()
        } catch (fatal: Error) {
            recordFatalAndNotify(fatal)
        } catch (failure: Exception) {
            recordFatalAndNotify(failure)
        }
        if (replySeq != sentSeq) {
            recordFatalAndNotify(PortalCallException("portal callback reply sequence mismatch: expected $sentSeq, got $replySeq"))
        }
        return when (status) {
            PortalCallbackWire.STATUS_OK -> reader
            PortalCallbackWire.STATUS_DECLARED_ERROR -> handleDeclaredError(reader, declaredExceptions)
            PortalCallbackWire.STATUS_HOST_ABORT -> handleHostAbort(reader)
            else -> recordFatalAndNotify(PortalCallException("unknown portal callback reply status: $status"))
        }
    }

    // SUPPRESSION-RATIONALE: [worker-boundary] Malformed DECLARED_ERROR framing is fatal while valid declared exceptions rethrow cleanly outside stateLock.
    @Suppress("TooGenericExceptionCaught")
    private fun handleDeclaredError(
        reader: PortalCodec.Reader,
        declaredExceptions: Array<Class<out Throwable>>?,
    ): Nothing {
        val declaredIndex: Int
        val message: String
        try {
            declaredIndex = reader.int()
            message = reader.string()
            reader.requireExhausted()
        } catch (fatal: Error) {
            recordFatalAndNotify(fatal)
        } catch (failure: Exception) {
            recordFatalAndNotify(failure)
        }
        val declared = declaredExceptions
        if (declared == null || declaredIndex !in declared.indices) {
            recordFatalAndNotify(PortalCallException("callback declared exception ordinal out of range: $declaredIndex"))
        }
        val remote =
            PortalRemoteCallException(
                remoteType = declared[declaredIndex].name,
                remoteMessage = message,
                stackSummary = emptyList(),
                declaredIndex = declaredIndex,
            )
        PortalDeclaredExceptionMapper.rethrow(remote, declaredIndex, declared)
    }

    // SUPPRESSION-RATIONALE: [worker-boundary] Any trailing bytes on HOST_ABORT indicate protocol corruption (fatal); valid 0-byte HOST_ABORT sets hostAborted cleanly.
    @Suppress("TooGenericExceptionCaught")
    private fun handleHostAbort(reader: PortalCodec.Reader): Nothing {
        try {
            reader.requireExhausted()
        } catch (fatal: Error) {
            recordFatalAndNotify(fatal)
        } catch (failure: Exception) {
            recordFatalAndNotify(failure)
        }
        stateLock.withLock {
            if (state.phase !is SessionPhase.Fatal) {
                state.phase = SessionPhase.HostAborted(closed = false)
            }
        }
        throw PortalCallbackAbortedException()
    }

    private fun ensureCallableLocked() {
        val rejection: Throwable? =
            when (val current = state.phase) {
                SessionPhase.Idle,
                SessionPhase.Active,
                -> null
                is SessionPhase.Fatal -> current.failure
                SessionPhase.Closed -> IllegalStateException("portal callback handle is closed (escaped from its originating RPC call)")
                is SessionPhase.HostAborted ->
                    if (current.closed) {
                        IllegalStateException("portal callback handle is closed (escaped from its originating RPC call)")
                    } else {
                        PortalCallbackAbortedException()
                    }
            }
        if (rejection != null) throw rejection
    }

    private fun recordFatalAndNotify(failure: Throwable): Nothing {
        stateLock.withLock { recordFatalLocked(failure) }
        onFatal(failure)
        throw failure
    }

    private fun recordFatalLocked(failure: Throwable) {
        if (state.phase !is SessionPhase.Fatal) {
            state.phase = SessionPhase.Fatal(failure)
        }
    }

    @MazewallInternal
    companion object {
        fun effectiveMaxRequestBytes(
            limits: PortalCallbackLimits,
            transportMaxSendBytes: Int,
        ): Int = minOf(limits.maxCallbackRequestBytes, transportMaxSendBytes)
    }
}
