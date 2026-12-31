// @ref: docs/architecture/portals.md
@file:OptIn(
    dev.mazewall.enforcer.api.MazewallExperimental::class,
    dev.mazewall.platform.lifecycle.MazewallInternal::class,
)

package dev.mazewall.portal.testing

import dev.mazewall.platform.lifecycle.Deadline
import dev.mazewall.platform.lifecycle.MazewallInternal
import dev.mazewall.portal.PortalCallException
import dev.mazewall.portal.PortalCallbackLimits
import dev.mazewall.portal.PortalInvocationEvidence
import dev.mazewall.portal.PortalMalformedPayloadException
import dev.mazewall.portal.PortalRemoteCallException
import dev.mazewall.portal.PortalTimeoutException
import dev.mazewall.portal.spi.PortalKind
import dev.mazewall.portal.spi.schema.RuntimePortalSynthesizer
import dev.mazewall.portal.wire.PortalCallbackAbortedException
import dev.mazewall.portal.wire.PortalCallbackOutcome
import dev.mazewall.portal.wire.PortalCallbackScope
import dev.mazewall.portal.wire.PortalCallbackSpec
import dev.mazewall.portal.wire.PortalCallbackWire
import dev.mazewall.portal.wire.PortalCodec
import dev.mazewall.portal.wire.PortalDeclaredExceptionMapper
import dev.mazewall.portal.wire.PortalMethod
import dev.mazewall.portal.wire.PortalRequestWriter
import dev.mazewall.portal.wire.PortalWorkerCallbackSink
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

@MazewallInternal
internal data class LoopbackCallbackHooks(
    val requestId: Int,
    val method: PortalMethod,
    val deadline: Deadline,
    val callbackSpec: PortalCallbackSpec,
    val callbackLimits: PortalCallbackLimits,
    val replyGroupBytes: Long,
    val replyRuntimeBytes: Long,
    val currentEpoch: () -> Int,
    val isClosed: () -> Boolean,
    val recordFrame: (PortalKind, Int) -> Unit,
    val recordViolation: () -> Unit,
    val pollCallbackFault: () -> PortalLoopbackFault?,
)

/**
 * Real in-memory [PortalWorkerCallbackSink] executing full `CallbackYield` / `CallbackReply`
 * wire framing, `callbackSeq` checks, two-phase per-hop `PortalReplyBudget` retirement (C-1),
 * `PortalCallbackScope`, `PortalProtocolViolation`, `DECLARED_ERROR`, and 0-byte `HOST_ABORT`.
 */
@MazewallInternal
internal class LoopbackCallbackSession(
    private val hooks: LoopbackCallbackHooks,
) : PortalWorkerCallbackSink {
    @MazewallInternal
    private sealed interface SessionPhase {
        @MazewallInternal
        data object Open : SessionPhase

        @MazewallInternal
        data object Closed : SessionPhase

        @MazewallInternal
        class HostAborted(
            val hostException: Exception,
            val closed: Boolean = false,
        ) : SessionPhase

        @MazewallInternal
        class ProtocolViolated(
            val failure: PortalMalformedPayloadException,
        ) : SessionPhase
    }

    private class SessionState {
        var hops: Int = 0
        var phase: SessionPhase = SessionPhase.Open
    }

    private val lock = ReentrantLock()
    private val state = SessionState()

    val pendingHostAbort: Exception?
        get() = lock.withLock { (state.phase as? SessionPhase.HostAborted)?.hostException }

    val protocolViolation: PortalMalformedPayloadException?
        get() = lock.withLock { (state.phase as? SessionPhase.ProtocolViolated)?.failure }

    fun close() {
        lock.withLock {
            state.phase =
                when (val current = state.phase) {
                    is SessionPhase.HostAborted -> SessionPhase.HostAborted(current.hostException, closed = true)
                    is SessionPhase.ProtocolViolated -> current
                    SessionPhase.Open,
                    SessionPhase.Closed,
                    -> SessionPhase.Closed
                }
        }
    }

    override fun newRequestWriter(
        slotIndex: Int,
        methodIndex: Int,
    ): PortalRequestWriter {
        val maxBodyBytes =
            lock.withLock {
                ensureOpenLocked()
                val nextSeq = state.hops + 1
                maxOf(0, hooks.callbackLimits.maxCallbackRequestBytes - PortalCallbackWire.varintSize(nextSeq))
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
        return lock.withLock {
            ensureOpenLocked()
            val injected = hooks.pollCallbackFault()
            if (injected is PortalLoopbackFault.CallbackQuotaExceeded) {
                failProtocolViolation("simulated loopback callback quota exceeded")
            }
            if (injected is PortalLoopbackFault.UnexpectedCallbackYield) {
                hooks.recordFrame(PortalKind.CallbackYield, bodyBytes.size)
                failProtocolViolation("simulated unexpected CallbackYield")
            }
            if (state.hops >= hooks.callbackLimits.maxCallbacksPerCall) {
                failProtocolViolation("callback hop limit exceeded (${hooks.callbackLimits.maxCallbacksPerCall})")
            }
            val sentSeq = state.hops + 1
            val yieldPayload =
                if (injected is PortalLoopbackFault.CallbackMalformedPayload) {
                    injected.rawPayload
                } else {
                    PortalCallbackWire.prependVarint(sentSeq, bodyBytes)
                }
            if (yieldPayload.size > hooks.callbackLimits.maxCallbackRequestBytes) {
                failProtocolViolation(
                    "portal callback request (${yieldPayload.size} bytes) exceeds maxCallbackRequestBytes (${hooks.callbackLimits.maxCallbackRequestBytes})",
                )
            }
            state.hops = sentSeq
            hooks.recordFrame(PortalKind.CallbackYield, yieldPayload.size)
            val replyBytes = executeHostCallbackHop(sentSeq, yieldPayload)
            hooks.recordFrame(PortalKind.CallbackReply, replyBytes.size)
            decodeWorkerReply(replyBytes, sentSeq, declaredExceptions)
        }
    }

    // SUPPRESSION-RATIONALE: [host-boundary] Mirror ProcessBroker two-phase decode-before-invoke and HOST_ABORT exception isolation in loopback tests.
    @Suppress("TooGenericExceptionCaught")
    private fun executeHostCallbackHop(
        sentSeq: Int,
        yieldPayload: ByteArray,
    ): ByteArray {
        val invokeThunk = decodeHostArguments(sentSeq, yieldPayload)
        requireDeadlineAlive()
        val outcome =
            try {
                RuntimePortalSynthesizer.withProtocolViolationFrame(
                    workerEpoch = hooks.currentEpoch(),
                    onViolation = { hooks.recordViolation() },
                ) {
                    PortalCallbackScope.withWorkerCallback {
                        PortalCallbackScope.withBoundDeadline(hooks.deadline) {
                            invokeThunk()
                        }
                    }
                }
            } catch (fatal: Error) {
                raiseLoopbackFailure(fatal)
            } catch (malformed: PortalMalformedPayloadException) {
                state.phase = SessionPhase.ProtocolViolated(malformed)
                raiseLoopbackFailure(malformed)
            } catch (timeout: PortalTimeoutException) {
                raiseLoopbackFailure(timeout)
            } catch (hostFailure: Exception) {
                requireDeadlineAlive(hostFailure)
                return enterHostAbort(sentSeq, hostFailure)
            }
        requireDeadlineAlive()
        return encodeOutcomeReply(sentSeq, outcome)
    }

    private fun requireDeadlineAlive(cause: Exception? = null) {
        if (hooks.deadline.remainingNanos() <= 0L) {
            throw PortalTimeoutException("portal callback deadline exceeded", PortalInvocationEvidence.UNKNOWN_COMPLETION, cause)
        }
    }

    private fun raiseLoopbackFailure(failure: Throwable): Nothing = throw failure

    // SUPPRESSION-RATIONALE: [host-boundary] Separate untrusted argument decode violations from host adapter/DTO exceptions while retiring per-hop budget before invoke.
    @Suppress("TooGenericExceptionCaught")
    private fun decodeHostArguments(
        sentSeq: Int,
        yieldPayload: ByteArray,
    ): () -> PortalCallbackOutcome {
        val violationRecorded = AtomicBoolean(false)
        val recordViolationOnce: () -> Unit = {
            if (violationRecorded.compareAndSet(false, true)) {
                hooks.recordViolation()
            }
        }
        return try {
            RuntimePortalSynthesizer.withProtocolViolationFrame(
                workerEpoch = hooks.currentEpoch(),
                onViolation = { recordViolationOnce() },
            ) {
                RuntimePortalSynthesizer.withReplyBudget(
                    groupLimit = hooks.replyGroupBytes,
                    runtimeLimit = hooks.replyRuntimeBytes,
                    payloadBytes = yieldPayload.size,
                    replyProfile = hooks.callbackSpec.argumentBudgetProfile,
                    deadline = hooks.deadline,
                    aborted = hooks.isClosed,
                ) {
                    val reader = PortalCodec.Reader(yieldPayload, "portal.callback")
                    val callbackSeq = reader.varint()
                    if (callbackSeq != sentSeq) {
                        throw PortalMalformedPayloadException("callback sequence mismatch: expected $sentSeq, got $callbackSeq")
                    }
                    val maxReturnBytes = maxOf(0, hooks.callbackLimits.maxCallbackResponseBytes - PortalCallbackWire.replyHeaderBytes(sentSeq))
                    hooks.callbackSpec.dispatcher.decode(reader, maxReturnBytes)
                }
            }
        } catch (fatal: Error) {
            raiseLoopbackFailure(fatal)
        } catch (malformed: PortalMalformedPayloadException) {
            recordViolationOnce()
            state.phase = SessionPhase.ProtocolViolated(malformed)
            raiseLoopbackFailure(malformed)
        } catch (callFailure: PortalCallException) {
            raiseLoopbackFailure(callFailure)
        } catch (hostFailure: Exception) {
            state.phase = SessionPhase.HostAborted(hostFailure)
            hooks.recordFrame(PortalKind.CallbackReply, PortalCallbackWire.replyHeaderBytes(sentSeq))
            throw PortalCallbackAbortedException()
        }
    }

    // SUPPRESSION-RATIONALE: [host-boundary] Map host callback response overflow cleanly to 0-byte HOST_ABORT without crashing the loopback worker.
    @Suppress("TooGenericExceptionCaught")
    private fun encodeOutcomeReply(
        sentSeq: Int,
        outcome: PortalCallbackOutcome,
    ): ByteArray =
        try {
            when (outcome) {
                is PortalCallbackOutcome.Ok ->
                    PortalCallbackWire.encodeOkReply(sentSeq, outcome.payload, hooks.callbackLimits.maxCallbackResponseBytes)
                is PortalCallbackOutcome.DeclaredError ->
                    PortalCallbackWire.encodeDeclaredErrorReply(
                        sentSeq,
                        outcome.declaredIndex,
                        outcome.message,
                        hooks.callbackLimits.maxCallbackResponseBytes,
                    )
            }
        } catch (fatal: Error) {
            throw fatal
        } catch (overflow: Exception) {
            enterHostAbort(sentSeq, overflow)
        }

    private fun enterHostAbort(
        sentSeq: Int,
        hostException: Exception,
    ): ByteArray {
        state.phase = SessionPhase.HostAborted(hostException)
        return PortalCallbackWire.encodeHostAbortReply(sentSeq)
    }

    private fun decodeWorkerReply(
        replyBytes: ByteArray,
        sentSeq: Int,
        declaredExceptions: Array<Class<out Throwable>>?,
    ): PortalCodec.Reader {
        val reader = PortalCodec.Reader(replyBytes, "portal.callback.reply")
        val replySeq = reader.varint()
        if (replySeq != sentSeq) {
            failProtocolViolation("callback reply sequence mismatch: expected $sentSeq, got $replySeq")
        }
        return when (val status = reader.byte()) {
            PortalCallbackWire.STATUS_OK -> reader
            PortalCallbackWire.STATUS_DECLARED_ERROR -> {
                val declaredIndex = reader.int()
                val message = reader.string()
                reader.requireExhausted()
                val declared = declaredExceptions
                if (declared == null || declaredIndex !in declared.indices) {
                    failProtocolViolation("callback declared exception ordinal out of range: $declaredIndex")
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
            PortalCallbackWire.STATUS_HOST_ABORT -> {
                reader.requireExhausted()
                throw PortalCallbackAbortedException()
            }
            else -> failProtocolViolation("unknown callback reply status: $status")
        }
    }

    private fun ensureOpenLocked() {
        when (val current = state.phase) {
            SessionPhase.Open -> Unit
            SessionPhase.Closed -> error("portal callback handle is closed (escaped from its originating RPC call)")
            is SessionPhase.HostAborted ->
                if (current.closed) {
                    error("portal callback handle is closed (escaped from its originating RPC call)")
                } else {
                    throw PortalCallbackAbortedException()
                }
            is SessionPhase.ProtocolViolated -> throw current.failure
        }
    }

    private fun failProtocolViolation(reason: String): Nothing {
        hooks.recordViolation()
        val malformed = PortalMalformedPayloadException(reason)
        state.phase = SessionPhase.ProtocolViolated(malformed)
        throw malformed
    }
}
