// @ref: docs/architecture/portals.md
package dev.mazewall.portal.wire

import dev.mazewall.platform.lifecycle.MazewallInternal
import dev.mazewall.portal.PortalCallException
import dev.mazewall.portal.PortalInvocationEvidence

/** Wire framing constants and pure encoders for typed `@PortalCallback` exchanges. */
@MazewallInternal
public object PortalCallbackWire {
    public const val STATUS_OK: Byte = 0
    public const val STATUS_DECLARED_ERROR: Byte = 1
    public const val STATUS_HOST_ABORT: Byte = 2
    public const val MAX_DECLARED_ERROR_MESSAGE_CHARS: Int = 256
    public const val HOST_ABORT_ACK_TYPE: String = "dev.mazewall.portal.wire.HostCallbackAborted"
    public const val HOST_ABORT_ACK_MESSAGE: String = "host callback aborted"
    private const val VARINT_SHIFT: Int = 7
    private const val VARINT_CONT_MASK: Int = 0x7f.inv()
    private const val VARINT_VALUE_MASK: Int = 0x7f
    private const val VARINT_CONT_BIT: Int = 0x80

    /**
     * Strips `\r`, `\n`, `\u0000`, and all ISO control characters and truncates surrogate-safely
     * to at most [MAX_DECLARED_ERROR_MESSAGE_CHARS] characters with zero stack trace.
     */
    @JvmStatic
    public fun sanitizeDeclaredErrorMessage(raw: String?): String {
        if (raw.isNullOrEmpty()) return ""
        val out = StringBuilder(minOf(raw.length, MAX_DECLARED_ERROR_MESSAGE_CHARS))
        var index = 0
        while (index in 0 until raw.length && out.length < MAX_DECLARED_ERROR_MESSAGE_CHARS) {
            index = appendSanitizedAt(raw, index, out)
        }
        return out.toString()
    }

    private fun appendSanitizedAt(
        raw: String,
        index: Int,
        out: StringBuilder,
    ): Int {
        val ch = raw[index]
        return when {
            isSanitizedControl(ch) || Character.isLowSurrogate(ch) -> index + 1
            Character.isHighSurrogate(ch) -> appendSurrogatePair(raw, index, ch, out)
            else -> {
                out.append(ch)
                index + 1
            }
        }
    }

    private fun appendSurrogatePair(
        raw: String,
        index: Int,
        high: Char,
        out: StringBuilder,
    ): Int {
        if (index + 1 >= raw.length || !Character.isLowSurrogate(raw[index + 1])) return index + 1
        if (out.length + 2 > MAX_DECLARED_ERROR_MESSAGE_CHARS) return -1
        out.append(high)
        out.append(raw[index + 1])
        return index + 2
    }

    private fun isSanitizedControl(ch: Char): Boolean = ch == '\r' || ch == '\n' || ch == '\u0000' || ch.isISOControl()

    /** Returns the number of bytes required to encode non-negative [value] as an unsigned varint. */
    @JvmStatic
    public fun varintSize(value: Int): Int {
        require(value >= 0) { "varint value must be non-negative: $value" }
        var remaining = value
        var count = 1
        while ((remaining and VARINT_CONT_MASK) != 0) {
            remaining = remaining ushr VARINT_SHIFT
            count++
        }
        return count
    }

    /** Returns the byte length of the `[callbackSeq: varint][status: byte]` callback reply header. */
    @JvmStatic
    public fun replyHeaderBytes(callbackSeq: Int): Int = varintSize(callbackSeq) + 1

    /** Prepends [value] as an unsigned varint before [body]. */
    @JvmStatic
    public fun prependVarint(
        value: Int,
        body: ByteArray,
    ): ByteArray {
        val prefixLen = varintSize(value)
        val out = ByteArray(prefixLen + body.size)
        var remaining = value
        var pos = 0
        while ((remaining and VARINT_CONT_MASK) != 0) {
            out[pos++] = ((remaining and VARINT_VALUE_MASK) or VARINT_CONT_BIT).toByte()
            remaining = remaining ushr VARINT_SHIFT
        }
        out[pos++] = remaining.toByte()
        body.copyInto(out, destinationOffset = pos)
        return out
    }

    /** Encodes `[callbackSeq: varint][STATUS_OK][payload]` bounded by [maxBytes]. */
    @JvmStatic
    public fun encodeOkReply(
        callbackSeq: Int,
        payload: ByteArray,
        maxBytes: Int,
    ): ByteArray {
        val headerLen = replyHeaderBytes(callbackSeq)
        val total = headerLen.toLong() + payload.size.toLong()
        if (total > maxBytes.toLong()) {
            throw PortalCallException(
                "portal callback response ($total bytes) exceeds maxCallbackResponseBytes ($maxBytes)",
                PortalInvocationEvidence.UNKNOWN_COMPLETION,
            )
        }
        val writer = PortalRequestWriter(maxBytes = maxBytes)
        writer.varint(callbackSeq)
        writer.byte(STATUS_OK)
        val prefix = writer.toByteArray()
        val out = ByteArray(prefix.size + payload.size)
        prefix.copyInto(out, destinationOffset = 0)
        payload.copyInto(out, destinationOffset = prefix.size)
        return out
    }

    /**
     * Encodes `[callbackSeq: varint][STATUS_DECLARED_ERROR][declaredIndex: int][sanitizedMessage: string]`
     * bounded by [maxBytes].
     */
    @JvmStatic
    public fun encodeDeclaredErrorReply(
        callbackSeq: Int,
        declaredIndex: Int,
        message: String,
        maxBytes: Int,
    ): ByteArray {
        val sanitized = sanitizeDeclaredErrorMessage(message)
        val writer = PortalRequestWriter(maxBytes = maxBytes)
        writer.varint(callbackSeq)
        writer.byte(STATUS_DECLARED_ERROR)
        writer.int(declaredIndex)
        writer.string(sanitized)
        return writer.toByteArray()
    }

    /** Encodes the 0-extra-byte `[callbackSeq: varint][STATUS_HOST_ABORT]` reply frame. */
    @JvmStatic
    public fun encodeHostAbortReply(callbackSeq: Int): ByteArray {
        val writer = PortalRequestWriter(maxBytes = replyHeaderBytes(callbackSeq))
        writer.varint(callbackSeq)
        writer.byte(STATUS_HOST_ABORT)
        return writer.toByteArray()
    }
}

/**
 * Thrown inside a worker when the host aborts a callback via `STATUS_HOST_ABORT`.
 *
 * Even if untrusted guest code catches [Throwable], `PortalWorkerDriver` observes the session's
 * `hostAborted` flag and emits a clean `HOST_ABORT` ack error frame without crashing the worker.
 */
@MazewallInternal
public class PortalCallbackAbortedException(
    message: String = "host callback aborted",
) : RuntimeException(message)

/** Encoded outcome returned by a typed host `@PortalCallback` invocation. */
@MazewallInternal
public sealed interface PortalCallbackOutcome {
    @MazewallInternal
    public class Ok(
        public val payload: ByteArray,
    ) : PortalCallbackOutcome

    @MazewallInternal
    public class DeclaredError(
        public val declaredIndex: Int,
        public val message: String,
    ) : PortalCallbackOutcome {
        init {
            require(declaredIndex >= 0) { "declaredIndex must not be negative: $declaredIndex" }
        }
    }
}

/**
 * Two-phase host-side callback dispatcher:
 * 1. [decode] parses untrusted arguments from [reader] (positioned right after `callbackSeq`),
 *    calls `reader.requireExhausted()`, and materializes any deferred DTOs while the per-hop
 *    `PortalReplyBudget` meter is active.
 * 2. The broker retires the per-hop `PortalReplyBudget.Reservation` immediately after [decode]
 *    returns and only then invokes the returned thunk to execute user callback code.
 */
@MazewallInternal
public fun interface PortalCallbackDispatcher {
    public fun decode(
        reader: PortalCodec.Reader,
        maxResponseBytes: Int,
    ): () -> PortalCallbackOutcome
}

/** Per-invocation callback metadata passed by synthesized/generated host stubs to [PortalWireBroker]. */
@MazewallInternal
public class PortalCallbackSpec(
    public val dispatcher: PortalCallbackDispatcher,
    public val argumentBudgetProfile: ReplyBudgetProfile = ReplyBudgetProfile.STRUCTURED,
)

/**
 * Call-scoped worker-side callback transport passed directly from `PortalWorkerDriver` into
 * synthesized/generated callback proxies (never exposed as an ambient global channel).
 */
@MazewallInternal
public interface PortalWorkerCallbackSink {
    public fun newRequestWriter(
        slotIndex: Int,
        methodIndex: Int,
    ): PortalRequestWriter

    public fun invoke(
        writer: PortalRequestWriter,
        declaredExceptions: Array<Class<out Throwable>>?,
    ): PortalCodec.Reader
}
