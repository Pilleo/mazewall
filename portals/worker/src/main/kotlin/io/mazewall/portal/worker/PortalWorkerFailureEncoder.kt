package io.mazewall.portal.worker

import io.mazewall.portal.PortalMalformedPayloadException
import io.mazewall.portal.spi.PortalPayload
import io.mazewall.portal.spi.PortalRemoteFailure
import io.mazewall.portal.spi.PortalRemoteFailureCodec
import io.mazewall.portal.wire.PortalDeclaredExceptionMapper

internal object PortalWorkerFailureEncoder {
    private const val MAX_UNWRAP_DEPTH = 16
    private const val MAX_ERROR_MESSAGE_LENGTH = 4096

    fun buildErrorPayload(
        rawFailure: Throwable,
        capabilityFailure: Throwable?,
        maxBytes: Int,
        onFatal: (Throwable) -> PortalPayload?,
    ): PortalPayload? {
        val declaredFailure = rawFailure as? PortalDeclaredExceptionMapper.DeclaredFailure
        val actualFailure = declaredFailure?.cause ?: rawFailure
        if (actualFailure !is Exception || actualFailure is PortalMalformedPayloadException) {
            capabilityFailure?.takeIf { it !== actualFailure }?.let(actualFailure::addSuppressed)
            return onFatal(actualFailure)
        }
        if (capabilityFailure != null) {
            if (actualFailure !== capabilityFailure) capabilityFailure.addSuppressed(actualFailure)
            return onFatal(capabilityFailure)
        }
        val rawMessage = actualFailure.message ?: actualFailure::class.java.simpleName
        val declaredIndex = declaredFailure?.declaredIndex ?: PortalRemoteFailureCodec.UNDECLARED_INDEX
        val encoded =
            encodeBoundedFailure(
                type = actualFailure::class.java.name,
                message = rawMessage.take(MAX_ERROR_MESSAGE_LENGTH),
                stackSummary = sanitizeStackSummary(actualFailure),
                declaredIndex = declaredIndex,
                maxBytes = maxBytes,
            )
        return PortalPayload.wrapOwned(encoded)
    }

    private fun encodeBoundedFailure(
        type: String,
        message: String,
        stackSummary: List<String>,
        declaredIndex: Int,
        maxBytes: Int,
    ): ByteArray {
        var encoded = PortalRemoteFailureCodec.encode(PortalRemoteFailure(type, message, stackSummary, declaredIndex))
        var frameCount = stackSummary.size - 1
        while (encoded.size > maxBytes && frameCount >= 0) {
            encoded =
                PortalRemoteFailureCodec.encode(
                    PortalRemoteFailure(type, message, stackSummary.take(frameCount), declaredIndex),
                )
            frameCount--
        }
        var msgLen = message.length
        while (encoded.size > maxBytes && msgLen > 0) {
            msgLen /= 2
            if (msgLen > 0 && Character.isHighSurrogate(message[msgLen - 1])) {
                msgLen--
            }
            encoded =
                PortalRemoteFailureCodec.encode(
                    PortalRemoteFailure(type, message.take(msgLen), emptyList(), declaredIndex),
                )
        }
        return encoded
    }

    fun unwrapInvocation(
        failure: Throwable,
        depth: Int = 0,
        seen: MutableSet<Int> = mutableSetOf(),
    ): Throwable {
        if (depth >= MAX_UNWRAP_DEPTH || !seen.add(System.identityHashCode(failure))) return failure
        return if (failure is java.lang.reflect.InvocationTargetException && failure.targetException != null) {
            unwrapInvocation(failure.targetException, depth + 1, seen)
        } else {
            failure
        }
    }

    private fun sanitizeStackSummary(failure: Throwable): List<String> =
        failure.stackTrace
            .take(PortalRemoteFailureCodec.MAX_STACK_FRAMES)
            .map { frame ->
                val className = sanitizeFrameToken(frame.className)
                val methodName = sanitizeFrameToken(frame.methodName)
                val fileName = sanitizeFrameToken(frame.fileName ?: "Unknown Source")
                val line = if (frame.lineNumber >= 0) frame.lineNumber.toString() else "unknown"
                "$className.$methodName($fileName:$line)"
                    .ifBlank { "unknown" }
                    .take(PortalRemoteFailureCodec.MAX_FRAME_LENGTH)
            }

    private fun sanitizeFrameToken(raw: String): String =
        buildString(raw.length) {
            for (ch in raw) {
                append(if (ch.isISOControl()) '?' else ch)
            }
        }
}
