package dev.mazewall.portal.worker

import dev.mazewall.portal.PortalMalformedPayloadException
import dev.mazewall.portal.spi.PortalPayload
import dev.mazewall.portal.spi.PortalRemoteFailure
import dev.mazewall.portal.spi.PortalRemoteFailureCodec
import dev.mazewall.portal.wire.PortalDeclaredExceptionMapper
import java.io.IOException
import java.util.Collections
import java.util.IdentityHashMap
import java.util.concurrent.ConcurrentHashMap

internal object PortalWorkerFailureEncoder {
    private const val MAX_UNWRAP_DEPTH = 16
    private const val MAX_ERROR_MESSAGE_LENGTH = 4096
    private const val MAX_TRACKED_INIT_CLASSES = 64
    private const val COULD_NOT_INIT_PREFIX = "Could not initialize class "
    private val containmentFailedInitClasses: MutableSet<String> = ConcurrentHashMap.newKeySet()

    fun buildErrorPayload(
        rawFailure: Throwable,
        capabilityFailure: Throwable?,
        maxBytes: Int,
        onFatal: (Throwable) -> PortalPayload?,
    ): PortalPayload? {
        val declaredFailure = rawFailure as? PortalDeclaredExceptionMapper.DeclaredFailure
        val actualFailure = declaredFailure?.cause ?: rawFailure
        if (!isRecoverableGuestFailure(actualFailure)) {
            capabilityFailure?.takeIf { it !== actualFailure }?.let(actualFailure::addSuppressed)
            return onFatal(actualFailure)
        }
        if (capabilityFailure != null) {
            if (actualFailure !== capabilityFailure) capabilityFailure.addSuppressed(actualFailure)
            return onFatal(capabilityFailure)
        }
        val rawMessage = formatRecoverableMessage(actualFailure)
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

    /**
     * Marshals ordinary guest [Exception]s and Seccomp/Landlock-induced JDK class-initialization
     * failures (such as `sun.nio.ch.Net.<clinit>` hitting `EPERM` and throwing
     * `ExceptionInInitializerError(IOException)` or a follow-up `NoClassDefFoundError` directly
     * caused by that `ExceptionInInitializerError`). Genuine VM [Error]s (`OutOfMemoryError`,
     * `StackOverflowError`, `VirtualMachineError`, arbitrary `AssertionError`/`Error`) and
     * [PortalMalformedPayloadException] always propagate fatally.
     */
    internal fun isRecoverableGuestFailure(failure: Throwable): Boolean =
        when (failure) {
            is PortalMalformedPayloadException -> false
            is Exception -> true
            is ExceptionInInitializerError ->
                hasContainmentInitCause(failure).also { recoverable ->
                    if (recoverable) recordContainmentInitClasses(failure)
                }
            is NoClassDefFoundError -> isContainmentNoClassDef(failure)
            else -> false
        }

    private fun isContainmentNoClassDef(error: NoClassDefFoundError): Boolean {
        val initCause = error.cause as? ExceptionInInitializerError
        val fromCause = initCause != null && hasContainmentInitCause(initCause).also { if (it) recordContainmentInitClasses(initCause) }
        val className =
            error.message
                ?.takeIf { it.startsWith(COULD_NOT_INIT_PREFIX) }
                ?.removePrefix(COULD_NOT_INIT_PREFIX)
                ?.trim()
                ?.takeIf(String::isNotEmpty)
        return fromCause || (className != null && className in containmentFailedInitClasses)
    }

    private fun recordContainmentInitClasses(initError: ExceptionInInitializerError) {
        val seen = Collections.newSetFromMap(IdentityHashMap<Throwable, Boolean>())
        var current: Throwable? = initError
        var depth = 0
        while (current != null && depth < MAX_UNWRAP_DEPTH && seen.add(current)) {
            for (frame in current.stackTrace) {
                if (frame.methodName == "<clinit>" && containmentFailedInitClasses.size < MAX_TRACKED_INIT_CLASSES) {
                    containmentFailedInitClasses.add(frame.className)
                }
            }
            current = (current as? ExceptionInInitializerError)?.exception ?: current.cause
            depth++
        }
    }

    private fun hasContainmentInitCause(initError: ExceptionInInitializerError): Boolean {
        val seen = Collections.newSetFromMap(IdentityHashMap<Throwable, Boolean>())
        seen.add(initError)
        var current: Throwable? = initError.exception ?: initError.cause
        var depth = 0
        while (current != null && depth < MAX_UNWRAP_DEPTH && seen.add(current)) {
            when (current) {
                is IOException, is SecurityException -> return true
                is ExceptionInInitializerError -> current = current.exception ?: current.cause
                is Error -> return false
                else -> current = current.cause
            }
            depth++
        }
        return false
    }

    private fun formatRecoverableMessage(failure: Throwable): String {
        val direct = failure.message?.takeIf(String::isNotBlank)
        if (direct != null) return direct
        val cause = (failure as? ExceptionInInitializerError)?.exception ?: failure.cause
        val causeText =
            cause?.let { c ->
                val detail = c.message?.takeIf(String::isNotBlank)
                if (detail != null) "${c::class.java.name}: $detail" else c::class.java.name
            }
        return causeText ?: failure::class.java.simpleName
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
