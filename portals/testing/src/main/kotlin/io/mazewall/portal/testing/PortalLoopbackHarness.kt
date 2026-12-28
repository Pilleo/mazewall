// @ref: docs/architecture/portals.md
package io.mazewall.portal.testing

import io.mazewall.enforcer.api.MazewallExperimental
import io.mazewall.platform.lifecycle.Deadline
import io.mazewall.platform.lifecycle.MazewallInternal
import io.mazewall.portal.Capability
import io.mazewall.portal.PortalCallException
import io.mazewall.portal.PortalHandlePin
import io.mazewall.portal.PortalHandleToken
import io.mazewall.portal.PortalInvocationEvidence
import io.mazewall.portal.PortalMalformedPayloadException
import io.mazewall.portal.PortalRemoteCallException
import io.mazewall.portal.PortalStateLostException
import io.mazewall.portal.PortalTypeAdapter
import io.mazewall.portal.spi.PortalKind
import io.mazewall.portal.spi.PortalRemoteFailure
import io.mazewall.portal.spi.PortalRemoteFailureCodec
import io.mazewall.portal.spi.schema.RuntimePortalSynthesizer
import io.mazewall.portal.wire.PortalMethod
import io.mazewall.portal.wire.PortalRequestWriter
import io.mazewall.portal.wire.PortalWireBroker
import java.net.URLClassLoader
import java.nio.file.Path
import java.util.ArrayDeque
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference

/**
 * Faults injectable into [PortalLoopbackHarness] to exercise fail-closed error,
 * malformation, state-loss, and callback re-entrancy paths without spawning OS processes.
 */
@MazewallExperimental
public sealed interface PortalLoopbackFault {
    /** Simulates an in-flight RPC whose completion state is unknown. */
    public data object UnknownCompletion : PortalLoopbackFault

    /** Simulates an abrupt worker crash during dispatch. */
    public data class WorkerCrash(
        public val message: String = "simulated loopback worker crash",
    ) : PortalLoopbackFault

    /** Returns raw malformed bytes from the worker so broker decoding must fail closed. */
    public class MalformedPayload(
        rawPayload: ByteArray = DEFAULT_MALFORMED_BYTES,
    ) : PortalLoopbackFault {
        public val rawPayload: ByteArray = rawPayload.copyOf()

        override fun equals(other: Any?): Boolean = other is MalformedPayload && rawPayload.contentEquals(other.rawPayload)

        override fun hashCode(): Int = rawPayload.contentHashCode()

        override fun toString(): String = "MalformedPayload(size=${rawPayload.size})"

        private companion object {
            val DEFAULT_MALFORMED_BYTES = byteArrayOf(0x7F, 0x7F, 0x7F)
        }
    }

    /** Marks the loopback group as `STATE_LOST` and rejects subsequent calls without replay. */
    public data object StateLost : PortalLoopbackFault

    /** Simulates forbidden re-entrant invocation inside an active callback frame. */
    public data object CallbackReentrancy : PortalLoopbackFault
}

/** Snapshot of one frame routed through the in-memory loopback queue. */
@MazewallExperimental
public data class PortalLoopbackFrameRecord(
    public val requestId: Int,
    public val methodWire: Int,
    public val kind: String,
    public val payloadBytes: Int,
)

/**
 * Test-only in-memory loopback harness executing real runtime-synthesized host stubs,
 * `PortalCodec`, `PortalReplyBudget`, `PortalDeclaredExceptionMapper`, and `PortalHandlePin`
 * over an in-memory frame queue to an isolated child [URLClassLoader].
 *
 * This harness is strictly for tests and MUST NEVER be depended upon by `:portals:runtime`
 * or exposed as a production containment policy.
 */
@MazewallExperimental
@OptIn(MazewallInternal::class)
public class PortalLoopbackHarness<S : Any> private constructor(
    public val service: S,
    private val workerLoader: URLClassLoader?,
    private val broker: LoopbackWireBroker,
) : AutoCloseable {
    public val callCount: Int
        get() = broker.callCount.get()

    public val workerEpoch: Int
        get() = broker.epoch.get()

    public val isStateLost: Boolean
        get() = broker.stateLost.get()

    public val recordedFrames: List<PortalLoopbackFrameRecord>
        get() = broker.snapshotFrames()

    public fun injectFault(fault: PortalLoopbackFault) {
        broker.pendingFault.set(fault)
        if (fault is PortalLoopbackFault.StateLost) {
            broker.stateLost.set(true)
        }
    }

    public fun clearFault() {
        broker.pendingFault.set(null)
    }

    public fun resetStateLost() {
        broker.stateLost.set(false)
        broker.pendingFault.compareAndSet(PortalLoopbackFault.StateLost, null)
    }

    /** Advances [workerEpoch], causing any previously minted [PortalHandlePin] to fail closed as stale. */
    public fun simulateWorkerRestart(): Int = broker.epoch.incrementAndGet()

    /** Mints a [PortalHandlePin] bound to the current [workerEpoch]. */
    public fun createHandlePin(
        slotId: Int,
        onClose: (PortalHandleToken) -> Unit = {},
    ): PortalHandlePin =
        PortalHandlePin(
            token = PortalHandleToken.pack(workerEpoch, slotId),
            currentEpoch = { workerEpoch },
            onClose = onClose,
        )

    override fun close() {
        broker.closed.set(true)
        workerLoader?.close()
    }

    // SUPPRESSION-RATIONALE: [test-harness] Single-JVM test-only loopback counters and fault hooks; not production concurrency state.
    @Suppress("ConcurrentMutableStateBudget")
    private class LoopbackWireBroker(
        private val groupId: String,
        private val dispatch: (methodWire: Int, payload: ByteArray, grants: List<Capability.ReadFd>) -> LoopbackWorkerResult,
        private val replyGroupBytes: Long,
        private val replyRuntimeBytes: Long,
        private val maxRequestBytes: Int,
    ) : PortalWireBroker {
        val nextRequestId = AtomicInteger(1)
        val callCount = AtomicInteger(0)
        val epoch = AtomicInteger(1)
        val stateLost = AtomicBoolean(false)
        val closed = AtomicBoolean(false)
        val pendingFault = AtomicReference<PortalLoopbackFault?>()
        val activeCallback = AtomicBoolean(false)
        private val frameQueue = ArrayDeque<PortalLoopbackFrameRecord>()

        fun snapshotFrames(): List<PortalLoopbackFrameRecord> = synchronized(frameQueue) { frameQueue.toList() }

        private fun recordFrame(
            requestId: Int,
            method: PortalMethod,
            kind: PortalKind,
            payloadBytes: Int,
        ) {
            synchronized(frameQueue) {
                frameQueue.addLast(PortalLoopbackFrameRecord(requestId, method.wire, kind.toString(), payloadBytes))
            }
        }

        override fun <T> invokeValidated(
            method: PortalMethod,
            payload: ByteArray,
            vararg granted: Capability.ReadFd,
            decodeReply: (ByteArray) -> T,
        ): T = executeCall(method, payload, granted.toList(), decodeReply) { it }

        override fun <T> invokeEncoded(
            method: PortalMethod,
            vararg granted: Capability.ReadFd,
            encode: (PortalRequestWriter) -> Unit,
            decodeReply: (ByteArray) -> T,
        ): T {
            val writer = PortalRequestWriter(maxBytes = maxRequestBytes)
            encode(writer)
            return executeCall(method, writer.toByteArray(), granted.toList(), decodeReply) { it }
        }

        override fun <T> invokeReconstructed(
            method: PortalMethod,
            vararg granted: Capability.ReadFd,
            encode: ((PortalRequestWriter) -> Unit)?,
            decodeReply: (ByteArray) -> (() -> T),
        ): T {
            val payload =
                if (encode == null) {
                    ByteArray(0)
                } else {
                    val writer = PortalRequestWriter(maxBytes = maxRequestBytes)
                    encode(writer)
                    writer.toByteArray()
                }
            return executeCall(method, payload, granted.toList(), decodeReply) { it() }
        }

        private fun checkCallAllowed() {
            check(!closed.get()) { "loopback portal harness is closed" }
            if (stateLost.get()) {
                throw PortalStateLostException(groupId)
            }
            if (activeCallback.get()) {
                throw PortalCallException(
                    "re-entrant call into active portal group '$groupId' is forbidden inside callback",
                    PortalInvocationEvidence.NOT_STARTED,
                )
            }
        }

        private fun <D, T> executeCall(
            method: PortalMethod,
            payload: ByteArray,
            grants: List<Capability.ReadFd>,
            decodeReply: (ByteArray) -> D,
            finish: (D) -> T,
        ): T {
            checkCallAllowed()
            val requestId = nextRequestId.getAndIncrement()
            callCount.incrementAndGet()
            recordFrame(requestId, method, PortalKind.Request, payload.size)

            pendingFault.getAndSet(null)?.let { fault ->
                return handleFault(fault, requestId, method, decodeReply, finish)
            }

            val workerResult = dispatch(method.wire, payload, grants)
            return when (workerResult) {
                is LoopbackWorkerResult.Ok -> {
                    recordFrame(requestId, method, PortalKind.Response, workerResult.payload.size)
                    decodeWithBudget(workerResult.payload, decodeReply, finish)
                }
                is LoopbackWorkerResult.Error -> {
                    val encodedError = PortalRemoteFailureCodec.encode(workerResult.failure)
                    recordFrame(requestId, method, PortalKind.Error, encodedError.size)
                    val decoded = PortalRemoteFailureCodec.decode(encodedError)
                    throw PortalRemoteCallException(decoded.type, decoded.message, decoded.stackSummary, decoded.declaredIndex)
                }
            }
        }

        private fun <D, T> handleFault(
            fault: PortalLoopbackFault,
            requestId: Int,
            method: PortalMethod,
            decodeReply: (ByteArray) -> D,
            finish: (D) -> T,
        ): T =
            when (fault) {
                PortalLoopbackFault.UnknownCompletion ->
                    throw PortalCallException("simulated unknown completion", PortalInvocationEvidence.UNKNOWN_COMPLETION)
                is PortalLoopbackFault.WorkerCrash -> {
                    epoch.incrementAndGet()
                    throw PortalCallException(fault.message, PortalInvocationEvidence.UNKNOWN_COMPLETION)
                }
                is PortalLoopbackFault.MalformedPayload -> {
                    recordFrame(requestId, method, PortalKind.Response, fault.rawPayload.size)
                    try {
                        decodeWithBudget(fault.rawPayload, decodeReply, finish)
                    } catch (malformed: PortalMalformedPayloadException) {
                        epoch.incrementAndGet()
                        throw malformed
                    }
                }
                PortalLoopbackFault.StateLost -> {
                    stateLost.set(true)
                    throw PortalStateLostException(groupId)
                }
                PortalLoopbackFault.CallbackReentrancy -> {
                    activeCallback.set(true)
                    try {
                        throw PortalCallException(
                            "re-entrant call into active portal group '$groupId' is forbidden inside callback",
                            PortalInvocationEvidence.NOT_STARTED,
                        )
                    } finally {
                        activeCallback.set(false)
                    }
                }
            }

        private fun <D, T> decodeWithBudget(
            replyBytes: ByteArray,
            decodeReply: (ByteArray) -> D,
            finish: (D) -> T,
        ): T =
            RuntimePortalSynthesizer.withReplyBudget(
                groupLimit = replyGroupBytes,
                runtimeLimit = replyRuntimeBytes,
                payloadBytes = replyBytes.size,
                deadline = Deadline.afterMillis(DEFAULT_DEADLINE_MS),
                aborted = { closed.get() },
            ) {
                val decoded = decodeReply(replyBytes)
                finish(decoded)
            }

        private companion object {
            const val DEFAULT_DEADLINE_MS = 5_000L
        }
    }

    private sealed interface LoopbackWorkerResult {
        data class Ok(
            val payload: ByteArray,
        ) : LoopbackWorkerResult

        data class Error(
            val failure: PortalRemoteFailure,
        ) : LoopbackWorkerResult
    }

    public companion object {
        private const val DEFAULT_MAX_REQUEST_BYTES: Int = 8 * 1024 * 1024

        // SUPPRESSION-RATIONALE: [worker-boundary] Marshal any worker implementation Throwable into PortalRemoteFailure across the loopback wire.

        /**
         * Opens a loopback harness instantiating [implementationClassName] inside an isolated child
         * [URLClassLoader] parented on [contract]'s class loader.
         */
        @Suppress("TooGenericExceptionCaught")
        @JvmStatic
        @JvmOverloads
        public fun <S : Any> open(
            contract: Class<S>,
            implementationClassName: String,
            implementationClasspath: List<Path> = emptyList(),
            typeAdapters: List<PortalTypeAdapter<*, *>> = emptyList(),
            replyGroupBytes: Long = RuntimePortalSynthesizer.DEFAULT_REPLY_GROUP_BYTES,
            replyRuntimeBytes: Long = RuntimePortalSynthesizer.DEFAULT_REPLY_RUNTIME_BYTES,
        ): PortalLoopbackHarness<S> {
            val synthesized = RuntimePortalSynthesizer.synthesizeLoopback(contract, typeAdapters)
            val parentLoader = contract.classLoader

            @Suppress("MissingUseCall") // SUPPRESSION-RATIONALE: [ownership-transfer] Owned by returned PortalLoopbackHarness and closed in close().
            val workerLoader =
                if (implementationClasspath.isEmpty()) {
                    null
                } else {
                    URLClassLoader(
                        implementationClasspath.map { it.toUri().toURL() }.toTypedArray(),
                        parentLoader,
                    )
                }
            val effectiveLoader = workerLoader ?: parentLoader
            val implClass = Class.forName(implementationClassName, true, effectiveLoader)
            val impl = implClass.getDeclaredConstructor().newInstance()
            val knownMethods = synthesized.dispatcher.methodIds.toSet()
            val broker =
                LoopbackWireBroker(
                    groupId = contract.name,
                    dispatch = { methodWire, payload, grants ->
                        if (methodWire !in knownMethods) {
                            LoopbackWorkerResult.Error(
                                PortalRemoteFailure(
                                    type = IllegalArgumentException::class.java.name,
                                    message = "unknown loopback method id: $methodWire",
                                    declaredIndex = -1,
                                ),
                            )
                        } else {
                            try {
                                val reply = synthesized.dispatcher.dispatch(impl, methodWire, payload, grants)
                                LoopbackWorkerResult.Ok(reply)
                            } catch (failure: Error) {
                                throw failure
                            } catch (failure: Exception) {
                                LoopbackWorkerResult.Error(
                                    PortalRemoteFailure(
                                        type = failure.javaClass.name,
                                        message = failure.message.orEmpty(),
                                        stackSummary = emptyList(),
                                        declaredIndex = -1,
                                    ),
                                )
                            }
                        }
                    },
                    replyGroupBytes = replyGroupBytes,
                    replyRuntimeBytes = replyRuntimeBytes,
                    maxRequestBytes = DEFAULT_MAX_REQUEST_BYTES,
                )
            val stub = synthesized.instantiateStub(broker)
            return PortalLoopbackHarness(stub, workerLoader, broker)
        }
    }
}
