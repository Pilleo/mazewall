// @ref: docs/architecture/portals.md
package io.mazewall.portal.testing

import io.mazewall.enforcer.api.MazewallExperimental
import io.mazewall.platform.lifecycle.Deadline
import io.mazewall.platform.lifecycle.MazewallInternal
import io.mazewall.portal.Capability
import io.mazewall.portal.PortalBlob
import io.mazewall.portal.PortalCallException
import io.mazewall.portal.PortalHandlePin
import io.mazewall.portal.PortalHandleToken
import io.mazewall.portal.PortalInvocationEvidence
import io.mazewall.portal.PortalMalformedPayloadException
import io.mazewall.portal.PortalRemoteCallException
import io.mazewall.portal.PortalStateLostException
import io.mazewall.portal.PortalTypeAdapter
import io.mazewall.portal.spi.PortalFrame
import io.mazewall.portal.spi.PortalKind
import io.mazewall.portal.spi.PortalRemoteFailure
import io.mazewall.portal.spi.PortalRemoteFailureCodec
import io.mazewall.portal.spi.openGrantedRead
import io.mazewall.portal.spi.schema.RuntimePortalSynthesizer
import io.mazewall.portal.wire.PortalAuxiliaryDescriptors
import io.mazewall.portal.wire.PortalAuxiliaryEntry
import io.mazewall.portal.wire.PortalDeclaredExceptionMapper
import io.mazewall.portal.wire.PortalMethod
import io.mazewall.portal.wire.PortalRequestWriter
import io.mazewall.portal.wire.PortalWireBroker
import io.mazewall.portal.wire.ReplyBudgetProfile
import io.mazewall.portal.wire.drainAuxiliaryDescriptors
import io.mazewall.portal.wire.withAuxiliaryFdBudget
import java.net.URLClassLoader
import java.nio.file.Path
import java.util.ArrayDeque
import java.util.Locale
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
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
 * `PortalCodec`, `PortalReplyBudget`, `PortalDeclaredExceptionMapper`, `PortalProtocolViolation`,
 * and `PortalHandlePin` over an in-memory frame queue to an isolated child [URLClassLoader]
 * or an in-process test fake/mock instance.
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

    public val protocolViolationCount: Long
        get() = broker.protocolViolations.get()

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

    /** Opens a read-only regular file capability for passing into loopback contract calls. */
    public fun openReadOnly(path: Path): Capability.ReadFd {
        check(!broker.closed.get()) { "loopback portal harness is closed" }
        require('\u0000' !in path.toString()) { "NUL in path" }
        val normalized = path.toAbsolutePath().normalize()
        val parent = requireNotNull(normalized.parent) { "cannot open filesystem root as read-only capability: $path" }
        val fileName = requireNotNull(normalized.fileName) { "missing file name: $path" }.toString()
        return openGrantedRead(parent, fileName)
    }

    /** Mints a [PortalHandlePin] bound to the current [workerEpoch]. */
    @MazewallInternal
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
        val protocolViolations = AtomicLong(0L)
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
        ): T = invokeValidated(method, payload, *granted, replyProfile = ReplyBudgetProfile.STRUCTURED, decodeReply = decodeReply)

        override fun <T> invokeValidated(
            method: PortalMethod,
            payload: ByteArray,
            vararg granted: Capability.ReadFd,
            replyProfile: ReplyBudgetProfile,
            decodeReply: (ByteArray) -> T,
        ): T = executeWithDuplicatedGrants(method, payload, granted.toList(), emptyList(), decodeReply, replyProfile = replyProfile) { it }

        override fun <T> invokeEncoded(
            method: PortalMethod,
            vararg granted: Capability.ReadFd,
            encode: (PortalRequestWriter) -> Unit,
            decodeReply: (ByteArray) -> T,
        ): T = invokeEncoded(method, *granted, replyProfile = ReplyBudgetProfile.STRUCTURED, encode = encode, decodeReply = decodeReply)

        override fun <T> invokeEncoded(
            method: PortalMethod,
            vararg granted: Capability.ReadFd,
            replyProfile: ReplyBudgetProfile,
            encode: (PortalRequestWriter) -> Unit,
            decodeReply: (ByteArray) -> T,
        ): T = executeEncoded(method, granted.toList(), encode, decodeReply, replyProfile = replyProfile) { it }

        override fun <T> invokeReconstructed(
            method: PortalMethod,
            vararg granted: Capability.ReadFd,
            encode: ((PortalRequestWriter) -> Unit)?,
            decodeReply: (ByteArray) -> (() -> T),
        ): T =
            if (encode == null) {
                executeWithDuplicatedGrants(method, ByteArray(0), granted.toList(), emptyList(), decodeReply, replyProfile = ReplyBudgetProfile.STRUCTURED) { it() }
            } else {
                executeEncoded(method, granted.toList(), encode, decodeReply, replyProfile = ReplyBudgetProfile.STRUCTURED) { it() }
            }

        // SUPPRESSION-RATIONALE: [ownership-transfer] Returned PortalBlob transfers ownership to the caller.
        @Suppress("MissingUseCall")
        @MazewallExperimental
        override fun invokeOutboundBlob(
            method: PortalMethod,
            vararg granted: Capability.ReadFd,
            encode: ((PortalRequestWriter) -> Unit)?,
            maxBulkOutputBytes: Long,
        ): PortalBlob {
            require(maxBulkOutputBytes >= 0L) { "maxBulkOutputBytes must not be negative: $maxBulkOutputBytes" }
            if (!IS_LINUX_HOST) {
                return executeEncoded(
                    method = method,
                    granted = granted.toList(),
                    encode = encode ?: {},
                    decodeReply = { replyBytes -> RuntimePortalSynthesizer.wrapInlineBlobForLoopback(replyBytes, maxBulkOutputBytes) },
                    outboundMemfd = null,
                    finish = { it },
                )
            }
            return RuntimePortalSynthesizer.openOutboundMemfdForLoopback().use { outbound ->
                executeEncoded(
                    method = method,
                    granted = granted.toList(),
                    encode = encode ?: {},
                    decodeReply = { replyBytes -> outbound.seal(replyBytes, maxBulkOutputBytes) },
                    outboundMemfd = outbound,
                    finish = { it },
                )
            }
        }

        // SUPPRESSION-RATIONALE: [cleanup-boundary] Ensure temporary auxiliary memfds close on any encoding failure without masking the primary Throwable.
        @Suppress("TooGenericExceptionCaught")
        private fun <D, T> executeEncoded(
            method: PortalMethod,
            granted: List<Capability.ReadFd>,
            encode: (PortalRequestWriter) -> Unit,
            decodeReply: (ByteArray) -> D,
            outboundMemfd: RuntimePortalSynthesizer.LoopbackOutboundMemfd? = null,
            replyProfile: ReplyBudgetProfile = ReplyBudgetProfile.STRUCTURED,
            finish: (D) -> T,
        ): T {
            val outboundReserved = if (outboundMemfd != null) 1 else 0
            val maxAuxFds =
                if (IS_LINUX_HOST) {
                    maxOf(0, PortalFrame.MAX_FDS - granted.size - outboundReserved)
                } else {
                    0
                }
            val writer = PortalRequestWriter(maxBytes = maxRequestBytes).withAuxiliaryFdBudget(maxAuxFds)
            val auxiliary =
                try {
                    encode(writer)
                    val aux = writer.drainAuxiliaryDescriptors()
                    if (granted.size + aux.size + outboundReserved > PortalFrame.MAX_FDS) {
                        PortalAuxiliaryDescriptors.closeTemporary(aux)
                        throw PortalCallException(
                            "Portal request requires ${granted.size + aux.size + outboundReserved} descriptors, exceeding limit ${PortalFrame.MAX_FDS}",
                            PortalInvocationEvidence.NOT_STARTED,
                        )
                    }
                    aux
                } catch (failure: Throwable) {
                    PortalAuxiliaryDescriptors.closeTemporarySafely(writer.drainAuxiliaryDescriptors(), failure)
                    throw failure
                }
            return executeWithDuplicatedGrants(method, writer.toByteArray(), granted, auxiliary, decodeReply, outboundMemfd, replyProfile, finish)
        }

        // SUPPRESSION-RATIONALE: [cleanup-boundary] Close duplicated worker FDs and temporary auxiliary blobs deterministically while preserving primary failure.
        @Suppress("TooGenericExceptionCaught")
        private fun <D, T> executeWithDuplicatedGrants(
            method: PortalMethod,
            payload: ByteArray,
            granted: List<Capability.ReadFd>,
            auxiliary: List<PortalAuxiliaryEntry>,
            decodeReply: (ByteArray) -> D,
            outboundMemfd: RuntimePortalSynthesizer.LoopbackOutboundMemfd? = null,
            replyProfile: ReplyBudgetProfile = ReplyBudgetProfile.STRUCTURED,
            finish: (D) -> T,
        ): T {
            val workerGrants = ArrayList<Capability.ReadFd>(granted.size + auxiliary.size + if (outboundMemfd != null) 1 else 0)
            return AutoCloseable {
                if (auxiliary.isNotEmpty()) {
                    PortalAuxiliaryDescriptors.closeTemporary(auxiliary)
                }
            }.use {
                AutoCloseable {
                    if (workerGrants.isNotEmpty()) {
                        Capability.closeAll(workerGrants)
                    }
                }.use {
                    duplicateGrantsInto(workerGrants, granted, auxiliary, outboundMemfd)
                    executeCall(method, payload, workerGrants, decodeReply, replyProfile, finish)
                }
            }
        }

        private fun duplicateGrantsInto(
            workerGrants: MutableList<Capability.ReadFd>,
            granted: List<Capability.ReadFd>,
            auxiliary: List<PortalAuxiliaryEntry>,
            outboundMemfd: RuntimePortalSynthesizer.LoopbackOutboundMemfd?,
        ) {
            val deadline = Deadline.afterMillis(DEFAULT_DEADLINE_MS)
            for (grant in granted) {
                workerGrants.add(RuntimePortalSynthesizer.duplicateReadFdForLoopback(grant, deadline) { closed.get() })
            }
            for (entry in auxiliary) {
                workerGrants.add(RuntimePortalSynthesizer.duplicateBlobForLoopback(entry.blob))
            }
            if (outboundMemfd != null) {
                workerGrants.add(outboundMemfd.duplicateWorkerSlot())
            }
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
            replyProfile: ReplyBudgetProfile,
            finish: (D) -> T,
        ): T {
            checkCallAllowed()
            val requestId = nextRequestId.getAndIncrement()
            callCount.incrementAndGet()
            recordFrame(requestId, method, PortalKind.Request, payload.size)

            pendingFault.getAndSet(null)?.let { fault ->
                return handleFault(fault, requestId, method, decodeReply, replyProfile, finish)
            }

            val workerResult = dispatch(method.wire, payload, grants)
            return when (workerResult) {
                is LoopbackWorkerResult.Ok -> {
                    recordFrame(requestId, method, PortalKind.Response, workerResult.payload.size)
                    decodeWithBudget(workerResult.payload, decodeReply, replyProfile, finish)
                }
                is LoopbackWorkerResult.Error -> {
                    val encodedError = encodeBoundedFailure(workerResult.failure, maxRequestBytes)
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
            replyProfile: ReplyBudgetProfile,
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
                        decodeWithBudget(fault.rawPayload, decodeReply, replyProfile, finish)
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
            replyProfile: ReplyBudgetProfile,
            finish: (D) -> T,
        ): T =
            RuntimePortalSynthesizer.withProtocolViolationFrame(
                workerEpoch = epoch.get(),
                onViolation = {
                    protocolViolations.incrementAndGet()
                    epoch.incrementAndGet()
                },
            ) {
                RuntimePortalSynthesizer.withReplyBudget(
                    groupLimit = replyGroupBytes,
                    runtimeLimit = replyRuntimeBytes,
                    payloadBytes = replyBytes.size,
                    replyProfile = replyProfile,
                    deadline = Deadline.afterMillis(DEFAULT_DEADLINE_MS),
                    aborted = { closed.get() },
                ) {
                    val decoded = decodeReply(replyBytes)
                    finish(decoded)
                }
            }

        internal companion object {
            const val DEFAULT_DEADLINE_MS = 5_000L
            val IS_LINUX_HOST: Boolean =
                System.getProperty("os.name").lowercase(Locale.ROOT).contains("linux")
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
        private const val MAX_ERROR_MESSAGE_LENGTH: Int = 4_096

        /**
         * Opens a loopback harness instantiating [implementationClassName] inside an isolated child
         * [URLClassLoader] parented on [contract]'s class loader.
         */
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
            var transferred = false
            return AutoCloseable {
                if (!transferred) {
                    workerLoader?.close()
                }
            }.use {
                val effectiveLoader = workerLoader ?: parentLoader
                val implClass = Class.forName(implementationClassName, true, effectiveLoader)
                val impl = implClass.getDeclaredConstructor().newInstance()

                @Suppress("MissingUseCall") // SUPPRESSION-RATIONALE: [ownership-transfer] Ownership of the returned PortalLoopbackHarness transfers to the caller of open().
                val harness = createHarness(contract, impl, synthesized, workerLoader, replyGroupBytes, replyRuntimeBytes)
                transferred = true
                harness
            }
        }

        /**
         * Opens a loopback harness backed directly by an existing [implementation] instance
         * (such as a test fake or mock), still exercising the real synthesized host stub, wire
         * codec, reply budget, protocol-violation frame, and declared exception mapping.
         */
        @JvmStatic
        @JvmOverloads
        public fun <S : Any> open(
            contract: Class<S>,
            implementation: S,
            typeAdapters: List<PortalTypeAdapter<*, *>> = emptyList(),
            replyGroupBytes: Long = RuntimePortalSynthesizer.DEFAULT_REPLY_GROUP_BYTES,
            replyRuntimeBytes: Long = RuntimePortalSynthesizer.DEFAULT_REPLY_RUNTIME_BYTES,
        ): PortalLoopbackHarness<S> {
            require(contract.isInstance(implementation)) {
                "loopback implementation ${implementation.javaClass.name} does not implement ${contract.name}"
            }
            val synthesized = RuntimePortalSynthesizer.synthesizeLoopback(contract, typeAdapters)
            return createHarness(contract, implementation, synthesized, workerLoader = null, replyGroupBytes, replyRuntimeBytes)
        }

        // SUPPRESSION-RATIONALE: [worker-boundary] Marshal worker implementation Exceptions and DeclaredFailure into PortalRemoteFailure across the loopback wire while propagating fatal Errors.
        @Suppress("TooGenericExceptionCaught")
        private fun <S : Any> createHarness(
            contract: Class<S>,
            impl: Any,
            synthesized: RuntimePortalSynthesizer.SynthesizedLoopback<S>,
            workerLoader: URLClassLoader?,
            replyGroupBytes: Long,
            replyRuntimeBytes: Long,
        ): PortalLoopbackHarness<S> {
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
                                    declaredIndex = PortalDeclaredExceptionMapper.UNDECLARED_INDEX,
                                ),
                            )
                        } else {
                            dispatchLoopbackCall(synthesized.dispatcher, impl, methodWire, payload, grants)
                        }
                    },
                    replyGroupBytes = replyGroupBytes,
                    replyRuntimeBytes = replyRuntimeBytes,
                    maxRequestBytes = DEFAULT_MAX_REQUEST_BYTES,
                )
            val stub = synthesized.instantiateStub(broker)
            return PortalLoopbackHarness(stub, workerLoader, broker)
        }

        // SUPPRESSION-RATIONALE: [worker-boundary] Marshal worker Exceptions/DeclaredFailure into PortalRemoteFailure while unmapping worker auxiliary blobs cleanly and propagating fatal Errors.
        @Suppress("TooGenericExceptionCaught")
        private fun dispatchLoopbackCall(
            dispatcher: RuntimePortalSynthesizer.SynthesizedDispatcher,
            impl: Any,
            methodWire: Int,
            payload: ByteArray,
            grants: List<Capability.ReadFd>,
        ): LoopbackWorkerResult {
            val auxScope = PortalAuxiliaryDescriptors.openWorkerScope(supportsFdTransfer = LoopbackWireBroker.IS_LINUX_HOST)
            return try {
                val reply =
                    PortalAuxiliaryDescriptors.withScope(auxScope) {
                        dispatcher.dispatch(impl, methodWire, payload, grants)
                    }
                LoopbackWorkerResult.Ok(reply)
            } catch (failure: Error) {
                throw failure
            } catch (failure: Exception) {
                mapWorkerException(failure)
            } finally {
                auxScope.close()
            }
        }

        private fun mapWorkerException(failure: Exception): LoopbackWorkerResult.Error {
            val declaredFailure = failure as? PortalDeclaredExceptionMapper.DeclaredFailure
            val actual = declaredFailure?.cause ?: failure
            if (actual is Error) throw actual
            if (actual !is Exception || actual is PortalMalformedPayloadException) {
                throw actual
            }
            val declaredIndex = declaredFailure?.declaredIndex ?: PortalDeclaredExceptionMapper.UNDECLARED_INDEX
            val rawMessage = actual.message ?: actual::class.java.simpleName
            return LoopbackWorkerResult.Error(
                PortalRemoteFailure(
                    type = actual::class.java.name,
                    message = rawMessage.take(MAX_ERROR_MESSAGE_LENGTH),
                    stackSummary = sanitizeStackSummary(actual),
                    declaredIndex = declaredIndex,
                ),
            )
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

        private fun encodeBoundedFailure(
            failure: PortalRemoteFailure,
            maxBytes: Int,
        ): ByteArray {
            var encoded = PortalRemoteFailureCodec.encode(failure)
            var frameCount = failure.stackSummary.size - 1
            while (encoded.size > maxBytes && frameCount >= 0) {
                encoded =
                    PortalRemoteFailureCodec.encode(
                        failure.copy(stackSummary = failure.stackSummary.take(frameCount)),
                    )
                frameCount--
            }
            var msgLen = failure.message.length
            while (encoded.size > maxBytes && msgLen > 0) {
                msgLen /= 2
                if (msgLen > 0 && Character.isHighSurrogate(failure.message[msgLen - 1])) {
                    msgLen--
                }
                encoded =
                    PortalRemoteFailureCodec.encode(
                        failure.copy(message = failure.message.take(msgLen), stackSummary = emptyList()),
                    )
            }
            return encoded
        }
    }
}
