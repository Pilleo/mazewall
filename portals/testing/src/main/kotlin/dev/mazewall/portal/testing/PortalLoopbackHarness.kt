// @ref: docs/architecture/portals.md
package dev.mazewall.portal.testing

import dev.mazewall.enforcer.api.MazewallExperimental
import dev.mazewall.platform.lifecycle.MazewallInternal
import dev.mazewall.portal.Capability
import dev.mazewall.portal.PortalCallbackLimits
import dev.mazewall.portal.PortalHandlePin
import dev.mazewall.portal.PortalHandleToken
import dev.mazewall.portal.PortalMalformedPayloadException
import dev.mazewall.portal.PortalTimeoutException
import dev.mazewall.portal.PortalTypeAdapter
import dev.mazewall.portal.spi.PortalRemoteFailure
import dev.mazewall.portal.spi.PortalRemoteFailureCodec
import dev.mazewall.portal.spi.openGrantedRead
import dev.mazewall.portal.spi.schema.RuntimePortalSynthesizer
import dev.mazewall.portal.wire.PortalAuxiliaryDescriptors
import dev.mazewall.portal.wire.PortalCallbackAbortedException
import dev.mazewall.portal.wire.PortalDeclaredExceptionMapper
import dev.mazewall.portal.wire.PortalWorkerCallbackSink
import java.net.URLClassLoader
import java.nio.file.Path

/**
 * Faults injectable into [PortalLoopbackHarness] to exercise fail-closed error,
 * malformation, state-loss, and `@PortalCallback` paths without spawning OS processes.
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

    /** Injects raw malformed bytes as a worker `CallbackYield` payload so host callback decode fails closed. */
    public class CallbackMalformedPayload(
        rawPayload: ByteArray = DEFAULT_MALFORMED_CALLBACK_BYTES,
    ) : PortalLoopbackFault {
        public val rawPayload: ByteArray = rawPayload.copyOf()

        override fun equals(other: Any?): Boolean = other is CallbackMalformedPayload && rawPayload.contentEquals(other.rawPayload)

        override fun hashCode(): Int = rawPayload.contentHashCode()

        override fun toString(): String = "CallbackMalformedPayload(size=${rawPayload.size})"

        private companion object {
            val DEFAULT_MALFORMED_CALLBACK_BYTES = byteArrayOf(0x7F, 0x7F, 0x7F)
        }
    }

    /** Simulates a worker exceeding `PortalCallbackLimits.maxCallbacksPerCall` (`PROTOCOL_VIOLATION`). */
    public data object CallbackQuotaExceeded : PortalLoopbackFault

    /** Simulates a compromised worker emitting `CallbackYield` on a non-callback call (`PROTOCOL_VIOLATION`). */
    public data object UnexpectedCallbackYield : PortalLoopbackFault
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
 * `@PortalCallback` wire exchanges, and `PortalHandlePin` over an in-memory frame queue to an
 * isolated child [URLClassLoader] or an in-process test fake/mock instance.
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

    public val activeHandleCount: Int
        get() = broker.activeHandleCount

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

    /** Advances [workerEpoch], closes active worker handles, and invalidates host [PortalHandlePin]s. */
    public fun simulateWorkerRestart(): Int = broker.simulateWorkerRestart()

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
    ): PortalHandlePin {
        val pinnedEpoch = workerEpoch
        return PortalHandlePin(
            token = PortalHandleToken.pack(pinnedEpoch, slotId),
            isolationGroup = broker.groupId,
            contractName = "LoopbackHandle",
            ownerTenantId = null,
            isEpochLive = { workerEpoch == pinnedEpoch && !broker.closed.get() },
            onReleaseSync = onClose,
            onReleaseDeferred = onClose,
        )
    }

    override fun close() {
        broker.close()
        workerLoader?.close()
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
        ): PortalLoopbackHarness<S> =
            openClassInternal(
                contract = contract,
                implementationClassName = implementationClassName,
                implementationClasspath = implementationClasspath,
                typeAdapters = typeAdapters,
                replyGroupBytes = replyGroupBytes,
                replyRuntimeBytes = replyRuntimeBytes,
                callTimeoutMs = PortalLoopbackOptions.DEFAULT_CALL_TIMEOUT_MS,
                callbackLimits = PortalCallbackLimits.defaults(),
                maxHandlesPerWorker = PortalLoopbackOptions.DEFAULT_MAX_HANDLES_PER_WORKER,
            )

        /**
         * Opens a loopback harness instantiating [implementationClassName] using explicit [options].
         */
        @JvmStatic
        public fun <S : Any> open(
            contract: Class<S>,
            implementationClassName: String,
            options: PortalLoopbackOptions,
        ): PortalLoopbackHarness<S> =
            openClassInternal(
                contract = contract,
                implementationClassName = implementationClassName,
                implementationClasspath = options.implementationClasspath,
                typeAdapters = options.typeAdapters,
                replyGroupBytes = options.maxTotalReplyBytes,
                replyRuntimeBytes = maxOf(options.maxTotalReplyBytes, RuntimePortalSynthesizer.DEFAULT_REPLY_RUNTIME_BYTES),
                callTimeoutMs = options.callTimeoutMs,
                callbackLimits = options.callbackLimits,
                maxHandlesPerWorker = options.maxHandlesPerWorker,
            )

        /**
         * Opens a loopback harness backed directly by an existing [implementation] instance
         * (such as a test fake or mock), still exercising the real synthesized host stub, wire
         * codec, reply budget, protocol-violation frame, `@PortalCallback` wire, and declared exception mapping.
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
            return createHarness(
                contract = contract,
                impl = implementation,
                synthesized = synthesized,
                workerLoader = null,
                replyGroupBytes = replyGroupBytes,
                replyRuntimeBytes = replyRuntimeBytes,
                callTimeoutMs = PortalLoopbackOptions.DEFAULT_CALL_TIMEOUT_MS,
                callbackLimits = PortalCallbackLimits.defaults(),
                maxHandlesPerWorker = PortalLoopbackOptions.DEFAULT_MAX_HANDLES_PER_WORKER,
            )
        }

        /**
         * Opens a loopback harness backed directly by an existing [implementation] instance using [options].
         */
        @JvmStatic
        public fun <S : Any> open(
            contract: Class<S>,
            implementation: S,
            options: PortalLoopbackOptions,
        ): PortalLoopbackHarness<S> {
            require(contract.isInstance(implementation)) {
                "loopback implementation ${implementation.javaClass.name} does not implement ${contract.name}"
            }
            val synthesized = RuntimePortalSynthesizer.synthesizeLoopback(contract, options.typeAdapters)
            return createHarness(
                contract = contract,
                impl = implementation,
                synthesized = synthesized,
                workerLoader = null,
                replyGroupBytes = options.maxTotalReplyBytes,
                replyRuntimeBytes = maxOf(options.maxTotalReplyBytes, RuntimePortalSynthesizer.DEFAULT_REPLY_RUNTIME_BYTES),
                callTimeoutMs = options.callTimeoutMs,
                callbackLimits = options.callbackLimits,
                maxHandlesPerWorker = options.maxHandlesPerWorker,
            )
        }

        private fun <S : Any> openClassInternal(
            contract: Class<S>,
            implementationClassName: String,
            implementationClasspath: List<Path>,
            typeAdapters: List<PortalTypeAdapter<*, *>>,
            replyGroupBytes: Long,
            replyRuntimeBytes: Long,
            callTimeoutMs: Long,
            callbackLimits: PortalCallbackLimits,
            maxHandlesPerWorker: Int,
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
                val harness =
                    createHarness(
                        contract = contract,
                        impl = impl,
                        synthesized = synthesized,
                        workerLoader = workerLoader,
                        replyGroupBytes = replyGroupBytes,
                        replyRuntimeBytes = replyRuntimeBytes,
                        callTimeoutMs = callTimeoutMs,
                        callbackLimits = callbackLimits,
                        maxHandlesPerWorker = maxHandlesPerWorker,
                    )
                transferred = true
                harness
            }
        }

        private fun <S : Any> createHarness(
            contract: Class<S>,
            impl: Any,
            synthesized: RuntimePortalSynthesizer.SynthesizedLoopback<S>,
            workerLoader: URLClassLoader?,
            replyGroupBytes: Long,
            replyRuntimeBytes: Long,
            callTimeoutMs: Long,
            callbackLimits: PortalCallbackLimits,
            maxHandlesPerWorker: Int,
        ): PortalLoopbackHarness<S> {
            val knownMethods = synthesized.dispatcher.methodIds.toSet()
            val broker =
                LoopbackWireBroker(
                    groupId = contract.name,
                    dispatch = { methodWire, payload, grants, callbackSink ->
                        if (methodWire !in knownMethods) {
                            LoopbackWorkerResult.Error(
                                PortalRemoteFailure(
                                    type = IllegalArgumentException::class.java.name,
                                    message = "unknown loopback method id: $methodWire",
                                    declaredIndex = PortalDeclaredExceptionMapper.UNDECLARED_INDEX,
                                ),
                            )
                        } else {
                            dispatchLoopbackCall(synthesized.dispatcher, impl, methodWire, payload, grants, callbackSink)
                        }
                    },
                    replyGroupBytes = replyGroupBytes,
                    replyRuntimeBytes = replyRuntimeBytes,
                    maxRequestBytes = DEFAULT_MAX_REQUEST_BYTES,
                    callTimeoutMs = callTimeoutMs,
                    callbackLimits = callbackLimits,
                    maxHandlesPerWorker = maxHandlesPerWorker,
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
            callbackSink: PortalWorkerCallbackSink?,
        ): LoopbackWorkerResult {
            val auxScope = PortalAuxiliaryDescriptors.openWorkerScope(supportsFdTransfer = LoopbackWireBroker.IS_LINUX_HOST)
            return try {
                val reply =
                    PortalAuxiliaryDescriptors.withScope(auxScope) {
                        dispatcher.dispatch(impl, methodWire, payload, grants, callbackSink)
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
            if (actual is PortalCallbackAbortedException) {
                return LoopbackWorkerResult.Error(
                    PortalRemoteFailure(
                        type = dev.mazewall.portal.wire.PortalCallbackWire.HOST_ABORT_ACK_TYPE,
                        message = "host callback aborted",
                        stackSummary = emptyList(),
                        declaredIndex = PortalDeclaredExceptionMapper.UNDECLARED_INDEX,
                    ),
                )
            }
            if (actual !is Exception || actual is PortalMalformedPayloadException || actual is PortalTimeoutException) {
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
    }
}
