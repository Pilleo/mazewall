package io.mazewall.portal.spi.schema

import io.mazewall.enforcer.api.MazewallExperimental
import io.mazewall.ffi.NativeConstants
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.engine.NativeEngine
import io.mazewall.platform.engine.getFdOrThrow
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.fd.close
import io.mazewall.platform.lifecycle.Deadline
import io.mazewall.platform.lifecycle.MazewallInternal
import io.mazewall.portal.Capability
import io.mazewall.portal.PortalBlob
import io.mazewall.portal.PortalMalformedPayloadException
import io.mazewall.portal.PortalTypeAdapter
import io.mazewall.portal.spi.PortalProtocolViolationScope
import io.mazewall.portal.wire.PortalCodec
import io.mazewall.portal.wire.PortalReplyBudget
import io.mazewall.portal.wire.PortalWireBroker
import io.mazewall.portal.wire.PortalWorkerCallbackSink
import io.mazewall.portal.wire.ReplyBudgetProfile
import java.lang.invoke.MethodHandle

/**
 * Worker-facing synthesis bridge exported via `io.mazewall.portal.spi.schema`.
 * Compiles the contract schema, verifies the host-supplied schema fingerprint, and
 * synthesizes a hidden zero-reflection dispatcher class via JDK 25 `java.lang.classfile`.
 */
@MazewallInternal
public object RuntimePortalSynthesizer {
    @MazewallInternal
    public class SynthesizedDispatcher(
        public val methodIds: IntArray,
        private val dispatchHandle: MethodHandle,
        public val callbackMethodIds: IntArray = IntArray(0),
        private val acceptsCallbackSink: Boolean = false,
    ) {
        public fun dispatch(
            implementation: Any,
            methodId: Int,
            payload: ByteArray,
            granted: List<Capability.ReadFd>,
        ): ByteArray = dispatch(implementation, methodId, payload, granted, callbackSink = null)

        public fun dispatch(
            implementation: Any,
            methodId: Int,
            payload: ByteArray,
            granted: List<Capability.ReadFd>,
            callbackSink: PortalWorkerCallbackSink?,
        ): ByteArray =
            if (acceptsCallbackSink) {
                dispatchHandle.invoke(implementation, methodId, payload, granted, callbackSink) as ByteArray
            } else {
                dispatchHandle.invoke(implementation, methodId, payload, granted) as ByteArray
            }
    }

    @MazewallInternal
    public class SynthesizedLoopback<S : Any> internal constructor(
        private val contract: Class<S>,
        private val stubConstructor: MethodHandle,
        public val dispatcher: SynthesizedDispatcher,
        public val fingerprint: String,
    ) {
        public fun instantiateStub(broker: PortalWireBroker): S = RuntimeCodecClassGenerator.instantiateStub(contract, stubConstructor, broker)
    }

    @JvmOverloads
    public fun synthesizeDispatcher(
        contract: Class<*>,
        expectedFingerprint: String,
        typeAdapters: List<PortalTypeAdapter<*, *>> = emptyList(),
    ): SynthesizedDispatcher {
        val schema = RuntimeSchemaCompiler.compile(contract, typeAdapters)
        require(schema.fingerprint == expectedFingerprint) {
            "runtime portal schema fingerprint mismatch for ${contract.name}: expected $expectedFingerprint, got ${schema.fingerprint}"
        }
        val handle = RuntimeCodecClassGenerator.synthesizeDispatcherHandle(schema)
        val methodIds = IntArray(schema.methods.size) { schema.methods[it].id }
        return SynthesizedDispatcher(methodIds, handle, schema.callbackMethodIds, schema.hasCallbacks)
    }

    @JvmOverloads
    public fun <S : Any> synthesizeLoopback(
        contract: Class<S>,
        typeAdapters: List<PortalTypeAdapter<*, *>> = emptyList(),
    ): SynthesizedLoopback<S> {
        val schema = RuntimeSchemaCompiler.compile(contract, typeAdapters)
        val stubConstructor = RuntimeCodecClassGenerator.synthesizeStubConstructor(schema)
        val dispatchHandle = RuntimeCodecClassGenerator.synthesizeDispatcherHandle(schema)
        val methodIds = IntArray(schema.methods.size) { schema.methods[it].id }
        val dispatcher = SynthesizedDispatcher(methodIds, dispatchHandle, schema.callbackMethodIds, schema.hasCallbacks)
        return SynthesizedLoopback(contract, stubConstructor, dispatcher, schema.fingerprint)
    }

    public fun <T> withReplyBudget(
        groupLimit: Long,
        runtimeLimit: Long,
        payloadBytes: Int,
        deadline: Deadline,
        aborted: () -> Boolean,
        decode: () -> T,
    ): T = withReplyBudget(groupLimit, runtimeLimit, payloadBytes, ReplyBudgetProfile.STRUCTURED, deadline, aborted, decode)

    public fun <T> withReplyBudget(
        groupLimit: Long,
        runtimeLimit: Long,
        payloadBytes: Int,
        replyProfile: ReplyBudgetProfile,
        deadline: Deadline,
        aborted: () -> Boolean,
        decode: () -> T,
    ): T {
        val budget = PortalReplyBudget(groupLimit, runtimeLimit).group()
        val lease = budget.newLease(profile = replyProfile, deadline = deadline)
        return try {
            lease.acquire(payloadBytes, aborted)
            lease.runWithMeter(decode)
        } finally {
            lease.retire()
        }
    }

    // SUPPRESSION-RATIONALE: [host-boundary] Ensure PortalProtocolViolation.report() always escalates to PortalMalformedPayloadException.
    @Suppress("TooGenericExceptionCaught")
    public fun <T> withProtocolViolationFrame(
        workerEpoch: Int,
        onViolation: (String) -> Unit,
        action: () -> T,
    ): T {
        val frame = PortalProtocolViolationScope.Frame(workerEpoch = workerEpoch, quarantineHook = onViolation)
        val outcome =
            try {
                Result.success(PortalProtocolViolationScope.withFrame(frame, action))
            } catch (hostFailure: Exception) {
                Result.failure(hostFailure)
            }
        val reported = frame.reportedReason.get()
        if (reported != null) {
            throw PortalMalformedPayloadException(reported, cause = outcome.exceptionOrNull())
        }
        return outcome.getOrThrow()
    }

    @OptIn(MazewallExperimental::class)
    public fun duplicateBlobForLoopback(blob: PortalBlob): Capability.ReadFd = blob.duplicateAsGrantedReadFd()

    @MazewallInternal
    @MazewallExperimental
    public class LoopbackOutboundMemfd internal constructor(
        private val masterFd: FileDescriptor<FileDescriptorRole.Memfd, FdState.Open, FdOwnership.Owned>,
        private val engine: NativeEngine,
    ) : AutoCloseable {
        private var transferred = false
        private var closed = false

        // SUPPRESSION-RATIONALE: [ownership-transfer] Returned Capability.ReadFd owns the duplicated FD and is closed by the caller.
        @Suppress("MissingUseCall")
        public fun duplicateWorkerSlot(): Capability.ReadFd {
            val duplicate =
                engine.raw
                    .fcntl(masterFd, NativeConstants.F_DUPFD_CLOEXEC, 0)
                    .getFdOrThrow("duplicate loopback outbound memfd", FileDescriptorRole.Granted)
            return Capability.readFd(duplicate)
        }

        // SUPPRESSION-RATIONALE: [ownership-transfer] Ownership of masterFd transfers to the returned PortalBlob on success; close() cleans up otherwise.
        @Suppress("MissingUseCall")
        public fun seal(
            replyBytes: ByteArray,
            maxBulkOutputBytes: Long,
        ): PortalBlob {
            if (replyBytes.size != Long.SIZE_BYTES) {
                throw PortalMalformedPayloadException("expected 8-byte outbound memfd byte count, got ${replyBytes.size}")
            }
            val reader = PortalCodec.Reader(replyBytes)
            val bytesWritten = reader.long().also { reader.requireExhausted() }
            val blob = PortalBlob.sealOutboundMemfd(masterFd, bytesWritten, maxBulkOutputBytes, engine)
            transferred = true
            return blob
        }

        public override fun close() {
            if (!transferred && !closed) {
                closed = true
                masterFd.close(engine.fileSystem)
            }
        }
    }

    // SUPPRESSION-RATIONALE: [ownership-transfer] Returned LoopbackOutboundMemfd is closed by caller or transferred via seal().
    @Suppress("MissingUseCall")
    @MazewallExperimental
    public fun openOutboundMemfdForLoopback(): LoopbackOutboundMemfd {
        val engine = LinuxNative.snapshot()
        return LoopbackOutboundMemfd(PortalBlob.createOutboundMemfd(engine), engine)
    }

    // SUPPRESSION-RATIONALE: [ownership-transfer] Returned PortalBlob transfers ownership to the caller.
    @Suppress("MissingUseCall")
    @MazewallExperimental
    public fun wrapInlineBlobForLoopback(
        replyBytes: ByteArray,
        maxBulkOutputBytes: Long,
    ): PortalBlob {
        if (replyBytes.size.toLong() > maxBulkOutputBytes) {
            throw PortalMalformedPayloadException("outbound portal blob size ${replyBytes.size} exceeds maxBulkOutputBytes $maxBulkOutputBytes")
        }
        return PortalBlob.fromInlineBytes(replyBytes)
    }

    public fun duplicateReadFdForLoopback(
        readFd: Capability.ReadFd,
        deadline: Deadline,
        cancelled: () -> Boolean,
    ): Capability.ReadFd = readFd.duplicateUntil(deadline, cancelled)

    public const val DEFAULT_REPLY_GROUP_BYTES: Long = PortalReplyBudget.DEFAULT_GROUP_BYTES
    public const val DEFAULT_REPLY_RUNTIME_BYTES: Long = PortalReplyBudget.DEFAULT_RUNTIME_BYTES
}
