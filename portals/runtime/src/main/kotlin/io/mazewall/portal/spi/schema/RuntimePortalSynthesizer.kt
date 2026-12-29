package io.mazewall.portal.spi.schema

import io.mazewall.enforcer.api.MazewallExperimental
import io.mazewall.platform.lifecycle.Deadline
import io.mazewall.platform.lifecycle.MazewallInternal
import io.mazewall.portal.Capability
import io.mazewall.portal.PortalBlob
import io.mazewall.portal.PortalMalformedPayloadException
import io.mazewall.portal.PortalTypeAdapter
import io.mazewall.portal.spi.PortalProtocolViolationScope
import io.mazewall.portal.wire.PortalReplyBudget
import io.mazewall.portal.wire.PortalWireBroker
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
    ) {
        public fun dispatch(
            implementation: Any,
            methodId: Int,
            payload: ByteArray,
            granted: List<Capability.ReadFd>,
        ): ByteArray = dispatchHandle.invoke(implementation, methodId, payload, granted) as ByteArray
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
        return SynthesizedDispatcher(methodIds, handle)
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
        return SynthesizedLoopback(contract, stubConstructor, SynthesizedDispatcher(methodIds, dispatchHandle), schema.fingerprint)
    }

    public fun <T> withReplyBudget(
        groupLimit: Long,
        runtimeLimit: Long,
        payloadBytes: Int,
        deadline: Deadline,
        aborted: () -> Boolean,
        decode: () -> T,
    ): T {
        val budget = PortalReplyBudget(groupLimit, runtimeLimit).group()
        val lease = budget.newLease(raw = false, deadline = deadline)
        return try {
            lease.acquire(payloadBytes, aborted)
            lease.runWithMeter(decode)
        } finally {
            lease.retire()
        }
    }

    // SUPPRESSION-RATIONALE: [host-boundary] Isolate host decode Exceptions so PortalProtocolViolation.report() always escalates to PortalMalformedPayloadException while ordinary host exceptions propagate.
    @Suppress("TooGenericExceptionCaught")
    public fun <T> withProtocolViolationFrame(
        workerEpoch: Long,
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

    public fun duplicateReadFdForLoopback(
        readFd: Capability.ReadFd,
        deadline: Deadline,
        cancelled: () -> Boolean,
    ): Capability.ReadFd = readFd.duplicateUntil(deadline, cancelled)

    public const val DEFAULT_REPLY_GROUP_BYTES: Long = PortalReplyBudget.DEFAULT_GROUP_BYTES
    public const val DEFAULT_REPLY_RUNTIME_BYTES: Long = PortalReplyBudget.DEFAULT_RUNTIME_BYTES
}
