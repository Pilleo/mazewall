@file:OptIn(
    dev.mazewall.enforcer.api.MazewallExperimental::class,
    dev.mazewall.platform.lifecycle.MazewallInternal::class,
)

package dev.mazewall.portal.codegen

import dev.mazewall.portal.Capability
import dev.mazewall.portal.PortalBlob
import dev.mazewall.portal.PortalCallback
import dev.mazewall.portal.PortalHandle
import dev.mazewall.portal.codegen.testapi.SampleGreeter
import dev.mazewall.portal.spi.schema.RuntimePortalSynthesizer
import fixture.handlescallbacks.CodegenHandlesAndCallbacksService
import fixture.handlescallbacks.CodegenProgressCallback
import fixture.handlescallbacks.CodegenSessionHandle
import fixture.handlescallbacks.CodegenTagFilter
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.util.Optional

class PortalCodegenHandlesAndCallbacksTest {
    @PortalHandle
    public interface HandleNotAutoCloseable {
        public fun ping(): String
    }

    @PortalHandle
    public interface EmptyHandle : AutoCloseable

    @PortalHandle
    public interface SubHandle : AutoCloseable {
        public fun child(): CodegenSessionHandle
    }

    @PortalHandle
    public interface CallbackBearingHandle : AutoCloseable {
        public fun run(filter: CodegenTagFilter): String
    }

    @PortalCallback
    public interface CallbackWithHandleParam {
        public fun accept(handle: CodegenSessionHandle)
    }

    @PortalCallback
    public interface CallbackWithHandleReturn {
        public fun create(): CodegenSessionHandle
    }

    @PortalCallback
    public interface NestedCallback {
        public fun register(inner: CodegenTagFilter)
    }

    @PortalCallback
    public interface CloseableCallback : AutoCloseable {
        public fun ping(): String
    }

    @PortalCallback
    public interface ReadFdCallback {
        public fun inspect(fd: Capability.ReadFd): String
    }

    @PortalCallback
    public interface BlobCallback {
        public fun inspect(blob: PortalBlob): String
    }

    @PortalCallback
    public interface SuspendCallback {
        public suspend fun onAsync(value: String): String
    }

    public data class HandleHolderDto(
        val handle: CodegenSessionHandle,
    )

    public data class CallbackHolderDto(
        val cb: CodegenTagFilter,
    )

    public sealed interface CallbackSealed {
        public data class Wrap(
            val cb: CodegenTagFilter,
        ) : CallbackSealed
    }

    public interface HandleAsParamContract {
        public fun useHandle(handle: CodegenSessionHandle): String
    }

    public interface NullableHandleContract {
        public fun openMaybe(name: String): CodegenSessionHandle?
    }

    public interface HandleInDtoContract {
        public fun take(dto: HandleHolderDto): String
    }

    public interface SubHandleContract {
        public fun openParent(): SubHandle
    }

    public interface HandleNotCloseableContract {
        public fun openBad(): HandleNotAutoCloseable
    }

    public interface EmptyHandleContract {
        public fun openEmpty(): EmptyHandle
    }

    public interface HandleOpenWithCallbackContract {
        public fun openWithCb(filter: CodegenTagFilter): CodegenSessionHandle
    }

    public interface HandleMethodWithCallbackContract {
        public fun openBad(): CallbackBearingHandle
    }

    public interface CallbackWithHandleParamContract {
        public fun run(cb: CallbackWithHandleParam): String
    }

    public interface CallbackWithHandleReturnContract {
        public fun run(cb: CallbackWithHandleReturn): String
    }

    public interface CallbackInReturnContract {
        public fun fetch(): CodegenTagFilter
    }

    public interface CallbackInDtoContract {
        public fun take(dto: CallbackHolderDto): String
    }

    public interface CallbackInListContract {
        public fun take(cbs: List<CodegenTagFilter>): String
    }

    public interface CallbackInOptionalContract {
        public fun take(cb: Optional<CodegenTagFilter>): String
    }

    public interface CallbackInSealedContract {
        public fun take(value: CallbackSealed): String
    }

    public interface NullableCallbackParamContract {
        public fun run(cb: CodegenTagFilter?): String
    }

    public interface NestedCallbackContract {
        public fun run(cb: NestedCallback): String
    }

    public interface CloseableCallbackContract {
        public fun run(cb: CloseableCallback): String
    }

    public interface ReadFdCallbackContract {
        public fun run(cb: ReadFdCallback): String
    }

    public interface BlobCallbackContract {
        public fun run(cb: BlobCallback): String
    }

    public interface SuspendCallbackContract {
        public fun run(cb: SuspendCallback): String
    }

    public interface TooManyCallbackSlotsContract {
        @Suppress("LongParameterList")
        public fun run(
            c1: CodegenTagFilter,
            c2: CodegenTagFilter,
            c3: CodegenTagFilter,
            c4: CodegenTagFilter,
            c5: CodegenTagFilter,
            c6: CodegenTagFilter,
            c7: CodegenTagFilter,
            c8: CodegenTagFilter,
            c9: CodegenTagFilter,
        ): String
    }

    public interface PureHandleContract {
        public fun open(name: String): CodegenSessionHandle
    }

    public class PureHandleImpl : PureHandleContract {
        override fun open(name: String): CodegenSessionHandle = throw UnsupportedOperationException()
    }

    public interface PureCallbackContract {
        public fun run(filter: CodegenTagFilter): String
    }

    public class PureCallbackImpl : PureCallbackContract {
        override fun run(filter: CodegenTagFilter): String = ""
    }

    @Test
    fun `generated schema fingerprint, method ids, handle type ids, and callback method ids match RuntimeSchemaCompiler`() {
        val codegenSchema = PortalServiceSchema.compile(CodegenHandlesAndCallbacksService::class.java)
        val codegenFingerprint = PortalWireSchema.fingerprint(codegenSchema)

        // RuntimePortalSynthesizer.synthesizeDispatcher compiles via RuntimeSchemaCompiler and fails closed on any fingerprint mismatch.
        val synthesized =
            RuntimePortalSynthesizer.synthesizeDispatcher(
                contract = CodegenHandlesAndCallbacksService::class.java,
                expectedFingerprint = codegenFingerprint,
            )

        assertArrayEquals(synthesized.methodIds, codegenSchema.allMethodIds, "METHOD_IDS must match RuntimeSchemaCompiler")
        assertArrayEquals(synthesized.callbackMethodIds, codegenSchema.callbackMethodIds, "CALLBACK_METHOD_IDS must match RuntimeSchemaCompiler")
        assertEquals(2, codegenSchema.callbackMethodIds.size)
        assertEquals(1, codegenSchema.handles.size)

        val sources = PortalStubGenerator.generate(codegenSchema)
        val stubSource = sources.hostStub.toString()
        val dispatcherSource = sources.workerDispatcher.toString()

        assertTrue(stubSource.contains("@PortalGeneratedContract(\"$codegenFingerprint\")"), stubSource)
        assertTrue(dispatcherSource.contains("@PortalGeneratedContract(\"$codegenFingerprint\")"), dispatcherSource)
        assertTrue(stubSource.contains("invokeHandleOpen("), stubSource)
        assertTrue(stubSource.contains("PortalHandleProxy"), stubSource)
        assertTrue(stubSource.contains("invokePinnedReconstructed("), stubSource)
        assertTrue(stubSource.contains("invokePinnedValidated("), stubSource)
        assertTrue(stubSource.contains("invokePinnedOutboundBlob("), stubSource)
        assertTrue(stubSource.contains("invokeWithCallbacks("), stubSource)
        assertTrue(stubSource.contains("invokeOutboundBlobWithCallbacks("), stubSource)
        assertTrue(stubSource.contains("Objects.requireNonNull("), stubSource)
        assertTrue(stubSource.contains("PortalCallbackOutcome.DeclaredError("), stubSource)
        assertTrue(stubSource.contains("PortalCallbackWire.sanitizeDeclaredErrorMessage("), stubSource)

        assertTrue(dispatcherSource.contains("public val CALLBACK_METHOD_IDS: IntArray ="), dispatcherSource)
        assertTrue(dispatcherSource.contains("callbackSink: PortalWorkerCallbackSink?"), dispatcherSource)
        assertTrue(dispatcherSource.contains("PortalHandleTableScope.registerAndEncode("), dispatcherSource)
        assertTrue(dispatcherSource.contains("PortalHandleTableScope.lookup("), dispatcherSource)
        assertTrue(dispatcherSource.contains("PortalCallbackProxy(CodegenProgressCallback)"), dispatcherSource)
        assertTrue(dispatcherSource.contains("PortalCallbackProxy(CodegenTagFilter)"), dispatcherSource)
        assertTrue(dispatcherSource.contains("DECLARED_EX_"), dispatcherSource)
    }

    @Test
    fun `operation generator excludes handle and callback methods while retaining sibling plain methods and handle grant roots`() {
        val sources = PortalStubGenerator.generate(PortalServiceSchema.compile(CodegenHandlesAndCallbacksService::class.java))
        val stubSource = sources.hostStub.toString()

        assertTrue(stubSource.contains("PING_OPERATION"), "plain sibling method should still generate PortalOperation")
        assertFalse(stubSource.contains("OPEN_SESSION_OPERATION"), "handle-open method must not generate PortalOperation")
        assertFalse(stubSource.contains("RUN_WITH_CALLBACKS_OPERATION"), "callback method must not generate PortalOperation")
        assertFalse(stubSource.contains("STREAM_WITH_CALLBACK_OPERATION"), "callback blob method must not generate PortalOperation")
        assertTrue(stubSource.contains("GRANT_ROOT_DOCS"), "handle method @PortalGrantFrom must contribute GRANT_ROOT_* constant")
    }

    @Test
    fun `plain stateless contracts emit zero callback or handle boilerplate`() {
        val sources = PortalStubGenerator.generate(PortalServiceSchema.compile(SampleGreeter::class.java))
        val stubSource = sources.hostStub.toString()
        val dispatcherSource = sources.workerDispatcher.toString()

        assertFalse(dispatcherSource.contains("CALLBACK_METHOD_IDS"), dispatcherSource)
        assertFalse(dispatcherSource.contains("PortalWorkerCallbackSink"), dispatcherSource)
        assertFalse(dispatcherSource.contains("PortalHandleTableScope"), dispatcherSource)
        assertFalse(stubSource.contains("PortalHandleProxy"), stubSource)
        assertFalse(stubSource.contains("PortalCallbackSpec"), stubSource)
    }

    @Test
    fun `cross-feature rejection matrix fails closed in codegen schema and Path A native adapter`() {
        // Row 1: @PortalHandle inside @PortalCallback params/returns
        assertRejected(CallbackWithHandleParamContract::class.java, "@PortalHandle")
        assertRejected(CallbackWithHandleReturnContract::class.java, "@PortalHandle")

        // Row 2: @PortalCallback on @PortalHandle methods or handle-open methods
        assertRejected(HandleOpenWithCallbackContract::class.java, "deferred to v5.1")
        assertRejected(HandleMethodWithCallbackContract::class.java, "deferred to v5.1")

        // Row 3: @PortalHandle or @PortalCallback on Path A nativeWorkers (PortalNativeModelAdapter)
        val handleNativeFailure =
            assertThrows(IllegalArgumentException::class.java) {
                PortalNativeModelAdapter.adapt(PureHandleContract::class.java, PureHandleImpl::class.java)
            }
        assertTrue(handleNativeFailure.message.orEmpty().contains("@PortalHandle"), handleNativeFailure.message)
        val callbackNativeFailure =
            assertThrows(IllegalArgumentException::class.java) {
                PortalNativeModelAdapter.adapt(PureCallbackContract::class.java, PureCallbackImpl::class.java)
            }
        assertTrue(callbackNativeFailure.message.orEmpty().contains("@PortalCallback"), callbackNativeFailure.message)

        // Row 4: Invalid @PortalHandle shapes
        assertRejected(CodegenSessionHandle::class.java, "@PortalHandle")
        assertRejected(HandleNotCloseableContract::class.java, "AutoCloseable")
        assertRejected(EmptyHandleContract::class.java, "at least 1 business method")
        assertRejected(HandleAsParamContract::class.java, "@PortalHandle")
        assertRejected(HandleInDtoContract::class.java, "@PortalHandle")
        assertRejected(NullableHandleContract::class.java, "non-null")
        assertRejected(SubHandleContract::class.java, "sub-handles")

        // Row 5: Invalid @PortalCallback shapes
        assertRejected(CodegenProgressCallback::class.java, "@PortalCallback")
        assertRejected(CallbackInReturnContract::class.java, "@PortalCallback")
        assertRejected(CallbackInDtoContract::class.java, "@PortalCallback")
        assertRejected(CallbackInListContract::class.java, "@PortalCallback")
        assertRejected(CallbackInOptionalContract::class.java, "@PortalCallback")
        assertRejected(CallbackInSealedContract::class.java, "@PortalCallback")
        assertRejected(NullableCallbackParamContract::class.java, "non-null")
        assertRejected(NestedCallbackContract::class.java, "nested @PortalCallback")
        assertRejected(CloseableCallbackContract::class.java, "AutoCloseable")
        assertRejected(ReadFdCallbackContract::class.java, "ReadFd")
        assertRejected(BlobCallbackContract::class.java, "PortalBlob")
        assertRejected(SuspendCallbackContract::class.java, "suspend")
        assertRejected(TooManyCallbackSlotsContract::class.java, "exceeding limit 8")
    }

    private fun assertRejected(
        contract: Class<*>,
        expectedFragment: String,
    ) {
        val failure =
            assertThrows(IllegalArgumentException::class.java) {
                PortalServiceSchema.compile(contract)
            }
        assertTrue(
            failure.message.orEmpty().contains(expectedFragment, ignoreCase = true),
            "expected '${failure.message}' for ${contract.simpleName} to contain '$expectedFragment'",
        )
    }
}
