@file:OptIn(
    dev.mazewall.enforcer.api.MazewallExperimental::class,
    dev.mazewall.platform.lifecycle.MazewallInternal::class,
)

package dev.mazewall.portal.spi.schema

import dev.mazewall.portal.Capability
import dev.mazewall.portal.PortalIsolateConfig
import dev.mazewall.portal.PortalNativeImageSpec
import dev.mazewall.portal.Portals
import dev.mazewall.portal.wire.PortalCallbackOutcome
import dev.mazewall.portal.wire.PortalCallbackSpec
import dev.mazewall.portal.wire.PortalMethod
import dev.mazewall.portal.wire.PortalRequestWriter
import dev.mazewall.portal.wire.PortalWireBroker
import dev.mazewall.portal.wire.ReplyBudgetProfile
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import test.callbackschema.CallbackInDto
import test.callbackschema.CallbackInList
import test.callbackschema.CallbackInMap
import test.callbackschema.CallbackInOptional
import test.callbackschema.CallbackInReturn
import test.callbackschema.CallbackInSealed
import test.callbackschema.CallbackInSet
import test.callbackschema.CallbackWithBlobParamContract
import test.callbackschema.CallbackWithBlobReturnContract
import test.callbackschema.CallbackWithHandleParamContract
import test.callbackschema.CallbackWithReadFdContract
import test.callbackschema.CallbackWithSnapshotContract
import test.callbackschema.CloseableCallbackContract
import test.callbackschema.DualAnnotatedCallbackContract
import test.callbackschema.EmptyCallbackContract
import test.callbackschema.FlatScalarCallbackContract
import test.callbackschema.GenericCallbackContract
import test.callbackschema.GenericMethodCallbackContract
import test.callbackschema.HandleContractWithCallback
import test.callbackschema.NestedCallbackParamContract
import test.callbackschema.NestedCallbackReturnContract
import test.callbackschema.NineCallbackSlotsContract
import test.callbackschema.NullableCallbackParam
import test.callbackschema.PlainStatelessContract
import test.callbackschema.SealedCallbackContract
import test.callbackschema.SuspendMethodCallbackContract
import test.callbackschema.ValidCallbackContract
import test.callbackschema.ValidCallbackContractAltThrows
import test.callbackschema.ValidMultiCallback
import test.callbackschema.ValidSamCallback
import java.nio.file.Files
import java.nio.file.Path

internal class PortalCallbackSchemaAndSynthesisTest {
    @Test
    fun `rejects every invalid callback placement and declaration shape`() {
        val rejectedContracts =
            listOf(
                CallbackInReturn::class.java,
                CallbackInDto::class.java,
                CallbackInList::class.java,
                CallbackInSet::class.java,
                CallbackInMap::class.java,
                CallbackInOptional::class.java,
                CallbackInSealed::class.java,
                NullableCallbackParam::class.java,
                NestedCallbackParamContract::class.java,
                NestedCallbackReturnContract::class.java,
                GenericCallbackContract::class.java,
                GenericMethodCallbackContract::class.java,
                SealedCallbackContract::class.java,
                CloseableCallbackContract::class.java,
                DualAnnotatedCallbackContract::class.java,
                HandleContractWithCallback::class.java,
                CallbackWithHandleParamContract::class.java,
                CallbackWithReadFdContract::class.java,
                CallbackWithBlobParamContract::class.java,
                CallbackWithBlobReturnContract::class.java,
                CallbackWithSnapshotContract::class.java,
                SuspendMethodCallbackContract::class.java,
                EmptyCallbackContract::class.java,
                NineCallbackSlotsContract::class.java,
            )
        for (contract in rejectedContracts) {
            val failure =
                assertThrows(
                    IllegalArgumentException::class.java,
                    { RuntimeSchemaCompiler.compile(contract) },
                    "expected RuntimeSchemaCompiler.compile(${contract.simpleName}) to fail closed",
                )
            assertFalse(
                failure.message.orEmpty().contains("reserved package"),
                "contract ${contract.simpleName} failed due to reserved package instead of callback rule: ${failure.message}",
            )
        }
    }

    @Test
    fun `compiles valid callback schemas, computes budget profile, and preserves zero-diff stateless fingerprints`() {
        val plain = RuntimeSchemaCompiler.compile(PlainStatelessContract::class.java)
        assertFalse(plain.hasCallbacks)
        assertEquals(0, plain.callbackMethodIds.size)
        val manualPlainDescriptor =
            PortalWireServiceDescriptor(
                service = PlainStatelessContract::class.java,
                methods = plain.descriptor.methods,
            )
        assertEquals(PortalWireSchema.fingerprint(manualPlainDescriptor), plain.fingerprint)

        val valid = RuntimeSchemaCompiler.compile(ValidCallbackContract::class.java)
        assertTrue(valid.hasCallbacks)
        assertEquals(1, valid.callbackMethodIds.size)
        assertEquals(
            2,
            valid.methods
            .single()
            .callbackSlots.size,
        )
        assertEquals(ReplyBudgetProfile.STRUCTURED, valid.methods.single().callbackArgumentBudgetProfile)
        assertTrue(PortalWireSchema.describe(valid.descriptor, workerEnabled = true).contains("shape=CallbackT"))

        val altThrows = RuntimeSchemaCompiler.compile(ValidCallbackContractAltThrows::class.java)
        assertNotEquals(valid.fingerprint, altThrows.fingerprint, "changing callback @Throws list must change schema fingerprint")

        val flat = RuntimeSchemaCompiler.compile(FlatScalarCallbackContract::class.java)
        assertEquals(ReplyBudgetProfile.FLAT_SCALAR, flat.methods.single().callbackArgumentBudgetProfile)
    }

    @Test
    fun `synthesized stub fails closed with NPE on null callback before calling broker`() {
        val schema = RuntimeSchemaCompiler.compile(ValidCallbackContract::class.java)
        val stubCtor = RuntimeCodecClassGenerator.synthesizeStubConstructor(schema)
        var brokerTouched = false
        val fakeBroker =
            object : PortalWireBroker {
                override fun <T> invokeValidated(
                    method: PortalMethod,
                    payload: ByteArray,
                    vararg granted: Capability.ReadFd,
                    decodeReply: (ByteArray) -> T,
                ): T = error("unused")

                override fun <T> invokeEncoded(
                    method: PortalMethod,
                    vararg granted: Capability.ReadFd,
                    encode: (PortalRequestWriter) -> Unit,
                    decodeReply: (ByteArray) -> T,
                ): T = error("unused")

                override fun <T> invokeReconstructed(
                    method: PortalMethod,
                    vararg granted: Capability.ReadFd,
                    encode: ((PortalRequestWriter) -> Unit)?,
                    decodeReply: (ByteArray) -> (() -> T),
                ): T = error("unused")

                override fun <T> invokeWithCallbacks(
                    method: PortalMethod,
                    vararg granted: Capability.ReadFd,
                    replyProfile: ReplyBudgetProfile,
                    encode: ((PortalRequestWriter) -> Unit)?,
                    callbacks: PortalCallbackSpec,
                    decodeReply: (ByteArray) -> T,
                ): T {
                    brokerTouched = true
                    PortalCallbackOutcome.Ok(ByteArray(0))
                    error("must not reach broker")
                }
            }
        val stub = RuntimeCodecClassGenerator.instantiateStub(ValidCallbackContract::class.java, stubCtor, fakeBroker)
        @Suppress("UNCHECKED_CAST")
        assertThrows(NullPointerException::class.java) {
            val nullCb: ValidSamCallback = (null as Any?) as ValidSamCallback
            val dummyMonitor =
                object : ValidMultiCallback {
                    override fun isAllowed(keyId: String): Boolean = true

                    override fun sign(
                        keyId: String,
                        digest: ByteArray,
                    ): ByteArray = digest

                    override fun notifyProgress(percent: Int) = Unit
                }
            stub.run("x", nullCb, dummyMonitor)
        }
        assertFalse(brokerTouched)
    }

    @Test
    fun `Portals isolate fails closed when config nativeImage is set on a callback contract`(
        @TempDir tempDir: Path,
    ) {
        val fakeBinary = Files.write(tempDir.resolve("worker-bin"), byteArrayOf(0x7F, 'E'.code.toByte(), 'L'.code.toByte(), 'F'.code.toByte()))
        val spec = PortalNativeImageSpec.builder(fakeBinary, "0".repeat(64)).build()
        val config = PortalIsolateConfig(nativeImage = spec)
        val err =
            assertThrows(IllegalArgumentException::class.java) {
                Portals.isolate(ValidCallbackContract::class.java, config).close()
            }
        assertTrue(
            err.message.orEmpty().contains("Native Image") || err.message.orEmpty().contains("@PortalCallback"),
            "unexpected error message: ${err.message}",
        )
    }
}
