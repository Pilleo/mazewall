package io.mazewall.portal.spi.schema

import io.mazewall.platform.lifecycle.MazewallInternal
import io.mazewall.portal.Capability
import io.mazewall.portal.PortalTypeAdapter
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
}
