@file:Suppress("ForbiddenImport") // Validate generated method identity against the registered service contract.

package io.mazewall.portal

import io.mazewall.platform.lifecycle.MazewallInternal
import java.lang.reflect.Method
import java.lang.reflect.Modifier

/** A generated value operation with a typed submit argument and result. */
public class PortalOperation<S : Any, A, R>
    @MazewallInternal
    constructor(
        internal val contract: Class<S>,
        private val signature: String,
        private val schemaId: String,
        internal val method: PortalMethod.Generated,
        internal val encode: (PortalRequestWriter, A) -> Unit,
        internal val decode: (ByteArray) -> (() -> R),
        internal val rethrow: (PortalRemoteCallException) -> Nothing = { throw it },
        internal val grants: ((A) -> List<Capability.ReadFd>)?,
    ) {
        @MazewallInternal
        public constructor(
            contract: Class<S>,
            signature: String,
            schemaId: String,
            method: PortalMethod.Generated,
            encode: (PortalRequestWriter, A) -> Unit,
            decode: (ByteArray) -> (() -> R),
            rethrow: (PortalRemoteCallException) -> Nothing = { throw it },
        ) : this(contract, signature, schemaId, method, encode, decode, rethrow, null)

        internal fun validate(manifest: PortalServiceManifest) {
            require(manifest.schemaId == schemaId) { "Portal operation schema does not match ${manifest.serviceId.value}" }
            require(
                contract.isInterface &&
                contract.methods.any {
                !it.isBridge && !it.isSynthetic && !Modifier.isStatic(it.modifiers) && methodSignature(it) == signature
            } &&
                method.generatedWire == methodId(contract.name + "#" + signature),
            ) { "Invalid Portal operation method for ${manifest.serviceId.value}" }
        }

        private companion object {
            private const val ID_MODULUS = 1_000_000_000
            private const val ID_OFFSET = 1_000

            fun methodSignature(method: Method): String = method.name + "#" + method.parameterTypes.joinToString(",") { it.name }

            fun methodId(signature: String): Int = ((signature.hashCode() and Int.MAX_VALUE) % ID_MODULUS) + ID_OFFSET
        }
    }
