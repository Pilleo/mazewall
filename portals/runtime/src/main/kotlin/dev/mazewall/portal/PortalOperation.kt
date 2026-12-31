@file:Suppress("ForbiddenImport") // SUPPRESSION-RATIONALE: [reflection-boundary] Generated operation validation requires java.lang.reflect.Method/Modifier.

package dev.mazewall.portal

import dev.mazewall.platform.lifecycle.MazewallInternal
import dev.mazewall.portal.wire.PortalMethod
import dev.mazewall.portal.wire.PortalRequestWriter
import dev.mazewall.portal.wire.ReplyBudgetProfile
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
        internal val replyProfile: ReplyBudgetProfile,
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
            grants: ((A) -> List<Capability.ReadFd>)?,
        ) : this(contract, signature, schemaId, method, encode, decode, rethrow, grants, ReplyBudgetProfile.STRUCTURED)

        @MazewallInternal
        public constructor(
            contract: Class<S>,
            signature: String,
            schemaId: String,
            method: PortalMethod.Generated,
            encode: (PortalRequestWriter, A) -> Unit,
            decode: (ByteArray) -> (() -> R),
            rethrow: (PortalRemoteCallException) -> Nothing = { throw it },
        ) : this(contract, signature, schemaId, method, encode, decode, rethrow, null, ReplyBudgetProfile.STRUCTURED)

        internal fun validate(manifest: PortalServiceManifest): Method {
            require(manifest.schemaId == schemaId) { "Portal operation schema does not match ${manifest.serviceId.value}" }
            val declared = contract.methods.firstOrNull {
                !it.isBridge && !it.isSynthetic && !Modifier.isStatic(it.modifiers) && portalMethodSignature(it) == signature
            }
            require(contract.isInterface && declared != null && method == generatedPortalMethod(contract, declared)) {
                "Invalid Portal operation method for ${manifest.serviceId.value}"
            }
            return declared
        }
    }

private const val ID_MODULUS = 1_000_000_000
private const val ID_OFFSET = 1_000

internal fun portalMethodSignature(method: Method): String = method.name + "#" + method.parameterTypes.joinToString(",") { it.name }

internal fun generatedPortalMethod(
    contract: Class<*>,
    method: Method,
): PortalMethod.Generated {
    val signature = contract.name + "#" + portalMethodSignature(method)
    return PortalMethod.Generated(((signature.hashCode() and Int.MAX_VALUE) % ID_MODULUS) + ID_OFFSET)
}
