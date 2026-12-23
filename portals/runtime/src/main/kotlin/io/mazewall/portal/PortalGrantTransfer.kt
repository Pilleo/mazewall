@file:Suppress("ForbiddenImport") // SUPPRESSION-RATIONALE: [reflection-boundary] Runtime @PortalGrantFrom slot validation requires java.lang.reflect.Method.

package io.mazewall.portal

import io.mazewall.platform.lifecycle.MazewallInternal
import java.lang.reflect.Method

/** Requires a direct inbound ReadFd slot to carry this configured grant root. */
@Target(AnnotationTarget.VALUE_PARAMETER)
@Retention(AnnotationRetention.RUNTIME)
public annotation class PortalGrantFrom(
    val root: String,
)

/** Generated host-side root selector for a typed operation. */
public class PortalReadRoot<R : Any>
    @MazewallInternal
    constructor(
    id: String,
) {
        internal val id: PortalGrantRootId = PortalGrantRootId(id)
    }

/** Owns the same descriptor as [asReadFd], with an invariant host-side root type. */
public class PortalReadGrant<R : Any> internal constructor(
    private val grant: Capability.ReadFd,
) : AutoCloseable {
    public fun asReadFd(): Capability.ReadFd = grant

    override fun close(): Unit = grant.close()
}

internal class PortalGrantIssuer

internal data class PortalGrantProvenance(
    val issuer: PortalGrantIssuer,
    val root: PortalGrantRootId,
    val recipient: PortalServiceId?,
)

internal class PortalGrantTransfer(
    private val issuer: PortalGrantIssuer,
    private val recipient: PortalServiceId,
    private val method: PortalMethod.Generated,
    private val scopedSlots: List<PortalGrantRootId?>,
    private val requireProvenance: Boolean = false,
    private val requireScopedRecipient: Boolean = false,
) {
    fun <T> run(block: () -> T): T = ScopedValue.where(current, this).call<T, Throwable> { block() }

    private fun validate(
        method: PortalMethod,
        grants: List<Capability.ReadFd>,
    ) {
        if ((scopedSlots.isNotEmpty() || grants.isNotEmpty()) && this.method != method) {
            reject("Portal grant transfer does not match the selected method")
        }
        if (scopedSlots.isNotEmpty() && scopedSlots.size != grants.size) {
            reject("Portal grant slots do not match the selected method")
        }
        grants.forEachIndexed { index, grant -> validateGrant(index, grant) }
    }

    private fun validateGrant(
        index: Int,
        grant: Capability.ReadFd,
    ) {
        val provenance = grant.provenance
        if (requireProvenance && provenance == null) {
            reject("Portal grant requires broker-issued provenance")
        }
        if (provenance != null && (provenance.issuer !== issuer || (provenance.recipient != null && provenance.recipient != recipient))) {
            reject("Portal grant is not authorized for the selected runtime, service and method")
        }
        if (requireScopedRecipient && provenance?.recipient != recipient) {
            reject("Portal grant is not authorized for the selected runtime, service and method")
        }
        val requiredRoot = scopedSlots.getOrNull(index)
        if (requiredRoot != null && provenance?.root != requiredRoot) {
            reject("Portal grant slot $index requires root ${requiredRoot.value}")
        }
    }

    companion object {
        private val current: ScopedValue<PortalGrantTransfer> = ScopedValue.newInstance()

        fun forRawPortal(
            issuer: PortalGrantIssuer,
            recipient: PortalServiceId,
            method: PortalMethod.Generated,
        ): PortalGrantTransfer = PortalGrantTransfer(issuer, recipient, method, emptyList(), requireProvenance = true, requireScopedRecipient = true)

        fun forMethod(
            issuer: PortalGrantIssuer,
            recipient: PortalServiceId,
            contract: Class<*>,
            method: Method,
            requireProvenance: Boolean = true,
            requireScopedRecipient: Boolean = false,
        ): PortalGrantTransfer {
            val signature = portalMethodSignature(method)
            val slots = contract.methods
                .asSequence()
                .filter { !it.isBridge && !it.isSynthetic && portalMethodSignature(it) == signature }
                .map(::declaredSlots)
                .distinct()
                .toList()
            if (slots.size != 1) reject("Portal grant slots are ambiguous for ${contract.name}.${method.name}")
            return PortalGrantTransfer(
                issuer = issuer,
                recipient = recipient,
                method = generatedPortalMethod(contract, method),
                scopedSlots = slots.single(),
                requireProvenance = requireProvenance,
                requireScopedRecipient = requireScopedRecipient,
            )
        }

        private fun declaredSlots(method: Method): List<PortalGrantRootId?> {
            val parameters = method.parameters
            val roots = parameters.map { it.getAnnotation(PortalGrantFrom::class.java)?.root }
            if (roots.all { it == null }) return emptyList()
            roots.forEachIndexed { index, root ->
                if (root != null && parameters[index].type != Capability.ReadFd::class.java) {
                    reject("Portal grant roots require direct Capability.ReadFd slots")
                }
            }
            return roots.filterIndexed { index, _ -> parameters[index].type == Capability.ReadFd::class.java }.map { it?.let(::PortalGrantRootId) }
        }

        fun verify(
            issuer: PortalGrantIssuer?,
            method: PortalMethod,
            grants: List<Capability.ReadFd>,
        ) {
            val target = if (current.isBound) current.get() else null
            if (target != null && target.issuer === issuer) {
                target.validate(method, grants)
            } else if (grants.any { it.provenance != null } || (issuer != null && grants.isNotEmpty())) {
                reject("Portal grant transfer has no matching registered service")
            }
        }

        private fun reject(message: String): Nothing = throw PortalCallException(message, PortalInvocationEvidence.NOT_STARTED)
    }
}
