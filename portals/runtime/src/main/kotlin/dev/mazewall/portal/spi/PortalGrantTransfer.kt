@file:Suppress("ForbiddenImport") // SUPPRESSION-RATIONALE: [reflection-boundary] Runtime @PortalGrantFrom slot validation requires java.lang.reflect.Method.

package dev.mazewall.portal.spi

import dev.mazewall.portal.Capability
import dev.mazewall.portal.PortalCallException
import dev.mazewall.portal.PortalGrantFrom
import dev.mazewall.portal.PortalGrantRootId
import dev.mazewall.portal.PortalHandle
import dev.mazewall.portal.PortalInvocationEvidence
import dev.mazewall.portal.PortalServiceId
import dev.mazewall.portal.generatedPortalMethod
import dev.mazewall.portal.portalMethodSignature
import dev.mazewall.portal.spi.schema.PortalGenericTypeResolver
import dev.mazewall.portal.spi.schema.PortalWireSchema
import dev.mazewall.portal.wire.PortalMethod
import java.lang.reflect.Method
import java.lang.reflect.Modifier

internal class PortalGrantIssuer

internal data class PortalGrantProvenance(
    val issuer: PortalGrantIssuer,
    val root: PortalGrantRootId,
    val recipient: PortalServiceId?,
)

internal data class ContractGrantPlan(
    val scopedSlotsByMethodId: Map<Int, List<PortalGrantRootId?>>,
    val hasHandles: Boolean,
)

internal class PortalGrantTransfer(
    private val issuer: PortalGrantIssuer,
    private val recipient: PortalServiceId?,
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

        fun forIsolatedMethod(
            issuer: PortalGrantIssuer,
            method: PortalMethod.Generated,
            scopedSlots: List<PortalGrantRootId?>,
        ): PortalGrantTransfer = PortalGrantTransfer(issuer, recipient = null, method = method, scopedSlots = scopedSlots, requireProvenance = true, requireScopedRecipient = false)

        fun forRuntimeMethod(
            issuer: PortalGrantIssuer,
            recipient: PortalServiceId,
            method: PortalMethod.Generated,
            scopedSlots: List<PortalGrantRootId?>,
            requireProvenance: Boolean = true,
            requireScopedRecipient: Boolean = false,
        ): PortalGrantTransfer =
            PortalGrantTransfer(
                issuer = issuer,
                recipient = recipient,
                method = method,
                scopedSlots = scopedSlots,
                requireProvenance = requireProvenance,
                requireScopedRecipient = requireScopedRecipient,
            )

        fun inspectContractGrants(contract: Class<*>): ContractGrantPlan {
            val result = HashMap<Int, List<PortalGrantRootId?>>()
            collectSlotsForOwner(contract, result) { method -> generatedPortalMethod(contract, method).wire }
            val handleClasses = discoverHandleInterfaces(contract)
            for (handleClass in handleClasses) {
                collectSlotsForOwner(handleClass, result) { method ->
                    if (method.name == "close" && method.parameterCount == 0) {
                        null
                    } else {
                        PortalWireSchema.handleMethodId(contract, handleClass, method)
                    }
                }
            }
            return ContractGrantPlan(scopedSlotsByMethodId = result, hasHandles = handleClasses.isNotEmpty())
        }

        private fun collectSlotsForOwner(
            owner: Class<*>,
            target: MutableMap<Int, List<PortalGrantRootId?>>,
            idFor: (Method) -> Int?,
        ) {
            val grouped =
                owner.methods
                    .asSequence()
                    .filter { !it.isBridge && !it.isSynthetic && !Modifier.isStatic(it.modifiers) }
                    .groupBy(::portalMethodSignature)
            for ((signature, candidates) in grouped) {
                val distinctSlots = candidates.map(::declaredSlots).distinct()
                if (distinctSlots.size != 1) reject("Portal grant slots are ambiguous for ${owner.name}.$signature")
                val id = idFor(candidates.first()) ?: continue
                target[id] = distinctSlots.single()
            }
        }

        private fun discoverHandleInterfaces(contract: Class<*>): Set<Class<*>> {
            val handles = LinkedHashSet<Class<*>>()
            for (resolved in PortalGenericTypeResolver.resolveContractMethodRawClasses(contract)) {
                for (returnClass in resolved.returnClasses) {
                    if (returnClass.isInterface && returnClass.isAnnotationPresent(PortalHandle::class.java)) {
                        handles.add(returnClass)
                    }
                }
            }
            return handles
        }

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
