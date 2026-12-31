// @ref: docs/architecture/portals.md
@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.portal.internal

import dev.mazewall.enforcer.api.execution.InvocationHandle
import dev.mazewall.platform.fd.retireAfter
import dev.mazewall.platform.lifecycle.Deadline
import dev.mazewall.portal.Capability
import dev.mazewall.portal.PortalBlob
import dev.mazewall.portal.PortalOperation
import dev.mazewall.portal.PortalRemoteCallException
import dev.mazewall.portal.PortalRuntimeLimits
import dev.mazewall.portal.ProcessBroker
import dev.mazewall.portal.spi.PortalInternalMethods
import dev.mazewall.portal.wire.PortalAuxiliaryDescriptors
import dev.mazewall.portal.wire.PortalCallbackSpec
import dev.mazewall.portal.wire.PortalMethod
import dev.mazewall.portal.wire.PortalReplyBudget
import dev.mazewall.portal.wire.PortalRequestWriter
import dev.mazewall.portal.wire.ReplyBudgetProfile
import java.time.Duration
import java.util.concurrent.Callable

/**
 * Extracted reply-reservation & admission helper owned by [ProcessBroker].
 * Keeps `ProcessBroker.kt` well within Detekt's `MaxFileLength` and `LargeClass` ceilings.
 */
internal class ProcessBrokerReplyCalls(
    private val broker: ProcessBroker,
    private val limits: PortalRuntimeLimits,
    private val policy: PortalBrokerPolicy,
    private val admission: PortalCallAdmission,
    private val operations: PortalOperationOwner,
    private val callContext: BrokerCallContext,
    private val ownedWireCopies: Long,
    private val newRequestWriter: () -> PortalRequestWriter,
    private val isBrokerRunning: () -> Boolean,
) {
    fun <D, T> encoded(
        method: PortalMethod,
        granted: Array<out Capability.ReadFd>,
        encode: (PortalRequestWriter) -> Unit,
        decodeReply: (ByteArray) -> D,
        replyProfile: ReplyBudgetProfile = ReplyBudgetProfile.STRUCTURED,
        callbackSpec: PortalCallbackSpec? = null,
        finish: (D) -> T,
    ): T {
        val allowAuxFds = policy.containmentPolicy.osContainmentActive && PortalAuxiliaryDescriptors.isLinuxHost
        val env =
            EncodedCallEnv(
                admission = admission,
                requestBytes = policy.requestBytes,
                ownedWireCopies = ownedWireCopies,
                maxCapabilities = limits.maxCapabilities,
                newWriter = newRequestWriter,
                allowAuxiliaryFds = allowAuxFds,
                isBrokerRunning = isBrokerRunning,
            )
        val deadline = PortalInvocationRetirement.deadline(broker)
        return invokeEncodedWithAuxiliary(
            env,
            granted,
            deadline,
            encode,
            { p, f, a, d, l -> callAdmitted(method, p, f, { finish(decodeReply(it)) }, d, l, a, callbackSpec) },
            replyProfile,
        ) { it }
    }

    fun <A, R> submit(
        operation: PortalOperation<*, A, R>,
        arguments: A,
        timeout: Duration?,
        invoke: (() -> R) -> R,
    ): InvocationHandle<R> =
        operations.submitSnapshot({ PortalSnapshotResources(policy.requestBytes.reserve(0L), it) }, timeout, PortalSnapshotResources::retire) { resources ->
            val originals = operation.grants?.invoke(arguments).orEmpty()
            admission.validate(0, originals.size)
            resources.duplicate(originals) { !isBrokerRunning() }
            val writer = newRequestWriter().withCapacityReservation { resources.bytes.expandTo(ownedWireCopies * it.toLong()) }
            operation.encode(writer, arguments)
            val payload = writer.toByteArray()
            resources.bytes.shrinkTo(ownedWireCopies * payload.size.toLong())
            Callable {
                invoke {
                    val deadline = checkNotNull(PortalInvocationRetirement.deadline(broker))
                    admission.withReplyLease(profile = operation.replyProfile, deadline = deadline) { lease ->
                        try {
                            callAdmitted(operation.method, payload, resources.grants, { operation.decode(it)() }, deadline, lease)
                        } catch (remote: PortalRemoteCallException) {
                            operation.rethrow(remote)
                        }
                    }
                }
            }
        }

    fun <D, T> raw(
        method: PortalMethod,
        payload: ByteArray,
        fds: List<Capability.ReadFd>,
        profile: ReplyBudgetProfile = ReplyBudgetProfile.STRUCTURED,
        decodeReply: (ByteArray) -> D,
        callbackSpec: PortalCallbackSpec? = null,
        finish: (D) -> T,
    ): T =
        admission.withAdmission(payload.size, fds.size, PortalInvocationRetirement.deadline(broker)) { deadline ->
            policy.requestBytes.reserve((ownedWireCopies - 1) * payload.size).retireAfter {
                admission.withReplyLease(profile = profile, deadline = deadline) { lease ->
                    callAdmitted(method, payload, fds, { finish(decodeReply(it)) }, deadline, lease, callbackSpec = callbackSpec)
                }
            }
        }

    fun rawInvoke(
        exactWireBytes: Int,
        grants: List<Capability.ReadFd>,
        encode: () -> ByteArray,
    ): ByteArray {
        rejectDuplicatePortalGrants(grants)
        return admission.withAdmission(exactWireBytes, grants.size, PortalInvocationRetirement.deadline(broker)) { deadline ->
            policy.requestBytes.reserve(ownedWireCopies * exactWireBytes.toLong()).retireAfter { reservation ->
                val resources = PortalSnapshotResources(reservation, deadline)
                executeWithPortalSnapshotResources(
                    resources = resources,
                    grants = grants,
                    aborted = { !isBrokerRunning() },
                ) {
                    admission.withReplyLease(profile = ReplyBudgetProfile.RAW, deadline = deadline) { replyLease ->
                        val payload = encode()
                        check(payload.size == exactWireBytes) {
                            "raw portal encoded request size ${payload.size} did not match reserved $exactWireBytes bytes"
                        }
                        callAdmitted(PortalInternalMethods.RAW_INVOKE, payload, resources.grants, { it }, deadline, replyLease)
                    }
                }
            }
        }
    }

    private fun <T> callAdmitted(
        method: PortalMethod,
        payload: ByteArray,
        fds: List<Capability.ReadFd>,
        decodeReply: (ByteArray) -> T,
        deadline: Deadline,
        replyLease: PortalReplyBudget.ReplyLease? = null,
        auxiliary: List<PortalBlob> = emptyList(),
        callbackSpec: PortalCallbackSpec? = null,
    ): T =
        callAdmittedWithDispatch(
            context = callContext,
            method = method,
            payload = payload,
            fds = fds,
            decodeReply = decodeReply,
            deadline = deadline,
            replyLease = replyLease,
            dispatch = AuxiliaryDispatch(blobs = auxiliary),
            callbackSpec = callbackSpec,
        )
}
