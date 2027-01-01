// @ref: docs/architecture/portals.md
@file:OptIn(
    dev.mazewall.enforcer.api.MazewallExperimental::class,
    dev.mazewall.platform.lifecycle.MazewallInternal::class,
)

package dev.mazewall.portal.internal

import dev.mazewall.platform.fd.retireAfter
import dev.mazewall.platform.lifecycle.Deadline
import dev.mazewall.portal.Capability
import dev.mazewall.portal.PortalBlob
import dev.mazewall.portal.PortalCallException
import dev.mazewall.portal.PortalHandlePin
import dev.mazewall.portal.PortalHandleToken
import dev.mazewall.portal.PortalInvocationEvidence
import dev.mazewall.portal.PortalMalformedPayloadException
import dev.mazewall.portal.PortalRecyclePolicy
import dev.mazewall.portal.PortalRemoteCallException
import dev.mazewall.portal.PortalRuntimeClosedException
import dev.mazewall.portal.PortalRuntimeLimits
import dev.mazewall.portal.PortalStateLostException
import dev.mazewall.portal.PortalTenantContext
import dev.mazewall.portal.PortalTimeoutException
import dev.mazewall.portal.ProcessBroker
import dev.mazewall.portal.spi.PortalInternalMethods
import dev.mazewall.portal.wire.PortalAuxiliaryDescriptors
import dev.mazewall.portal.wire.PortalHandleStubFactory
import dev.mazewall.portal.wire.PortalHandleTableScope
import dev.mazewall.portal.wire.PortalMethod
import dev.mazewall.portal.wire.PortalRequestWriter
import dev.mazewall.portal.wire.ReplyBudgetProfile
import java.util.concurrent.TimeUnit
import java.util.logging.Level
import java.util.logging.Logger

internal data class ProcessBrokerHandleDeps(
    val broker: ProcessBroker,
    val limits: PortalRuntimeLimits,
    val policy: PortalBrokerPolicy,
    val registries: BrokerRegistries,
    val admission: PortalCallAdmission,
    val callContext: BrokerCallContext,
    val workerOwnership: WorkerOwnership,
    val recycleCoordinator: PortalRecycleCoordinator,
    val handleRegistry: BrokerHandleRegistry,
    val rejectFailedAdmission: () -> Unit,
    val ownedWireCopies: Long,
    val newRequestWriter: () -> PortalRequestWriter,
    val isBrokerRunning: () -> Boolean,
    val isolationGroup: String,
    val logger: Logger,
)

/**
 * Broker-side `@PortalHandle` open, epoch-pinned invocation, and sync/batched `HANDLE_RELEASE`
 * support extracted from [ProcessBroker] to keep `ProcessBroker.kt` compact and well within Detekt budgets.
 */
internal class ProcessBrokerHandleSupport(
    private val deps: ProcessBrokerHandleDeps,
) {
    init {
        deps.handleRegistry.attachReleaseDispatch(
            HandleReleaseDispatch(
                sendSyncRelease = ::releaseHandleSync,
                sendBatchRelease = ::releaseHandlesBatch,
            ),
        )
    }

    fun checkoutPinnedSlot(
        targetEpoch: Int,
        expectedTenant: String?,
        deadline: Deadline,
    ): WorkerSlot {
        val entry = requireLiveEntryOrHeal(targetEpoch)
        if (deadline.remainingNanos() <= 0L) {
            throw PortalTimeoutException(
                "timed out waiting for pinned portal worker epoch $targetEpoch",
                PortalInvocationEvidence.NOT_STARTED,
            )
        }
        tryCheckoutPinnedImmediately(entry, expectedTenant)?.let { return it }
        entry.pinnedWaiters.incrementAndGet()
        return try {
            awaitPinnedSlot(entry, expectedTenant, deadline)
        } catch (interrupted: InterruptedException) {
            Thread.currentThread().interrupt()
            throw PortalCallException(
                "interrupted while waiting for pinned portal worker epoch $targetEpoch",
                PortalInvocationEvidence.NOT_STARTED,
                interrupted,
            )
        } finally {
            entry.pinnedWaiters.decrementAndGet()
        }
    }

    fun <H : AutoCloseable> invokeHandleOpen(
        method: PortalMethod,
        handleContractName: String,
        granted: Array<out Capability.ReadFd>,
        encode: ((PortalRequestWriter) -> Unit)?,
        factory: PortalHandleStubFactory<H>,
    ): H {
        val ownerTenantId = PortalTenantContext.currentTenant()
        val decodeWithSlot: (WorkerSlot, ByteArray) -> H = { slot, replyBytes ->
            val slotId = PortalHandleTableScope.decodeSlotId(replyBytes, "$handleContractName.open")

            // SUPPRESSION-RATIONALE: [ownership-transfer] PortalHandlePin ownership transfers to the synthesized handle proxy and Cleaner.
            @Suppress("MissingUseCall")
            val pin = deps.handleRegistry.registerLiveHandle(slot, slotId, handleContractName, ownerTenantId)
            instantiateAndTrackHandle(slot, slotId, pin, factory)
        }
        return if (encode == null) {
            callRawWithSlot(
                method = method,
                payload = ByteArray(0),
                fds = granted.toList(),
                replyProfile = ReplyBudgetProfile.FLAT_SCALAR,
                slotTarget = SlotTarget.Any,
                decodeReply = decodeWithSlot,
            )
        } else {
            callEncodedWithSlot(
                method = method,
                granted = granted,
                encode = encode,
                replyProfile = ReplyBudgetProfile.FLAT_SCALAR,
                slotTarget = SlotTarget.Any,
                decodeReply = decodeWithSlot,
            )
        }
    }

    fun <T> invokePinnedValidated(
        pin: PortalHandlePin,
        method: PortalMethod,
        granted: Array<out Capability.ReadFd>,
        replyProfile: ReplyBudgetProfile,
        decodeReply: (ByteArray) -> T,
    ): T =
        pin.withPinnedCall { liveToken ->
            val target = SlotTarget.Pinned(liveToken.workerEpoch, pin.ownerTenantId, isHandleRelease = false)
            callRawWithSlot(
                method = method,
                payload = PortalHandleTableScope.encodeSlotId(liveToken.slotId),
                fds = granted.toList(),
                replyProfile = replyProfile,
                slotTarget = target,
            ) { _, bytes -> decodeReply(bytes) }
        }

    fun <T> invokePinnedEncoded(
        pin: PortalHandlePin,
        method: PortalMethod,
        granted: Array<out Capability.ReadFd>,
        replyProfile: ReplyBudgetProfile,
        encode: (PortalRequestWriter) -> Unit,
        decodeReply: (ByteArray) -> T,
    ): T =
        pin.withPinnedCall { liveToken ->
            val target = SlotTarget.Pinned(liveToken.workerEpoch, pin.ownerTenantId, isHandleRelease = false)
            callEncodedWithSlot(
                method = method,
                granted = granted,
                encode = { writer ->
                    writer.int(liveToken.slotId)
                    encode(writer)
                },
                replyProfile = replyProfile,
                slotTarget = target,
            ) { _, bytes -> decodeReply(bytes) }
        }

    fun <T> invokePinnedReconstructed(
        pin: PortalHandlePin,
        method: PortalMethod,
        granted: Array<out Capability.ReadFd>,
        encode: ((PortalRequestWriter) -> Unit)?,
        decodeReply: (ByteArray) -> (() -> T),
    ): T =
        pin.withPinnedCall { liveToken ->
            val target = SlotTarget.Pinned(liveToken.workerEpoch, pin.ownerTenantId, isHandleRelease = false)
            if (encode == null) {
                callRawWithSlot(
                    method = method,
                    payload = PortalHandleTableScope.encodeSlotId(liveToken.slotId),
                    fds = granted.toList(),
                    replyProfile = ReplyBudgetProfile.STRUCTURED,
                    slotTarget = target,
                ) { _, bytes -> decodeReply(bytes)() }
            } else {
                callEncodedWithSlot(
                    method = method,
                    granted = granted,
                    encode = { writer ->
                        writer.int(liveToken.slotId)
                        encode(writer)
                    },
                    replyProfile = ReplyBudgetProfile.STRUCTURED,
                    slotTarget = target,
                ) { _, bytes -> decodeReply(bytes)() }
            }
        }

    // SUPPRESSION-RATIONALE: [ownership-transfer] Returned PortalBlob transfers ownership to the caller.
    @Suppress("MissingUseCall")
    fun invokePinnedOutboundBlob(
        pin: PortalHandlePin,
        method: PortalMethod,
        granted: Array<out Capability.ReadFd>,
        encode: ((PortalRequestWriter) -> Unit)?,
        maxBulkOutputBytes: Long,
    ): PortalBlob =
        pin.withPinnedCall { liveToken ->
            val target = SlotTarget.Pinned(liveToken.workerEpoch, pin.ownerTenantId, isHandleRelease = false)
            invokeOutboundBlobFlow(
                callContext = deps.callContext,
                policy = deps.policy,
                limits = deps.limits,
                admission = deps.admission,
                ownedWireCopies = deps.ownedWireCopies,
                newRequestWriter = deps.newRequestWriter,
                isBrokerRunning = deps.isBrokerRunning,
                request =
                    OutboundBlobRequest(
                        method = method,
                        granted = granted,
                        encode = { writer ->
                            writer.int(liveToken.slotId)
                            encode?.invoke(writer)
                        },
                        maxBulkOutputBytes = maxBulkOutputBytes,
                        slotTarget = target,
                    ),
            )
        }

    // SUPPRESSION-RATIONALE: [cleanup-boundary] Roll back registered host handle slot if stub factory throws without masking the primary Throwable.
    @Suppress("TooGenericExceptionCaught")
    private fun <H : AutoCloseable> instantiateAndTrackHandle(
        slot: WorkerSlot,
        slotId: Int,
        pin: PortalHandlePin,
        factory: PortalHandleStubFactory<H>,
    ): H {
        try {
            val handle = factory.create(deps.broker, pin)
            deps.handleRegistry.attachCleaner(handle, pin)
            return handle
        } catch (failure: Throwable) {
            if (deps.isBrokerRunning() && deps.handleRegistry.isEpochLive(slot.workerEpoch)) {
                deps.handleRegistry.enqueueDeferredRelease(pin.token, pin.contractName, leaked = false)
            } else {
                deps.handleRegistry.completeRelease(slot.workerEpoch, intArrayOf(slotId))
            }
            throw failure
        }
    }

    // SUPPRESSION-RATIONALE: [cleanup-boundary] Sync handle close on a dying worker or closing broker must stay an idempotent non-throwing no-op while propagating fatal Errors.
    @Suppress("TooGenericExceptionCaught")
    private fun releaseHandleSync(handle: PortalHandleToken) {
        if (!deps.isBrokerRunning() ||
            !deps.handleRegistry.isEpochLive(handle.workerEpoch) ||
            !deps.handleRegistry.markReleasing(handle)
        ) {
            return
        }
        val slotIds = intArrayOf(handle.slotId)
        try {
            executeHandleReleaseWire(
                workerEpoch = handle.workerEpoch,
                slotIds = slotIds,
                deadline = Deadline.afterMillis(minOf(deps.limits.callTimeoutMs, SYNC_RELEASE_TIMEOUT_MS)),
            )
        } catch (_: PortalStateLostException) {
            // Epoch already dead; retireEpoch cleared liveHandles.
        } catch (_: PortalRuntimeClosedException) {
            // Broker closing; retireAllEpochs clears liveHandles.
        } catch (remote: PortalRemoteCallException) {
            deps.logger.log(Level.FINE, "remote @PortalHandle.close() threw in worker for epoch=${handle.workerEpoch}, slot=${handle.slotId}", remote)
        } catch (malformed: PortalMalformedPayloadException) {
            deps.logger.log(Level.WARNING, "protocol violation during HANDLE_RELEASE for epoch=${handle.workerEpoch}, slot=${handle.slotId}", malformed)
            fallbackToDeferredReleaseIfLive(handle)
        } catch (failure: Exception) {
            if (deps.isBrokerRunning() && deps.handleRegistry.isEpochLive(handle.workerEpoch)) {
                deps.logger.log(Level.FINE, "HANDLE_RELEASE failed for epoch=${handle.workerEpoch}, slot=${handle.slotId}; scheduling deferred release", failure)
                fallbackToDeferredReleaseIfLive(handle)
            }
        }
    }

    private fun fallbackToDeferredReleaseIfLive(token: PortalHandleToken) {
        if (deps.isBrokerRunning() && deps.handleRegistry.isEpochLive(token.workerEpoch)) {
            deps.handleRegistry.enqueueDeferredRelease(token, contractName = "", leaked = false)
        }
    }

    // SUPPRESSION-RATIONALE: [cleanup-boundary] Deferred drainer classifies busy/dead/failure outcomes without terminating the drainer loop while propagating fatal Errors.
    @Suppress("TooGenericExceptionCaught")
    private fun releaseHandlesBatch(
        workerEpoch: Int,
        slotIds: IntArray,
    ): ReleaseBatchOutcome {
        if (!deps.isBrokerRunning() || !deps.handleRegistry.isEpochLive(workerEpoch)) {
            return ReleaseBatchOutcome.EpochDead
        }
        return try {
            executeHandleReleaseWire(
                workerEpoch = workerEpoch,
                slotIds = slotIds,
                deadline = Deadline.afterMillis(DEFERRED_RELEASE_CHECKOUT_MS),
            )
            ReleaseBatchOutcome.Completed
        } catch (timeout: PortalTimeoutException) {
            if (timeout.evidence == PortalInvocationEvidence.NOT_STARTED &&
                deps.isBrokerRunning() &&
                deps.handleRegistry.isEpochLive(workerEpoch)
            ) {
                ReleaseBatchOutcome.Busy
            } else {
                ReleaseBatchOutcome.EpochDead
            }
        } catch (_: PortalStateLostException) {
            ReleaseBatchOutcome.EpochDead
        } catch (_: PortalRuntimeClosedException) {
            ReleaseBatchOutcome.EpochDead
        } catch (remote: PortalRemoteCallException) {
            deps.logger.log(Level.FINE, "remote @PortalHandle.close() threw during deferred batch release for epoch $workerEpoch", remote)
            ReleaseBatchOutcome.Completed
        } catch (failure: Exception) {
            if (!deps.isBrokerRunning() || !deps.handleRegistry.isEpochLive(workerEpoch)) {
                ReleaseBatchOutcome.EpochDead
            } else {
                deps.logger.log(Level.FINE, "deferred HANDLE_RELEASE batch failed for live epoch $workerEpoch; requeuing", failure)
                ReleaseBatchOutcome.Busy
            }
        }
    }

    private fun executeHandleReleaseWire(
        workerEpoch: Int,
        slotIds: IntArray,
        deadline: Deadline,
    ) {
        val payload = PortalHandleTableScope.encodeReleasePayload(slotIds)
        val target = SlotTarget.Pinned(workerEpoch = workerEpoch, expectedTenant = null, isHandleRelease = true)
        deps.admission.withReplyLease(profile = ReplyBudgetProfile.FLAT_SCALAR, deadline = deadline) { lease ->
            callAdmittedWithSlot(
                context = deps.callContext,
                method = PortalInternalMethods.HANDLE_RELEASE,
                payload = payload,
                fds = emptyList(),
                decodeReply = { _, replyBytes ->
                    if (replyBytes.isNotEmpty()) {
                        throw PortalMalformedPayloadException(
                            "expected empty HANDLE_RELEASE reply, got ${replyBytes.size} bytes",
                            "HANDLE_RELEASE",
                        )
                    }
                    // H-2 & H-4: Remove from liveHandles strictly AFTER wire reply and BEFORE ReleaseWorker!
                    deps.handleRegistry.completeRelease(workerEpoch, slotIds)
                },
                deadline = deadline,
                replyLease = lease,
                dispatch =
                    AuxiliaryDispatch(
                        beforeReleaseOnRemoteError = {
                            deps.handleRegistry.completeRelease(workerEpoch, slotIds)
                        },
                    ),
                slotTarget = target,
            )
        }
    }

    private fun <T> callRawWithSlot(
        method: PortalMethod,
        payload: ByteArray,
        fds: List<Capability.ReadFd>,
        replyProfile: ReplyBudgetProfile,
        slotTarget: SlotTarget,
        decodeReply: (WorkerSlot, ByteArray) -> T,
    ): T =
        deps.admission.withAdmission(payload.size, fds.size, PortalInvocationRetirement.deadline(deps.broker)) { deadline ->
            deps.policy.requestBytes.reserve((deps.ownedWireCopies - 1) * payload.size).retireAfter {
                deps.admission.withReplyLease(profile = replyProfile, deadline = deadline) { lease ->
                    callAdmittedWithSlot(
                        context = deps.callContext,
                        method = method,
                        payload = payload,
                        fds = fds,
                        decodeReply = decodeReply,
                        deadline = deadline,
                        replyLease = lease,
                        slotTarget = slotTarget,
                    )
                }
            }
        }

    private fun <T> callEncodedWithSlot(
        method: PortalMethod,
        granted: Array<out Capability.ReadFd>,
        encode: (PortalRequestWriter) -> Unit,
        replyProfile: ReplyBudgetProfile,
        slotTarget: SlotTarget,
        decodeReply: (WorkerSlot, ByteArray) -> T,
    ): T {
        val allowAuxFds = deps.policy.containmentPolicy.osContainmentActive && PortalAuxiliaryDescriptors.isLinuxHost
        val env =
            EncodedCallEnv(
                admission = deps.admission,
                requestBytes = deps.policy.requestBytes,
                ownedWireCopies = deps.ownedWireCopies,
                maxCapabilities = deps.limits.maxCapabilities,
                newWriter = deps.newRequestWriter,
                allowAuxiliaryFds = allowAuxFds,
                isBrokerRunning = deps.isBrokerRunning,
            )
        val deadline = PortalInvocationRetirement.deadline(deps.broker)
        return invokeEncodedWithAuxiliary(
            env = env,
            granted = granted,
            ownedDeadline = deadline,
            encode = encode,
            callAdmitted = { payload, fds, auxBlobs, callDeadline, lease ->
                callAdmittedWithSlot(
                    context = deps.callContext,
                    method = method,
                    payload = payload,
                    fds = fds,
                    decodeReply = decodeReply,
                    deadline = callDeadline,
                    replyLease = lease,
                    dispatch = AuxiliaryDispatch(blobs = auxBlobs),
                    slotTarget = slotTarget,
                )
            },
            replyProfile = replyProfile,
            finish = { it },
        )
    }

    private fun requireLiveEntryOrHeal(targetEpoch: Int): EpochHandleEntry {
        deps.rejectFailedAdmission()
        val entry =
            deps.handleRegistry.entryForEpoch(targetEpoch)
                ?: throw stateLost(targetEpoch)
        if (!entry.slot.process.isAlive || entry.slot.channel.isClosedForIo()) {
            healDeadIdleSlot(entry)
            throw stateLost(targetEpoch)
        }
        return entry
    }

    private fun healDeadIdleSlot(entry: EpochHandleEntry) {
        val removedFromIdle = synchronized(deps.registries.lifecycleGate) { deps.registries.idle.remove(entry.slot) }
        deps.handleRegistry.retireEpoch(entry.workerEpoch)
        if (removedFromIdle || entry.slot in deps.registries.trackedSlots) {
            deps.workerOwnership.scheduleRecycle(entry.slot, RecycleReason.WORKER_FAILURE)
        }
    }

    private fun tryCheckoutPinnedImmediately(
        entry: EpochHandleEntry,
        expectedTenant: String?,
    ): WorkerSlot? {
        var tenantMismatch = false
        val acquired =
            synchronized(deps.registries.lifecycleGate) {
                if (entry.dead) return@synchronized false
                if (deps.limits.recyclePolicy is PortalRecyclePolicy.TenantLease && expectedTenant != null) {
                    val slotTenant = deps.recycleCoordinator.tenantOf(entry.slot)
                    if (slotTenant != expectedTenant) {
                        tenantMismatch = true
                        return@synchronized false
                    }
                }
                deps.registries.idle.remove(entry.slot)
            }
        if (tenantMismatch) {
            throw PortalCallException("portal handle tenant mismatch", PortalInvocationEvidence.NOT_STARTED)
        }
        return if (acquired) entry.slot else null
    }

    private fun awaitPinnedSlot(
        entry: EpochHandleEntry,
        expectedTenant: String?,
        deadline: Deadline,
    ): WorkerSlot {
        while (true) {
            val observedVersion = deps.handleRegistry.currentSignalVersion()
            deps.rejectFailedAdmission()
            if (entry.dead || !entry.slot.process.isAlive || entry.slot.channel.isClosedForIo()) {
                healDeadIdleSlot(entry)
                throw stateLost(entry.workerEpoch)
            }
            tryCheckoutPinnedImmediately(entry, expectedTenant)?.let { return it }
            val remainingNanos = deadline.remainingNanos()
            if (remainingNanos <= 0L) {
                throw PortalTimeoutException(
                    "timed out waiting for pinned portal worker epoch ${entry.workerEpoch}",
                    PortalInvocationEvidence.NOT_STARTED,
                )
            }
            val sliceNanos = minOf(remainingNanos, TimeUnit.MILLISECONDS.toNanos(BROKER_POLL_SLICE_MS.toLong()))
            deps.handleRegistry.awaitSlotSignal(observedVersion, sliceNanos)
        }
    }

    private fun stateLost(workerEpoch: Int): PortalStateLostException =
        PortalStateLostException(
            group = deps.isolationGroup,
            reason = "portal worker epoch $workerEpoch is no longer live",
            workerEpoch = workerEpoch,
            cause = null,
        )

    private companion object {
        const val DEFERRED_RELEASE_CHECKOUT_MS: Long = 250L
        const val SYNC_RELEASE_TIMEOUT_MS: Long = 2_000L
    }
}
