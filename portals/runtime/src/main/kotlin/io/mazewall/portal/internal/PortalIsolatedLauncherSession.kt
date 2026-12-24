package io.mazewall.portal.internal
import io.mazewall.ffi.networking.UnixPeerCredentials
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.fd.retireAfter
import io.mazewall.platform.lifecycle.Deadline
import io.mazewall.platform.socket.RealSocketManager
import io.mazewall.platform.socket.SocketManager
import io.mazewall.portal.spi.CleanupCollector
import io.mazewall.portal.spi.PortalChannel
import io.mazewall.portal.spi.PortalFrame
import io.mazewall.portal.spi.PortalKind
import io.mazewall.portal.spi.PortalWorkerGeneration
import java.util.UUID
import java.util.concurrent.atomic.AtomicBoolean

internal fun interface PortalIsolatedLauncherBackend {
    /** A failure must retire every partially acquired backend resource before returning. */
    fun prepare(
        entry: PortalIsolatedLauncherEntry,
        request: PortalIsolatedLaunchRequest,
        credentials: PortalIsolatedWorkerCredentials,
        launchId: UUID,
        deadline: Deadline,
    ): PortalIsolatedPreparedWorker
}

internal class PortalIsolatedPreparedWorker(
    val launchId: UUID,
    val brokerVisiblePid: Long,
    val workerPid: Long,
    val generation: PortalWorkerGeneration,
    val workerSocket: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
    private val retireAction: () -> Unit,
) {
    private val socketClosed = AtomicBoolean()
    private val retired = AtomicBoolean()

    fun closeWorkerSocket(sockets: SocketManager = RealSocketManager) {
        if (socketClosed.compareAndSet(false, true)) sockets.close(workerSocket)
    }

    fun retire(sockets: SocketManager = RealSocketManager) {
        check(retired.compareAndSet(false, true)) { "isolated prepared worker already retired" }
        val cleanup = CleanupCollector()
        cleanup.attempt("isolated prepared worker socket") { closeWorkerSocket(sockets) }
        cleanup.attempt("isolated prepared worker backend") { retireAction() }
        cleanup.outcome().failureOrNull()?.let { throw it }
    }
}

/** One kernel-authenticated broker session and the exact worker lifetime it owns. */
internal class PortalIsolatedLauncherSession(
    private val registry: PortalIsolatedLauncherRegistry,
    private val credentials: PortalIsolatedCredentialPool,
    private val backend: PortalIsolatedLauncherBackend,
    private val sockets: SocketManager = RealSocketManager,
    private val active: () -> Boolean = { true },
) {
    fun serve(controlSocket: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>) {
        val runtime = SessionRuntime()
        io.mazewall.platform.fd.ResourceRetirement.runWithCleanup(
            action = {
                PortalChannel(
                    controlSocket,
                    sockets,
                    sendPayloadLimit = MAX_RECEIPT_BYTES,
                    receivePayloadLimit = MAX_REQUEST_BYTES,
                    capabilityLimit = 0,
                ).retireAfter { control -> conduct(controlSocket, control, runtime) }
            },
            cleanup = { retire(runtime, this) },
        )
    }

    private fun conduct(
        controlSocket: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        control: PortalChannel,
        runtime: SessionRuntime,
    ) {
        val peer = UnixPeerCredentials.observe(LinuxNative.snapshot(), controlSocket)
        require(peer.uid == registry.brokerUid && peer.gid == registry.brokerGid) {
            "isolated launcher broker credentials are unauthorized"
        }
        val frame = control.receive().first
        require(
            frame.kind == PortalKind.Request &&
                frame.requestId == 0 &&
                frame.method == PortalIsolatedLaunchRequest.METHOD &&
                frame.fdCount == 0,
        ) { "invalid isolated launcher request frame" }
        val request = PortalIsolatedLaunchRequest.decode(frame.payload.copyToByteArray())
        val startupDeadline = Deadline.afterMillis(request.startupTimeoutMs)
        val entry = registry.requireEntry(request.profile, request.workerArtifact, request.isolationGroup)
        require(request.launchContract == isolatedLaunchContract().identity) {
            "isolated launcher request has an unexpected launch contract"
        }
        require(request.resourceContract == entry.resourceContract.identity) {
            "isolated launcher request has an unexpected resource contract"
        }
        require(request.startupTimeoutMs <= entry.startupTimeoutMs) {
            "isolated launcher request exceeds the registered startup timeout"
        }
        runtime.advance(PortalIsolatedLauncherSessionEvent.RequestAuthenticated(request.digest()))
        while (runtime.pendingEffects.isNotEmpty()) {
            val effect = runtime.nextEffect()
            when (effect) {
                PortalIsolatedLauncherSessionEffect.PrepareWorker -> {
                    val lease = credentials.acquire()
                    runtime.resources = SessionResources.LeaseHeld(lease)
                    val launchId = UUID.randomUUID()
                    val worker = backend.prepare(entry, request, lease.credentials, launchId, startupDeadline)
                    runtime.resources = SessionResources.WorkerPrepared(lease, worker)
                    require(worker.launchId == launchId) { "isolated launcher backend changed launch identity" }
                    runtime.advance(PortalIsolatedLauncherSessionEvent.WorkerPrepared(launchId))
                }
                PortalIsolatedLauncherSessionEffect.DeliverHandoff -> {
                    val prepared = runtime.resources as? SessionResources.WorkerPrepared
                        ?: error("handoff delivery requires a prepared worker")
                    deliver(control, request, prepared.worker, startupDeadline)
                    runtime.advance(PortalIsolatedLauncherSessionEvent.HandoffDelivered)
                }
                PortalIsolatedLauncherSessionEffect.AwaitControlClose -> {
                    control.awaitPeerClose(active = active)
                    runtime.advance(PortalIsolatedLauncherSessionEvent.ControlClosed)
                }
                PortalIsolatedLauncherSessionEffect.RetireWorker,
                PortalIsolatedLauncherSessionEffect.ReleaseCredential,
                -> {
                    runtime.deferEffect(effect)
                    return
                }
            }
        }
    }

    private fun deliver(
        control: PortalChannel,
        request: PortalIsolatedLaunchRequest,
        worker: PortalIsolatedPreparedWorker,
        deadline: Deadline,
    ) {
        val receipt =
            PortalIsolatedLaunchReceipt(
                launchId = worker.launchId,
                brokerVisiblePid = worker.brokerVisiblePid,
                workerPid = worker.workerPid,
                generation = worker.generation,
                requestDigest = request.digest(),
            )
        control.send(
            PortalFrame(PortalKind.Response, 0, PortalIsolatedLaunchReceipt.METHOD, receipt.encode(), 0),
            deadline,
        )
        control.sendDescriptor(worker.workerSocket, deadline)
        worker.closeWorkerSocket(sockets)
    }

    private fun retire(
        runtime: SessionRuntime,
        retirement: io.mazewall.platform.fd.ResourceRetirement,
    ) {
        if (runtime.state != PortalIsolatedLauncherSessionState.Retiring && runtime.state != PortalIsolatedLauncherSessionState.Retired) {
            val reason = retirement.failure ?: IllegalStateException("isolated launcher session ended before retirement")
            runtime.advance(PortalIsolatedLauncherSessionEvent.Failed(reason.message ?: reason.javaClass.name))
        }
        while (runtime.pendingEffects.isNotEmpty()) {
            when (runtime.nextEffect()) {
                PortalIsolatedLauncherSessionEffect.RetireWorker -> retireWorkerEffect(runtime, retirement)
                PortalIsolatedLauncherSessionEffect.ReleaseCredential -> releaseCredentialEffect(runtime, retirement)
                PortalIsolatedLauncherSessionEffect.PrepareWorker,
                PortalIsolatedLauncherSessionEffect.DeliverHandoff,
                PortalIsolatedLauncherSessionEffect.AwaitControlClose,
                -> error("unexpected forward effect during retirement")
            }
        }
    }

    private fun retireWorkerEffect(
        runtime: SessionRuntime,
        retirement: io.mazewall.platform.fd.ResourceRetirement,
    ) {
        when (val current = runtime.resources) {
            SessionResources.None -> runtime.advance(PortalIsolatedLauncherSessionEvent.WorkerRetired)
            is SessionResources.LeaseHeld -> {
                runtime.resources = SessionResources.WorkerRetired(current.lease)
                runtime.advance(PortalIsolatedLauncherSessionEvent.WorkerRetired)
            }
            is SessionResources.WorkerPrepared ->
                retirement.attempt {
                    current.worker.retire(sockets)
                    runtime.resources = SessionResources.WorkerRetired(current.lease)
                    runtime.advance(PortalIsolatedLauncherSessionEvent.WorkerRetired)
                }
            is SessionResources.WorkerRetired,
            SessionResources.Released,
            -> Unit
        }
    }

    private fun releaseCredentialEffect(
        runtime: SessionRuntime,
        retirement: io.mazewall.platform.fd.ResourceRetirement,
    ) {
        when (val current = runtime.resources) {
            SessionResources.None,
            SessionResources.Released,
            -> runtime.resources = SessionResources.Released
            is SessionResources.WorkerRetired -> {
                retirement.attempt { current.lease.retire() }
                runtime.resources = SessionResources.Released
            }
            is SessionResources.LeaseHeld,
            is SessionResources.WorkerPrepared,
            -> error("cannot release credential before worker retirement")
        }
    }

    private sealed interface SessionResources {
        data object None : SessionResources

        class LeaseHeld(
            val lease: PortalIsolatedCredentialLease,
        ) : SessionResources

        class WorkerPrepared(
            val lease: PortalIsolatedCredentialLease,
            val worker: PortalIsolatedPreparedWorker,
        ) : SessionResources

        class WorkerRetired(
            val lease: PortalIsolatedCredentialLease,
        ) : SessionResources

        data object Released : SessionResources
    }

    private class SessionRuntime(
        var state: PortalIsolatedLauncherSessionState = PortalIsolatedLauncherSessionState.AwaitingRequest,
        var resources: SessionResources = SessionResources.None,
        var pendingEffects: List<PortalIsolatedLauncherSessionEffect> = emptyList(),
    ) {
        fun advance(event: PortalIsolatedLauncherSessionEvent) {
            val advanced = PortalIsolatedLauncherSessionMachine.evaluate(state, event).requireAdvanced()
            state = advanced.state
            pendingEffects = pendingEffects + advanced.effects
        }

        fun nextEffect(): PortalIsolatedLauncherSessionEffect = pendingEffects.first().also { pendingEffects = pendingEffects.drop(1) }

        fun deferEffect(effect: PortalIsolatedLauncherSessionEffect) {
            pendingEffects = listOf(effect) + pendingEffects
        }
    }

    private companion object {
        const val MAX_REQUEST_BYTES = 672
        const val MAX_RECEIPT_BYTES = 512
    }
}
