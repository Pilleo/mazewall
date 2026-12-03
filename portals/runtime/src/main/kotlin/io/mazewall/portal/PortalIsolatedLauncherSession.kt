package io.mazewall.portal

import io.mazewall.ffi.networking.UnixPeerCredentials
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.lifecycle.Deadline
import io.mazewall.platform.native.LinuxNative
import io.mazewall.platform.socket.RealSocketManager
import io.mazewall.platform.socket.SocketManager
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

    @Suppress("TooGenericExceptionCaught") // Socket and backend lifetime are independent owners and both must retire.
    fun retire(sockets: SocketManager = RealSocketManager) {
        check(retired.compareAndSet(false, true)) { "isolated prepared worker already retired" }
        var failure: Throwable? = null
        try {
            closeWorkerSocket(sockets)
        } catch (cleanup: Throwable) {
            failure = cleanup
        }
        try {
            retireAction()
        } catch (cleanup: Throwable) {
            failure?.addSuppressed(cleanup) ?: run { failure = cleanup }
        }
        failure?.let { throw it }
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
    @Suppress("TooGenericExceptionCaught") // Session failure and every cleanup failure retain one ordered ownership result.
    fun serve(controlSocket: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>) {
        val ownership = SessionOwnership()
        var primaryFailure: Throwable? = null
        try {
            PortalChannel(
                controlSocket,
                sockets,
                sendPayloadLimit = MAX_RECEIPT_BYTES,
                receivePayloadLimit = MAX_REQUEST_BYTES,
                capabilityLimit = 0,
            ).use { control -> conduct(controlSocket, control, ownership) }
        } catch (failure: Throwable) {
            primaryFailure = failure
            ownership.state = transitionToRetiring(ownership.state, failure)
        } finally {
            primaryFailure = retire(ownership, primaryFailure)
        }
        primaryFailure?.let { throw it }
    }

    private fun conduct(
        controlSocket: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        control: PortalChannel,
        ownership: SessionOwnership,
    ) {
        val peer = UnixPeerCredentials.observe(LinuxNative, controlSocket)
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
        ownership.state = advance(ownership.state, PortalIsolatedLauncherSessionEvent.RequestAuthenticated(request.digest()))
        ownership.lease = credentials.acquire()
        val launchId = UUID.randomUUID()
        val worker = backend.prepare(entry, request, checkNotNull(ownership.lease).credentials, launchId, startupDeadline)
        ownership.worker = worker
        require(worker.launchId == launchId) { "isolated launcher backend changed launch identity" }
        ownership.state = advance(ownership.state, PortalIsolatedLauncherSessionEvent.WorkerPrepared(launchId))
        deliver(controlSocket, control, request, worker, startupDeadline)
        ownership.state = advance(ownership.state, PortalIsolatedLauncherSessionEvent.HandoffDelivered)
        control.awaitPeerClose(active = active)
        ownership.state = advance(ownership.state, PortalIsolatedLauncherSessionEvent.ControlClosed)
    }

    private fun deliver(
        controlSocket: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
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
        check(sockets.sendDescriptor(controlSocket, worker.workerSocket)) {
            "isolated launcher could not deliver worker channel"
        }
        worker.closeWorkerSocket(sockets)
    }

    @Suppress("TooGenericExceptionCaught") // Worker and credential cleanup are independent and both must be attempted.
    private fun retire(
        ownership: SessionOwnership,
        primaryFailure: Throwable?,
    ): Throwable? {
        var failure = primaryFailure
        if (ownership.state != PortalIsolatedLauncherSessionState.Retiring && ownership.state != PortalIsolatedLauncherSessionState.Retired) {
            ownership.state = transitionToRetiring(ownership.state, IllegalStateException("isolated launcher session ended before retirement"))
        }
        if (ownership.state == PortalIsolatedLauncherSessionState.Retiring) {
            try {
                ownership.worker?.retire(sockets)
                ownership.state = advance(ownership.state, PortalIsolatedLauncherSessionEvent.WorkerRetired)
            } catch (cleanup: Throwable) {
                failure?.addSuppressed(cleanup) ?: run { failure = cleanup }
            }
        }
        if (ownership.state == PortalIsolatedLauncherSessionState.Retired || ownership.worker == null) {
            try {
                ownership.lease?.close()
            } catch (cleanup: Throwable) {
                failure?.addSuppressed(cleanup) ?: run { failure = cleanup }
            }
        }
        return failure
    }

    private class SessionOwnership(
        var state: PortalIsolatedLauncherSessionState = PortalIsolatedLauncherSessionState.AwaitingRequest,
        var lease: PortalIsolatedCredentialLease? = null,
        var worker: PortalIsolatedPreparedWorker? = null,
    )

    private fun advance(
        state: PortalIsolatedLauncherSessionState,
        event: PortalIsolatedLauncherSessionEvent,
    ): PortalIsolatedLauncherSessionState = PortalIsolatedLauncherSessionMachine.evaluate(state, event).requireAdvanced().state

    private fun transitionToRetiring(
        state: PortalIsolatedLauncherSessionState,
        failure: Throwable,
    ): PortalIsolatedLauncherSessionState =
        when (state) {
            PortalIsolatedLauncherSessionState.Retiring,
            PortalIsolatedLauncherSessionState.Retired,
            -> state
            PortalIsolatedLauncherSessionState.AwaitingRequest,
            is PortalIsolatedLauncherSessionState.Preparing,
            is PortalIsolatedLauncherSessionState.Prepared,
            is PortalIsolatedLauncherSessionState.HandedOff,
            -> advance(state, PortalIsolatedLauncherSessionEvent.Failed(failure.message ?: failure.javaClass.name))
        }

    private companion object {
        const val MAX_REQUEST_BYTES = 672
        const val MAX_RECEIPT_BYTES = 512
    }
}
