package io.mazewall.portal.internal
import io.mazewall.ffi.networking.UnixPeerCredentials
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.fd.Retireable
import io.mazewall.platform.lifecycle.Deadline
import io.mazewall.platform.socket.RealSocketManager
import io.mazewall.portal.spi.CleanupCollector
import io.mazewall.portal.spi.PortalChannel
import io.mazewall.portal.spi.PortalFrame
import io.mazewall.portal.spi.PortalKind
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.atomic.AtomicReference

internal data class PortalIsolatedLauncherEndpoint(
    val socketPath: Path,
    val expectedUid: Long,
    val expectedGid: Long,
) {
    init {
        require(socketPath.isAbsolute) { "isolated launcher socket path must be absolute" }
        require(expectedUid >= 0 && expectedGid >= 0) { "isolated launcher credentials must be nonnegative" }
    }
}

internal object PortalIsolatedLauncherClient {
    fun acquire(
        endpoint: PortalIsolatedLauncherEndpoint,
        request: PortalIsolatedLaunchRequest,
        deadline: Deadline = Deadline.afterMillis(request.startupTimeoutMs),
    ): PortalIsolatedLaunchAcquisition {
        require(Files.exists(endpoint.socketPath)) { "isolated launcher socket is absent" }
        val socket = RealSocketManager.connect(endpoint.socketPath.toString())
        var channel: PortalChannel? = null
        var worker: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>? = null
        return io.mazewall.platform.fd.ResourceRetirement.runWithFailureRollback(
            action = {
                val peer = UnixPeerCredentials.observe(LinuxNative.snapshot(), socket)
                require(peer.uid == endpoint.expectedUid && peer.gid == endpoint.expectedGid) {
                    "isolated launcher peer credentials do not match configuration"
                }
                val openedChannel =
                    PortalChannel(
                        socket,
                        RealSocketManager,
                        sendPayloadLimit = MAX_REQUEST_BYTES,
                        receivePayloadLimit = MAX_RECEIPT_BYTES,
                        capabilityLimit = 0,
                    ).also { channel = it }
                openedChannel.send(
                    PortalFrame(
                        PortalKind.Request,
                        0,
                        PortalIsolatedLaunchRequest.METHOD,
                        request.encode(),
                        0,
                    ),
                    deadline,
                )
                val response = openedChannel.receive(deadline).first
                require(
                    response.kind == PortalKind.Response &&
                        response.requestId == 0 &&
                        response.method == PortalIsolatedLaunchReceipt.METHOD &&
                        response.fdCount == 0,
                ) { "invalid isolated launcher response" }
                val receipt = PortalIsolatedLaunchReceipt.decode(response.payload.copyToByteArray(), request)
                val receivedWorker =
                    openedChannel
                        .receiveDescriptor(
                        FileDescriptorRole.UnixSocket,
                        deadline,
                    ).also { worker = it }
                PortalIsolatedLaunchAcquisition(receipt, openedChannel, receivedWorker)
            },
            rollback = {
                worker?.let { fd -> attempt { RealSocketManager.close(fd) } }
                if (channel != null) {
                    attempt { channel.retire() }
                } else {
                    attempt { RealSocketManager.close(socket) }
                }
            },
        )
    }

    private const val MAX_REQUEST_BYTES = 672
    private const val MAX_RECEIPT_BYTES = 512
}

internal class PortalIsolatedLaunchAcquisition(
    val receipt: PortalIsolatedLaunchReceipt,
    service: PortalChannel,
    worker: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
) : Retireable {
    private sealed interface AcquisitionState {
        data class Open(
            val service: PortalChannel,
            val worker: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        ) : AcquisitionState

        data class ServiceOnly(
            val service: PortalChannel,
        ) : AcquisitionState

        data object Claimed : AcquisitionState

        data object Closed : AcquisitionState
    }

    private val state = AtomicReference<AcquisitionState>(AcquisitionState.Open(service, worker))

    fun workerChannel(): PortalChannel {
        while (true) {
            when (val current = checkNotNull(state.get())) {
                is AcquisitionState.Open -> {
                    if (state.compareAndSet(current, AcquisitionState.ServiceOnly(current.service))) {
                        return PortalChannel(current.worker)
                    }
                }
                is AcquisitionState.ServiceOnly,
                AcquisitionState.Claimed,
                -> error("worker channel already transferred")
                AcquisitionState.Closed -> error("isolated launch acquisition is closed")
            }
        }
    }

    fun claimLaunch(): PortalIsolatedLaunchClaim {
        while (true) {
            when (val current = checkNotNull(state.get())) {
                is AcquisitionState.Open -> {
                    if (state.compareAndSet(current, AcquisitionState.Claimed)) {
                        return PortalIsolatedLaunchClaim(
                            IsolatedPortalWorkerLaunch(receipt, current.service),
                            current.worker,
                        )
                    }
                }
                is AcquisitionState.ServiceOnly -> error("worker channel already transferred")
                AcquisitionState.Claimed -> error("service channel already transferred")
                AcquisitionState.Closed -> error("isolated launch acquisition is closed")
            }
        }
    }

    override fun retire() {
        val previous = checkNotNull(state.getAndSet(AcquisitionState.Closed))
        if (previous === AcquisitionState.Closed) return
        val cleanup = CleanupCollector()
        when (previous) {
            is AcquisitionState.Open -> {
                cleanup.attempt("isolated worker socket") { RealSocketManager.close(previous.worker) }
                cleanup.attempt("isolated launcher service channel") { previous.service.retire() }
            }
            is AcquisitionState.ServiceOnly -> {
                cleanup.attempt("isolated launcher service channel") { previous.service.retire() }
            }
            AcquisitionState.Claimed,
            AcquisitionState.Closed,
            -> Unit
        }
        cleanup.outcome().failureOrNull()?.let { throw it }
    }
}

internal data class PortalIsolatedLaunchClaim(
    val handle: IsolatedPortalWorkerLaunch,
    val workerSocket: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
)
