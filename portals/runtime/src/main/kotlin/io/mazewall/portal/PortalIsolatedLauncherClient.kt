package io.mazewall.portal

import io.mazewall.ffi.networking.UnixPeerCredentials
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.lifecycle.Deadline
import io.mazewall.platform.socket.RealSocketManager
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.atomic.AtomicBoolean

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
    @Suppress("TooGenericExceptionCaught") // Startup is transactional; preserve the primary failure while retiring every acquired owner.
    fun acquire(
        endpoint: PortalIsolatedLauncherEndpoint,
        request: PortalIsolatedLaunchRequest,
        deadline: Deadline = Deadline.afterMillis(request.startupTimeoutMs),
    ): PortalIsolatedLaunchAcquisition {
        require(Files.exists(endpoint.socketPath)) { "isolated launcher socket is absent" }
        val socket = RealSocketManager.connect(endpoint.socketPath.toString())
        var channel: PortalChannel? = null
        var worker: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>? = null
        try {
            val peer = UnixPeerCredentials.observe(LinuxNative, socket)
            require(peer.uid == endpoint.expectedUid && peer.gid == endpoint.expectedGid) {
                "isolated launcher peer credentials do not match configuration"
            }
            channel =
                PortalChannel(
                    socket,
                    RealSocketManager,
                    sendPayloadLimit = MAX_REQUEST_BYTES,
                    receivePayloadLimit = MAX_RECEIPT_BYTES,
                    capabilityLimit = 0,
                )
            channel.send(
                PortalFrame(
                    PortalKind.Request,
                    0,
                    PortalIsolatedLaunchRequest.METHOD,
                    request.encode(),
                    0,
                ),
                deadline,
            )
            val response = channel.receive(deadline).first
            require(
                response.kind == PortalKind.Response &&
                    response.requestId == 0 &&
                    response.method == PortalIsolatedLaunchReceipt.METHOD &&
                    response.fdCount == 0,
            ) { "invalid isolated launcher response" }
            val receipt = PortalIsolatedLaunchReceipt.decode(response.payload.copyToByteArray(), request)
            worker =
                channel.receiveDescriptor(
                    FileDescriptorRole.UnixSocket,
                    deadline,
                )
            return PortalIsolatedLaunchAcquisition(receipt, channel, worker)
        } catch (failure: Throwable) {
            val retirement = io.mazewall.platform.fd
                .ResourceRetirement()
            retirement.record(failure)
            worker?.let { fd -> retirement.attempt { RealSocketManager.close(fd) } }
            if (channel != null) {
                retirement.attempt { channel.close() }
            } else {
                retirement.attempt { RealSocketManager.close(socket) }
            }
            retirement.finish()
            throw failure
        }
    }

    private const val MAX_REQUEST_BYTES = 672
    private const val MAX_RECEIPT_BYTES = 512
}

internal class PortalIsolatedLaunchAcquisition(
    val receipt: PortalIsolatedLaunchReceipt,
    private var service: PortalChannel?,
    private var worker: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>?,
) : AutoCloseable {
    private val closed = AtomicBoolean()

    fun workerChannel(): PortalChannel {
        check(!closed.get()) { "isolated launch acquisition is closed" }
        return PortalChannel(checkNotNull(worker) { "worker channel already transferred" }).also {
            worker = null
        }
    }

    fun claimLaunch(): PortalIsolatedLaunchClaim {
        check(!closed.get()) { "isolated launch acquisition is closed" }
        val claimedWorker = checkNotNull(worker) { "worker channel already transferred" }
        val claimedService = checkNotNull(service) { "service channel already transferred" }
        worker = null
        service = null
        return PortalIsolatedLaunchClaim(
            IsolatedPortalWorkerLaunch(receipt, claimedService),
            claimedWorker,
        )
    }

    @Suppress("TooGenericExceptionCaught") // Close must attempt both independent owners and retain both failures.
    override fun close() {
        if (!closed.compareAndSet(false, true)) return
        var failure: Throwable? = null
        worker?.let {
            try {
                RealSocketManager.close(it)
            } catch (cleanup: Throwable) {
                failure = cleanup
            }
            worker = null
        }
        try {
            service?.close()
            service = null
        } catch (cleanup: Throwable) {
            failure?.addSuppressed(cleanup) ?: run { failure = cleanup }
        }
        failure?.let { throw it }
    }
}

internal data class PortalIsolatedLaunchClaim(
    val handle: IsolatedPortalWorkerLaunch,
    val workerSocket: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
)
