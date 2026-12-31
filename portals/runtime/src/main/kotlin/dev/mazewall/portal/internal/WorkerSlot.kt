package dev.mazewall.portal.internal

import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.fd.Retireable
import dev.mazewall.platform.socket.PrivateUnixEndpoint
import dev.mazewall.portal.PortalWorkerLifecycle
import dev.mazewall.portal.spi.PortalChannel
import java.nio.file.Path
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.locks.ReentrantLock

private val nextWorkerEpoch = AtomicInteger(1)

internal data class AcquiredWorker(
    val slot: WorkerSlot,
    val startedLifecycle: PortalWorkerLifecycle,
)

internal data class DirectWorkerResources(
    val endpoint: PrivateUnixEndpoint?,
    val cgroup: PortalCgroupHandle?,
    val audit: PortalAuditSession?,
    val scratchDir: Path? = null,
    val nativeLibDir: Path? = null,
    val devEndpoint: Retireable? = null,
)

internal class WorkerSlot(
    val process: PortalWorkerLaunchHandle,
    val channel: PortalBrokerTransport,
    server: BrokerServerTarget?,
    val pump: PortalWorkerOutput,
    val direct: DirectWorkerResources?,
    val workerEpoch: Int = nextWorkerEpoch.getAndIncrement(),
) {
    internal constructor(
        process: PortalWorkerLaunchHandle,
        channel: PortalChannel,
        server: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>?,
        pump: PortalWorkerOutput,
        direct: DirectWorkerResources?,
        workerEpoch: Int = nextWorkerEpoch.getAndIncrement(),
    ) : this(
        process = process,
        channel = PortalBrokerTransport.LinuxFfm(channel),
        server = server?.let(BrokerServerTarget::LinuxFfm),
        pump = pump,
        direct = direct,
        workerEpoch = workerEpoch,
    )

    val retirementLock = ReentrantLock()
    val retired = java.util.concurrent.CompletableFuture<Unit>()

    // Guarded by retirementLock. A completed retry still owes the original failure to the call.
    var retirementFailure: Throwable? = null
    val crash = SlotCrashState()
    val retirement = WorkerRetirementTracker(
        channel = ResourceSlot.Live(ChannelTarget.Bound(channel)),
        server = server?.let { ResourceSlot.Live(it) } ?: ResourceSlot.Retired,
        process = ProcessLifecycle.Running(process),
        cgroup = direct?.cgroup?.let { ResourceSlot.Live(it) } ?: ResourceSlot.Retired,
        pump = ResourceSlot.Live(pump),
    )
    val fullyRetired: Boolean
        get() = retirement.allRetired
}
