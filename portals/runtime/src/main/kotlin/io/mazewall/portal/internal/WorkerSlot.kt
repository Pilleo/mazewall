package io.mazewall.portal.internal

import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.socket.PrivateUnixEndpoint
import io.mazewall.portal.PortalWorkerLifecycle
import io.mazewall.portal.spi.PortalChannel
import java.nio.file.Path
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.locks.ReentrantLock

private val nextWorkerEpoch = AtomicLong(1L)

internal data class AcquiredWorker(
    val slot: WorkerSlot,
    val startedLifecycle: PortalWorkerLifecycle,
)

internal data class DirectWorkerResources(
    val endpoint: PrivateUnixEndpoint,
    val cgroup: PortalCgroupHandle?,
    val audit: PortalAuditSession?,
    val scratchDir: Path? = null,
    val nativeLibDir: Path? = null,
)

internal class WorkerSlot(
    val process: PortalWorkerLaunchHandle,
    val channel: PortalChannel,
    server: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>?,
    val pump: PortalWorkerOutput,
    val direct: DirectWorkerResources?,
    val workerEpoch: Long = nextWorkerEpoch.getAndIncrement(),
) {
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
