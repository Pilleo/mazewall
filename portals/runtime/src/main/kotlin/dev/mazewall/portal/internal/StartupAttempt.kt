package dev.mazewall.portal.internal

import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.fd.Retireable
import dev.mazewall.platform.socket.PrivateUnixEndpoint
import dev.mazewall.portal.PortalScratchPolicy
import dev.mazewall.portal.PortalWorkerProfile
import dev.mazewall.portal.spi.PortalChannel
import java.nio.file.Files
import java.nio.file.Path
import java.util.UUID
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

internal sealed interface AttemptPhase {
    data class Acquiring(
        val retirementRequested: Boolean = false,
    ) : AttemptPhase

    data object Retiring : AttemptPhase

    data object Transferred : AttemptPhase
}

internal class StartupAttempt(
    val endpoint: PrivateUnixEndpoint?,
    val devEndpoint: Retireable? = null,
) {
    private data class AttemptResources(
        val audit: PortalAuditSession? = null,
        val auditCanary: Path? = null,
        val landlockCanary: Path? = null,
        val scratchDir: Path? = null,
        val nativeLibDir: Path? = null,
        val processOutput: java.io.InputStream? = null,
        val diagnosticsPump: PortalWorkerOutput? = null,
    )

    val retirementLock = ReentrantLock()
    val retirement = WorkerRetirementTracker()
    var phase: AttemptPhase = AttemptPhase.Acquiring()
        private set
    private var resources = AttemptResources()

    val audit: PortalAuditSession? get() = resources.audit
    val auditCanary: Path? get() = resources.auditCanary
    val landlockCanary: Path? get() = resources.landlockCanary
    val scratchDir: Path? get() = resources.scratchDir
    val nativeLibDir: Path? get() = resources.nativeLibDir
    val processOutput: java.io.InputStream? get() = resources.processOutput

    val endpointRetired: Boolean
        get() = retirement.endpointRetired
    val fullyRetired: Boolean
        get() = phase is AttemptPhase.Retiring && retirement.allRetired

    fun attachServer(server: BrokerServerTarget?) {
        retirementLock.withLock {
            if (server != null) retirement.attachServer(ResourceSlot.Live(server))
        }
    }

    fun attachServer(server: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>?) {
        attachServer(server?.let(BrokerServerTarget::LinuxFfm))
    }

    fun attachProcess(process: PortalWorkerLaunchHandle) {
        retirementLock.withLock {
            resources = resources.copy(processOutput = process.output)
            retirement.attachProcess(ProcessLifecycle.Running(process))
        }
    }

    fun attachPump(pump: PortalWorkerOutput) {
        retirementLock.withLock {
            resources = resources.copy(diagnosticsPump = pump)
            retirement.attachPump(ResourceSlot.Live(pump))
        }
    }

    fun attachPeer(peer: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>) {
        retirementLock.withLock { retirement.attachChannel(ResourceSlot.Live(ChannelTarget.Peer(peer))) }
    }

    fun upgradePeerToChannel(transport: PortalBrokerTransport) {
        retirementLock.withLock { retirement.attachChannel(ResourceSlot.Live(ChannelTarget.Bound(transport))) }
    }

    fun upgradePeerToChannel(channel: PortalChannel) {
        upgradePeerToChannel(PortalBrokerTransport.LinuxFfm(channel))
    }

    fun attachAudit(session: PortalAuditSession) {
        retirementLock.withLock { resources = resources.copy(audit = session) }
    }

    fun attachNativeLibDir(dir: Path) {
        retirementLock.withLock { resources = resources.copy(nativeLibDir = dir) }
    }

    fun requestRetirement() {
        val current = phase
        if (current is AttemptPhase.Acquiring && !current.retirementRequested) {
            phase = AttemptPhase.Acquiring(retirementRequested = true)
        }
    }

    fun finishAcquisition() {
        retirementLock.withLock {
            if (phase is AttemptPhase.Acquiring) phase = AttemptPhase.Retiring
        }
    }

    fun tryTransfer(
        active: () -> Boolean,
        onTransfer: () -> Unit,
    ) {
        retirementLock.withLock {
            val current = phase
            check(active() && current is AttemptPhase.Acquiring && !current.retirementRequested) {
                "portal worker acquisition cancelled before publication"
            }
            phase = AttemptPhase.Retiring
            onTransfer()
            phase = AttemptPhase.Transferred
        }
    }

    fun pumpSnapshot(): PortalWorkerDiagnostics? = resources.diagnosticsPump?.snapshot()

    internal fun attachAuditCanaryForTest(path: Path) {
        retirementLock.withLock { resources = resources.copy(auditCanary = path) }
    }

    fun createAuditCanary(
        monitor: PortalAuditMonitor?,
        instanceId: UUID,
    ): Path? =
        monitor?.let {
            val owner = checkNotNull(endpoint) { "audit canary requires a broker-owned endpoint" }
            Files.createFile(owner.dir.resolve("audit-$instanceId")).also { path ->
                retirementLock.withLock { resources = resources.copy(auditCanary = path) }
            }
        }

    fun createLandlockCanary(instanceId: UUID): Path {
        val owner = checkNotNull(endpoint) { "landlock canary requires a broker-owned endpoint" }
        return Files.createFile(owner.dir.resolve("landlock-$instanceId")).also { path ->
            retirementLock.withLock { resources = resources.copy(landlockCanary = path) }
        }
    }

    fun createScratchDir(
        policy: PortalScratchPolicy.EphemeralDir,
        endpoint: PrivateUnixEndpoint,
        requireNoExecMount: Boolean = false,
    ): Path =
        PortalScratchDirectory.create(policy, endpoint, requireNoExecMount = requireNoExecMount) { realDir ->
            retirementLock.withLock { resources = resources.copy(scratchDir = realDir) }
        }

    fun attachCgroup(
        controller: PortalCgroupController,
        root: Path?,
        pid: Long,
        profile: PortalWorkerProfile,
    ): PortalCgroupHandle? {
        val attached = controller.attachRequired(root, pid, profile)
        // Retain ownership before verification so rejection can reap the worker and remove its group.
        retirementLock.withLock {
            if (attached != null) retirement.attachCgroup(ResourceSlot.Live(attached))
        }
        profile.maxTasks?.let { controller.verifyTaskCount(checkNotNull(attached), it) }
        return attached
    }
}
