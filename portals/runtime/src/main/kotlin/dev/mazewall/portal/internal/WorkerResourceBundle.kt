package dev.mazewall.portal.internal

import dev.mazewall.platform.fd.ResourceRetirement
import dev.mazewall.platform.fd.Retireable
import dev.mazewall.platform.lifecycle.Deadline
import dev.mazewall.platform.socket.PrivateUnixEndpoint
import dev.mazewall.platform.socket.SocketManager
import java.io.InputStream
import java.nio.file.Path
import java.util.logging.Level
import java.util.logging.Logger

/** Non-resource configuration for retiring a worker's 6 tracked lifecycle resources. */
internal data class WorkerRetirementSpec(
    val labelPrefix: String,
    val auditCanary: Path?,
    val landlockCanary: Path?,
    val scratchDir: Path?,
    val nativeLibDir: Path? = null,
    val finalizeAbsent: Boolean,
    val unreapedMessage: String,
    val unstoppedMessage: String,
)

/** Broker-wide manager handles used during worker resource retirement. */
internal class WorkerRetirementServices(
    val sockets: SocketManager,
    val cgroups: PortalCgroupController,
)

/**
 * Shared 6-resource retirement helper unifying [StartupRetirement] and [SlotDestroyer]
 * so worker channel, listener socket, OS process, cgroup, output pump, and endpoint/scratch
 * cleanup always follow the exact same fail-first sequence and error reporting.
 *
 * Uses a stateless object function rather than storing OS resource fields so ownership
 * stays strictly with [WorkerRetirementTracker] and [WorkerSlot]/[StartupAttempt].
 */
internal object WorkerResourceBundle {
    fun retireInto(
        tracker: WorkerRetirementTracker,
        cleanup: ResourceRetirement,
        services: WorkerRetirementServices,
        deadline: Deadline?,
        spec: WorkerRetirementSpec,
        output: InputStream?,
        audit: PortalAuditSession?,
        endpoint: PrivateUnixEndpoint?,
        devEndpoint: Retireable? = null,
        failures: MutableList<BrokerCleanupFailure>,
    ) {
        tracker.retireChannel(cleanup, "${spec.labelPrefix} channel", services.sockets, deadline, spec.finalizeAbsent, failures)
        tracker.retireServer(cleanup, "${spec.labelPrefix} listener socket", services.sockets, spec.finalizeAbsent, failures)
        tracker.retireProcess(
            cleanup = cleanup,
            label = "${spec.labelPrefix} process",
            deadline = deadline,
            unreapedMessage = { spec.unreapedMessage },
            finalizeAbsent = spec.finalizeAbsent,
            failures = failures,
        )
        tracker.retireCgroup(cleanup, "${spec.labelPrefix} cgroup", services.cgroups, spec.finalizeAbsent, failures)
        tracker.retirePump(
            cleanup = cleanup,
            label = "${spec.labelPrefix} output",
            output = output,
            deadline = deadline,
            unstoppedMessage = { spec.unstoppedMessage },
            finalizeAbsent = spec.finalizeAbsent,
            failures = failures,
        )
        tracker.retireEndpoint(
            cleanup = cleanup,
            spec = spec,
            audit = audit,
            endpoint = endpoint,
            devEndpoint = devEndpoint,
            failures = failures,
        )
    }

    fun logFailures(
        logger: Logger,
        failures: List<BrokerCleanupFailure>,
    ) {
        failures.forEach { failure ->
            logger.log(Level.WARNING, "failed to release ${failure.resource}", failure.cause)
        }
    }
}
