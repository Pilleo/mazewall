package io.mazewall.portal.internal

import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.fd.ResourceRetirement
import io.mazewall.platform.fd.Retireable
import io.mazewall.platform.lifecycle.Deadline
import io.mazewall.platform.socket.PrivateUnixEndpoint
import io.mazewall.platform.socket.SocketManager
import java.io.InputStream
import java.nio.file.Files
import java.nio.file.Path

internal object WorkerResourceRetirement {
    private const val PUMP_CLOSE_REWAIT_MILLIS = 250L

    fun retireChannel(
        cleanup: ResourceRetirement,
        resource: String,
        action: () -> Unit,
        failures: MutableList<BrokerCleanupFailure>? = null,
        markRetired: () -> Unit,
    ) {
        attemptInterruptibleRetirement(cleanup, resource, failures) {
            terminalClose(action, markRetired)
        }
    }

    fun retireServer(
        cleanup: ResourceRetirement,
        resource: String,
        sockets: SocketManager,
        server: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        failures: MutableList<BrokerCleanupFailure>? = null,
        markRetired: () -> Unit,
    ) {
        cleanup.attemptStep(resource, failures) { terminalClose({ sockets.close(server) }, markRetired) }
    }

    fun retireCgroup(
        cleanup: ResourceRetirement,
        resource: String,
        controller: PortalCgroupController,
        cgroup: PortalCgroupHandle?,
        failures: MutableList<BrokerCleanupFailure>? = null,
        markRetired: () -> Unit,
    ) {
        cleanup.attemptStep(resource, failures) {
            cgroup?.let(controller::release)
            markRetired()
        }
    }

    fun retirePump(
        cleanup: ResourceRetirement,
        label: String,
        output: InputStream?,
        pump: PortalWorkerOutput,
        deadline: Deadline?,
        unstoppedMessage: () -> String,
        failures: MutableList<BrokerCleanupFailure>? = null,
        markRetired: (Boolean) -> Unit,
    ) {
        var stopped = false
        try {
            attemptInterruptibleRetirement(cleanup, "$label pump", failures) {
                stopped = awaitOutputPump(pump.thread, deadline)
            }
        } finally {
            output?.let { stream -> cleanup.attemptStep("$label stream", failures) { stream.close() } }
        }
        if (!stopped && output != null && !Thread.currentThread().isInterrupted) {
            attemptInterruptibleRetirement(cleanup, "$label pump", failures) {
                stopped = awaitOutputPump(pump.thread, Deadline.afterMillis(PUMP_CLOSE_REWAIT_MILLIS))
            }
        }
        attemptInterruptibleRetirement(cleanup, "$label pump", failures) {
            markRetired(checkRetiredOrInterrupted(stopped, unstoppedMessage))
        }
    }

    fun retireEndpointResources(
        cleanup: ResourceRetirement,
        label: String,
        audit: Retireable?,
        auditCanary: Path?,
        landlockCanary: Path?,
        endpoint: PrivateUnixEndpoint?,
        scratchDir: Path? = null,
        nativeLibDir: Path? = null,
        failures: MutableList<BrokerCleanupFailure>? = null,
    ): Boolean {
        val steps =
            listOf(
                retireOptional(cleanup, "$label audit session", audit, failures, Retireable::retire),
                retireOptional(cleanup, "$label audit canary", auditCanary, failures) { val _ = Files.deleteIfExists(it) },
                retireOptional(cleanup, "$label landlock canary", landlockCanary, failures) { val _ = Files.deleteIfExists(it) },
                retireOptional(cleanup, "$label scratch dir", scratchDir, failures, PortalScratchDirectory::deleteNoFollow),
                retireOptional(cleanup, "$label native lib dir", nativeLibDir, failures, PortalNativeLibraryBundle::deleteStagedDir),
                retireOptional(cleanup, "$label endpoint", endpoint, failures, PrivateUnixEndpoint::retire),
            )
        return steps.all { it }
    }

    private fun <T : Any> retireOptional(
        cleanup: ResourceRetirement,
        stepLabel: String,
        resource: T?,
        failures: MutableList<BrokerCleanupFailure>?,
        action: (T) -> Unit,
    ): Boolean {
        if (resource == null) return true
        var done = false
        cleanup.attemptStep(stepLabel, failures) {
            action(resource)
            done = true
        }
        return done
    }
}
