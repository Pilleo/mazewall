package io.mazewall.portal.internal

import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.fd.Retireable
import io.mazewall.platform.lifecycle.Deadline
import io.mazewall.platform.socket.PrivateUnixEndpoint
import io.mazewall.platform.socket.SocketManager
import io.mazewall.portal.spi.CleanupCollector
import java.io.InputStream
import java.nio.file.Files
import java.nio.file.Path

internal object WorkerResourceRetirement {
    private const val PUMP_CLOSE_REWAIT_MILLIS = 250L

    fun retireChannel(
        cleanup: CleanupCollector,
        resource: String,
        action: () -> Unit,
        markRetired: () -> Unit,
    ) {
        attemptInterruptibleRetirement(cleanup, resource) {
            terminalClose(action, markRetired)
        }
    }

    fun retireServer(
        cleanup: CleanupCollector,
        resource: String,
        sockets: SocketManager,
        server: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        markRetired: () -> Unit,
    ) {
        cleanup.attempt(resource) { terminalClose({ sockets.close(server) }, markRetired) }
    }

    fun retireCgroup(
        cleanup: CleanupCollector,
        resource: String,
        controller: PortalCgroupController,
        cgroup: PortalCgroupHandle?,
        markRetired: () -> Unit,
    ) {
        cleanup.attempt(resource) {
            cgroup?.let(controller::release)
            markRetired()
        }
    }

    fun retirePump(
        cleanup: CleanupCollector,
        label: String,
        output: InputStream?,
        pump: PortalWorkerOutput,
        deadline: Deadline?,
        unstoppedMessage: () -> String,
        markRetired: (Boolean) -> Unit,
    ) {
        var stopped = false
        try {
            attemptInterruptibleRetirement(cleanup, "$label pump") {
                stopped = awaitOutputPump(pump.thread, deadline)
            }
        } finally {
            output?.let { stream -> cleanup.attempt("$label stream") { stream.close() } }
        }
        if (!stopped && output != null && !Thread.currentThread().isInterrupted) {
            attemptInterruptibleRetirement(cleanup, "$label pump") {
                stopped = awaitOutputPump(pump.thread, Deadline.afterMillis(PUMP_CLOSE_REWAIT_MILLIS))
            }
        }
        attemptInterruptibleRetirement(cleanup, "$label pump") {
            markRetired(checkRetiredOrInterrupted(stopped, unstoppedMessage))
        }
    }

    fun retireEndpointResources(
        cleanup: CleanupCollector,
        label: String,
        audit: Retireable?,
        auditCanary: Path?,
        landlockCanary: Path?,
        endpoint: PrivateUnixEndpoint?,
    ): Boolean {
        fun retireStep(
            stepLabel: String,
            action: () -> Unit,
        ): Boolean {
            var done = false
            cleanup.attempt(stepLabel) {
                action()
                done = true
            }
            return done
        }

        val auditRetired = audit?.let { session -> retireStep("$label audit session") { session.retire() } } ?: true
        val auditCanaryRetired = auditCanary?.let { canary -> retireStep("$label audit canary") { val _ = Files.deleteIfExists(canary) } } ?: true
        val landlockCanaryRetired = landlockCanary?.let { canary -> retireStep("$label landlock canary") { val _ = Files.deleteIfExists(canary) } } ?: true
        val endpointRetired = endpoint?.let { owned -> retireStep("$label endpoint") { owned.retire() } } ?: true
        return auditRetired && auditCanaryRetired && landlockCanaryRetired && endpointRetired
    }
}
