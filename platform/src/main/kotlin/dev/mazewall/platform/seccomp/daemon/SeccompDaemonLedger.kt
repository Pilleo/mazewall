package dev.mazewall.platform.seccomp.daemon

import dev.mazewall.ffi.networking.SeccompConnection
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole

internal sealed interface DaemonAdmissionState {
    val records: List<SeccompAdmissionRecord>

    val isClosed: Boolean

    data class Open(
        override val records: List<SeccompAdmissionRecord> = emptyList(),
    ) : DaemonAdmissionState {
        override val isClosed: Boolean = false
    }

    data class Closed(
        override val records: List<SeccompAdmissionRecord>,
    ) : DaemonAdmissionState {
        override val isClosed: Boolean = true
    }

    fun close(): DaemonAdmissionState = Closed(records)

    fun withAdded(record: SeccompAdmissionRecord): DaemonAdmissionState =
        when (this) {
            is Open -> Open(records + record)
            is Closed -> Closed(records + record)
        }

    fun without(predicate: (SeccompAdmissionRecord) -> Boolean): DaemonAdmissionState =
        when (this) {
            is Open -> Open(records.filterNot(predicate))
            is Closed -> Closed(records.filterNot(predicate))
        }
}

internal data class DaemonCleanupSnapshot(
    val incompleteConnections: List<SeccompConnection> = emptyList(),
    val failedServerCloses: List<FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>> = emptyList(),
    val cleanupFailures: List<Exception> = emptyList(),
) {
    fun addConnection(connection: SeccompConnection): DaemonCleanupSnapshot =
        if (incompleteConnections.any { it === connection }) this else copy(incompleteConnections = incompleteConnections + connection)

    fun removeConnection(connection: SeccompConnection): DaemonCleanupSnapshot = copy(incompleteConnections = incompleteConnections.filterNot { it === connection })

    fun addFailedServer(server: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>): DaemonCleanupSnapshot =
        if (failedServerCloses.any { it === server }) this else copy(failedServerCloses = failedServerCloses + server)

    fun removeFailedServer(server: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>): DaemonCleanupSnapshot =
        copy(failedServerCloses = failedServerCloses.filterNot { it === server })

    fun addFailure(failure: Exception): DaemonCleanupSnapshot = if (cleanupFailures.any { it === failure }) this else copy(cleanupFailures = cleanupFailures + failure)

    fun isEmpty(): Boolean = incompleteConnections.isEmpty() && failedServerCloses.isEmpty() && cleanupFailures.isEmpty()
}
