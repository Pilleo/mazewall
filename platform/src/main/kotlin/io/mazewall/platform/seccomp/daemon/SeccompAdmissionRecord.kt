package io.mazewall.platform.seccomp.daemon

import io.mazewall.ffi.networking.SeccompConnection
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.FileDescriptorRole

internal sealed interface SeccompAdmissionState {
    val socketOrNull: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>?
        get() =
            when (this) {
                Reserved -> null
                is Bound -> socket
                is QueuedRetirement -> socket
                is Starting -> socket
                is Running -> socket
            }

    val currentOrNull: SeccompConnection?
        get() =
            when (this) {
                is QueuedRetirement -> current
                is Running -> current
                Reserved, is Bound, is Starting -> null
            }

    val sessionOrNull: SeccompSessionHandler?
        get() = (this as? Running)?.session

    val isSocketUnknown: Boolean
        get() =
            when (this) {
                is QueuedRetirement -> socketUnknown
                is Running -> socketUnknown
                Reserved, is Bound, is Starting -> false
            }

    val isRetirementComplete: Boolean
        get() =
            when (this) {
                is Running -> retirement is SessionRetirement.Complete
                Reserved, is Bound, is Starting, is QueuedRetirement -> true
            }

    fun withSocketUnknown(): SeccompAdmissionState =
        when (this) {
            Reserved -> Reserved
            is Bound -> QueuedRetirement(socket, socketUnknown = true)
            is Starting -> QueuedRetirement(socket, socketUnknown = true)
            is QueuedRetirement -> copy(socketUnknown = true)
            is Running -> copy(socketUnknown = true)
        }

    data object Reserved : SeccompAdmissionState

    data class Bound(
        val socket: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
    ) : SeccompAdmissionState

    data class QueuedRetirement(
        val socket: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        val current: SeccompConnection? = null,
        val socketUnknown: Boolean = false,
    ) : SeccompAdmissionState

    data class Starting(
        val socket: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
    ) : SeccompAdmissionState

    data class Running(
        val socket: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        val current: SeccompConnection,
        val reactor: Thread,
        val liveAdmission: LiveListenerAdmission? = null,
        val session: SeccompSessionHandler? = null,
        val retirement: SessionRetirement = SessionRetirement.Complete,
        val advancing: Boolean = false,
        val socketUnknown: Boolean = false,
    ) : SeccompAdmissionState
}

/** Identity-keyed slot (`===`) for tracking connection admission and retirement invariants. */
internal class SeccompAdmissionRecord(
    var state: SeccompAdmissionState = SeccompAdmissionState.Reserved,
) {
    val socketOrNull: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>?
        get() = state.socketOrNull

    val currentOrNull: SeccompConnection?
        get() = state.currentOrNull

    val sessionOrNull: SeccompSessionHandler?
        get() = state.sessionOrNull
}
