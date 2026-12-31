package dev.mazewall.platform.seccomp.daemon

import dev.mazewall.ffi.networking.SeccompConnection
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.lifecycle.MazewallInternal

@MazewallInternal
public sealed interface SeccompAdmissionState {
    public val socketOrNull: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>?
        get() =
            when (this) {
                Reserved -> null
                is Bound -> socket
                is QueuedRetirement -> socket
                is Starting -> socket
                is Running -> socket
            }

    public val currentOrNull: SeccompConnection?
        get() =
            when (this) {
                is QueuedRetirement -> current
                is Running -> current
                Reserved, is Bound, is Starting -> null
            }

    public val sessionOrNull: SeccompSessionHandler?
        get() = (this as? Running)?.session

    public val isSocketUnknown: Boolean
        get() =
            when (this) {
                is QueuedRetirement -> socketUnknown
                is Running -> socketUnknown
                Reserved, is Bound, is Starting -> false
            }

    public val isRetirementComplete: Boolean
        get() =
            when (this) {
                is Running -> retirement is SessionRetirement.Complete
                Reserved, is Bound, is Starting, is QueuedRetirement -> true
            }

    public fun withSocketUnknown(): SeccompAdmissionState =
        when (this) {
            Reserved -> Reserved
            is Bound -> QueuedRetirement(socket, socketUnknown = true)
            is Starting -> QueuedRetirement(socket, socketUnknown = true)
            is QueuedRetirement -> copy(socketUnknown = true)
            is Running -> copy(socketUnknown = true)
        }

    public data object Reserved : SeccompAdmissionState

    public data class Bound(
        val socket: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
    ) : SeccompAdmissionState

    public data class QueuedRetirement(
        val socket: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        val current: SeccompConnection? = null,
        val socketUnknown: Boolean = false,
    ) : SeccompAdmissionState

    public data class Starting(
        val socket: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
    ) : SeccompAdmissionState

    public data class Running(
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
@MazewallInternal
public class SeccompAdmissionRecord(
    public var state: SeccompAdmissionState = SeccompAdmissionState.Reserved,
) {
    public val socketOrNull: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>?
        get() = state.socketOrNull

    public val currentOrNull: SeccompConnection?
        get() = state.currentOrNull

    public val sessionOrNull: SeccompSessionHandler?
        get() = state.sessionOrNull
}
