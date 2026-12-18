package io.mazewall.portal

import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.fd.NativeCloseFailure

private sealed interface HandoffState {
    val producerDone: Boolean

    data class AwaitingPublish(
        override val producerDone: Boolean = false,
    ) : HandoffState

    data class Ready(
        val descriptor: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        override val producerDone: Boolean = false,
    ) : HandoffState

    data class Claimed(
        override val producerDone: Boolean = false,
    ) : HandoffState

    data class CancelledAwaiting(
        override val producerDone: Boolean = false,
    ) : HandoffState

    data class CancelledHolding(
        val descriptor: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        val retiring: Boolean = false,
        override val producerDone: Boolean = false,
    ) : HandoffState

    data class CancelledSettled(
        override val producerDone: Boolean = false,
    ) : HandoffState
}

/** Owns an accepted descriptor until exactly one caller claims it or cancellation retires it. */
internal class AcceptedSocketHandoff(
    private val retire: (FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>) -> Unit,
) {
    private var state: HandoffState = HandoffState.AwaitingPublish()

    fun publish(accepted: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>) {
        val cancel = synchronized(this) {
            when (val current = state) {
                is HandoffState.AwaitingPublish -> {
                    state = HandoffState.Ready(accepted, current.producerDone)
                    false
                }
                is HandoffState.CancelledAwaiting -> {
                    state = HandoffState.CancelledHolding(accepted, retiring = false, producerDone = current.producerDone)
                    true
                }
                is HandoffState.Ready,
                is HandoffState.Claimed,
                is HandoffState.CancelledHolding,
                is HandoffState.CancelledSettled,
                -> error("accepted descriptor already published")
            }
        }
        if (cancel) retirePending()
    }

    fun claim(): FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>? =
        synchronized(this) {
            val current = state as? HandoffState.Ready ?: return null
            state = HandoffState.Claimed(current.producerDone)
            current.descriptor
        }

    fun cancel(): Boolean {
        synchronized(this) {
            when (val current = state) {
                is HandoffState.Claimed -> return true
                is HandoffState.AwaitingPublish -> state = HandoffState.CancelledAwaiting(current.producerDone)
                is HandoffState.Ready -> state = HandoffState.CancelledHolding(current.descriptor, retiring = false, producerDone = current.producerDone)
                is HandoffState.CancelledAwaiting, is HandoffState.CancelledHolding, is HandoffState.CancelledSettled -> Unit
            }
        }
        return retirePending()
    }

    fun completeProducer() {
        synchronized(this) {
            state = when (val current = state) {
                is HandoffState.AwaitingPublish -> current.copy(producerDone = true)
                is HandoffState.Ready -> current.copy(producerDone = true)
                is HandoffState.Claimed -> current.copy(producerDone = true)
                is HandoffState.CancelledAwaiting -> current.copy(producerDone = true)
                is HandoffState.CancelledHolding -> current.copy(producerDone = true)
                is HandoffState.CancelledSettled -> current.copy(producerDone = true)
            }
        }
    }

    val fullyRetired: Boolean
        get() = synchronized(this) {
            when (val current = state) {
                is HandoffState.Claimed -> true
                is HandoffState.CancelledAwaiting, is HandoffState.CancelledSettled -> current.producerDone
                is HandoffState.AwaitingPublish, is HandoffState.Ready, is HandoffState.CancelledHolding -> false
            }
        }

    private sealed interface PendingRetirement {
        data object None : PendingRetirement

        data object AlreadyRetiring : PendingRetirement

        data class Owned(
            val descriptor: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        ) : PendingRetirement
    }

    private fun claimPendingRetirement(): PendingRetirement =
        synchronized(this) {
            when (val current = state) {
                is HandoffState.CancelledHolding -> {
                    if (current.retiring) {
                        PendingRetirement.AlreadyRetiring
                    } else {
                        state = current.copy(retiring = true)
                        PendingRetirement.Owned(current.descriptor)
                    }
                }
                is HandoffState.AwaitingPublish,
                is HandoffState.Ready,
                is HandoffState.Claimed,
                is HandoffState.CancelledAwaiting,
                is HandoffState.CancelledSettled,
                -> PendingRetirement.None
            }
        }

    private fun completePendingRetirement(
        pending: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        failure: Throwable?,
    ) {
        synchronized(this) {
            val current = state
            if (current !is HandoffState.CancelledHolding || current.descriptor !== pending) return
            state = if (failure == null || failure is NativeCloseFailure) {
                HandoffState.CancelledSettled(current.producerDone)
            } else {
                current.copy(retiring = false)
            }
        }
    }

    private fun retirePending(): Boolean {
        val pending = when (val claim = claimPendingRetirement()) {
            PendingRetirement.AlreadyRetiring -> return false
            PendingRetirement.None -> return true
            is PendingRetirement.Owned -> claim.descriptor
        }

        // SUPPRESSION-RATIONALE: [cleanup-boundary] Record retirement failure before completing pending state and rethrowing.
        @Suppress("TooGenericExceptionCaught")
        val failure =
            try {
                retire(pending)
                null
            } catch (cause: Throwable) {
                cause
            }
        completePendingRetirement(pending, failure)
        if (failure != null) throw failure
        return true
    }
}
