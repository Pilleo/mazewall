package dev.mazewall.enforcer.internal.supervisor

import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.platform.lifecycle.NewFdFlags
import dev.mazewall.platform.seccomp.UserNotifReplyResult

/** Terminal intent. Only the reply interpreter may turn one of these values into a kernel reply. */
internal sealed interface SupervisorReplyEffect {
    data object Continue : SupervisorReplyEffect

    data class Value(
        val value: Long,
    ) : SupervisorReplyEffect

    data class Error(
        val errno: Int = NativeConstants.EPERM,
    ) : SupervisorReplyEffect

    data class AddFdAndReply(
        val descriptor: SupervisorOwnedFd,
        val flags: NewFdFlags,
    ) : SupervisorReplyEffect

    data class UnsupportedAuthority(
        val authority: UnsupportedTraceeAuthority,
    ) : SupervisorReplyEffect

    data class Recycle(
        val reason: String,
    ) : SupervisorReplyEffect
}

internal enum class UnsupportedTraceeAuthority {
    AcceptPeerMemory,
}

internal data class SupervisorReplyContext(
    val id: Long,
    val response: ManagedSegment,
)

/** A failed terminal operation is never retried with a different reply. */
internal sealed interface ReplyExecutionResult {
    data object ReplySucceeded : ReplyExecutionResult

    data class ReplyFailed(
        val cause: Throwable,
        val outcome: UserNotifReplyResult.NotSent,
    ) : ReplyExecutionResult {
        companion object {
            fun unconfirmed(cause: Throwable): ReplyFailed {
                val outcome = UserNotifReplyResult.Failed(NativeConstants.EIO, UserNotifReplyResult.Operation.SUPERVISOR)
                return ReplyFailed(cause, outcome)
            }
        }
    }
}
