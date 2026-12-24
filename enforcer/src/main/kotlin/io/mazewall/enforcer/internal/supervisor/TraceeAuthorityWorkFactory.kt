package io.mazewall.enforcer.internal.supervisor

import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.memory.ManagedSegment
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.platform.lifecycle.Deadline
import io.mazewall.platform.seccomp.SeccompNotification
import io.mazewall.platform.seccomp.UserNotifReplyResult
import io.mazewall.platform.seccomp.daemon.NotifResult
import io.mazewall.platform.seccomp.daemon.NotificationProgress
import io.mazewall.platform.seccomp.daemon.NotificationWork
import io.mazewall.platform.syscall.Arch

/** Listener-bound authority jobs share daemon capacity and retain only that listener's reply interpreter. */
internal class TraceeAuthorityWorkFactory(
    private val helpers: SocketHelperPool,
    private val roots: List<String>,
    private val exchange: JvmVerdictExchange,
    private val replies: SupervisorReplyInterpreter,
    private val reportUncaught: (Throwable) -> Unit,
) {
    context(arena: NativeArena)
    fun begin(
        notification: SeccompNotification,
        response: ManagedSegment,
        deadline: Deadline,
    ): NotificationWork {
        val preRead = replies.validatePreRead(notification.id)
        if (preRead == null) {
            // SUPPRESSION-RATIONALE: [ownership-transfer] Returned NotificationWork is owned and retired by the session handler.
            @Suppress("MissingUseCall")
            return object : NotificationWork {
                context(arena: NativeArena)
                override fun poll(): NotificationProgress =
                    NotificationProgress.Ready(
                        reply = {
                            when (
                                val outcome =
                                    replies.execute(
                                        SupervisorReplyEffect.Error(NativeConstants.ENOENT),
                                        SupervisorReplyContext(notification.id, response),
                                    )
                            ) {
                                ReplyExecutionResult.ReplySucceeded -> UserNotifReplyResult.Sent
                                is ReplyExecutionResult.ReplyFailed -> outcome.outcome
                            }
                        },
                        result = NotifResult.TERMINATE,
                    )
            }
        }
        val _ = Arch.fromAudit(notification.arch)
        val session = helpers.session()
        return io.mazewall.platform.fd.ResourceRetirement.runWithRollback(
            action = {
                TraceeAuthorityNotificationWork(
                    notification,
                    response,
                    deadline,
                    roots,
                    session,
                    exchange,
                    replies,
                    preRead,
                    reportUncaught,
                )
            },
            rollback = session::cancel,
        )
    }
}
