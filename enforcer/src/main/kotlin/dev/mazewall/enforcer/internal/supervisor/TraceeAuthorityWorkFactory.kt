package dev.mazewall.enforcer.internal.supervisor

import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.platform.lifecycle.Deadline
import dev.mazewall.platform.seccomp.SeccompNotification
import dev.mazewall.platform.seccomp.UserNotifReplyResult
import dev.mazewall.platform.seccomp.daemon.NotifResult
import dev.mazewall.platform.seccomp.daemon.NotificationProgress
import dev.mazewall.platform.seccomp.daemon.NotificationWork
import dev.mazewall.platform.syscall.Arch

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
        return dev.mazewall.platform.fd.ResourceRetirement.runWithRollback(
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
