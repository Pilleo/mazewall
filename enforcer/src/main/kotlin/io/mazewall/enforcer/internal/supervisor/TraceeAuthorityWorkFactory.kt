package io.mazewall.enforcer.internal.supervisor

import io.mazewall.ffi.memory.ManagedSegment
import io.mazewall.platform.lifecycle.Deadline
import io.mazewall.platform.seccomp.SeccompNotification
import io.mazewall.platform.seccomp.daemon.NotificationWork

/** Listener-bound authority jobs share daemon capacity and retain only that listener's reply interpreter. */
internal class TraceeAuthorityWorkFactory(
    private val helpers: SocketHelperPool,
    private val roots: List<String>,
    private val exchange: JvmVerdictExchange,
    private val replies: SupervisorReplyInterpreter,
    private val reportUncaught: (Throwable) -> Unit,
) {
    fun begin(
        notification: SeccompNotification,
        response: ManagedSegment,
        deadline: Deadline,
    ): NotificationWork {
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
                    { replies.isNotificationValid(notification.id) },
                    reportUncaught,
                )
            },
            rollback = session::cancel,
        )
    }
}
