package io.mazewall.enforcer.internal.supervisor

import io.mazewall.ffi.memory.ManagedSegment
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.platform.fd.ResourceRetirement
import io.mazewall.platform.fd.Retireable
import io.mazewall.platform.lifecycle.Deadline
import io.mazewall.platform.lifecycle.Tid
import io.mazewall.platform.seccomp.SeccompNotification
import io.mazewall.platform.seccomp.daemon.NotificationProgress
import io.mazewall.platform.seccomp.daemon.NotificationWork

/** Reactor-owned notification leases; a listener's retirement disposes all of its work. */
internal class SupervisorNotificationSession(
    private val admission: SupervisorAdmission,
    private val replies: SupervisorReplyInterpreter,
    private val authority: (
        context(NativeArena)
        (SeccompNotification, ManagedSegment, Deadline) -> NotificationWork
    ),
) : Retireable {
    private val active = mutableSetOf<NotificationWork>()
    private var closed = false

    context(arena: NativeArena)
    fun begin(
        notification: SeccompNotification,
        response: ManagedSegment,
        deadline: Deadline,
    ): NotificationWork {
        check(!closed) { "Supervisor notification session is closed" }
        val capacity = admission.acquire(Tid(notification.pid))
        if (capacity == null) {
            // SUPPRESSION-RATIONALE: [ownership-transfer] Returned NotificationWork is owned and closed by the session handler.
            @Suppress("MissingUseCall")
            return object : NotificationWork {
                context(arena: NativeArena)
                override fun poll(): NotificationProgress = NotificationProgress.Ready({ replies.rejectOverload(SupervisorReplyContext(notification.id, response)) })
            }
        }
        var createdDelegate: NotificationWork? = null
        return io.mazewall.platform.fd.ResourceRetirement.runWithRollback(
            action = {
                val delegate = authority(notification, response, deadline).also { createdDelegate = it }
                // SUPPRESSION-RATIONALE: [ownership-transfer] Returned NotificationWork is owned and closed by the session handler.
                @Suppress("MissingUseCall")
                object : NotificationWork {
                    private var retired = false

                    override fun bindCompletionWakeup(wakeup: io.mazewall.platform.seccomp.daemon.NotificationCompletionWakeup) {
                        delegate.bindCompletionWakeup(wakeup)
                    }

                    context(arena: NativeArena)
                    override fun poll(): NotificationProgress = delegate.poll()

                    override fun retire() {
                        if (retired) return
                        retired = true
                        val cleanup = ResourceRetirement()
                        cleanup.attempt { delegate.retire() }
                        cleanup.attempt { capacity.close() }
                        active -= this
                        cleanup.finish()
                    }
                }.also { active += it }
            },
            rollback = {
                val cleanup = ResourceRetirement()
                cleanup.attempt { createdDelegate?.retire() }
                cleanup.attempt { capacity.close() }
                cleanup.finish()
            },
        )
    }

    override fun retire() {
        closed = true
        val cleanup = ResourceRetirement()
        active.toList().forEach { work -> cleanup.attempt { work.retire() } }
        cleanup.finish()
    }
}
