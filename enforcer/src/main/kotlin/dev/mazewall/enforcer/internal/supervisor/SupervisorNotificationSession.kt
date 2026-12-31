package dev.mazewall.enforcer.internal.supervisor

import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.platform.fd.ResourceRetirement
import dev.mazewall.platform.fd.Retireable
import dev.mazewall.platform.lifecycle.Deadline
import dev.mazewall.platform.lifecycle.Tid
import dev.mazewall.platform.seccomp.SeccompNotification
import dev.mazewall.platform.seccomp.daemon.NotificationProgress
import dev.mazewall.platform.seccomp.daemon.NotificationWork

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
            return object : NotificationWork {
                context(arena: NativeArena)
                override fun poll(): NotificationProgress = NotificationProgress.Ready({ replies.rejectOverload(SupervisorReplyContext(notification.id, response)) })
            }
        }
        var createdDelegate: NotificationWork? = null
        return dev.mazewall.platform.fd.ResourceRetirement.runWithRollback(
            action = {
                val delegate = authority(notification, response, deadline).also { createdDelegate = it }
                object : NotificationWork {
                    private var retired = false

                    override fun bindCompletionWakeup(wakeup: dev.mazewall.platform.seccomp.daemon.NotificationCompletionWakeup) {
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
