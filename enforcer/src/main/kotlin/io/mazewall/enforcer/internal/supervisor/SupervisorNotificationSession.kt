package io.mazewall.enforcer.internal.supervisor

import io.mazewall.ffi.memory.ManagedSegment
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.platform.engine.NativeEngine
import io.mazewall.platform.fd.Retireable
import io.mazewall.platform.lifecycle.Deadline
import io.mazewall.platform.lifecycle.Tid
import io.mazewall.platform.seccomp.SeccompNotification
import io.mazewall.platform.seccomp.daemon.NotificationProgress
import io.mazewall.platform.seccomp.daemon.NotificationWork

/** Reactor-owned notification leases; a listener's retirement disposes all of its work. */
internal class SupervisorNotificationSession(
    private val admission: SupervisorAdmission,
    private val engine: NativeEngine,
    private val descriptors: TraceeDescriptorImporter,
    private val helpers: SocketHelperPool,
    private val preparation: SupervisorRoutePreparation,
    private val exchange: JvmVerdictExchange,
    private val replies: SupervisorReplyInterpreter,
    private val reportUncaught: (Throwable) -> Unit,
    private val authority: (
        context(NativeArena)
        (SeccompNotification, ManagedSegment, Deadline) -> NotificationWork
    )? = null,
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
        var acquired: SupervisorRouteDispatcher? = null
        var createdDelegate: NotificationWork? = null
        return io.mazewall.platform.fd.ResourceRetirement.runWithRollback(
            action = {
                val delegate = if (authority != null) {
                    authority(notification, response, deadline)
                } else {
                    val dispatcher = SupervisorRouteDispatcher(engine, descriptors, helpers).also { acquired = it }
                    SupervisorNotificationWork(notification, response, deadline, preparation, exchange, dispatcher, replies, reportUncaught)
                }.also { createdDelegate = it }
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
                        val cleanup = SocketCleanup()
                        cleanup.attempt { delegate.retire() }
                        cleanup.attempt { acquired?.cancel() }
                        cleanup.attempt { capacity.close() }
                        active -= this
                        cleanup.rethrow()
                    }
                }.also { active += it }
            },
            rollback = {
                val cleanup = SocketCleanup()
                cleanup.attempt { createdDelegate?.retire() }
                cleanup.attempt { acquired?.cancel() }
                cleanup.attempt { capacity.close() }
                cleanup.rethrow()
            },
        )
    }

    override fun retire() {
        closed = true
        val cleanup = SocketCleanup()
        active.toList().forEach { work -> cleanup.attempt { work.retire() } }
        cleanup.rethrow()
    }
}
