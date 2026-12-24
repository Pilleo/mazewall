package io.mazewall.enforcer.internal.supervisor

import io.mazewall.ffi.memory.ManagedSegment
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.platform.lifecycle.Deadline
import io.mazewall.platform.seccomp.NotifValidated
import io.mazewall.platform.seccomp.UserNotifReplyResult
import io.mazewall.platform.seccomp.daemon.ControlSocketExchange
import io.mazewall.platform.seccomp.daemon.NotifResult
import io.mazewall.platform.seccomp.daemon.NotificationProgress
import io.mazewall.platform.seccomp.daemon.NotificationWork
import java.util.concurrent.CompletableFuture

/** Existing routing decisions, with IPC and helper completion advanced only by the reactor. */
internal class SupervisorNotificationWork(
    private val notification: io.mazewall.platform.seccomp.SeccompNotification,
    private val response: ManagedSegment,
    private val deadline: Deadline,
    private val preparation: SupervisorRoutePreparation,
    private val exchange: JvmVerdictExchange,
    private val routes: SupervisorRouteDispatcher,
    private val replies: SupervisorReplyInterpreter,
    private val reportUncaught: (Throwable) -> Unit,
) : NotificationWork {
    private sealed interface Phase {
        data object Unstarted : Phase

        class AwaitVerdict(
            val route: PreparedSupervisorRoute,
            val control: ControlSocketExchange,
            val proof: NotifValidated.PostRead,
        ) : Phase

        class AwaitRoute(
            val future: CompletableFuture<SupervisorReplyEffect>,
            val proof: NotifValidated.PostRead,
        ) : Phase

        class AwaitSecureExec(
            val execWork: NotificationWork,
        ) : Phase

        class Ready(
            val handoff: SupervisorReplyHandoff,
        ) : Phase

        data object Closed : Phase
    }

    private var phase: Phase = Phase.Unstarted

    context(arena: NativeArena)
    override fun poll(): NotificationProgress =
        when (val current = phase) {
            Phase.Unstarted -> {
                val preRead = replies.validatePreRead(notification.id)
                    ?: return terminal(SupervisorReplyEffect.Error(io.mazewall.ffi.NativeConstants.ENOENT), NotifResult.TERMINATE)
                val route = preparation.prepare(notification, response, preRead)
                val postRead = replies.validatePostRead(preRead)
                    ?: return terminal(SupervisorReplyEffect.Error(io.mazewall.ffi.NativeConstants.ENOENT), NotifResult.TERMINATE)
                phase =
                    if (route.route == SupervisorRoute.AskJvm) {
                        Phase.AwaitVerdict(route, exchange.begin(route.context.request, deadline), postRead)
                    } else {
                        Phase.AwaitRoute(routes.execute(route.route, route.context, null), postRead)
                    }
                NotificationProgress.Await
            }
            is Phase.AwaitVerdict -> pollVerdict(current)
            is Phase.AwaitRoute -> pollRoute(current)
            is Phase.AwaitSecureExec -> current.execWork.poll()
            is Phase.Ready -> error("SupervisorNotificationWork already reached terminal Ready phase")
            Phase.Closed -> error("SupervisorNotificationWork is closed")
        }

    context(arena: NativeArena)
    private fun pollVerdict(current: Phase.AwaitVerdict): NotificationProgress {
        val bytes = current.control.poll() ?: return NotificationProgress.Await
        val postVerdict = replies.revalidate(current.proof)
            ?: return terminal(SupervisorReplyEffect.Error(io.mazewall.ffi.NativeConstants.ENOENT), NotifResult.TERMINATE)
        return when (val verdict = exchange.decode(current.route.context.request, bytes)) {
            is JvmExchangeResult.Verdict -> {
                phase = Phase.AwaitRoute(routes.execute(verdict.route, current.route.context, verdict.path), postVerdict)
                NotificationProgress.Await
            }
            is JvmExchangeResult.Timeout, is JvmExchangeResult.Malformed, is JvmExchangeResult.TransportFailed ->
                terminal(SupervisorReplyEffect.Error(), NotifResult.TERMINATE)
        }
    }

    context(arena: NativeArena)
    private fun pollRoute(current: Phase.AwaitRoute): NotificationProgress =
        if (!current.future.isDone) {
            NotificationProgress.Await
        } else {
            val effect = current.future.join()
            when {
                replies.revalidate(current.proof) == null -> {
                    SupervisorReplyHandoff(effect).retire()
                    terminal(SupervisorReplyEffect.Error(io.mazewall.ffi.NativeConstants.ENOENT), NotifResult.TERMINATE)
                }
                effect is SupervisorReplyEffect.SecureExecAndReply -> {
                    val work = replies.prepareSecureExec(effect, SupervisorReplyContext(notification.id, response), deadline)
                    phase = Phase.AwaitSecureExec(work)
                    NotificationProgress.Await
                }
                else -> terminal(effect)
            }
        }

    context(arena: NativeArena)
    private fun terminal(
        effect: SupervisorReplyEffect,
        result: NotifResult = NotifResult.HANDLED,
    ): NotificationProgress {
        val owned = SupervisorReplyHandoff(effect)
        phase = Phase.Ready(owned)
        return NotificationProgress.Ready(
            reply = {
                val outcome = owned.transferTo(replies, SupervisorReplyContext(notification.id, response))
                when (outcome) {
                    ReplyExecutionResult.ReplySucceeded -> UserNotifReplyResult.Sent
                    is ReplyExecutionResult.ReplyFailed -> outcome.outcome
                }
            },
            result = result,
        )
    }

    override fun retire() {
        val current = phase
        if (current is Phase.Closed) return
        phase = Phase.Closed
        val cleanup = SocketCleanup()
        when (current) {
            is Phase.Ready -> cleanup.attempt { current.handoff.retire() }
            is Phase.AwaitSecureExec -> cleanup.attempt { current.execWork.retire() }
            // Helpers own native execution. A late result has disposal authority only.
            is Phase.AwaitRoute -> current.future.disposeWhenComplete(reportUncaught) { effect -> SupervisorReplyHandoff(effect).retire() }
            Phase.Unstarted,
            is Phase.AwaitVerdict,
            Phase.Closed,
            -> Unit
        }
        cleanup.rethrow()
    }
}
