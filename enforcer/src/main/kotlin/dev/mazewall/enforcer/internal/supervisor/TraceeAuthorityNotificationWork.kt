package dev.mazewall.enforcer.internal.supervisor

import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.platform.fd.FailureBoundary
import dev.mazewall.platform.fd.ResourceRetirement
import dev.mazewall.platform.lifecycle.Deadline
import dev.mazewall.platform.lifecycle.Tid
import dev.mazewall.platform.seccomp.NotifValidated
import dev.mazewall.platform.seccomp.SeccompNotification
import dev.mazewall.platform.seccomp.UserNotifReplyResult
import dev.mazewall.platform.seccomp.daemon.ControlSocketExchange
import dev.mazewall.platform.seccomp.daemon.NotifResult
import dev.mazewall.platform.seccomp.daemon.NotificationProgress
import dev.mazewall.platform.seccomp.daemon.NotificationWork
import dev.mazewall.platform.syscall.Arch
import java.util.concurrent.CompletableFuture

/** Reactor interpreter: only copied frames, ID_VALID, and terminal ioctls execute here. */
internal class TraceeAuthorityNotificationWork(
    notification: SeccompNotification,
    private val response: ManagedSegment,
    private val deadline: Deadline,
    roots: List<String>,
    private val session: SocketHelperPool.Session,
    private val exchange: JvmVerdictExchange,
    private val replies: SupervisorReplyInterpreter,
    preRead: NotifValidated.PreRead,
    private val reportUncaught: (Throwable) -> Unit,
) : NotificationWork {
    private sealed interface Phase {
        data class AwaitingSnapshot(
            val pending: CompletableFuture<SocketHelperResult>,
            val preRead: NotifValidated.PreRead,
        ) : Phase

        data class AwaitingVerdict(
            val request: JvmVerdictRequest,
            val transport: ControlSocketExchange,
            val pending: CompletableFuture<SocketHelperResult>,
            val proof: NotifValidated.PostRead,
        ) : Phase

        data class AwaitingResult(
            val request: JvmVerdictRequest,
            val pending: CompletableFuture<SocketHelperResult>,
            val proof: NotifValidated.PostRead,
        ) : Phase

        data class ReplyOffered(
            val handoff: SupervisorReplyHandoff,
        ) : Phase

        data object Closed : Phase
    }

    private val job = TraceeAuthorityJob(notification, deadline, roots)
    private var phase: Phase = Phase.AwaitingSnapshot(session.submitAuthority(job), preRead)

    // SUPPRESSION-RATIONALE: This bounded interpreter explicitly yields at helper, verdict and exec stages; each terminal branch transfers exactly one owned effect.
    context(arena: NativeArena)
    override fun poll(): NotificationProgress =
        when (val current = phase) {
            is Phase.AwaitingSnapshot -> pollSnapshot(current)
            is Phase.AwaitingVerdict -> pollVerdict(current)
            is Phase.AwaitingResult -> pollResult(current)
            is Phase.ReplyOffered, Phase.Closed ->
                error("TraceeAuthorityNotificationWork polled in ${current::class.simpleName ?: "unknown"} phase")
        }

    context(arena: NativeArena)
    private fun pollSnapshot(current: Phase.AwaitingSnapshot): NotificationProgress {
        if (!job.prepared.isDone) return NotificationProgress.Await
        val snapshot = if (job.prepared.isCancelled || job.prepared.isCompletedExceptionally) null else job.prepared.getNow(null)
        val postSnapshot = snapshot?.let { replies.validatePostRead(current.preRead) }
        if (snapshot == null || postSnapshot == null) {
            disposeWhenDone(current.pending)
            return terminal(SupervisorReplyEffect.Error(), NotifResult.TERMINATE)
        }
        val notification = job.notification
        val header = NotifHeader(notification.nr, Tid(notification.pid), Arch.fromAudit(notification.arch), notification.arch, snapshot.ppid, notification.args)
        val captured = JvmVerdictRequest(notification.id, header, snapshot.resolvedPath ?: snapshot.path, snapshot.address)
        if (snapshot.route == SupervisorRoute.AskJvm) {
            phase = Phase.AwaitingVerdict(captured, exchange.begin(captured, deadline), current.pending, postSnapshot)
        } else {
            phase = Phase.AwaitingResult(captured, current.pending, postSnapshot)
            job.decision.complete(TraceeAuthorityDecision(snapshot.route, null))
        }
        return NotificationProgress.Await
    }

    context(arena: NativeArena)
    private fun pollVerdict(current: Phase.AwaitingVerdict): NotificationProgress {
        val bytes = current.transport.poll() ?: return NotificationProgress.Await
        val postVerdict = replies.revalidate(current.proof)
        if (postVerdict == null) {
            disposeWhenDone(current.pending)
            return terminal(SupervisorReplyEffect.Error(), NotifResult.TERMINATE)
        }
        return when (val verdict = exchange.decode(current.request, bytes)) {
            is JvmExchangeResult.Verdict -> {
                phase = Phase.AwaitingResult(current.request, current.pending, postVerdict)
                job.decision.complete(TraceeAuthorityDecision(verdict.route, verdict.path))
                NotificationProgress.Await
            }
            is JvmExchangeResult.Timeout, is JvmExchangeResult.Malformed, is JvmExchangeResult.TransportFailed -> {
                disposeWhenDone(current.pending)
                terminal(SupervisorReplyEffect.Error(), NotifResult.TERMINATE)
            }
        }
    }

    context(arena: NativeArena)
    private fun pollResult(current: Phase.AwaitingResult): NotificationProgress {
        if (!current.pending.isDone) return NotificationProgress.Await
        val result = if (current.pending.isCancelled || current.pending.isCompletedExceptionally) null else current.pending.getNow(null)
        return if (result == null) {
            terminal(SupervisorReplyEffect.Error(), NotifResult.TERMINATE)
        } else if (replies.revalidate(current.proof) == null) {
            result.dispose()
            terminal(SupervisorReplyEffect.Error(), NotifResult.TERMINATE)
        } else {
            val effect =
                when (result) {
                    is SocketHelperResult.Authority -> result.effect
                    is SocketHelperResult.Failed -> SupervisorReplyEffect.Error(result.errno)
                    SocketHelperResult.Connected, is SocketHelperResult.Opened, is SocketHelperResult.Accepted -> {
                        result.dispose()
                        SupervisorReplyEffect.Recycle("Unexpected authority helper result")
                    }
                }
            terminal(effect)
        }
    }

    context(arena: NativeArena)
    private fun terminal(
        effect: SupervisorReplyEffect,
        result: NotifResult = NotifResult.HANDLED,
    ): NotificationProgress {
        val owned = SupervisorReplyHandoff(effect)
        phase = Phase.ReplyOffered(owned)
        return NotificationProgress.Ready({
            when (val outcome = owned.transferTo(replies, SupervisorReplyContext(job.notification.id, response))) {
                ReplyExecutionResult.ReplySucceeded -> UserNotifReplyResult.Sent
                is ReplyExecutionResult.ReplyFailed -> outcome.outcome
            }
        }, result)
    }

    override fun retire() {
        val previous = phase
        if (previous is Phase.Closed) return
        phase = Phase.Closed
        val cleanup = ResourceRetirement()
        when (previous) {
            is Phase.AwaitingSnapshot -> disposeWhenDone(previous.pending)
            is Phase.AwaitingVerdict -> disposeWhenDone(previous.pending)
            is Phase.AwaitingResult -> disposeWhenDone(previous.pending)
            is Phase.ReplyOffered -> cleanup.attempt { previous.handoff.retire() }
            Phase.Closed -> Unit
        }
        cleanup.attempt(job::retire)
        cleanup.attempt(session::cancel)
        cleanup.finish()
    }

    private fun disposeWhenDone(pending: CompletableFuture<SocketHelperResult>) {
        pending.disposeWhenComplete(reportUncaught) { it.dispose() }
    }

    private fun <T> CompletableFuture<T>.disposeWhenComplete(
        reportUncaught: (Throwable) -> Unit,
        dispose: (T) -> Unit,
    ) {
        whenComplete { value, _ ->
            val disposalFailure =
                FailureBoundary.captureThrowable {
                    if (value != null) dispose(value)
                }
            if (disposalFailure != null) reportUncaught(disposalFailure)
        }
    }
}
