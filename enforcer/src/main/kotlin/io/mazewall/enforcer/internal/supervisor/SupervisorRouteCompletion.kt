package io.mazewall.enforcer.internal.supervisor

import io.mazewall.ffi.Layouts
import io.mazewall.ffi.memory.NativeArena
import java.util.concurrent.CompletableFuture
import java.util.concurrent.atomic.AtomicBoolean

internal class SupervisorRouteCompletion(
    private val replyGate: Any,
    private val terminated: AtomicBoolean,
    private val replyArena: () -> NativeArena,
    private val replies: SupervisorReplyInterpreter,
    private val completeReply: (Long, ReplyExecutionResult) -> Boolean,
) {
    fun complete(
        id: Long,
        result: CompletableFuture<SupervisorReplyEffect>,
    ): Boolean {
        val caller = Thread.currentThread()
        var callerFatal: Throwable? = null
        val completion = result.handle { effect, failure ->
            handleOutcome(id, effect, failure, caller) { callerFatal = it }
        }
        callerFatal?.let { throw it }
        // Accepted async work remains ExecutingReply until interpretation confirms its reply.
        return completion.getNow(true)
    }

    // SUPPRESSION-RATIONALE: [cleanup-boundary] Isolates future completion failures, records terminal reply failure, and propagates fatal Errors.
    @Suppress("TooGenericExceptionCaught")
    private fun handleOutcome(
        id: Long,
        effect: SupervisorReplyEffect?,
        failure: Throwable?,
        caller: Thread,
        onCallerFatal: (Throwable) -> Unit,
    ): Boolean =
        synchronized(replyGate) {
            try {
                applyResult(id, effect, failure)
            } catch (expectedCompletionFailure: Exception) {
                recordTerminalFailure(id, expectedCompletionFailure)
                false
            } catch (expectedFatalFailure: Throwable) {
                recordTerminalFailure(id, expectedFatalFailure)
                // Future callbacks capture throws. Propagate outside the callback on the
                // caller, or explicitly deliver uncaught failure before this worker exits.
                if (Thread.currentThread() === caller) onCallerFatal(expectedFatalFailure) else reportUncaught(expectedFatalFailure)
                false
            }
        }

    private fun applyResult(
        id: Long,
        effect: SupervisorReplyEffect?,
        failure: Throwable?,
    ): Boolean =
        when {
            terminated.get() -> {
                if (effect != null) SupervisorReplyHandoff(effect).close()
                false
            }
            failure != null -> completeReply(id, ReplyExecutionResult.ReplyFailed.unconfirmed(failure))
            else -> deliverEffect(id, checkNotNull(effect))
        }

    private fun deliverEffect(
        id: Long,
        effect: SupervisorReplyEffect,
    ): Boolean =
        SupervisorReplyHandoff(effect).use { handoff ->
            replyArena().use { workerArena ->
                with(workerArena) {
                    val replyContext = SupervisorReplyContext(id, workerArena.allocate(Layouts.SECCOMP_NOTIF_RESP))
                    completeReply(id, handoff.transferTo(replies, replyContext))
                }
            }
        }

    // SUPPRESSION-RATIONALE: [cleanup-boundary] Attaches secondary reply-recording failure as suppressed onto primary failure.
    @Suppress("TooGenericExceptionCaught")
    fun recordTerminalFailure(
        id: Long,
        failure: Throwable,
    ) {
        try {
            completeReply(id, ReplyExecutionResult.ReplyFailed.unconfirmed(failure))
        } catch (expectedShutdownFailure: Throwable) {
            if (expectedShutdownFailure !== failure) failure.addSuppressed(expectedShutdownFailure)
        }
    }

    // SUPPRESSION-RATIONALE: [cleanup-boundary] Matches JVM uncaughtExceptionHandler isolation while retaining handler throwables as suppressed.
    @Suppress("TooGenericExceptionCaught")
    fun reportUncaught(failure: Throwable) {
        val worker = Thread.currentThread()
        try {
            worker.uncaughtExceptionHandler.uncaughtException(worker, failure)
        } catch (expectedHandlerFailure: Throwable) {
            // Match JVM uncaught-handler isolation, while retaining secondary evidence.
            if (expectedHandlerFailure !== failure) failure.addSuppressed(expectedHandlerFailure)
        }
    }
}
