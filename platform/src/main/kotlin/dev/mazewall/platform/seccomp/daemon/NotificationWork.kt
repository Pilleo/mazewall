package dev.mazewall.platform.seccomp.daemon

import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.platform.fd.Retireable
import dev.mazewall.platform.lifecycle.MazewallInternal
import dev.mazewall.platform.seccomp.UserNotifReplyResult
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Reactor-confined work. Each poll must return after bounded local work or one nonblocking
 * I/O attempt. Pending helpers are inspected without waiting. No callback may send a reply.
 * Iteration-arena segments must not be retained across polls. Close cancels admission and
 * arranges disposal of late results; it must not wait for arbitrary code to finish.
 */
@MazewallInternal
public interface NotificationWork : Retireable {
    /**
     * Registers the reactor-owned completion signal before the first [poll].
     * Worker threads may signal readiness, but only the reactor may claim a reply lease.
     */
    public fun bindCompletionWakeup(wakeup: NotificationCompletionWakeup) {}

    context(arena: NativeArena)
    public fun poll(): NotificationProgress

    override fun retire() {}
}

/** A bounded, session-local signal used only to wake the reactor after preparation completes. */
@MazewallInternal
public fun interface NotificationCompletionWakeup {
    public fun signal()
}

@MazewallInternal
public sealed interface NotificationProgress {
    public data object Await : NotificationProgress

    /** Only the reactor invokes [reply], after claiming its single terminal lease. */
    public class Ready(
        public val reply: () -> UserNotifReplyResult,
        public val result: NotifResult = NotifResult.HANDLED,
        public val onReply: (UserNotifReplyResult) -> Unit = {},
        public val onReplyResult: (UserNotifReplyResult) -> NotifResult = { outcome ->
            onReply(outcome)
            if (outcome == UserNotifReplyResult.Sent) result else NotifResult.TERMINATE
        },
    ) : NotificationProgress
}

/** A failed/gone reply still consumes the lease; it can never be followed by denial. */
@MazewallInternal
public class NotificationReplyLease {
    private val claimed = AtomicBoolean(false)

    public fun claim(): Boolean = claimed.compareAndSet(false, true)
}
