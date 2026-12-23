package io.mazewall.profiler.internal

import io.mazewall.platform.seccomp.daemon.SeccompCleanupOutcome
import io.mazewall.profiler.api.TraceEvent

internal sealed interface SocketCloseState {
    data object Open : SocketCloseState

    data class Closed(
        val outcome: SeccompCleanupOutcome,
    ) : SocketCloseState

    data class FailedRetryable(
        val outcome: SeccompCleanupOutcome.Incomplete,
    ) : SocketCloseState
}

internal sealed interface ArenaCloseState {
    data object Open : ArenaCloseState

    data object Closing : ArenaCloseState

    data class Closed(
        val outcome: SeccompCleanupOutcome,
    ) : ArenaCloseState
}

internal enum class DrainLifecycle {
    RUNNING,
    CLOSING_GRACEFUL,
    CLOSED_IMMEDIATE,
}

internal enum class CollectionOutcome {
    COLLECTING,
    DRAINED,
    FAILED,
}

internal data class ListenerRuntimeState(
    val worker: Thread? = null,
    val collector: Thread? = null,
    val drainComplete: Boolean = false,
    val drainLifecycle: DrainLifecycle = DrainLifecycle.RUNNING,
    val collectionOutcome: CollectionOutcome = CollectionOutcome.COLLECTING,
    val ackWriteFailure: TraceCommandWriteResult? = null,
    val onEventCollected: ((TraceEvent) -> Unit)? = null,
    val state: TraceListenerState = TraceListenerState.Disconnected,
    val threadCleanupOutcome: SeccompCleanupOutcome = SeccompCleanupOutcome.Complete,
    val droppedEvents: Int = 0,
)
