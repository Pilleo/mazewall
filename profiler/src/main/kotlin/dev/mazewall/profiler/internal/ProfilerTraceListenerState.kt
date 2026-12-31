package dev.mazewall.profiler.internal

import dev.mazewall.ffi.enforcer.networking.ListenerStartupReporter
import dev.mazewall.ffi.enforcer.networking.SeccompListenerStartup
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.seccomp.daemon.SeccompCleanupOutcome
import dev.mazewall.profiler.api.TraceEvent
import java.util.concurrent.CompletableFuture
import java.util.concurrent.atomic.AtomicInteger
import java.util.logging.Logger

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

internal enum class ThreadDrainOutcome {
    JOINED,
    TIMED_OUT,
    CALLER_INTERRUPTED,
}

internal data class ListenerRuntimeState(
    val worker: Thread? = null,
    val collector: Thread? = null,
    val workerStarted: Boolean = false,
    val collectorStarted: Boolean = false,
    val collectorDropRecorded: Boolean = false,
    val activeDrain: CompletableFuture<Unit>? = null,
    val drainComplete: Boolean = false,
    val drainLifecycle: DrainLifecycle = DrainLifecycle.RUNNING,
    val collectionOutcome: CollectionOutcome = CollectionOutcome.COLLECTING,
    val ackWriteFailure: TraceCommandWriteResult? = null,
    val onEventCollected: ((TraceEvent) -> Unit)? = null,
    val state: TraceListenerState = TraceListenerState.Disconnected,
    val threadCleanupOutcome: SeccompCleanupOutcome = SeccompCleanupOutcome.Complete,
    val droppedEvents: Int = 0,
)

internal class ListenerStartupCoordinator(
    private val reportStartup: ListenerStartupReporter,
) {
    private val flags = AtomicInteger(0)

    fun report(status: SeccompListenerStartup) {
        val emit =
            when (status) {
                is SeccompListenerStartup.Ready -> updateFlagsForReady()
                is SeccompListenerStartup.Failed -> updateFlagsForFailure()
            }
        if (emit) reportStartup(status)
    }

    private fun updateFlagsForReady(): Boolean {
        while (true) {
            val cur = flags.get()
            if (cur and (FLAG_READY_PENDING or FLAG_FAILED or FLAG_REPORTED) != 0) return false
            val next = if (cur and FLAG_SETTLED != 0) cur or FLAG_REPORTED else cur or FLAG_READY_PENDING
            if (flags.compareAndSet(cur, next)) return next and FLAG_REPORTED != 0
        }
    }

    private fun updateFlagsForFailure(): Boolean {
        while (true) {
            val cur = flags.get()
            if (cur and FLAG_REPORTED != 0) return false
            if (flags.compareAndSet(cur, cur or FLAG_REPORTED)) return true
        }
    }

    fun markSettled(): Boolean {
        while (true) {
            val cur = flags.get()
            if (cur and (FLAG_SETTLED or FLAG_FAILED or FLAG_REPORTED) != 0) return false
            val next = if (cur and FLAG_READY_PENDING != 0) cur or FLAG_REPORTED else cur or FLAG_SETTLED
            if (flags.compareAndSet(cur, next)) return next and FLAG_REPORTED != 0
        }
    }

    fun markFailed() {
        while (true) {
            val cur = flags.get()
            if (cur and FLAG_REPORTED != 0) return
            if (flags.compareAndSet(cur, cur or FLAG_FAILED)) return
        }
    }

    private companion object {
        const val FLAG_SETTLED = 1
        const val FLAG_READY_PENDING = 2
        const val FLAG_REPORTED = 4
        const val FLAG_FAILED = 8
    }
}

internal fun logCommandWrite(
    logger: Logger,
    result: TraceCommandWriteResult,
) {
    when (result) {
        TraceCommandWriteResult.Written -> Unit
        is TraceCommandWriteResult.NativeFailure -> logger.fine("Failed to send pass-through command: errno=${result.errno}")
        is TraceCommandWriteResult.ShortWrite -> logger.fine("Failed to send pass-through command: bytes=${result.bytes}")
        is TraceCommandWriteResult.Threw -> logger.fine("Failed to send pass-through command: ${result.cause.javaClass.simpleName}")
    }
}

internal data class DecodedTraceEvent(
    val event: TraceEvent,
    val diagnosticRecord: BenchmarkRawSyscallDiagnostics.Record?,
)

internal fun acquireDrainSlot(
    runtimeRef: java.util.concurrent.atomic.AtomicReference<ListenerRuntimeState>,
    candidate: CompletableFuture<Unit>,
): DrainAcquisition {
    while (true) {
        val current = runtimeRef.get()
        if (!current.workerStarted && !current.collectorStarted) return DrainAcquisition.Unstarted
        val existingDrain = current.activeDrain
        if (existingDrain != null) return DrainAcquisition.Await(existingDrain)
        if (runtimeRef.compareAndSet(current, current.copy(activeDrain = candidate))) {
            return DrainAcquisition.Owned(current)
        }
    }
}

internal sealed interface DrainAcquisition {
    data object Unstarted : DrainAcquisition

    data class Await(
        val future: CompletableFuture<Unit>,
    ) : DrainAcquisition

    data class Owned(
        val snapshot: ListenerRuntimeState,
    ) : DrainAcquisition
}

internal fun resolveRetainedDrainOutcome(
    started: Boolean,
    terminated: Boolean,
): ThreadDrainOutcome =
    if (started && terminated) {
        ThreadDrainOutcome.JOINED
    } else {
        ThreadDrainOutcome.TIMED_OUT
    }

internal fun recordDrainCompletion(
    runtimeRef: java.util.concurrent.atomic.AtomicReference<ListenerRuntimeState>,
    snapshot: ListenerRuntimeState,
    workerOutcome: ThreadDrainOutcome,
    collectorOutcome: ThreadDrainOutcome,
    queueDropped: Long,
) {
    val workerJoined = snapshot.workerStarted && workerOutcome == ThreadDrainOutcome.JOINED
    val collectorJoined = snapshot.collectorStarted && collectorOutcome == ThreadDrainOutcome.JOINED
    val recordCollectorDrop =
        (snapshot.collectorStarted && collectorOutcome == ThreadDrainOutcome.TIMED_OUT) ||
            !snapshot.collectorStarted
    runtimeRef.updateAndGet { current ->
        val nextDropped =
            if (recordCollectorDrop && !current.collectorDropRecorded) {
                current.droppedEvents + 1
            } else {
                current.droppedEvents
            }
        val threadsSettled =
            workerJoined && collectorJoined && current.collectionOutcome == CollectionOutcome.DRAINED
        val streamSettled =
            nextDropped == 0 && queueDropped == 0L && current.state is TraceListenerState.Drained
        current.copy(
            drainComplete = current.drainComplete || (threadsSettled && streamSettled),
            droppedEvents = nextDropped,
            collectorDropRecorded = current.collectorDropRecorded || recordCollectorDrop,
        )
    }
}

internal fun awaitDrainFuture(future: CompletableFuture<Unit>) {
    try {
        future.get()
    } catch (_: InterruptedException) {
        Thread.currentThread().interrupt()
    }
}

internal sealed interface TraceCommandWriteResult {
    data object Written : TraceCommandWriteResult

    data class NativeFailure(
        val errno: Int,
    ) : TraceCommandWriteResult

    data class Threw(
        val cause: Exception,
    ) : TraceCommandWriteResult

    data class ShortWrite(
        val bytes: Long,
    ) : TraceCommandWriteResult

    companion object {
        fun from(result: LinuxNative.SyscallResult<Long, *>): TraceCommandWriteResult =
            when (result) {
                is LinuxNative.SyscallResult.Success -> if (result.value == 1L) Written else ShortWrite(result.value)
                is LinuxNative.SyscallResult.Error -> NativeFailure(result.errno)
            }
    }
}
