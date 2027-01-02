package dev.mazewall.kernelhound.internal.testing

import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.CompletableFuture

// @ref: docs/architecture/proposal-testing-profiler.md

/**
 * Pure, closed state types and shutdown planner for `LiveStackCorrelator`'s dedicated sampler thread.
 */
internal sealed interface SamplerState {
    data object Idle : SamplerState

    class ShuttingDown(
        val done: CompletableFuture<Unit> = CompletableFuture(),
    ) : SamplerState

    class ShuttingDownStuck(
        val thread: Thread,
    ) : SamplerState

    class Starting(
        val thread: Thread,
        val ready: CompletableFuture<Int>,
    ) : SamplerState

    class Running(
        val thread: Thread,
        val tid: Int,
    ) : SamplerState
}

internal enum class SamplerEnqueueOutcome {
    FALLBACK_DIRECT,
    QUEUED,
    DROP,
}

internal class SampleRequest(
    val target: Thread,
    val result: CompletableFuture<List<StackTraceElement>>,
)

internal class SamplerShutdownPlan(
    val existingShutdown: CompletableFuture<Unit>? = null,
    val toJoin: Thread? = null,
    val inFlightFuture: CompletableFuture<Int>? = null,
    val shutdownToken: SamplerState.ShuttingDown? = null,
    val drained: List<SampleRequest> = emptyList(),
)

internal object SamplerLifecycleMachine {
    fun decideEnqueue(
        current: SamplerState,
        isInspectorThread: Boolean,
        offer: () -> Boolean,
    ): SamplerEnqueueOutcome {
        val fallback = if (isInspectorThread) SamplerEnqueueOutcome.DROP else SamplerEnqueueOutcome.FALLBACK_DIRECT
        return when (current) {
            is SamplerState.ShuttingDown,
            is SamplerState.ShuttingDownStuck,
            -> SamplerEnqueueOutcome.DROP
            SamplerState.Idle,
            is SamplerState.Starting,
            -> fallback
            is SamplerState.Running ->
                when {
                    !current.thread.isAlive || current.tid <= 0 -> fallback
                    offer() -> SamplerEnqueueOutcome.QUEUED
                    else -> SamplerEnqueueOutcome.DROP
                }
        }
    }

    fun beginShutdownLocked(
        current: SamplerState,
        queue: ArrayBlockingQueue<SampleRequest>,
        bypassedHousekeepingTids: MutableSet<Int>,
        drainQueue: (ArrayBlockingQueue<SampleRequest>) -> List<SampleRequest>,
        setState: (SamplerState) -> Unit,
    ): SamplerShutdownPlan? =
        when (current) {
            is SamplerState.ShuttingDown -> SamplerShutdownPlan(existingShutdown = current.done)
            is SamplerState.ShuttingDownStuck -> {
                if (!current.thread.isAlive) {
                    setState(SamplerState.Idle)
                    bypassedHousekeepingTids.clear()
                }
                null
            }
            SamplerState.Idle,
            is SamplerState.Starting,
            is SamplerState.Running,
            -> {
                val token = SamplerState.ShuttingDown()
                setState(token)
                SamplerShutdownPlan(
                    toJoin = (current as? SamplerState.Starting)?.thread ?: (current as? SamplerState.Running)?.thread,
                    inFlightFuture = (current as? SamplerState.Starting)?.ready,
                    shutdownToken = token,
                    drained = drainQueue(queue),
                )
            }
        }
}
