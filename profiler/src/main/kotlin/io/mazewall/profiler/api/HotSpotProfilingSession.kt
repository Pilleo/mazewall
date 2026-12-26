@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.profiler.api

import io.mazewall.enforcer.api.MazewallExperimental
import io.mazewall.platform.MazewallException
import io.mazewall.profiler.internal.hotspot.HotSpotCollectorProcess
import io.mazewall.profiler.internal.hotspot.HotSpotCollectorSnapshot
import io.mazewall.profiler.internal.hotspot.HotSpotCoverageAdapter
import io.mazewall.profiler.internal.hotspot.HotSpotSessionFailure
import io.mazewall.profiler.internal.hotspot.HotSpotSessionState
import org.jetbrains.annotations.ApiStatus
import java.util.concurrent.atomic.AtomicReference
import io.mazewall.profiler.internal.hotspot.HotSpotProfilingSession as OwnedSession

/** Independently owned process-wide observation window. Keep the target alive through [finish]. */
@MazewallExperimental
@ApiStatus.Experimental
public class HotSpotProfilingSession internal constructor(
    private val owner: OwnedSession,
) : AutoCloseable {
    private val completed = AtomicReference<ProfilingResult<Unit>?>()
    public val diagnostics: String get() = owner.snapshot().stderr
    public val discardedDiagnosticBytes: Long get() = owner.snapshot().discardedStderrBytes
    public val pendingOwnership: Boolean get() = owner.snapshot().pendingOwnership

    public fun snapshot(): ProfilingResult<Unit> = completed.get() ?: convert(owner.snapshot())

    public fun finish(): ProfilingResult<Unit> =
        try {
        val result = convert(owner.finish())
        completed.compareAndSet(null, result)
        checkNotNull(completed.get())
    } catch (failure: HotSpotSessionFailure) {
        throw HotSpotProfilingException.from(failure)
    }

    override fun close() {
        try {
            owner.retire()
        } catch (failure: HotSpotSessionFailure) {
            throw HotSpotProfilingException.from(failure)
        }
    }

    internal companion object {
        fun convert(snapshot: HotSpotCollectorSnapshot): ProfilingResult<Unit> {
            val evidence = checkNotNull(snapshot.evidence) { "Collector did not establish session identity" }
            return HotSpotCoverageAdapter.toLiveResult(evidence, !snapshot.pendingOwnership && snapshot.state is HotSpotSessionState.Completed)
        }
    }
}

/** Failed admission/collection/cleanup preserves partial evidence and an inspectable real cleanup owner. */
@MazewallExperimental
@ApiStatus.Experimental
public class HotSpotProfilingException internal constructor(
    message: String,
    cause: Throwable,
    public val partialResult: ProfilingResult<Unit>?,
    private val owner: HotSpotCollectorProcess?,
    nativeErrnos: List<Int>,
    public val diagnostics: String,
    public val discardedDiagnosticBytes: Long,
) : MazewallException(message, cause) {
    public val nativeErrnos: List<Int> = java.util.List.copyOf(nativeErrnos)

    /** Retained for backwards compatibility; [nativeErrnos] now directly holds signed integers. */
    public fun nativeErrnoInts(): List<Int> = nativeErrnos

    public val pendingOwnership: Boolean get() = owner?.snapshot()?.pendingOwnership == true

    /** Explicit retry of resource retirement; the original failed collection never becomes policy-complete. */
    public fun retryCleanup() {
        try {
            owner?.retire()
        } catch (failure: HotSpotSessionFailure) {
            if (failure.owner.snapshot().pendingOwnership) throw from(failure)
        }
    }

    internal companion object {
        fun from(failure: HotSpotSessionFailure): HotSpotProfilingException {
            val causes = (failure.snapshot.state as? HotSpotSessionState.Failed)?.failures.orEmpty()
            val result = failure.snapshot.evidence?.let { HotSpotCoverageAdapter.toLiveResult(it, false) }
            return HotSpotProfilingException(
                "HotSpot profiling failed",
                failure,
                result,
                failure.owner,
                causes
                    .filterIsInstance<io.mazewall.profiler.internal.hotspot.HotSpotCollectorFailure>()
                    .flatMap { it.nativeErrnos }
                    .distinct()
                    .map { it.toInt() },
                failure.snapshot.stderr,
                failure.snapshot.discardedStderrBytes,
            )
        }
    }
}
