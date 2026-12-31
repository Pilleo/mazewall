package dev.mazewall.profiler.collector

import dev.mazewall.platform.fd.Retireable
import dev.mazewall.profiler.api.IoUringVisibility
import dev.mazewall.profiler.api.ObservationCorrelation
import dev.mazewall.profiler.api.ObservationSource
import dev.mazewall.profiler.api.PathResolution
import dev.mazewall.profiler.api.ProfileObservation

/** Drain of one collector. Sessions merge drains before [dev.mazewall.profiler.compiler.BobCompiler]. */
internal class CollectorDrain(
    observations: List<ProfileObservation>,
    val droppedEvents: Int = 0,
    val drainComplete: Boolean = true,
    val ioUring: IoUringVisibility = IoUringVisibility.UNSEEN,
) {
    val observations: List<ProfileObservation> = java.util.List.copyOf(observations)

    fun copy(
        observations: List<ProfileObservation> = this.observations,
        droppedEvents: Int = this.droppedEvents,
        drainComplete: Boolean = this.drainComplete,
        ioUring: IoUringVisibility = this.ioUring,
    ): CollectorDrain = CollectorDrain(observations, droppedEvents, drainComplete, ioUring)

    override fun equals(other: Any?): Boolean =
        other is CollectorDrain &&
            observations == other.observations &&
            droppedEvents == other.droppedEvents &&
            drainComplete == other.drainComplete &&
            ioUring == other.ioUring

    override fun hashCode(): Int = listOf(observations, droppedEvents, drainComplete, ioUring).hashCode()
}

/**
 * Strategy-neutral collector. Implementations must not compile policies themselves.
 */
internal interface ProfileCollector : Retireable {
    val source: ObservationSource

    fun start()

    fun drain(): CollectorDrain

    override fun retire()
}

/** Merge collector drains. Later sources win on identical correlation+payload; dropped counts add. */
internal object ObservationMerger {
    fun merge(drains: List<CollectorDrain>): CollectorDrain {
        val merged = LinkedHashMap<ObservationKey, ProfileObservation>()
        var dropped = 0
        var drainComplete = true
        var ioUring = IoUringVisibility.UNSEEN
        for (drain in drains) {
            dropped += drain.droppedEvents
            drainComplete = drainComplete && drain.drainComplete
            ioUring = rank(ioUring, drain.ioUring)
            for (obs in drain.observations) {
                merged[keyOf(obs)] = obs
            }
        }
        return CollectorDrain(merged.values.toList(), dropped, drainComplete, ioUring)
    }

    private data class ObservationKey(
        val correlation: ObservationCorrelation,
        val payload: List<Any?>,
        val pathResolution: PathResolution,
    )

    private fun keyOf(obs: ProfileObservation): ObservationKey {
        val payload = when (obs) {
            is ProfileObservation.Syscall ->
                listOf(
                    "syscall",
                    obs.name,
                    obs.args,
                    obs.paths,
                    obs.openFlags,
                    obs.openFlagsEvidence,
                    obs.execArgvResolution,
                    obs.openerExecutable,
                    obs.contextId,
                )
            is ProfileObservation.IoUring ->
                listOf("uring", obs.opcode, obs.paths)
            is ProfileObservation.Connect ->
                listOf("connect", obs.endpoint, obs.transportProtocol)
        }
        return ObservationKey(obs.correlation, payload, obs.pathResolution)
    }

    private fun rank(
        a: IoUringVisibility,
        b: IoUringVisibility,
    ): IoUringVisibility {
        val order = listOf(
            IoUringVisibility.UNSEEN,
            IoUringVisibility.BLOCKED,
            IoUringVisibility.DISABLED_FOR_HYBRID,
            IoUringVisibility.BLIND,
            IoUringVisibility.OBSERVED,
        )
        return if (order.indexOf(b) > order.indexOf(a)) b else a
    }
}
