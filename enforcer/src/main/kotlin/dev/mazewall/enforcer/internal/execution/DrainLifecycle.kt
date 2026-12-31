package dev.mazewall.enforcer.internal.execution

import dev.mazewall.enforcer.api.execution.DrainReport

/** Immutable observation: physical producer completion is established before sampling failures. */
internal data class DomainDrainSnapshot(
    val retired: Boolean,
    val liveWorkers: Int,
    val unfinished: Int,
    val cleanupFailure: Throwable?,
)

/** Pure completion decision. A pending observation can only produce a conservative Incomplete. */
internal object DrainLifecycle {
    fun evaluate(
        managerStopped: Boolean,
        managerLive: Boolean,
        domains: List<DomainDrainSnapshot>,
    ): DrainReport {
        val failure = domains.firstNotNullOfOrNull { it.cleanupFailure }
        val live = domains.sumOf { it.liveWorkers } + if (managerLive) 1 else 0
        val unfinished = domains.sumOf { it.unfinished }
        return if (managerStopped && domains.all { it.retired } && failure == null && live == 0 && unfinished == 0) {
            DrainReport.Complete
        } else {
            DrainReport.Incomplete(unfinished, live, failure)
        }
    }

    /** Cleanup-successful physical retirement may drop its heavy owner. Live and failed cleanup stay. */
    fun releasableGenerations(generations: List<Pair<Long, DomainDrainSnapshot>>): Set<Long> =
        generations
            .filter { (_, snap) -> snap.retired && snap.liveWorkers == 0 && snap.unfinished == 0 && snap.cleanupFailure == null }
            .map { it.first }
            .toSet()
}

internal fun releaseCleanupSuccessful(domains: MutableMap<Long, OwnedDomain>) {
    DrainLifecycle.releasableGenerations(domains.values.map { it.generation to it.drainSnapshot() }).forEach { domains.remove(it) }
}
