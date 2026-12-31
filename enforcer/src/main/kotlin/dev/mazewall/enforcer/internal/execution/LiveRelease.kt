package dev.mazewall.enforcer.internal.execution

import dev.mazewall.enforcer.api.execution.PreparedOperationResources
import dev.mazewall.landlock.PreparedLandlock
import dev.mazewall.platform.engine.InstallationOwner
import dev.mazewall.platform.engine.LiveCompletion
import dev.mazewall.platform.fd.CleanupFailures
import java.util.concurrent.CountDownLatch
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

internal class DomainInvocationMetrics {
    private val admitted = AtomicLong()
    private val rejected = AtomicLong()
    private val cancellationRequests = AtomicLong()
    private val delivered = AtomicLong()
    private val ended = AtomicLong()

    val admittedCount: Long get() = admitted.get()

    fun recordAdmission() {
        admitted.incrementAndGet()
    }

    fun recordRejection() {
        rejected.incrementAndGet()
    }

    fun recordCancellation() {
        cancellationRequests.incrementAndGet()
    }

    fun recordDelivery() {
        delivered.incrementAndGet()
    }

    fun recordEnd() {
        ended.incrementAndGet()
    }

    fun snapshot(): dev.mazewall.enforcer.api.execution.InvocationDiagnostics =
        dev.mazewall.enforcer.api.execution
            .InvocationDiagnostics(admitted.get(), rejected.get(), cancellationRequests.get(), delivered.get(), ended.get())
}

internal data class LiveRelease(
    val pass: ScopingPreparation.ReleasePass = ScopingPreparation.ReleasePass.Retained,
    val invalidate: ScopingPreparation.ReleaseStep = ScopingPreparation.ReleaseStep.NotAttempted,
    val installation: ScopingPreparation.ReleaseStep = ScopingPreparation.ReleaseStep.NotAttempted,
    val landlock: ScopingPreparation.ReleaseStep = ScopingPreparation.ReleaseStep.NotAttempted,
    val resources: ScopingPreparation.ReleaseStep = ScopingPreparation.ReleaseStep.NotAttempted,
    val nativeOutcome: LiveCompletion? = null,
    val failure: Throwable? = null,
    val earlyInvalidateAttempted: Boolean = false,
) {
    fun mayRelease(allowPendingRetry: Boolean): Boolean {
        val available = pass != ScopingPreparation.ReleasePass.Releasing &&
            failure == null &&
            nativeOutcome !is LiveCompletion.Refused
        val earlyPending = earlyInvalidateAttempted && nativeOutcome is LiveCompletion.Pending && !allowPendingRetry
        val unknown = listOf(invalidate, installation, landlock, resources).contains(ScopingPreparation.ReleaseStep.Unknown)
        return available && !earlyPending && !unknown
    }
}

internal class LiveReleaseProgress(
    var state: LiveRelease,
)

internal fun executeLiveReleaseSteps(
    holder: LiveReleaseProgress,
    live: FrozenStackScoping.Live,
    liveWorkers: LiveWorkers,
    closeHelper: () -> Unit,
    preparedLandlock: PreparedLandlock?,
    preparedOperation: PreparedOperationResources?,
) {
    val owner = live.bootstrap.staging
    if (!invalidateLiveStep(holder, owner)) return
    val workerOutcome = liveWorkers.retire(live)
    if (workerOutcome !is LiveCompletion.Complete) {
        holder.state = holder.state.copy(
            nativeOutcome = workerOutcome,
            failure = workerRetirementFailure(holder.state.failure, workerOutcome),
        )
        return
    }
    if (!retireLiveInstallationStep(holder, owner)) return
    closeHelper()
    closeLiveLandlockStep(holder, preparedLandlock)
    retireLiveOperationStep(holder, preparedOperation)
}

private fun invalidateLiveStep(
    holder: LiveReleaseProgress,
    owner: InstallationOwner,
): Boolean {
    if (holder.state.invalidate != ScopingPreparation.ReleaseStep.NotAttempted) return true
    holder.state = holder.state.copy(invalidate = ScopingPreparation.ReleaseStep.Unknown)
    val outcome = owner.capability.invalidate(owner)
    holder.state = observeLiveInvalidation(holder.state, outcome)
    return outcome is LiveCompletion.Complete
}

private fun retireLiveInstallationStep(
    holder: LiveReleaseProgress,
    owner: InstallationOwner,
): Boolean {
    if (holder.state.installation != ScopingPreparation.ReleaseStep.NotAttempted) return true
    holder.state = holder.state.copy(installation = ScopingPreparation.ReleaseStep.Unknown)
    val outcome = owner.capability.retireInstallation(owner)
    holder.state = observeLiveRetirement(holder.state, outcome)
    return outcome is LiveCompletion.Complete
}

private fun closeLiveLandlockStep(
    holder: LiveReleaseProgress,
    preparedLandlock: PreparedLandlock?,
) {
    if (holder.state.landlock != ScopingPreparation.ReleaseStep.NotAttempted) return
    holder.state = holder.state.copy(landlock = ScopingPreparation.ReleaseStep.Unknown)
    preparedLandlock?.retire()
    holder.state = holder.state.copy(landlock = ScopingPreparation.ReleaseStep.Complete)
}

private fun retireLiveOperationStep(
    holder: LiveReleaseProgress,
    preparedOperation: PreparedOperationResources?,
) {
    if (holder.state.resources != ScopingPreparation.ReleaseStep.NotAttempted) return
    holder.state = holder.state.copy(resources = ScopingPreparation.ReleaseStep.Unknown)
    preparedOperation?.retire()
    holder.state = holder.state.copy(resources = ScopingPreparation.ReleaseStep.Complete)
}

internal fun workerRetirementFailure(
    previous: Throwable?,
    outcome: LiveCompletion,
): Throwable? =
    when (outcome) {
        is LiveCompletion.Pending -> previous
        is LiveCompletion.Refused -> CleanupFailures.merge(
            previous,
            IllegalStateException("Native worker retirement refused: ${outcome.failure}", outcome.failure.cause),
        )
        LiveCompletion.Complete -> error("Unreachable completed worker retirement")
    }

internal fun restoreInterrupt(failure: Throwable) {
    if (failure.wasInterrupted()) Thread.currentThread().interrupt()
}

internal fun Throwable.wasInterrupted(): Boolean = this is InterruptedException

internal fun liveReleaseComplete(progress: LiveRelease?): Boolean =
    progress == null ||
        (
            progress.pass == ScopingPreparation.ReleasePass.Retained &&
                progress.invalidate == ScopingPreparation.ReleaseStep.Complete &&
                progress.installation == ScopingPreparation.ReleaseStep.Complete &&
                progress.landlock == ScopingPreparation.ReleaseStep.Complete &&
                progress.resources == ScopingPreparation.ReleaseStep.Complete
        )

internal fun recordCleanupFailure(
    retained: AtomicReference<Throwable?>,
    problem: Throwable,
) {
    retained.updateAndGet { CleanupFailures.merge(it, problem) }
}

internal fun observeLiveInvalidation(
    progress: LiveRelease,
    outcome: LiveCompletion,
): LiveRelease =
    when (outcome) {
        LiveCompletion.Complete -> progress.copy(invalidate = ScopingPreparation.ReleaseStep.Complete, nativeOutcome = null)
        is LiveCompletion.Pending -> progress.copy(invalidate = ScopingPreparation.ReleaseStep.NotAttempted, nativeOutcome = outcome)
        is LiveCompletion.Refused -> progress.copy(
            invalidate = ScopingPreparation.ReleaseStep.NotAttempted,
            nativeOutcome = outcome,
            failure = CleanupFailures.merge(progress.failure, IllegalStateException("Native invalidation refused: ${outcome.failure}", outcome.failure.cause)),
        )
    }

internal fun observeLiveRetirement(
    progress: LiveRelease,
    outcome: LiveCompletion,
): LiveRelease =
    when (outcome) {
        LiveCompletion.Complete -> progress.copy(installation = ScopingPreparation.ReleaseStep.Complete, nativeOutcome = null)
        is LiveCompletion.Pending -> progress.copy(installation = ScopingPreparation.ReleaseStep.NotAttempted, nativeOutcome = outcome)
        is LiveCompletion.Refused -> progress.copy(
            installation = ScopingPreparation.ReleaseStep.NotAttempted,
            nativeOutcome = outcome,
            failure = CleanupFailures.merge(progress.failure, IllegalStateException("Native retirement refused: ${outcome.failure}", outcome.failure.cause)),
        )
    }

internal fun physicalWorkersStopped(
    executor: ThreadPoolExecutor,
    threads: List<Thread>,
): Boolean = executor.isTerminated && threads.none { it.isAlive }

internal fun awaitPhysicalWorkers(
    helperPreparationEnded: CountDownLatch,
    executor: ThreadPoolExecutor,
    threads: List<Thread>,
) {
    var interrupted = Thread.interrupted()
    try {
        while (helperPreparationEnded.count != 0L) {
            try {
                helperPreparationEnded.await()
            } catch (_: InterruptedException) {
                interrupted = true
            }
        }
        while (!executor.isTerminated) {
            try {
                executor.awaitTermination(Long.MAX_VALUE, TimeUnit.NANOSECONDS)
            } catch (_: InterruptedException) {
                interrupted = true
            }
        }
        threads.forEach { worker -> awaitThreadJoin(worker) { interrupted = true } }
    } finally {
        if (interrupted) Thread.currentThread().interrupt()
    }
}

private fun awaitThreadJoin(
    worker: Thread,
    onInterrupted: () -> Unit,
) {
    while (worker.isAlive) {
        try {
            worker.join()
        } catch (_: InterruptedException) {
            onInterrupted()
        }
    }
}
