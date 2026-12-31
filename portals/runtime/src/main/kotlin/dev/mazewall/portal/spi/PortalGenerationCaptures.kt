package dev.mazewall.portal.spi
import dev.mazewall.platform.lifecycle.Deadline
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

/** Owns physical blocking-I/O threads separately from result/cancellation completion. */
internal class PortalGenerationCaptures {
    private val owners = java.util.concurrent.ConcurrentHashMap
        .newKeySet<Capture<*>>()

    fun <T> measure(
        deadline: Deadline,
        active: () -> Boolean,
        action: (PortalMeasurementBudget) -> T,
    ): T {
        val cancelled = java.util.concurrent.atomic
            .AtomicBoolean()
        val authority = { active() && !cancelled.get() }
        val capture = Capture(cancelled) {
            val budget = PortalMeasurementBudget(deadline, authority)
            budget.check()
            action(budget)
        }
        owners.add(capture)
        try {
            PortalMeasurementBudget(deadline, authority).check()
            capture.start()
            while (!capture.ended.await(POLL_MS, TimeUnit.MILLISECONDS)) PortalMeasurementBudget(deadline, authority).check()
            PortalMeasurementBudget(deadline, authority).check()
            val outcome = capture.result.join()
            capture.resultObserved = true
            return outcome.getOrThrow()
        } finally {
            capture.cancel()
            if (capture.mayForget) owners.remove(capture)
        }
    }

    fun cancel() = owners.forEach(Capture<*>::cancel)

    fun retire(deadline: Deadline): Boolean {
        cancel()
        var fatal: Throwable? = null
        owners.toList().forEach { capture ->
            if (capture.awaitPhysicalEnd(deadline)) {
                owners.remove(capture)
                val outcome = capture.result.join().exceptionOrNull()
                if (outcome is Error && !capture.resultObserved) {
                    fatal = dev.mazewall.platform.fd.CleanupFailures
                    .merge(fatal, outcome)
                }
                capture.cancelFailure.get()?.let {
                    fatal = dev.mazewall.platform.fd.CleanupFailures
                    .merge(fatal, it)
                }
            }
        }
        fatal?.let { throw it }
        return owners.isEmpty()
    }

    internal val retainedCount: Int get() = owners.size

    private class Capture<T>(
        private val cancelled: java.util.concurrent.atomic.AtomicBoolean,
        action: () -> T,
    ) {
        val ended = CountDownLatch(1)
        val result = CompletableFuture<Result<T>>()

        @Volatile var resultObserved = false
        private val cancellationEnded = CountDownLatch(1)
        val cancelFailure = java.util.concurrent.atomic
            .AtomicReference<Throwable?>()

        // SUPPRESSION-RATIONALE: [worker-boundary] Preserve action outcome (including Error) on the capture CompletableFuture.
        @Suppress("TooGenericExceptionCaught")
        private val thread: Thread = Thread.ofPlatform().daemon(true).name("portal-generation-capture").unstarted {
            try {
                val outcome =
                    try {
                        Result.success(action())
                    } catch (cause: Error) {
                        result.complete(Result.failure(cause))
                        throw cause
                    } catch (cause: Exception) {
                        Result.failure(cause)
                    }
                result.complete(outcome)
            } finally {
                ended.countDown()
            }
        }

        // SUPPRESSION-RATIONALE: [cleanup-boundary] Capture interrupt/close failure (including Error) so mayForget retains ownership.
        @Suppress("TooGenericExceptionCaught")
        private val cancellation = Thread.ofPlatform().daemon(true).name("portal-generation-cancel").unstarted {
            try {
                // Thread.interrupt may synchronously execute a channel's blocking close.
                // Its callback is physical IO too, never startup/control-plane work.
                try {
                    thread.interrupt()
                } catch (cause: Error) {
                    cancelFailure.set(cause)
                    throw cause
                } catch (cause: Exception) {
                    cancelFailure.set(cause)
                }
            } finally {
                cancellationEnded.countDown()
            }
        }

        val physicallyEnded: Boolean get() = ended.count == 0L && cancellationEnded.count == 0L && !thread.isAlive && !cancellation.isAlive

        val mayForget: Boolean get() = physicallyEnded &&
            cancelFailure.get() == null &&
            (resultObserved || result.getNow(null)?.exceptionOrNull() !is Error)

        fun awaitPhysicalEnd(deadline: Deadline): Boolean {
            if (physicallyEnded) return true
            return try {
                val signalled = ended.await(deadline.remainingMillis().coerceAtLeast(0).toLong(), TimeUnit.MILLISECONDS) &&
                    cancellationEnded.await(deadline.remainingMillis().coerceAtLeast(0).toLong(), TimeUnit.MILLISECONDS)
                if (signalled) {
                    joinWithin(thread, deadline)
                    joinWithin(cancellation, deadline)
                    physicallyEnded
                } else {
                    false
                }
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
                false // Physical owners remain registered for a later retirement attempt.
            }
        }

        private fun joinWithin(
            owner: Thread,
            deadline: Deadline,
        ) {
            val remaining = deadline.remainingMillis()
            if (owner.isAlive && remaining > 0) owner.join(remaining.toLong())
        }

        @Synchronized
        fun start() {
            check(!cancelled.get()) { "portal generation capture cancelled" }
            thread.start()
        }

        @Synchronized
        @Suppress("TooGenericExceptionCaught") // SUPPRESSION-RATIONALE: [cleanup-boundary] Record failed cancellation-thread start (incl. OOME), release cancellationEnded, and rethrow.
        fun cancel() {
            if (!cancelled.compareAndSet(false, true)) return
            if (thread.state == Thread.State.NEW) {
                result.complete(Result.failure(IllegalStateException("portal generation capture cancelled")))
                ended.countDown()
                cancellationEnded.countDown()
            } else if (ended.count == 0L) {
                cancellationEnded.countDown()
            } else {
                try {
                    cancellation.start()
                } catch (failure: Throwable) {
                    cancelFailure.set(failure)
                    cancellationEnded.countDown()
                    throw failure
                }
            }
        }
    }

    private companion object {
        const val POLL_MS = 10L
    }
}

@dev.mazewall.platform.lifecycle.MazewallInternal
public fun interface PortalGenerationMeasurement {
    public fun measure(
        classpath: String,
        launch: PortalWorkerLaunch?,
        budget: PortalMeasurementBudget,
    ): PortalWorkerGeneration

    @dev.mazewall.platform.lifecycle.MazewallInternal
    public companion object {
        public val Actual: PortalGenerationMeasurement = PortalGenerationMeasurement { classpath, launch, budget ->
            val receipt = launch?.let { WorkerBundleMaterializer.verifyLaunch(it.artifact, classpath, budget) }
            val manifests = launch?.manifests ?: PortalWorkerGeneration.readManifests(classpath, budget)
            PortalWorkerGeneration.capture(
                classpath = classpath,
                bundle = launch?.artifact?.path,
                manifests = manifests,
                expectedArtifactDigest = launch?.artifact?.sha256,
                budget = budget,
                verifiedReceipt = receipt,
            )
        }
    }
}
