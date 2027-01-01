package dev.mazewall.sbob.core.internal

import java.util.concurrent.Callable
import java.util.concurrent.ExecutionException
import java.util.concurrent.Executors
import java.util.concurrent.Future
import java.util.concurrent.TimeUnit

// @ref: docs/architecture/proposal-sbob-dependency-xray.md

/**
 * Bounded daemon executor running pure per-artifact analysis tasks and merging results in
 * input index order for byte-identical determinism.
 */
internal object XrayParallelRunner {
    private const val MAX_AUTO_PARALLELISM = 4
    private const val MIN_PARALLEL_UNITS = 4
    private const val SHUTDOWN_AWAIT_SECONDS = 5L

    fun resolveWorkerCount(
        requestedParallelism: Int,
        unitCount: Int,
        availableProcessors: Int = Runtime.getRuntime().availableProcessors(),
    ): Int {
        if (unitCount < MIN_PARALLEL_UNITS) return 1
        val desired =
            if (requestedParallelism <= 0) {
                minOf(MAX_AUTO_PARALLELISM, availableProcessors.coerceAtLeast(1))
            } else {
                requestedParallelism
            }
        return desired.coerceIn(1, unitCount)
    }

    fun <T, R> mapOrdered(
        items: List<T>,
        requestedParallelism: Int,
        workWeight: ((T) -> Long)? = null,
        transform: (T) -> R,
    ): List<R> {
        val workers = resolveWorkerCount(requestedParallelism, items.size)
        if (workers <= 1) {
            return items.map(transform)
        }
        val executor =
            Executors.newFixedThreadPool(
                workers,
                Thread
                    .ofPlatform()
                    .daemon(true)
                    .name("mazewall-xray-worker-", 0)
                    .factory(),
            )
        return try {
            val submissionOrder =
                if (workWeight != null) {
                    items.indices.sortedWith(compareByDescending<Int> { workWeight(items[it]) }.thenBy { it })
                } else {
                    items.indices.toList()
                }
            val futures = arrayOfNulls<Future<R>>(items.size)
            for (idx in submissionOrder) {
                val item = items[idx]
                futures[idx] = executor.submit(Callable { transform(item) })
            }
            items.indices.map { idx -> awaitFuture(checkNotNull(futures[idx])) }
        } finally {
            shutdownAndAwait(executor)
        }
    }

    private fun <R> awaitFuture(future: Future<R>): R =
        try {
            future.get()
        } catch (ex: ExecutionException) {
            val cause = ex.cause
            when (cause) {
                is Error -> throw cause.apply { addSuppressed(ex) }
                is RuntimeException -> throw cause.apply { addSuppressed(ex) }
                else -> throw IllegalStateException("X-Ray artifact analysis failed", cause ?: ex)
            }
        } catch (ex: InterruptedException) {
            Thread.currentThread().interrupt()
            throw IllegalStateException("X-Ray parallel artifact analysis interrupted", ex)
        }

    private fun shutdownAndAwait(executor: java.util.concurrent.ExecutorService) {
        executor.shutdownNow()
        val wasInterrupted = Thread.interrupted()
        try {
            executor.awaitTermination(SHUTDOWN_AWAIT_SECONDS, TimeUnit.SECONDS)
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
        } finally {
            if (wasInterrupted) {
                Thread.currentThread().interrupt()
            }
        }
    }
}
