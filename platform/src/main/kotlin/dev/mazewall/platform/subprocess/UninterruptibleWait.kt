package dev.mazewall.platform.subprocess

import dev.mazewall.platform.lifecycle.MazewallInternal
import java.util.concurrent.TimeUnit

/**
 * Runs blocking wait operations without losing the calling thread's interrupt status.
 */
@MazewallInternal
public object UninterruptibleWait {
    /**
     * Invokes [await] repeatedly until it returns `true`, deferring any
     * [InterruptedException] and restoring the thread's interrupt flag on return.
     */
    public fun await(await: () -> Unit) {
        var interrupted = false
        try {
            while (true) {
                try {
                    await()
                    return
                } catch (_: InterruptedException) {
                    interrupted = true
                }
            }
        } finally {
            if (interrupted) {
                Thread.currentThread().interrupt()
            }
        }
    }

    /**
     * Waits uninterruptibly up to [timeoutMillis] for [step] to return `true`,
     * restoring the thread's interrupt flag if interrupted while waiting.
     *
     * @return `true` if [step] completed before the deadline; `false` on timeout.
     */
    public fun awaitBounded(
        timeoutMillis: Long,
        step: (remainingNanos: Long) -> Boolean,
    ): Boolean {
        require(timeoutMillis >= 0L) { "timeoutMillis must be non-negative: $timeoutMillis" }
        val deadlineNanos = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeoutMillis)
        var interrupted = false
        try {
            while (true) {
                val remainingNanos = deadlineNanos - System.nanoTime()
                if (remainingNanos <= 0L) return false
                try {
                    if (step(remainingNanos)) return true
                } catch (_: InterruptedException) {
                    interrupted = true
                }
            }
        } finally {
            if (interrupted) {
                Thread.currentThread().interrupt()
            }
        }
    }
}
