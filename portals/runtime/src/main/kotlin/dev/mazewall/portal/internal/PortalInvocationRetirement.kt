package dev.mazewall.portal.internal
import dev.mazewall.platform.fd.CleanupFailures
import dev.mazewall.platform.lifecycle.Deadline
import java.util.concurrent.Callable
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ExecutionException
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException

/** Lexical host dispatch context, never evidence of protection of host mapping code. */
internal class PortalInvocationRetirement(
    private val identity: Any,
    val deadline: Deadline,
) {
    var started = false
        private set
    var failure: Throwable? = null
        private set
    private val retirements = LinkedHashSet<CompletableFuture<Unit>>()

    fun <T> run(action: Callable<T>): T {
        check(!current.isBound) { "nested asynchronous Portal dispatch is unsupported" }
        return ScopedValue.where(current, this).call<T, Exception> { action.call() }
    }

    fun awaitRetirement(timeoutMillis: Long = DEFAULT_RETIREMENT_WAIT_MS): Throwable? {
        require(timeoutMillis >= 0L) { "retirement timeout must be non-negative" }
        val deadlineNanos = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeoutMillis)
        var interrupted = false
        var cleanupFailure: Throwable? = null
        val iterator = retirements.iterator()
        var stop = false
        while (iterator.hasNext() && !stop) {
            val retirement = iterator.next()
            val remainingNanos = deadlineNanos - System.nanoTime()
            if (remainingNanos <= 0L) {
                val timedOut = TimeoutException("portal invocation retirement timed out after $timeoutMillis ms")
                cleanupFailure = CleanupFailures.merge(cleanupFailure, timedOut)
                stop = true
            } else {
                val remainingMs = TimeUnit.NANOSECONDS.toMillis(remainingNanos).coerceAtLeast(1L)
                try {
                    retirement.get(remainingMs, TimeUnit.MILLISECONDS)
                } catch (cancelled: InterruptedException) {
                    interrupted = true
                    cleanupFailure = CleanupFailures.merge(cleanupFailure, cancelled)
                    stop = true
                } catch (timedOut: TimeoutException) {
                    cleanupFailure = CleanupFailures.merge(cleanupFailure, timedOut)
                    stop = true
                } catch (failed: ExecutionException) {
                    val next = failed.cause ?: failed
                    cleanupFailure = CleanupFailures.merge(cleanupFailure, next)
                }
            }
        }
        if (interrupted) Thread.currentThread().interrupt()
        return cleanupFailure
    }

    companion object {
        internal const val DEFAULT_RETIREMENT_WAIT_MS: Long = 10_000L
        private val current: ScopedValue<PortalInvocationRetirement> = ScopedValue.newInstance()

        private fun activeOrNull(): PortalInvocationRetirement? = if (current.isBound) current.get() else null

        fun activeDeadlineOrNull(): Deadline? = activeOrNull()?.deadline

        fun deadline(identity: Any): Deadline? =
            activeOrNull()
                ?.also {
            check(it.identity === identity) { "operation attempted a different prepared Portal broker" }
        }?.deadline

        fun dispatched(identity: Any) {
            activeOrNull()?.let {
                check(it.identity === identity) { "operation attempted a different prepared Portal broker" }
                it.started = true
            }
        }

        fun retain(
            retirement: CompletableFuture<Unit>,
            failure: Throwable? = null,
        ) {
            activeOrNull()?.let {
                it.retirements.add(retirement)
                if (failure != null) it.failure = CleanupFailures.merge(it.failure, failure)
            }
        }
    }
}
