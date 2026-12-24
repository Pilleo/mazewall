package io.mazewall.portal.internal
import io.mazewall.platform.fd.CleanupFailures
import io.mazewall.platform.lifecycle.Deadline
import java.util.concurrent.Callable
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ExecutionException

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

    fun awaitRetirement(): Throwable? {
        var interrupted = false
        var cleanupFailure: Throwable? = null
        retirements.forEach { retirement ->
            var done = false
            while (!done) {
                try {
                    retirement.get()
                    done = true
                } catch (cancelled: InterruptedException) {
                    interrupted = true // Cancellation does not abandon the physical owner.
                    cleanupFailure = CleanupFailures.merge(cleanupFailure, cancelled)
                } catch (failed: ExecutionException) {
                    val next = failed.cause ?: failed
                    cleanupFailure = CleanupFailures.merge(cleanupFailure, next)
                    done = true
                }
            }
        }
        if (interrupted) Thread.currentThread().interrupt()
        return cleanupFailure
    }

    companion object {
        private val current: ScopedValue<PortalInvocationRetirement> = ScopedValue.newInstance()

        private fun activeOrNull(): PortalInvocationRetirement? = if (current.isBound) current.get() else null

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
