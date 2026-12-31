// @ref: docs/architecture/portals.md
package dev.mazewall.portal

import dev.mazewall.enforcer.api.ContainmentChildLaunchRefusedException
import dev.mazewall.platform.fd.CleanupFailures
import dev.mazewall.portal.internal.PortalCallDeadline
import java.time.Duration
import java.util.concurrent.ThreadLocalRandom
import java.util.function.Function
import java.util.function.Supplier

/**
 * Opt-in fail-closed retry coordinator for idempotent portal sessions and stateless calls.
 *
 * Guarantees:
 * - **Single non-resetting monotonic deadline:** [totalDeadline] is computed once on entry,
 *   clamped to any tighter ambient [PortalCallDeadline], and bound across every attempt and
 *   backoff interval so inner portal RPCs never extend the transaction deadline.
 * - **Strict resource cleanup per attempt:** every handle opened by `init` is deterministically
 *   closed before sleeping, retrying, or returning.
 * - **Typed retry classification:** retries [PortalStateLostException], transient startup failures,
 *   and typed transient `NOT_STARTED` conditions (`retryableNotStarted`); never retries `COMPLETED`,
 *   [PortalRemoteCallException], [PortalMalformedPayloadException], [PortalTimeoutException],
 *   host reply-budget denials, tenant/grant/closed-handle rejections, declared business exceptions,
 *   or [Error]. Mid-call `UNKNOWN_COMPLETION` crashes retry only when [retryOnUnknownCompletion]
 *   is explicitly enabled (`false` by default).
 *
 * Java callers with checked exceptions should wrap or handle them inside the [Supplier]/[Function].
 */
public class PortalIdempotentTransaction(
    public val maxRetries: Int = DEFAULT_MAX_RETRIES,
    public val totalDeadline: Duration = DEFAULT_TOTAL_DEADLINE,
    public val retryOnUnknownCompletion: Boolean = false,
    public val initialBackoff: Duration = DEFAULT_INITIAL_BACKOFF,
    public val maxBackoff: Duration = DEFAULT_MAX_BACKOFF,
) {
    init {
        require(maxRetries in 0..MAX_ALLOWED_RETRIES) {
            "maxRetries ($maxRetries) must be in 0..$MAX_ALLOWED_RETRIES"
        }
        require(!totalDeadline.isZero && !totalDeadline.isNegative && totalDeadline.toMillis() > 0L) {
            "totalDeadline must be at least 1ms: $totalDeadline"
        }
        require(!initialBackoff.isNegative) {
            "initialBackoff must not be negative: $initialBackoff"
        }
        require(!maxBackoff.isNegative) {
            "maxBackoff must not be negative: $maxBackoff"
        }
        require(maxBackoff >= initialBackoff) {
            "maxBackoff ($maxBackoff) must be >= initialBackoff ($initialBackoff)"
        }
    }

    /** Executes an idempotent session opening a handle via [init], running [action], and always closing the handle per attempt. */
    @JvmSynthetic
    public fun <H : AutoCloseable, R> execute(
        init: () -> H,
        action: (H) -> R,
    ): R = executeWithHooks(init = init, action = action, sleeper = Thread::sleep, jitterFraction = ::defaultJitterFraction)

    /** Executes an idempotent action without an explicit handle lifecycle. */
    @JvmSynthetic
    public fun <R> execute(action: () -> R): R = executeInternal(action = action, sleeper = Thread::sleep, jitterFraction = ::defaultJitterFraction)

    /** Java overload executing an idempotent session opening a handle via [init] and running [action]. */
    public fun <H : AutoCloseable, R> execute(
        init: Supplier<H>,
        action: Function<H, R>,
    ): R = executeWithHooks(init = init::get, action = action::apply, sleeper = Thread::sleep, jitterFraction = ::defaultJitterFraction)

    /** Java overload executing an idempotent action via [action]. */
    public fun <R> execute(action: Supplier<R>): R = executeInternal(action = action::get, sleeper = Thread::sleep, jitterFraction = ::defaultJitterFraction)

    internal fun <H : AutoCloseable, R> executeForTest(
        init: () -> H,
        action: (H) -> R,
        sleeper: (Long) -> Unit,
        jitterFraction: () -> Double = { 1.0 },
    ): R = executeWithHooks(init = init, action = action, sleeper = sleeper, jitterFraction = jitterFraction)

    internal fun <R> executeActionForTest(
        action: () -> R,
        sleeper: (Long) -> Unit,
        jitterFraction: () -> Double = { 1.0 },
    ): R = executeInternal(action = action, sleeper = sleeper, jitterFraction = jitterFraction)

    private fun <H : AutoCloseable, R> executeWithHooks(
        init: () -> H,
        action: (H) -> R,
        sleeper: (Long) -> Unit,
        jitterFraction: () -> Double,
    ): R =
        executeInternal(
            action = { runAttemptWithHandle(init, action) },
            sleeper = sleeper,
            jitterFraction = jitterFraction,
        )

    // SUPPRESSION-RATIONALE: [cleanup-boundary] Guarantee handle.close() runs on every attempt failure while folding secondary errors and promoting fatal Errors via CleanupFailures.merge.
    @Suppress("TooGenericExceptionCaught")
    private fun <H : AutoCloseable, R> runAttemptWithHandle(
        init: () -> H,
        action: (H) -> R,
    ): R {
        val handle = init()
        var primary: Throwable? = null
        return try {
            action(handle)
        } catch (failure: Throwable) {
            primary = failure
            throw failure
        } finally {
            closeHandleSafely(handle, primary)
        }
    }

    // SUPPRESSION-RATIONALE: [cleanup-boundary] Close handle after every attempt, attaching secondary Exceptions as suppressed and promoting fatal Errors.
    @Suppress("TooGenericExceptionCaught")
    private fun closeHandleSafely(
        handle: AutoCloseable,
        primary: Throwable?,
    ) {
        try {
            handle.close()
        } catch (fatal: Error) {
            throw if (primary != null) CleanupFailures.merge(primary, fatal) else fatal
        } catch (secondary: Exception) {
            if (primary != null) {
                if (secondary !== primary) primary.addSuppressed(secondary)
            } else {
                throw secondary
            }
        }
    }

    private fun <R> executeInternal(
        action: () -> R,
        sleeper: (Long) -> Unit,
        jitterFraction: () -> Double,
    ): R {
        val effectiveDeadline = PortalCallDeadline.effectiveDeadline(totalDeadline.toMillis())
        return PortalCallDeadline.withDeadline(effectiveDeadline) {
            runRetryLoop(action, effectiveDeadline, sleeper, jitterFraction)
        }
    }

    // SUPPRESSION-RATIONALE: [retry-boundary] Classify all non-fatal Exceptions against the strict idempotent retry matrix while letting fatal Errors propagate.
    @Suppress("TooGenericExceptionCaught")
    private fun <R> runRetryLoop(
        action: () -> R,
        effectiveDeadline: dev.mazewall.platform.lifecycle.Deadline,
        sleeper: (Long) -> Unit,
        jitterFraction: () -> Double,
    ): R {
        val priorFailures = ArrayList<Throwable>(maxRetries)
        var attempt = 0
        while (true) {
            try {
                return action()
            } catch (failure: Exception) {
                prepareRetryOrThrow(attempt, failure, effectiveDeadline, priorFailures, sleeper, jitterFraction)
                priorFailures.add(failure)
                attempt++
            }
        }
    }

    private fun prepareRetryOrThrow(
        attempt: Int,
        failure: Exception,
        effectiveDeadline: dev.mazewall.platform.lifecycle.Deadline,
        priorFailures: List<Throwable>,
        sleeper: (Long) -> Unit,
        jitterFraction: () -> Double,
    ) {
        val remainingMs = effectiveDeadline.remainingMillis().toLong()
        val canRetry = attempt < maxRetries && isRetryable(failure) && remainingMs > 0L && !Thread.currentThread().isInterrupted
        if (!canRetry) {
            attachSuppressed(failure, priorFailures)
            throw failure
        }
        val sleepMs = computeBackoffMillis(attempt, remainingMs, jitterFraction)
        val slept = sleepBeforeRetry(sleepMs, sleeper, failure, priorFailures)
        if (!slept || effectiveDeadline.remainingMillis() <= 0) {
            if (slept) attachSuppressed(failure, priorFailures)
            throw failure
        }
    }

    internal fun isRetryable(failure: Throwable): Boolean =
        when (failure) {
            is Error -> false
            is InterruptedException -> false
            is PortalRuntimeClosedException -> false
            is PortalStateLostException -> true
            is PortalWorkerStartupException -> !hasNonRetryableStartupCause(failure)
            is PortalMalformedPayloadException -> false
            is PortalRemoteCallException -> false
            is PortalTimeoutException -> false
            is PortalCallException -> isRetryableCallException(failure)
            else -> false
        }

    private fun isRetryableCallException(failure: PortalCallException): Boolean {
        if (failure.isHostBudgetDenial) return false
        return when (failure.evidence) {
            PortalInvocationEvidence.COMPLETED -> false
            PortalInvocationEvidence.NOT_STARTED -> failure.retryableNotStarted
            PortalInvocationEvidence.UNKNOWN_COMPLETION -> retryOnUnknownCompletion
        }
    }

    private fun hasNonRetryableStartupCause(failure: Throwable): Boolean {
        var current: Throwable? = failure.cause
        var depth = 0
        while (current != null && depth < MAX_CAUSE_DEPTH) {
            if (current is PortalRuntimeClosedException || current is ContainmentChildLaunchRefusedException) {
                return true
            }
            current = current.cause
            depth++
        }
        return false
    }

    private fun computeBackoffMillis(
        attempt: Int,
        remainingMs: Long,
        jitterFraction: () -> Double,
    ): Long {
        val baseMs = initialBackoff.toMillis()
        val capMs = maxBackoff.toMillis()
        if (baseMs <= 0L || capMs <= 0L) return 0L
        val shift = minOf(attempt, MAX_BACKOFF_SHIFT)
        val scaled =
            try {
                Math.multiplyExact(baseMs, 1L shl shift)
            } catch (_: ArithmeticException) {
                capMs
            }
        val capped = minOf(scaled, capMs)
        val fraction = jitterFraction().coerceIn(0.0, 1.0)
        val half = capped / 2L
        val jittered = half + ((capped - half) * fraction).toLong()
        return minOf(jittered, remainingMs).coerceAtLeast(0L)
    }

    private fun sleepBeforeRetry(
        sleepMs: Long,
        sleeper: (Long) -> Unit,
        currentFailure: Exception,
        priorFailures: List<Throwable>,
    ): Boolean {
        if (sleepMs <= 0L) return true
        return try {
            sleeper(sleepMs)
            true
        } catch (interrupted: InterruptedException) {
            Thread.currentThread().interrupt()
            attachSuppressed(currentFailure, priorFailures)
            if (interrupted !== currentFailure) currentFailure.addSuppressed(interrupted)
            false
        }
    }

    private fun attachSuppressed(
        finalFailure: Throwable,
        priorFailures: List<Throwable>,
    ) {
        for (prior in priorFailures) {
            if (prior !== finalFailure) {
                finalFailure.addSuppressed(prior)
            }
        }
    }

    /** Returns a mutable builder pre-populated with all settings of this transaction policy. */
    public fun toBuilder(): Builder =
        Builder()
            .maxRetries(maxRetries)
            .totalDeadline(totalDeadline)
            .retryOnUnknownCompletion(retryOnUnknownCompletion)
            .initialBackoff(initialBackoff)
            .maxBackoff(maxBackoff)

    override fun equals(other: Any?): Boolean =
        this === other ||
            (
                other is PortalIdempotentTransaction &&
                    maxRetries == other.maxRetries &&
                    totalDeadline == other.totalDeadline &&
                    retryOnUnknownCompletion == other.retryOnUnknownCompletion &&
                    initialBackoff == other.initialBackoff &&
                    maxBackoff == other.maxBackoff
            )

    override fun hashCode(): Int {
        var result = maxRetries
        result = 31 * result + totalDeadline.hashCode()
        result = 31 * result + retryOnUnknownCompletion.hashCode()
        result = 31 * result + initialBackoff.hashCode()
        result = 31 * result + maxBackoff.hashCode()
        return result
    }

    override fun toString(): String =
        "PortalIdempotentTransaction(maxRetries=$maxRetries, totalDeadline=$totalDeadline, " +
            "retryOnUnknownCompletion=$retryOnUnknownCompletion, initialBackoff=$initialBackoff, maxBackoff=$maxBackoff)"

    public companion object {
        private const val DEFAULT_MAX_RETRIES: Int = 2
        private const val MAX_ALLOWED_RETRIES: Int = 16
        private const val MAX_CAUSE_DEPTH: Int = 16
        private const val MAX_BACKOFF_SHIFT: Int = 30
        private val DEFAULT_TOTAL_DEADLINE: Duration = Duration.ofSeconds(30)
        private val DEFAULT_INITIAL_BACKOFF: Duration = Duration.ofMillis(25)
        private val DEFAULT_MAX_BACKOFF: Duration = Duration.ofMillis(500)

        /** Returns the default idempotent transaction policy (`maxRetries = 2`, `totalDeadline = 30s`, `retryOnUnknownCompletion = false`). */
        @JvmStatic
        public fun defaults(): PortalIdempotentTransaction = PortalIdempotentTransaction()

        /** Creates a fluent builder for [PortalIdempotentTransaction]. */
        @JvmStatic
        public fun builder(): Builder = Builder()

        private fun defaultJitterFraction(): Double = ThreadLocalRandom.current().nextDouble()
    }

    /** Fluent Java/Kotlin builder for [PortalIdempotentTransaction]. */
    public class Builder internal constructor() {
        private var maxRetries: Int = DEFAULT_MAX_RETRIES
        private var totalDeadline: Duration = DEFAULT_TOTAL_DEADLINE
        private var retryOnUnknownCompletion: Boolean = false
        private var initialBackoff: Duration = DEFAULT_INITIAL_BACKOFF
        private var maxBackoff: Duration = DEFAULT_MAX_BACKOFF

        public fun maxRetries(maxRetries: Int): Builder = apply { this.maxRetries = maxRetries }

        public fun totalDeadline(totalDeadline: Duration): Builder = apply { this.totalDeadline = totalDeadline }

        public fun retryOnUnknownCompletion(retryOnUnknownCompletion: Boolean): Builder = apply { this.retryOnUnknownCompletion = retryOnUnknownCompletion }

        public fun initialBackoff(initialBackoff: Duration): Builder = apply { this.initialBackoff = initialBackoff }

        public fun maxBackoff(maxBackoff: Duration): Builder = apply { this.maxBackoff = maxBackoff }

        public fun build(): PortalIdempotentTransaction =
            PortalIdempotentTransaction(
                maxRetries = maxRetries,
                totalDeadline = totalDeadline,
                retryOnUnknownCompletion = retryOnUnknownCompletion,
                initialBackoff = initialBackoff,
                maxBackoff = maxBackoff,
            )
    }
}
