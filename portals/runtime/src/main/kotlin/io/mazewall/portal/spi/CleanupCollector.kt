package io.mazewall.portal.spi
import io.mazewall.platform.fd.*
import io.mazewall.platform.fd.CleanupFailures

/** Collects best-effort resource-release failures without skipping later owned resources. */
internal class CleanupCollector {
    private val failures = mutableListOf<CleanupFailure>()

    fun attempt(
        resource: String,
        action: () -> Unit,
    ) {
        FailureBoundary.captureThrowable(action)?.let { cause ->
            failures += CleanupFailure(resource, cause)
        }
    }

    fun outcome(): CleanupOutcome = CleanupOutcome(failures.toList())
}

internal data class CleanupOutcome(
    val failures: List<CleanupFailure>,
) {
    val complete: Boolean get() = failures.isEmpty()

    /** Preserve the first failure unless a later fatal failure must take precedence. */
    fun failureOrNull(): Throwable? {
        var primary: Throwable? = null
        failures.forEach { failure ->
            primary = CleanupFailures.merge(primary, failure.cause)
        }
        return primary
    }
}

internal data class CleanupFailure(
    val resource: String,
    val cause: Throwable,
)
