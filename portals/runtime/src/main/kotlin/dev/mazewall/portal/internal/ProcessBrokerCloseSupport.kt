package dev.mazewall.portal.internal

import dev.mazewall.platform.lifecycle.Deadline
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CountDownLatch

/**
 * [dev.mazewall.portal.ProcessBroker.close] could not prove that every process, channel, endpoint,
 * and maintenance action reached a terminal state. Individual resource failures are retained for
 * diagnostics.
 */
internal class IncompleteBrokerCleanupException(
    message: String,
    public val failures: List<BrokerCleanupFailure>,
) : IllegalStateException(message)

/** A named resource cleanup failure retained by [IncompleteBrokerCleanupException]. */
internal data class BrokerCleanupFailure(
    val resource: String,
    val cause: Throwable,
)

internal data class CloseOperation(
    val deadline: Deadline,
    val result: CompletableFuture<BrokerCloseResult>,
)

internal sealed interface ClosePreparation {
    data object AlreadyClosed : ClosePreparation

    data class Wait(
        val operation: CloseOperation,
    ) : ClosePreparation

    data class Execute(
        val operation: CloseOperation,
        val startupToJoin: CountDownLatch?,
    ) : ClosePreparation
}

internal sealed interface BrokerCloseResult {
    data object Succeeded : BrokerCloseResult

    data class Failed(
        val failure: Throwable,
    ) : BrokerCloseResult

    fun raiseIfFailed() {
        when (this) {
            Succeeded -> Unit
            is Failed -> raiseBrokerFailure(failure)
        }
    }
}

internal fun raiseBrokerFailure(failure: Throwable): Nothing = throw failure
