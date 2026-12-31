package dev.mazewall.portal.internal

import dev.mazewall.platform.fd.NativeCloseFailure
import dev.mazewall.platform.fd.ResourceRetirement
import dev.mazewall.platform.lifecycle.Deadline
import dev.mazewall.portal.PortalCallException
import dev.mazewall.portal.spi.retirementWaitMillis
import dev.mazewall.portal.spi.withRetirementDeadline
import java.util.concurrent.CountDownLatch
import java.util.concurrent.ExecutionException
import java.util.concurrent.ExecutorService
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.concurrent.locks.ReentrantLock
import java.util.logging.Logger

private const val OUTPUT_PUMP_JOIN_TIMEOUT_MS = 1_000L

internal fun awaitOutputPump(
    pump: Thread,
    deadline: Deadline?,
): Boolean {
    pump.interrupt()
    val wait = deadline.retirementWaitMillis(OUTPUT_PUMP_JOIN_TIMEOUT_MS)
    if (wait > 0) pump.join(wait)
    return !pump.isAlive
}

internal inline fun <T : Any> ReentrantLock.withRetirementDeadlineOrInterrupted(
    deadline: Deadline?,
    action: () -> T,
): T? =
    try {
        withRetirementDeadline(deadline, action)
    } catch (_: InterruptedException) {
        Thread.currentThread().interrupt()
        null
    }

// SUPPRESSION-RATIONALE: [cleanup-boundary] Records resource label before rethrowing into ResourceRetirement.attempt for fatal-first merging.
@Suppress("TooGenericExceptionCaught")
internal fun ResourceRetirement.attemptStep(
    resource: String,
    failures: MutableList<BrokerCleanupFailure>? = null,
    action: () -> Unit,
) {
    attempt {
        try {
            action()
        } catch (caught: Throwable) {
            failures?.add(BrokerCleanupFailure(resource, caught))
            throw caught
        }
    }
}

internal inline fun attemptInterruptibleRetirement(
    cleanup: ResourceRetirement,
    resource: String,
    failures: MutableList<BrokerCleanupFailure>? = null,
    crossinline action: () -> Unit,
) {
    cleanup.attemptStep(resource, failures) {
        try {
            action()
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
        }
    }
}

internal inline fun checkRetiredOrInterrupted(
    retired: Boolean,
    message: () -> String,
): Boolean {
    if (retired) return true
    if (Thread.currentThread().isInterrupted) return false
    error(message())
}

internal inline fun terminalClose(
    action: () -> Unit,
    retired: () -> Unit,
) {
    try {
        action()
        retired()
    } catch (terminal: NativeCloseFailure) {
        retired()
        raiseBrokerFailure(terminal)
    }
}

internal fun awaitMaintenance(
    maintenance: ExecutorService,
    logger: Logger,
    deadline: Deadline,
): Boolean {
    val waitMs = deadline.remainingMillis().toLong()
    val stopped =
        try {
            maintenance.awaitTermination(waitMs, TimeUnit.MILLISECONDS)
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            false
        }
    if (!stopped) logger.warning("portal maintenance did not terminate before broker cleanup")
    return stopped
}

internal fun awaitBrokerStartup(
    completion: CountDownLatch?,
    deadline: Deadline,
): Boolean {
    if (completion == null || completion.count == 0L) return true
    return try {
        completion.await(deadline.remainingMillis().coerceAtLeast(0).toLong(), TimeUnit.MILLISECONDS)
    } catch (_: InterruptedException) {
        Thread.currentThread().interrupt()
        false
    }
}

internal fun awaitBrokerCloseOperation(operation: CloseOperation): BrokerCloseResult =
    try {
        val remaining = operation.deadline
            .remainingMillis()
            .coerceAtLeast(0)
            .toLong()
        operation.result.get(remaining, TimeUnit.MILLISECONDS)
    } catch (interrupted: InterruptedException) {
        Thread.currentThread().interrupt()
        throw PortalCallException("interrupted while waiting for broker cleanup", cause = interrupted)
    } catch (timedOut: TimeoutException) {
        throw IncompleteBrokerCleanupException(
            "ProcessBroker close did not finish before its shared deadline",
            listOf(BrokerCleanupFailure("concurrent broker close", timedOut)),
        )
    } catch (failed: ExecutionException) {
        throw (failed.cause ?: failed)
    }
