package dev.mazewall.portal.spi

import dev.mazewall.ffi.NativeConstants
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.fd.ResourceRetirement
import dev.mazewall.platform.lifecycle.Deadline
import dev.mazewall.platform.subprocess.PollerRegistration
import dev.mazewall.platform.subprocess.SubprocessEpollPoller
import java.io.IOException
import java.util.concurrent.CancellationException
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ExecutionException
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

/**
 * Manages lazy registration, independent full-duplex read/write `EPOLLONESHOT` waiters,
 * cancellation, and unregistration for a single [PortalIo] socket on [SubprocessEpollPoller.shared].
 */
internal class PortalIoEpollWaiter(
    private val socket: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
    private val closing: () -> Boolean,
    private val pollSliceMs: Int,
) {
    private val epollLock = ReentrantLock()
    private var epollState: EpollState = EpollState.Idle

    private sealed interface EpollState {
        data object Idle : EpollState

        data class Registered(
            val poller: SubprocessEpollPoller,
            val token: Long,
            val pendingRead: PendingWait? = null,
            val pendingWrite: PendingWait? = null,
        ) : EpollState

        data object Retired : EpollState
    }

    private val registration = PollerRegistration.Socket { revents ->
        var readWaiter: PendingWait? = null
        var writeWaiter: PendingWait? = null
        var failedRead: PendingWait? = null
        var failedWrite: PendingWait? = null
        epollLock.withLock {
            val current = epollState
            if (current is EpollState.Registered) {
                val wakeRead = current.pendingRead != null && (revents and (EPOLL_READ_EVENTS or EPOLL_ERROR_HUP_EVENTS)) != 0
                val wakeWrite = current.pendingWrite != null && (revents and (EPOLL_WRITE_EVENTS or EPOLL_ERROR_HUP_EVENTS)) != 0
                readWaiter = if (wakeRead) current.pendingRead else null
                writeWaiter = if (wakeWrite) current.pendingWrite else null
                val nextRead = if (wakeRead) null else current.pendingRead
                val nextWrite = if (wakeWrite) null else current.pendingWrite
                epollState = current.copy(pendingRead = nextRead, pendingWrite = nextWrite)
                val rearmMask = combinedMask(nextRead, nextWrite)
                if (rearmMask != 0 && !current.poller.tryRearm(current.token, socket, rearmMask)) {
                    failedRead = nextRead
                    failedWrite = nextWrite
                    epollState = current.copy(pendingRead = null, pendingWrite = null)
                }
            }
        }
        readWaiter?.ready?.complete(revents)
        writeWaiter?.ready?.complete(revents)
        failOrphanedWaiters(failedRead, failedWrite)
    }

    fun await(
        events: Int,
        deadline: Deadline,
        idleAllowed: Boolean,
        checkActive: () -> Unit,
        onTimeout: (Boolean) -> Nothing,
    ) {
        val isWrite = (events and NativeConstants.EPOLLOUT) != 0
        val waiter = armWait(events, isWrite)
        try {
            val revents = awaitWaiter(waiter, deadline, idleAllowed, checkActive, onTimeout)
            checkActive()
            if (deadline.isExpired()) onTimeout(idleAllowed)
            validateReadyEvents(revents, events)
        } finally {
            clearWaiter(waiter, isWrite)
        }
    }

    fun cancelWait() {
        val (readWaiter, writeWaiter) = epollLock.withLock {
            val current = epollState
            if (current is EpollState.Registered && (current.pendingRead != null || current.pendingWrite != null)) {
                epollState = current.copy(pendingRead = null, pendingWrite = null)
                current.pendingRead to current.pendingWrite
            } else {
                null to null
            }
        }
        readWaiter?.ready?.cancel(false)
        writeWaiter?.ready?.cancel(false)
    }

    fun unregister() {
        val previous = epollLock.withLock {
            epollState.also { epollState = EpollState.Retired }
        }
        when (previous) {
            EpollState.Idle, EpollState.Retired -> Unit
            is EpollState.Registered -> {
                previous.pendingRead?.ready?.cancel(false)
                previous.pendingWrite?.ready?.cancel(false)
                previous.poller.unregister(previous.token, socket)
            }
        }
    }

    private fun armWait(
        events: Int,
        isWrite: Boolean,
    ): PendingWait {
        val waiter = PendingWait()
        val initialMask = events or NativeConstants.EPOLLONESHOT
        val resolvedPoller = resolveActivePoller() ?: SubprocessEpollPoller.shared()
        epollLock.withLock {
            if (closing()) throw IOException("portal channel is closing")
            when (val current = epollState) {
                EpollState.Retired -> throw IOException("portal channel is closing")
                EpollState.Idle -> registerIdleWaiter(resolvedPoller, initialMask, waiter, isWrite)
                is EpollState.Registered -> rearmRegisteredWaiter(current, waiter, isWrite)
            }
        }
        return waiter
    }

    private fun resolveActivePoller(): SubprocessEpollPoller? =
        epollLock.withLock {
            if (closing()) throw IOException("portal channel is closing")
            when (val current = epollState) {
                EpollState.Retired -> throw IOException("portal channel is closing")
                EpollState.Idle -> null
                is EpollState.Registered -> current.poller
            }
        }

    private fun registerIdleWaiter(
        poller: SubprocessEpollPoller,
        initialMask: Int,
        waiter: PendingWait,
        isWrite: Boolean,
    ) {
        val token = poller.allocateToken()
        epollState =
            if (isWrite) {
                EpollState.Registered(poller, token, pendingWrite = waiter)
            } else {
                EpollState.Registered(poller, token, pendingRead = waiter)
            }
        ResourceRetirement.runWithRollback(
            action = { poller.register(token, socket, initialMask, registration) },
            rollback = { epollState = EpollState.Idle },
        )
    }

    private fun rearmRegisteredWaiter(
        current: EpollState.Registered,
        waiter: PendingWait,
        isWrite: Boolean,
    ) {
        val nextRead = if (isWrite) current.pendingRead else waiter
        val nextWrite = if (isWrite) waiter else current.pendingWrite
        val mask = combinedMask(nextRead, nextWrite)
        epollState = current.copy(pendingRead = nextRead, pendingWrite = nextWrite)
        ResourceRetirement.runWithRollback(
            action = { current.poller.rearm(current.token, socket, mask) },
            rollback = { epollState = current },
        )
    }

    private fun clearWaiter(
        waiter: PendingWait,
        isWrite: Boolean,
    ) {
        var failedRead: PendingWait? = null
        var failedWrite: PendingWait? = null
        epollLock.withLock {
            val current = epollState as? EpollState.Registered
            val updated = current?.let { removeMatchingWaiter(it, waiter, isWrite) }
            if (updated != null) {
                val (orphanedRead, orphanedWrite) = applyWaiterRemoval(updated)
                failedRead = orphanedRead
                failedWrite = orphanedWrite
            }
        }
        failOrphanedWaiters(failedRead, failedWrite)
    }

    private fun removeMatchingWaiter(
        current: EpollState.Registered,
        waiter: PendingWait,
        isWrite: Boolean,
    ): EpollState.Registered? =
        when {
            isWrite && current.pendingWrite === waiter -> current.copy(pendingWrite = null)
            !isWrite && current.pendingRead === waiter -> current.copy(pendingRead = null)
            else -> null
        }

    private fun applyWaiterRemoval(updated: EpollState.Registered): Pair<PendingWait?, PendingWait?> {
        val remainingMask = combinedMask(updated.pendingRead, updated.pendingWrite)
        if (remainingMask != 0 && !updated.poller.tryRearm(updated.token, socket, remainingMask)) {
            epollState = updated.copy(pendingRead = null, pendingWrite = null)
            return updated.pendingRead to updated.pendingWrite
        }
        epollState = updated
        return null to null
    }

    private fun awaitWaiter(
        waiter: PendingWait,
        deadline: Deadline,
        idleAllowed: Boolean,
        checkActive: () -> Unit,
        onTimeout: (Boolean) -> Nothing,
    ): Int {
        while (true) {
            checkActive()
            val remaining = deadline.remainingMillis()
            if (remaining <= 0) onTimeout(idleAllowed)
            try {
                return waiter.ready.get(minOf(remaining, pollSliceMs).toLong(), TimeUnit.MILLISECONDS)
            } catch (_: TimeoutException) {
                // Re-check closing() and shared deadline without re-arming epoll.
            } catch (_: CancellationException) {
                checkActive()
                failEpollIo("portal wait cancelled")
            } catch (failed: ExecutionException) {
                throw (failed.cause ?: failed)
            } catch (interrupted: InterruptedException) {
                Thread.currentThread().interrupt()
                throw interrupted
            }
        }
    }
}

internal const val EPOLL_READ_EVENTS: Int = NativeConstants.EPOLLIN or NativeConstants.EPOLLRDHUP
internal const val EPOLL_WRITE_EVENTS: Int = NativeConstants.EPOLLOUT
private const val EPOLL_ERROR_HUP_EVENTS: Int = NativeConstants.EPOLLERR or NativeConstants.EPOLLHUP

private class PendingWait(
    val ready: CompletableFuture<Int> = CompletableFuture(),
)

private fun combinedMask(
    pendingRead: PendingWait?,
    pendingWrite: PendingWait?,
): Int {
    var mask = 0
    if (pendingRead != null) mask = mask or EPOLL_READ_EVENTS
    if (pendingWrite != null) mask = mask or EPOLL_WRITE_EVENTS
    return if (mask == 0) 0 else mask or NativeConstants.EPOLLONESHOT
}

private fun failOrphanedWaiters(
    failedRead: PendingWait?,
    failedWrite: PendingWait?,
) {
    if (failedRead == null && failedWrite == null) return
    val error = IOException("portal epoll rearm failed")
    failedRead?.ready?.completeExceptionally(error)
    failedWrite?.ready?.completeExceptionally(error)
}

private fun validateReadyEvents(
    revents: Int,
    expectedEvents: Int,
) {
    val expectingWrite = (expectedEvents and NativeConstants.EPOLLOUT) != 0
    if (expectingWrite) {
        if ((revents and NativeConstants.EPOLLOUT) != 0) return
        if ((revents and (NativeConstants.EPOLLERR or NativeConstants.EPOLLHUP)) != 0) {
            failEpollIo("portal epoll write closed revents=$revents")
        }
        failEpollIo("portal epoll unexpected revents=$revents")
    }
    if ((revents and (EPOLL_READ_EVENTS or NativeConstants.EPOLLERR or NativeConstants.EPOLLHUP)) == 0) {
        failEpollIo("portal epoll unexpected revents=$revents")
    }
}

private fun failEpollIo(message: String): Nothing = throw IOException(message)
