package dev.mazewall.portal.internal
import dev.mazewall.platform.fd.CleanupFailures
import dev.mazewall.platform.fd.ResourceRetirement
import dev.mazewall.platform.fd.Retireable
import dev.mazewall.portal.PortalIsolationException
import dev.mazewall.portal.PortalRuntimeClosedException
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CountDownLatch
import java.util.concurrent.ExecutionException
import java.util.concurrent.TimeUnit

/** Application-level acquisition ownership; the broker still owns its process/native lifecycle. */
internal class PortalBrokerOwnership<T : AutoCloseable>(
    private val closeTimeoutMs: Long,
) : Retireable {
    private class Entry<T : AutoCloseable> {
        val ready = CompletableFuture<T>()
        val acquired = CountDownLatch(1)
        var resource: T? = null
        var retired = false
        var retiring = false

        fun hasResource(): Boolean = synchronized(this) { resource != null }

        fun hasUnretiredResource(): Boolean = synchronized(this) { resource != null && !retired }

        fun isRetiredOrEmpty(): Boolean = synchronized(this) { resource == null || retired }

        fun retire() =
            synchronized(this) {
                if (!retired) {
                    resource?.let {
                        it.close()
                        retired = true
                    }
                }
            }
    }

    private class CloseCycle {
        val done = CountDownLatch(1)

        @Volatile var failure: Throwable? = null
    }

    private sealed interface OwnershipState {
        data object Open : OwnershipState

        data class Closing(
            val cycle: CloseCycle,
        ) : OwnershipState

        data object Failed : OwnershipState

        data object Closed : OwnershipState

        fun toPhase(): PortalOwnershipPhase =
            when (this) {
                Open -> PortalOwnershipPhase.OPEN
                is Closing -> PortalOwnershipPhase.CLOSING
                Failed -> PortalOwnershipPhase.FAILED
                Closed -> PortalOwnershipPhase.CLOSED
            }
    }

    private val lock = Any()
    private val entries = LinkedHashMap<String, Entry<T>>()
    private val retiringEntries = LinkedHashSet<Entry<T>>()
    private var ownershipState: OwnershipState = OwnershipState.Open

    init {
        require(closeTimeoutMs > 0L)
    }

    fun isAccepting(): Boolean = synchronized(lock) { ownershipState == OwnershipState.Open }

    fun isGroupActive(key: String): Boolean = synchronized(lock) { key in entries }

    fun retiringCount(): Int = synchronized(lock) { retiringEntries.size }

    fun assertOpen() {
        if (!isAccepting()) throw PortalRuntimeClosedException()
    }

    fun ready(key: String): T? =
        synchronized(lock) {
        entries[key]?.ready?.let { if (it.isCompletedExceptionally) null else it.getNow(null) }
    }

    /** Retires and removes a single group broker without closing sibling groups. */
    fun retireGroup(key: String) {
        val entry = synchronized(lock) {
            if (ownershipState != OwnershipState.Open) throw PortalRuntimeClosedException()
            val removed = entries.remove(key) ?: return
            removed.retiring = true
            retiringEntries.add(removed)
            removed
        }
        val deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(closeTimeoutMs)
        val failures = ArrayList<Throwable>()
        var attempted = false
        try {
            if (entry.hasResource()) {
                attempted = true
                retire(entry, failures)
            }
            if (!entry.acquired.await((deadline - System.nanoTime()).coerceAtLeast(0L), TimeUnit.NANOSECONDS)) {
                failures.add(PortalIsolationException("Portal group reset could not join pending broker acquisition"))
            } else if (!attempted && entry.hasUnretiredResource()) {
                retire(entry, failures)
            }
        } catch (interrupted: InterruptedException) {
            Thread.currentThread().interrupt()
            failures.add(interrupted)
        } finally {
            if (entry.acquired.count == 0L && entry.isRetiredOrEmpty()) {
                synchronized(lock) {
                    val _ = retiringEntries.remove(entry)
                }
            }
        }
        val primary = failures.fold<Throwable, Throwable?>(null) { acc, next -> CleanupFailures.merge(acc, next) }
        if (primary != null) throw primary
    }

    fun acquire(
        key: String,
        factory: () -> T,
        start: (T) -> Unit,
    ): T {
        var creator = false
        val entry = synchronized(lock) {
            if (ownershipState != OwnershipState.Open) throw PortalRuntimeClosedException()
            entries[key] ?: Entry<T>().also {
                entries[key] = it
                creator = true
            }
        }
        if (creator) create(entry, factory, start)
        return awaitReady(entry)
    }

    private fun create(
        entry: Entry<T>,
        factory: () -> T,
        start: (T) -> Unit,
    ) {
        try {
            val failure =
                dev.mazewall.platform.fd.FailureBoundary.captureThrowable {
                    val resource = factory()
                    synchronized(entry) { entry.resource = resource }
                    assertOpenForEntry(entry)
                    start(resource)
                    synchronized(lock) {
                        assertOpenForEntryLocked(entry)
                        entry.ready.complete(resource)
                    }
                }
            if (failure != null) throw retireFailedEntry(entry, failure)
        } finally {
            entry.acquired.countDown()
            if (entry.isRetiredOrEmpty()) {
                synchronized(lock) {
                    if (entry.retiring) {
                        val _ = retiringEntries.remove(entry)
                    }
                }
            }
        }
    }

    private fun assertOpenForEntry(entry: Entry<T>) {
        synchronized(lock) {
            assertOpenForEntryLocked(entry)
        }
    }

    private fun assertOpenForEntryLocked(entry: Entry<T>) {
        if (ownershipState != OwnershipState.Open) throw PortalRuntimeClosedException()
        if (entry.retiring) throw PortalIsolationException("Portal group was reset during broker startup")
    }

    @Suppress("TooGenericExceptionCaught") // SUPPRESSION-RATIONALE: [cleanup-boundary] Preserve primary failure while retiring failed entry.
    private fun retireFailedEntry(
        entry: Entry<T>,
        failure: Throwable,
    ): Throwable {
        var primary = failure
        try {
            entry.retire()
        } catch (cleanup: Error) {
            primary = CleanupFailures.merge(failure, cleanup)
            entry.ready.completeExceptionally(primary)
            throw primary
        } catch (cleanup: Exception) {
            primary = CleanupFailures.merge(failure, cleanup)
        }
        entry.ready.completeExceptionally(primary)
        return primary
    }

    private fun awaitReady(entry: Entry<T>): T {
        return try {
            entry.ready.get()
        } catch (failure: ExecutionException) {
            throw failure.cause ?: failure
        } catch (interrupted: InterruptedException) {
            Thread.currentThread().interrupt()
            throw interrupted
        }
    }

    // SUPPRESSION-RATIONALE: [cleanup-boundary] Capture any Throwable during close so cycle.failure publishes before releasing joiners.
    @Suppress("TooGenericExceptionCaught")
    override fun retire() {
        var closer = false
        val cycle = synchronized(lock) {
            when (val current = ownershipState) {
                OwnershipState.Closed -> return
                is OwnershipState.Closing -> current.cycle
                OwnershipState.Open, OwnershipState.Failed -> CloseCycle().also {
                    check(PortalRuntimeOwnershipLifecycle.evaluate(current.toPhase(), PortalOwnershipEvent.CLOSE_REQUESTED) == PortalOwnershipPhase.CLOSING)
                    ownershipState = OwnershipState.Closing(it)
                    closer = true
                }
            }
        }
        if (!closer) {
            awaitExistingClose(cycle)
            return
        }
        val owners = synchronized(lock) { (entries.values + retiringEntries).toList() }
        val deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(closeTimeoutMs)
        val failures = ArrayList<Throwable>()
        val attempted = HashSet<Entry<T>>()
        var primary: Throwable? = null
        try {
            retireAvailable(owners, attempted, failures)
            joinAcquisitions(owners, attempted, failures, deadline)
        } catch (failure: Error) {
            failures.add(failure)
            throw failure
        } catch (failure: Exception) {
            failures.add(failure)
        } finally {
            primary = failures.fold<Throwable, Throwable?>(null) { acc, next -> CleanupFailures.merge(acc, next) }
            primary = dev.mazewall.platform.fd.FailureBoundary
                .foldFailure(primary) { publishClose(owners, primary) }
            cycle.failure = primary
            cycle.done.countDown()
        }
        primary?.let { throw it }
    }

    private fun awaitExistingClose(cycle: CloseCycle) {
        await(cycle.done)
        cycle.failure?.let { throw it }
    }

    private fun retireAvailable(
        owners: List<Entry<T>>,
        attempted: MutableSet<Entry<T>>,
        failures: MutableList<Throwable>,
    ) {
        owners.forEach { entry ->
            if (entry.hasResource()) {
                attempted.add(entry)
                retire(entry, failures)
            }
        }
    }

    private fun joinAcquisitions(
        owners: List<Entry<T>>,
        attempted: Set<Entry<T>>,
        failures: MutableList<Throwable>,
        deadline: Long,
    ) {
        var interrupted = false
        try {
            owners.forEach { entry ->
                try {
                    if (!entry.acquired.await((deadline - System.nanoTime()).coerceAtLeast(0L), TimeUnit.NANOSECONDS)) {
                        failures.add(PortalIsolationException("Portal runtime close could not join pending broker acquisition"))
                    } else if (entry !in attempted) {
                        retire(entry, failures)
                    }
                } catch (caught: InterruptedException) {
                    interrupted = true
                    failures.add(caught)
                }
            }
        } finally {
            if (interrupted) Thread.currentThread().interrupt()
        }
    }

    private fun retire(
        entry: Entry<T>,
        failures: MutableList<Throwable>,
    ) {
        val cleanup = ResourceRetirement()
        cleanup.attempt { entry.retire() }
        cleanup.finishFailure()?.let(failures::add)
    }

    private fun publishClose(
        owners: List<Entry<T>>,
        failure: Throwable?,
    ) {
        val allRetired = failure == null && owners.all { it.acquired.count == 0L && it.isRetiredOrEmpty() }
        synchronized(lock) {
            val currentPhase = ownershipState.toPhase()
            val event = if (allRetired) {
                entries.clear()
                retiringEntries.clear()
                PortalOwnershipEvent.CLOSE_COMPLETED
            } else {
                PortalOwnershipEvent.CLOSE_FAILED
            }
            ownershipState = when (PortalRuntimeOwnershipLifecycle.evaluate(currentPhase, event)) {
                PortalOwnershipPhase.OPEN -> OwnershipState.Open
                PortalOwnershipPhase.CLOSING -> ownershipState
                PortalOwnershipPhase.FAILED -> OwnershipState.Failed
                PortalOwnershipPhase.CLOSED -> OwnershipState.Closed
            }
        }
    }

    private fun await(latch: CountDownLatch) {
        try {
            check(latch.await(closeTimeoutMs, TimeUnit.MILLISECONDS)) { "Portal runtime close is still in progress" }
        } catch (interrupted: InterruptedException) {
            Thread.currentThread().interrupt()
            throw interrupted
        }
    }
}
