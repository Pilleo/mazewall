package io.mazewall.portal.internal

import io.mazewall.enforcer.api.MazewallExperimental
import io.mazewall.platform.fd.ResourceRetirement
import io.mazewall.portal.PortalCallException
import io.mazewall.portal.PortalHandleToken
import io.mazewall.portal.PortalInvocationEvidence
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

/**
 * Bounded per-worker table storing live [@PortalHandle] target instances keyed by monotonic
 * slot IDs scoped to one [workerEpoch].
 *
 * Slot IDs are never reused within an epoch so a stale duplicate reference cannot alias a
 * newly allocated handle. Removed and retired [AutoCloseable] instances are closed outside
 * the table lock so arbitrary cleanup logic cannot deadlock table operations.
 */
@OptIn(MazewallExperimental::class)
internal class PortalHandleTable(
    val workerEpoch: Int,
    val maxEntries: Int = DEFAULT_MAX_ENTRIES,
) : AutoCloseable {
    init {
        require(workerEpoch >= 0) { "portal handle table workerEpoch must be non-negative: $workerEpoch" }
        require(maxEntries in 1..MAX_ENTRIES_LIMIT) {
            "portal handle table maxEntries must be in 1..$MAX_ENTRIES_LIMIT, got $maxEntries"
        }
    }

    private val lock = ReentrantLock()
    private val entries = HashMap<Int, Any>()
    private var nextSlotId: Int = 1
    private var retired: Boolean = false

    fun register(instance: Any): PortalHandleToken =
        lock.withLock {
            requireActiveLocked()
            if (entries.size >= maxEntries) {
                throw PortalCallException(
                    "portal handle table capacity exhausted ($maxEntries)",
                    PortalInvocationEvidence.NOT_STARTED,
                )
            }
            if (nextSlotId == Int.MAX_VALUE) {
                throw PortalCallException(
                    "portal handle slot space exhausted for epoch $workerEpoch",
                    PortalInvocationEvidence.NOT_STARTED,
                )
            }
            val slotId = nextSlotId++
            entries[slotId] = instance
            PortalHandleToken.pack(workerEpoch, slotId)
        }

    fun lookup(token: PortalHandleToken): Any =
        lock.withLock {
            requireActiveLocked()
            requireSameEpoch(token)
            entries[token.slotId] ?: throw PortalCallException(
                "unknown or closed portal handle $token",
                PortalInvocationEvidence.NOT_STARTED,
            )
        }

    fun <T : Any> lookupAs(
        token: PortalHandleToken,
        type: Class<T>,
    ): T {
        val instance = lookup(token)
        if (!type.isInstance(instance)) {
            throw PortalCallException(
                "portal handle $token does not match ${type.name}",
                PortalInvocationEvidence.NOT_STARTED,
            )
        }
        return type.cast(instance)
    }

    fun release(token: PortalHandleToken): Boolean {
        val removed =
            lock.withLock {
                requireSameEpoch(token)
                if (retired) null else entries.remove(token.slotId)
            }
        if (removed is AutoCloseable) {
            removed.close()
        }
        return removed != null
    }

    fun activeCount(): Int = lock.withLock { entries.size }

    fun isRetired(): Boolean = lock.withLock { retired }

    override fun close() {
        val snapshot =
            lock.withLock {
                if (retired) return
                retired = true
                entries.values.toList().also { entries.clear() }
            }
        val retirement = ResourceRetirement()
        for (instance in snapshot) {
            if (instance is AutoCloseable) {
                retirement.attempt { instance.close() }
            }
        }
        retirement.finish()
    }

    private fun requireActiveLocked() {
        if (retired) {
            throw PortalCallException(
                "portal handle table for epoch $workerEpoch is retired",
                PortalInvocationEvidence.NOT_STARTED,
            )
        }
    }

    private fun requireSameEpoch(token: PortalHandleToken) {
        if (!token.isSameEpoch(workerEpoch)) {
            throw PortalCallException(
                "stale portal handle $token: expected workerEpoch $workerEpoch",
                PortalInvocationEvidence.NOT_STARTED,
            )
        }
    }

    companion object {
        const val DEFAULT_MAX_ENTRIES: Int = 1_024
        const val MAX_ENTRIES_LIMIT: Int = 65_536
    }
}
