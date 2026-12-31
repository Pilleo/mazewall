// @ref: docs/architecture/portals.md
@file:OptIn(dev.mazewall.platform.lifecycle.MazewallInternal::class)

package dev.mazewall.portal.wire

import dev.mazewall.platform.fd.CleanupFailures
import dev.mazewall.platform.fd.ResourceRetirement
import dev.mazewall.platform.lifecycle.MazewallInternal
import dev.mazewall.portal.PortalCallException
import dev.mazewall.portal.PortalHandlePin
import dev.mazewall.portal.PortalInvocationEvidence
import dev.mazewall.portal.PortalMalformedPayloadException
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

/**
 * Marker interface implemented by zero-reflection synthesized and generated `@PortalHandle` host stubs.
 * Allows [dev.mazewall.portal.PortalHandles.isLive] and [dev.mazewall.portal.PortalHandles.workerEpoch]
 * to inspect a handle's lifecycle pin without reflection.
 */
@MazewallInternal
public interface PortalHandleProxy {
    public fun portalHandlePin(): PortalHandlePin
}

/** Factory invoked by a [PortalWireBroker] to construct a typed `@PortalHandle` host stub once its epoch pin is minted. */
@MazewallInternal
public fun interface PortalHandleStubFactory<H : AutoCloseable> {
    public fun create(
        broker: PortalWireBroker,
        pin: PortalHandlePin,
    ): H
}

/**
 * Bounded per-worker table storing live `@PortalHandle` target instances keyed by monotonic
 * strictly-positive `slotId`s (`1..Int.MAX_VALUE`).
 *
 * Defense-in-depth invariants:
 * - Slot IDs are never `0` and never reused within a worker lifetime.
 * - Each entry records its expected `handleTypeId`, defeating cross-interface type confusion even
 *   when a guest implementation implements two `@PortalHandle` interfaces.
 * - Capacity exhaustion or table retirement closes the freshly constructed [AutoCloseable]
 *   instance outside the table lock before failing so worker resources never leak.
 * - Released and retired [AutoCloseable] instances are closed outside the table lock so arbitrary
 *   guest cleanup logic cannot deadlock table operations.
 */
@MazewallInternal
public class WorkerHandleTable(
    public val maxEntries: Int = DEFAULT_MAX_ENTRIES,
) : AutoCloseable {
    init {
        require(maxEntries in 1..MAX_ENTRIES_LIMIT) {
            "portal handle table maxEntries must be in 1..$MAX_ENTRIES_LIMIT, got $maxEntries"
        }
    }

    private class Entry(
        val instance: Any,
        val handleTypeId: Int,
    )

    private val lock = ReentrantLock()
    private val entries = HashMap<Int, Entry>()
    private var nextSlotId: Int = 1
    private var retired: Boolean = false

    public fun register(
        instance: Any,
        handleTypeId: Int,
    ): Int {
        var rejectMessage: String? = null
        var assignedSlot = 0
        lock.withLock {
            when {
                retired -> rejectMessage = "portal handle table is retired"
                entries.size >= maxEntries -> rejectMessage = "portal handle table capacity exhausted ($maxEntries)"
                nextSlotId == Int.MAX_VALUE -> rejectMessage = "portal handle slot space exhausted"
                else -> {
                    assignedSlot = nextSlotId++
                    entries[assignedSlot] = Entry(instance, handleTypeId)
                }
            }
        }
        val rejection = rejectMessage
        if (rejection != null) {
            val primary = PortalCallException(rejection, PortalInvocationEvidence.NOT_STARTED)
            closeRejectedHandle(instance, primary)
            throw primary
        }
        return assignedSlot
    }

    public fun <T : Any> lookup(
        slotId: Int,
        expectedHandleTypeId: Int,
        expectedType: Class<T>,
    ): T {
        if (slotId <= 0) {
            failLookup("invalid portal handle slotId: $slotId")
        }
        val entry =
            lock.withLock {
                if (retired) failLookup("portal handle table is retired")
                entries[slotId]
            } ?: failLookup("unknown or closed portal handle slot $slotId")
        if (entry.handleTypeId != expectedHandleTypeId || !expectedType.isInstance(entry.instance)) {
            failLookup("portal handle slot $slotId does not match ${expectedType.name}")
        }
        return expectedType.cast(entry.instance)
    }

    private fun failLookup(message: String): Nothing = throw PortalCallException(message, PortalInvocationEvidence.NOT_STARTED)

    public fun release(slotId: Int): Boolean {
        val removed =
            lock.withLock {
                if (retired || slotId <= 0) null else entries.remove(slotId)
            }
        if (removed != null && removed.instance is AutoCloseable) {
            removed.instance.close()
        }
        return removed != null
    }

    public fun releaseBatch(slotIds: IntArray): Int {
        val removed =
            lock.withLock {
                if (retired) {
                    emptyList()
                } else {
                    val out = ArrayList<Entry>(slotIds.size)
                    for (slotId in slotIds) {
                        if (slotId > 0) {
                            entries.remove(slotId)?.let(out::add)
                        }
                    }
                    out
                }
            }
        val retirement = ResourceRetirement()
        for (entry in removed) {
            if (entry.instance is AutoCloseable) {
                retirement.attempt { entry.instance.close() }
            }
        }
        retirement.finish()
        return removed.size
    }

    public fun activeCount(): Int = lock.withLock { entries.size }

    public fun isRetired(): Boolean = lock.withLock { retired }

    public override fun close() {
        val snapshot =
            lock.withLock {
                if (retired) return
                retired = true
                entries.values.toList().also { entries.clear() }
            }
        val retirement = ResourceRetirement()
        for (entry in snapshot) {
            if (entry.instance is AutoCloseable) {
                retirement.attempt { entry.instance.close() }
            }
        }
        retirement.finish()
    }

    // SUPPRESSION-RATIONALE: [cleanup-boundary] Close freshly constructed handle on capacity exhaustion while folding secondary close errors onto the primary failure and promoting fatal Errors.
    @Suppress("TooGenericExceptionCaught")
    private fun closeRejectedHandle(
        instance: Any,
        primary: PortalCallException,
    ) {
        if (instance !is AutoCloseable) return
        try {
            instance.close()
        } catch (fatal: Error) {
            throw CleanupFailures.merge(primary, fatal)
        } catch (secondary: Exception) {
            primary.addSuppressed(secondary)
        }
    }

    @MazewallInternal
    public companion object {
        public const val DEFAULT_MAX_ENTRIES: Int = 1_024
        public const val MAX_ENTRIES_LIMIT: Int = 65_536
    }
}

/**
 * `ScopedValue`-bound worker handle table scope plus wire encoding helpers shared by
 * `PortalWorkerDriver`, `PortalWorkerMuxRunner`, synthesized dispatchers, and `PortalLoopbackHarness`.
 */
@MazewallInternal
public object PortalHandleTableScope {
    public const val MAX_RELEASE_BATCH: Int = 256
    private const val SHIFT_24: Int = 24
    private const val SHIFT_16: Int = 16
    private const val SHIFT_8: Int = 8

    private val currentTable: ScopedValue<WorkerHandleTable> = ScopedValue.newInstance()

    public fun <T> withTable(
        table: WorkerHandleTable,
        action: () -> T,
    ): T = ScopedValue.where(currentTable, table).call<T, Throwable>(action)

    @JvmStatic
    public fun current(): WorkerHandleTable =
        if (currentTable.isBound) {
            currentTable.get()
        } else {
            throw PortalCallException("no active portal worker handle table", PortalInvocationEvidence.NOT_STARTED)
        }

    // SUPPRESSION-RATIONALE: [borrowed-reference] WorkerHandleTable is owned by the worker loop and closed on worker shutdown.
    @Suppress("MissingUseCall")
    @JvmStatic
    public fun registerAndEncode(
        instance: Any?,
        handleTypeId: Int,
    ): ByteArray {
        val nonNull = instance ?: throw NullPointerException("portal method returned null for non-null @PortalHandle")
        val slotId = current().register(nonNull, handleTypeId)
        return encodeSlotId(slotId)
    }

    // SUPPRESSION-RATIONALE: [borrowed-reference] WorkerHandleTable is owned by the worker loop and closed on worker shutdown.
    @Suppress("MissingUseCall")
    @JvmStatic
    public fun <T : Any> lookup(
        slotId: Int,
        expectedHandleTypeId: Int,
        expectedType: Class<T>,
    ): T = current().lookup(slotId, expectedHandleTypeId, expectedType)

    @JvmStatic
    public fun encodeSlotId(slotId: Int): ByteArray {
        require(slotId > 0) { "portal handle slotId must be positive: $slotId" }
        return byteArrayOf(
            (slotId ushr SHIFT_24).toByte(),
            (slotId ushr SHIFT_16).toByte(),
            (slotId ushr SHIFT_8).toByte(),
            slotId.toByte(),
        )
    }

    @JvmStatic
    @JvmOverloads
    public fun decodeSlotId(
        bytes: ByteArray,
        context: String? = null,
    ): Int {
        if (bytes.size != Int.SIZE_BYTES) {
            throw PortalMalformedPayloadException(
                "expected ${Int.SIZE_BYTES}-byte portal handle slotId, got ${bytes.size}",
                context,
            )
        }
        val reader = PortalCodec.Reader(bytes, context)
        val slotId = reader.int()
        reader.requireExhausted()
        if (slotId <= 0) {
            throw PortalMalformedPayloadException("portal handle slotId must be positive: $slotId", context)
        }
        return slotId
    }

    @JvmStatic
    public fun encodeReleasePayload(slotIds: IntArray): ByteArray {
        require(slotIds.size in 1..MAX_RELEASE_BATCH) {
            "portal handle release batch size (${slotIds.size}) must be in 1..$MAX_RELEASE_BATCH"
        }
        val writer = PortalRequestWriter(maxBytes = PortalCodec.MAX_PAYLOAD_BYTES)
        writer.varint(slotIds.size)
        for (slotId in slotIds) {
            require(slotId > 0) { "portal handle release slotId must be positive: $slotId" }
            writer.int(slotId)
        }
        return writer.toByteArray()
    }

    @JvmStatic
    public fun handleReleasePayload(
        table: WorkerHandleTable,
        payload: ByteArray,
    ): ByteArray {
        val reader = PortalCodec.Reader(payload, "HANDLE_RELEASE")
        val count = reader.varint()
        if (count !in 1..MAX_RELEASE_BATCH) {
            throw PortalMalformedPayloadException("invalid HANDLE_RELEASE count: $count", "HANDLE_RELEASE")
        }
        val slotIds = IntArray(count)
        for (index in 0 until count) {
            val slotId = reader.int()
            if (slotId <= 0) {
                throw PortalMalformedPayloadException("invalid HANDLE_RELEASE slotId: $slotId", "HANDLE_RELEASE")
            }
            slotIds[index] = slotId
        }
        reader.requireExhausted()
        val _ = table.releaseBatch(slotIds)
        return ByteArray(0)
    }

    @JvmStatic
    public fun formatProxyToString(
        simpleName: String,
        pin: PortalHandlePin,
    ): String = "PortalHandleProxy($simpleName, ${pin.token})"
}
