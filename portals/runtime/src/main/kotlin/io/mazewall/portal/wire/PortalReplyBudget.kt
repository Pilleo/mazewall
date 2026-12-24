package io.mazewall.portal.wire

import io.mazewall.portal.PortalCallException
import io.mazewall.portal.PortalInvocationEvidence

/** Covers owned receive copies and generated decode across calls, including calls to different groups. */
internal class PortalReplyBudget(
    private val groupLimit: Long = DEFAULT_GROUP_BYTES,
    private val runtimeLimit: Long = DEFAULT_RUNTIME_BYTES,
) {
    private val lock = Any()
    private var runtimeBytes = 0L

    fun group(): Group = Group()

    internal inner class Group {
        private var groupBytes = 0L

        fun <T> withReservation(
            maxResponseBytes: Int,
            action: () -> T,
        ): T {
            val wireBytes = Math.multiplyExact(maxResponseBytes.toLong(), WIRE_COPIES)
            val decodeBytes = Math.addExact(Math.multiplyExact(maxResponseBytes.toLong(), DECODE_COPIES), STRUCTURE_BYTES)
            val reserved = Math.addExact(wireBytes, decodeBytes)
            synchronized(lock) {
                if (reserved > groupLimit - groupBytes || reserved > runtimeLimit - runtimeBytes) {
                    throw PortalCallException("Portal reply decode budget exhausted", PortalInvocationEvidence.NOT_STARTED)
                }
                groupBytes += reserved
                runtimeBytes += reserved
            }
            return try {
                // The binding follows the synchronous call/dispatch thread through materialization.
                ScopedValue.where(active, Meter(decodeBytes)).call<T, RuntimeException> { action() }
            } finally {
                synchronized(lock) {
                    groupBytes -= reserved
                    runtimeBytes -= reserved
                }
            }
        }
    }

    internal class Meter(
        private var remainingBytes: Long,
    ) {
        private var remainingWork = remainingBytes

        fun tryCharge(
            bytes: Long,
            work: Long,
        ): Boolean {
            if (bytes > remainingBytes || work > remainingWork) return false
            remainingBytes -= bytes
            remainingWork -= work
            return true
        }
    }

    companion object {
        private const val MIB = 1024L * 1024
        private const val DEFAULT_GROUP_BYTES = 256 * MIB
        private const val DEFAULT_RUNTIME_BYTES = 512 * MIB
        private const val WIRE_COPIES = 4L
        private const val DECODE_COPIES = 8L
        private const val STRUCTURE_BYTES = 32 * MIB
        private val active: ScopedValue<Meter> = ScopedValue.newInstance()

        fun current(): Meter? = if (active.isBound) active.get() else null
    }
}
