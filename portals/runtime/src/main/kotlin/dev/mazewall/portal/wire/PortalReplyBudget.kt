package dev.mazewall.portal.wire

import dev.mazewall.platform.fd.Retireable
import dev.mazewall.platform.lifecycle.Deadline
import dev.mazewall.platform.lifecycle.MazewallInternal
import dev.mazewall.portal.PortalCallException
import dev.mazewall.portal.PortalInvocationEvidence
import java.util.concurrent.atomic.AtomicReference
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

/**
 * Reply decode capacity profile selected from the contract return shape:
 * - [RAW]: `1× payloadLen` (unparsed `ByteArray` / `RawPortal` frames)
 * - [FLAT_SCALAR]: `2× payloadLen + 4 KiB` (`byte[]`, primitive arrays, primitives, `UUID`, `Instant`, `Enum`, `Unit`)
 * - [STRUCTURED]: `12× payloadLen + 256 KiB` (`String`, DTOs, collections, `BigDecimal`/`BigInteger`, sealed/adapted graphs)
 */
@MazewallInternal
public enum class ReplyBudgetProfile {
    RAW,
    FLAT_SCALAR,
    STRUCTURED,
}

/** Covers frame-sized owned receive copies and generated decode across calls, including calls to different groups. */
internal class PortalReplyBudget(
    private val groupLimit: Long = DEFAULT_GROUP_BYTES,
    private val runtimeLimit: Long = DEFAULT_RUNTIME_BYTES,
) {
    private val lock = ReentrantLock()
    private val released = lock.newCondition()
    private var runtimeBytes = 0L

    fun group(): Group = Group()

    internal fun wakeWaiters() {
        lock.withLock {
            released.signalAll()
        }
    }

    internal data class ReservationCost(
        val totalBytes: Long,
        val decodeBytes: Long,
    )

    internal class ReplyLease(
        private val group: Group,
        private val profile: ReplyBudgetProfile,
        private val deadline: Deadline?,
        private val evidence: PortalInvocationEvidence,
    ) : Retireable {
        private val acquired = AtomicReference<Reservation?>()

        fun acquire(
            payloadBytes: Int,
            aborted: () -> Boolean = { false },
        ) {
            check(acquired.get() == null) { "portal reply lease already acquired" }
            val reservation = group.acquire(payloadBytes, profile, deadline, evidence, aborted)
            if (!acquired.compareAndSet(null, reservation)) {
                reservation.retire()
                error("portal reply lease already acquired")
            }
        }

        fun <T> runWithMeter(action: () -> T): T {
            val reservation = acquired.get() ?: return action()
            return ScopedValue.where(active, reservation.meter).call<T, RuntimeException> { action() }
        }

        internal fun wakeWaiters() {
            group.wakeWaiters()
        }

        override fun retire() {
            acquired.getAndSet(null)?.retire()
        }
    }

    internal inner class Reservation(
        private val group: Group,
        private val reserved: Long,
        val decodeBytes: Long,
    ) : Retireable {
        val meter: Meter = Meter(decodeBytes)
        private var retired = false

        override fun retire() {
            lock.withLock {
                if (retired) return
                retired = true
                group.releaseLocked(reserved)
                runtimeBytes -= reserved
                released.signalAll()
            }
        }
    }

    internal inner class Group {
        private var groupBytes = 0L

        internal fun releaseLocked(bytes: Long) {
            groupBytes -= bytes
        }

        internal fun wakeWaiters() {
            this@PortalReplyBudget.wakeWaiters()
        }

        fun newLease(
            profile: ReplyBudgetProfile = ReplyBudgetProfile.STRUCTURED,
            deadline: Deadline?,
            evidence: PortalInvocationEvidence = PortalInvocationEvidence.UNKNOWN_COMPLETION,
        ): ReplyLease = ReplyLease(this, profile, deadline, evidence)

        fun acquire(
            payloadBytes: Int,
            profile: ReplyBudgetProfile = ReplyBudgetProfile.STRUCTURED,
            deadline: Deadline? = null,
            evidence: PortalInvocationEvidence = PortalInvocationEvidence.NOT_STARTED,
            aborted: () -> Boolean = { false },
        ): Reservation {
            val cost = computeCost(payloadBytes, profile)
            if (cost.totalBytes > groupLimit || cost.totalBytes > runtimeLimit) {
                exhausted(evidence, payloadBytes, cost.totalBytes, profile, groupInUse = null, runtimeInUse = null)
            }
            lock.withLock {
                awaitCapacityLocked(payloadBytes, cost.totalBytes, profile, deadline, evidence, aborted)
                groupBytes += cost.totalBytes
                runtimeBytes += cost.totalBytes
                return Reservation(this, cost.totalBytes, cost.decodeBytes)
            }
        }

        private fun awaitCapacityLocked(
            payloadBytes: Int,
            totalBytes: Long,
            profile: ReplyBudgetProfile,
            deadline: Deadline?,
            evidence: PortalInvocationEvidence,
            aborted: () -> Boolean,
        ) {
            if (aborted()) {
                throw PortalCallException("portal channel is closing", evidence)
            }
            while (totalBytes > groupLimit - groupBytes || totalBytes > runtimeLimit - runtimeBytes) {
                if (aborted()) {
                    throw PortalCallException("portal channel is closing", evidence)
                }
                val remainingNanos = deadline?.remainingNanos() ?: 0L
                if (remainingNanos <= 0L) {
                    exhausted(evidence, payloadBytes, totalBytes, profile, groupInUse = groupBytes, runtimeInUse = runtimeBytes)
                }
                awaitSlice(remainingNanos, evidence)
            }
        }

        private fun awaitSlice(
            remainingNanos: Long,
            evidence: PortalInvocationEvidence,
        ) {
            try {
                val _ = released.awaitNanos(minOf(remainingNanos, WAIT_SLICE_NANOS))
            } catch (interrupted: InterruptedException) {
                Thread.currentThread().interrupt()
                throw PortalCallException("interrupted waiting for portal reply decode budget", evidence, interrupted)
            }
        }

        private fun exhausted(
            evidence: PortalInvocationEvidence,
            payloadBytes: Int,
            requiredBytes: Long,
            profile: ReplyBudgetProfile,
            groupInUse: Long?,
            runtimeInUse: Long?,
        ): Nothing {
            val usageDetail =
                if (groupInUse != null && runtimeInUse != null) {
                    " (groupInUse=$groupInUse, runtimeInUse=$runtimeInUse)"
                } else {
                    ""
                }
            val exception =
                PortalCallException(
                    "Portal reply decode budget exhausted: payloadBytes=$payloadBytes, " +
                        "requiredBytes=$requiredBytes (profile=$profile), " +
                        "replyGroupBytes=$groupLimit, replyRuntimeBytes=$runtimeLimit$usageDetail",
                    evidence,
                )
            exception.isHostBudgetDenial = true
            throw exception
        }

        fun <T> withReservation(
            maxResponseBytes: Int,
            profile: ReplyBudgetProfile = ReplyBudgetProfile.STRUCTURED,
            deadline: Deadline? = null,
            evidence: PortalInvocationEvidence = PortalInvocationEvidence.NOT_STARTED,
            action: () -> T,
        ): T {
            val reservation = acquire(maxResponseBytes, profile, deadline, evidence)
            return try {
                // The binding follows the synchronous call/dispatch thread through materialization.
                ScopedValue.where(active, Meter(reservation.decodeBytes)).call<T, RuntimeException> { action() }
            } finally {
                reservation.retire()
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
        private const val KIB = 1024L
        private const val MIB = 1024L * KIB
        internal const val DEFAULT_GROUP_BYTES = 256L * MIB
        internal const val DEFAULT_RUNTIME_BYTES = 512L * MIB
        private const val WIRE_COPIES = 4L
        private const val DECODE_COPIES = 8L
        private const val STRUCTURE_BYTES = 256L * KIB
        private const val FLAT_SCALAR_OVERHEAD_BYTES = 4L * KIB
        private const val WAIT_SLICE_NANOS = 50_000_000L
        private val active: ScopedValue<Meter> = ScopedValue.newInstance()

        fun current(): Meter? = if (active.isBound) active.get() else null

        internal fun <T> runWithMeter(
            meter: Meter,
            action: () -> T,
        ): T = ScopedValue.where(active, meter).call<T, RuntimeException> { action() }

        internal fun computeCost(
            payloadBytes: Int,
            profile: ReplyBudgetProfile,
        ): ReservationCost {
            require(payloadBytes >= 0) { "portal reply payloadBytes must not be negative: $payloadBytes" }
            val len = payloadBytes.toLong()
            return when (profile) {
                ReplyBudgetProfile.RAW -> ReservationCost(totalBytes = len, decodeBytes = len)
                ReplyBudgetProfile.FLAT_SCALAR -> {
                    val decodeBytes = Math.addExact(len, FLAT_SCALAR_OVERHEAD_BYTES)
                    ReservationCost(totalBytes = Math.addExact(len, decodeBytes), decodeBytes = decodeBytes)
                }
                ReplyBudgetProfile.STRUCTURED -> {
                    val wireBytes = Math.multiplyExact(len, WIRE_COPIES)
                    val decodeBytes = Math.addExact(Math.multiplyExact(len, DECODE_COPIES), STRUCTURE_BYTES)
                    ReservationCost(totalBytes = Math.addExact(wireBytes, decodeBytes), decodeBytes = decodeBytes)
                }
            }
        }
    }
}
