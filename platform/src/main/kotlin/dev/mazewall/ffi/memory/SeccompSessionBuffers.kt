package dev.mazewall.ffi.memory

import dev.mazewall.platform.fd.ResourceRetirement
import dev.mazewall.platform.fd.Retireable
import dev.mazewall.platform.lifecycle.MazewallInternal

/** Acquires the two daemon rentals and ACK storage together, rolling back partial acquisition. */
@MazewallInternal
public class SeccompSessionBuffers private constructor(
    private val arena: NativeArena,
    public val ack: ManagedSegment,
    private val notifLease: SegmentLease,
    private val respLease: SegmentLease,
) : Retireable {
    private var notifReleased = false
    private var respReleased = false
    private var arenaClosed = false

    public val notif: ManagedSegment get() = notifLease.segment
    public val resp: ManagedSegment get() = respLease.segment
    public val isClosed: Boolean get() = arenaClosed

    /** Drains every owned resource; failed releases remain owned for a later retry. */
    override fun retire() {
        val cleanup = ResourceRetirement()
        if (!notifReleased) {
            cleanup.attempt {
                notifLease.retire()
                notifReleased = true
            }
        }
        if (!respReleased) {
            cleanup.attempt {
                respLease.retire()
                respReleased = true
            }
        }
        if (!arenaClosed) {
            cleanup.attempt {
                arena.close()
                arenaClosed = true
            }
        }
        cleanup.finish()
    }

    public companion object {
        public fun acquire(
            notifPool: SegmentPool = SegmentPool.SECCOMP_NOTIF_POOL,
            respPool: SegmentPool = SegmentPool.SECCOMP_NOTIF_RESP_POOL,
        ): SeccompSessionBuffers {
            // SUPPRESSION-RATIONALE: [ownership-transfer] Rolled back on failure via ResourceRetirement; otherwise owned by returned SeccompSessionBuffers.
            @Suppress("MissingUseCall")
            val arena = NativeArena.ofShared()
            var notif: SegmentLease? = null
            var resp: SegmentLease? = null
            return ResourceRetirement.runWithRollback(
                action = {
                    val ack = arena.allocate(1L)
                    val notifLease = notifPool.rent().also { notif = it }
                    val respLease = respPool.rent().also { resp = it }
                    SeccompSessionBuffers(arena, ack, notifLease, respLease)
                },
                rollback = {
                    val cleanup = ResourceRetirement()
                    cleanup.attempt { resp?.retire() }
                    cleanup.attempt { notif?.retire() }
                    cleanup.attempt(arena::close)
                    cleanup.finish()
                },
            )
        }
    }
}
