package dev.mazewall.ffi.memory

import dev.mazewall.platform.fd.Retireable
import dev.mazewall.platform.lifecycle.MazewallInternal

/**
 * Exclusive rental for one pool generation. [close] is idempotent, including after re-rental.
 *
 * [segment] rejects access after return. A previously retrieved segment must not escape the
 * lease lifetime or race with [close]; native aliases cannot be revoked while the pool reuses
 * their allocation. Borrowed confined arenas retain their normal thread restrictions.
 */
@MazewallInternal
public class SegmentLease internal constructor(
    public val owner: SegmentPool,
    public val generation: Long,
    public val buffer: ManagedSegment,
) : Retireable {
    public val segment: ManagedSegment get() = owner.checkedSegment(this)

    override fun retire() {
        owner.returnLease(this)
    }
}
