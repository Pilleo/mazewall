package io.mazewall.portal

import io.mazewall.platform.lifecycle.MazewallInternal

/** Intrinsic limits shared by the worker bundle producer and runtime verifier. */
@MazewallInternal
public object PortalWorkerBundleFormat {
    public const val MAX_ENTRIES: Int = 256
    private const val MAX_BYTES: Long = 64L * 1024L * 1024L

    public fun requireEntryCount(count: Int) {
        require(count <= MAX_ENTRIES) { "worker bundle contains more than $MAX_ENTRIES entries" }
    }

    public fun requireExpandedSize(bytes: Long) {
        require(bytes <= MAX_BYTES) { "worker bundle expands beyond $MAX_BYTES bytes" }
    }

    public fun requireCompressedSize(bytes: Long) {
        require(bytes <= MAX_BYTES) { "worker artifact exceeds compressed byte bound" }
    }
}
