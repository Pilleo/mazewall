package io.mazewall.profiler.api

import io.mazewall.platform.lifecycle.Pid

/**
 * Independently discovered host identity, not identity learned from collector output.
 *
 * [processStartTicks], [cgroupId], and [mountNamespace] carry raw 64-bit unsigned kernel values
 * in JVM signed [Long] fields. Compare them with [java.lang.Long.compareUnsigned] and format them
 * with [java.lang.Long.toUnsignedString].
 */
@OptIn(ExperimentalStdlibApi::class)
@JvmExposeBoxed
public data class HotSpotObservationTarget(
    public val pid: Pid,
    public val processStartTicks: Long,
    public val cgroupId: Long,
    public val mountNamespace: Long,
) {
    init {
        require(pid.value > 0)
        require(processStartTicks != 0L && cgroupId != 0L && mountNamespace != 0L)
    }
}
