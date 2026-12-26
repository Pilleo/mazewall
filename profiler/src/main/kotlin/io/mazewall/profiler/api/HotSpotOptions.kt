@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.profiler.api

import io.mazewall.enforcer.api.MazewallExperimental
import io.mazewall.profiler.internal.hotspot.HotSpotAttachOptions
import io.mazewall.profiler.internal.hotspot.HotSpotCollectorTiming
import io.mazewall.profiler.internal.hotspot.HotSpotReplayLimits
import org.jetbrains.annotations.ApiStatus
import java.nio.file.Path
import java.time.Duration

private const val READINESS_SECONDS = 10L
private const val SESSION_SECONDS = 60L
private const val RETAINED_OCCURRENCES = 4096
private const val RETAINED_BYTES = 33554432

/** Trusted local assets and launch authority. Strict APIs stay strict; [MazewallProfiler.observeHotSpot] explicitly observes ordinary JVMs. */
@MazewallExperimental
@ApiStatus.Experimental
public class HotSpotOptions(
    public val assetsDirectory: Path,
    collectorArgvPrefix: List<String> = emptyList(),
    public val readinessTimeout: Duration = Duration.ofSeconds(READINESS_SECONDS),
    public val sessionDuration: Duration = Duration.ofSeconds(SESSION_SECONDS),
    public val finishTimeout: Duration = Duration.ofSeconds(2),
    public val maxRetainedOccurrences: Int = RETAINED_OCCURRENCES,
    public val maxRetainedBytes: Int = RETAINED_BYTES,
) {
    public val collectorArgvPrefix: List<String> = java.util.List.copyOf(collectorArgvPrefix)
    internal val internalOptions: HotSpotAttachOptions = HotSpotAttachOptions(
        assetsDirectory,
        this.collectorArgvPrefix,
        HotSpotCollectorTiming(readinessTimeout.toNanos(), sessionDuration.toNanos(), finishTimeout.toNanos()),
        HotSpotReplayLimits(maxRetainedOccurrences = maxRetainedOccurrences, maxRetainedBytes = maxRetainedBytes),
    )
}
