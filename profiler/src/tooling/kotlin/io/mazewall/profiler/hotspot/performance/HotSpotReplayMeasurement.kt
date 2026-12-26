@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.profiler.hotspot.performance

import io.mazewall.profiler.internal.hotspot.HotSpotEvidenceAssembler
import io.mazewall.profiler.internal.hotspot.HotSpotEvidenceDocument
import io.mazewall.profiler.internal.hotspot.HotSpotReplayLimits
import io.mazewall.profiler.internal.hotspot.HotSpotWireReader
import io.mazewall.profiler.internal.hotspot.StructuredProfileEvidence
import java.io.InputStream

internal data class HotSpotReplayMeasurement(
    val evidence: StructuredProfileEvidence,
    val wireRecords: Int,
    val pipelineNanos: Long,
    val mappingNanos: Long,
    val finishNanos: Long,
)

/** Offline schema-1 projection only: timings cannot certify a native lifecycle. */
internal fun measureReplay(
    input: InputStream,
    limits: HotSpotReplayLimits,
): HotSpotReplayMeasurement {
    val accumulator = HotSpotEvidenceAssembler(limits).begin()
    var records = 0
    var mappingNanos = 0L
    val started = System.nanoTime()
    val receipt = HotSpotWireReader(limits).read(input) { row ->
        val mappingStarted = System.nanoTime()
        accumulator.accept(row)
        mappingNanos += System.nanoTime() - mappingStarted
        records++
    }
    val pipelineNanos = System.nanoTime() - started
    val finishStarted = System.nanoTime()
    val evidence = accumulator.finish(receipt)
    val finishNanos = System.nanoTime() - finishStarted
    return HotSpotReplayMeasurement(evidence, records, pipelineNanos, mappingNanos, finishNanos)
}

internal data class HotSpotRenderedReplay(
    val replay: HotSpotReplayMeasurement,
    val canonicalJson: String,
    val renderNanos: Long,
)

internal fun measureReplayAndRender(
    input: InputStream,
    limits: HotSpotReplayLimits,
): HotSpotRenderedReplay {
    val measured = measureReplay(input, limits)
    val started = System.nanoTime()
    val text = HotSpotEvidenceDocument.encode(measured.evidence)
    return HotSpotRenderedReplay(measured, text, System.nanoTime() - started)
}
