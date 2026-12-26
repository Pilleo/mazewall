@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.profiler.api

import io.mazewall.enforcer.api.MazewallExperimental
import io.mazewall.profiler.internal.hotspot.HotSpotEvidenceDocument
import io.mazewall.profiler.internal.hotspot.HotSpotFrame
import io.mazewall.profiler.internal.hotspot.HotSpotOccurrence
import io.mazewall.profiler.internal.hotspot.HotSpotProvider
import io.mazewall.profiler.internal.hotspot.HotSpotReplaySummary
import io.mazewall.profiler.internal.hotspot.HotSpotStackEvidence
import org.jetbrains.annotations.ApiStatus
import io.mazewall.profiler.internal.hotspot.StructuredProfileEvidence as InternalEvidence

/** Immutable selected-event diagnostics. Physical finalization is independent of collection completeness. */
@MazewallExperimental
@ApiStatus.Experimental
public class StructuredProfileEvidence internal constructor(
    internal val owner: InternalEvidence,
) {
    public val sessionId: String = owner.sessionId
    public val records: List<StructuredProfileOccurrence> = java.util.List.copyOf(owner.records.map(::StructuredProfileOccurrence))
    public val summary: StructuredProfileSummary = StructuredProfileSummary(owner.summary)
    public val discardedOccurrences: Long = owner.discardedOccurrences.toLong()
    public val retainedBytes: Int = owner.retainedBytes
    public val recoveries: List<String> = owner.recoveries
    public val discardedRecoveries: Long = owner.discardedRecoveries.toLong()
    public val pendingOccurrences: Long = owner.pendingOccurrences.toLong()
    public val finalized: Boolean = owner.finalized
    public val collectionLossComplete: Boolean = false
    public val policyEligibility: Boolean = false
    public val runtimeProfile: String? = owner.runtimeProfile
    public val terminalAccountingComplete: Boolean = owner.terminalAccountingComplete
    public val retentionComplete: Boolean = owner.retentionComplete

    /** Bounded diagnostic report; it is not a policy certificate or native-resource attestation. */
    public fun toJson(): String = HotSpotEvidenceDocument.encode(owner)

    public companion object {
        @JvmStatic
        public fun fromJson(json: String): StructuredProfileEvidence = StructuredProfileEvidence(HotSpotEvidenceDocument.decode(json))
    }
}

@MazewallExperimental
@ApiStatus.Experimental
public class StructuredProfileOccurrence internal constructor(
    value: HotSpotOccurrence,
) {
    public val eventId: String = value.eventId
    public val event: StructuredProfileEvent = StructuredProfileEvent(value.event)
    public val evidence: StructuredProfileStackEvidence = StructuredProfileStackEvidence(value.evidence)
}

@MazewallExperimental
@ApiStatus.Experimental
public class StructuredProfileStackEvidence internal constructor(
    private val value: HotSpotStackEvidence,
) {
    public val attribution: String = value.attribution.wireValue
    public val walk: String = value.walk
    public val scopeLookup: String = value.scopeLookup
    public val reason: String? = value.reason
    public val provider: StructuredProfileProvider? = value.provider?.let(::StructuredProfileProvider)
    public val frames: List<StructuredProfileFrame> = java.util.List.copyOf(value.frames.map(::StructuredProfileFrame))
    public val rawErrors: List<String> = value.rawErrors
    public val rawJson: String get() = value.rawJson
}

@MazewallExperimental
@ApiStatus.Experimental
public class StructuredProfileProvider internal constructor(
    value: HotSpotProvider,
) {
    public val name: String = value.name
    public val gadgetRevision: String = value.gadgetRevision
    public val profilerRevision: String = value.profilerRevision
    public val patchSha256: String = value.patchSha256
}

/** Leaf/root order, unsigned provider positions and optional source/BCI domains are preserved verbatim. */
@MazewallExperimental
@ApiStatus.Experimental
public class StructuredProfileFrame internal constructor(
    private val value: HotSpotFrame,
) {
    public val providerType: Int = value.providerType.toInt()
    public val frameType: String = value.frameType
    public val functionName: String = value.functionName
    public val functionOffset: Long? = value.functionOffset?.toLong()
    public val sourceFile: String? = value.sourceFile
    public val sourceLine: Long? = value.sourceLine?.toLong()
    public val sourceColumn: Long? = value.sourceColumn?.toLong()
    public val nativeAddress: Long? = value.nativeAddress?.toLong()
    public val bci: Long? = value.bci?.toLong()
    public val rawBci: Long? = value.rawBci?.toLong()
    public val rawPosition: Long = value.rawPosition.toLong()
    public val positionDomain: String = value.positionDomain
    public val errorFrame: Boolean = value.errorFrame
    public val scopeLookup: String? = value.scopeLookup
    public val scopeWalk: String? = value.scopeWalk
    public val bciState: String? = value.bciState
    public val qualityDiagnostic: String? = value.qualityDiagnostic
    public val rawJson: String get() = value.rawJson
}

@MazewallExperimental
@ApiStatus.Experimental
public class StructuredProfileSummary internal constructor(
    value: HotSpotReplaySummary,
) {
    public val received: Long = value.received.toLong()
    public val resolved: Long = value.resolved.toLong()
    public val unavailable: Long = value.unavailable.toLong()
    public val skipped: Long = value.skipped.toLong()
    public val terminalAccountingComplete: Boolean = value.terminalAccountingComplete
    public val physicalDrainComplete: Boolean = value.physicalDrainComplete
    public val observedEventLoss: Long? = value.observedEventLoss?.toLong()
    public val rawJson: String = value.rawJson
}
