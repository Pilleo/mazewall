package dev.mazewall.profiler.jvmtiebpf.daemon

import dev.mazewall.profiler.jvmtiebpf.attribution.AgentDefinitionFile
import dev.mazewall.profiler.jvmtiebpf.attribution.CoverageRecoveryEvidence
import dev.mazewall.profiler.jvmtiebpf.attribution.EvidenceIntegrity
import dev.mazewall.profiler.jvmtiebpf.attribution.ResolutionStatus
import dev.mazewall.profiler.jvmtiebpf.attribution.TierECollectorRuntimeResult
import dev.mazewall.profiler.jvmtiebpf.attribution.TierEProfile

/** Platform-neutral terminal projection; Tier E evidence is never policy-eligible. */
internal data class TierETerminalReport(
    val evidenceIntegrity: EvidenceIntegrity,
    val terminalReason: String,
    val resolvedSyscalls: Int,
    val captureDomainValidity: Boolean,
    val transportCompleteness: Boolean,
    val attributionCoverage: Boolean,
    val dictionaryIntegrity: Boolean,
    val lifecycleValidity: Boolean,
    val registrationId: String? = null,
    val sessionEpoch: Long? = null,
    val targetPid: Int? = null,
    val processIncarnation: Long? = null,
    val artifactByteLength: Long? = null,
    val artifactSha256: String? = null,
    val policyEligibility: Boolean = false,
    /** Bounded retained-edge recovery accounting; ring verdicts stay authoritative. */
    val recoveryEvidence: CoverageRecoveryEvidence = CoverageRecoveryEvidence(),
) {
    companion object {
        fun from(
            result: TierECollectorRuntimeResult,
            target: TierERegisteredTarget? = null,
            contents: AgentDefinitionFile.Contents? = null,
        ): TierETerminalReport {
            val dimensions = result.profile.integrity.verdictDimensions
            return TierETerminalReport(
                evidenceIntegrity = result.profile.integrity.evidenceIntegrity,
                terminalReason = result.terminalReason.name,
                resolvedSyscalls = resolvedCount(result.profile),
                captureDomainValidity = dimensions.captureDomainValid,
                transportCompleteness = dimensions.transportComplete,
                attributionCoverage = dimensions.attributionCoverageValid,
                dictionaryIntegrity = dimensions.dictionaryIntegrityValid,
                lifecycleValidity = dimensions.lifecycleValid,
                registrationId = target?.registrationId,
                sessionEpoch = target?.sessionEpoch?.value,
                targetPid = target?.pid,
                processIncarnation = target?.processIncarnation,
                artifactByteLength = contents?.sourceByteLength,
                artifactSha256 = contents?.sourceSha256,
                recoveryEvidence = result.profile.integrity.recoveryEvidence,
            )
        }

        internal fun resolvedCount(profile: TierEProfile): Int = profile.syscalls.count { it.resolutionStatus == ResolutionStatus.RESOLVED }
    }
}
