@file:OptIn(MazewallExperimental::class)

package dev.mazewall.profiler.conformance

import dev.mazewall.enforcer.api.MazewallExperimental
import dev.mazewall.enforcer.api.execution.LiveCorridorEntry
import dev.mazewall.enforcer.api.execution.LiveCorridorPlan
import dev.mazewall.enforcer.api.execution.LiveCorridorProvenance
import dev.mazewall.enforcer.api.execution.PinnedPlanArtifact
import java.security.MessageDigest
import java.util.HexFormat
import java.util.Locale

private const val NORMALIZED_PROVENANCE_TOKEN = "__normalized__"

/**
 * Produces deterministic canonical JSON containing only authorization-bearing fields:
 * `formatVersion`, `entry`, `pinnedArtifacts[{label, sha256}]` sorted by `(sha256, label)`
 * with `canonicalPath` stripped, and `corridors`. Advisory `provenance` is normalized out.
 */
public fun canonicalAuthorizationJson(plan: LiveCorridorPlan): String {
    val normalizedArtifacts =
        plan.pinnedArtifacts
            .sortedWith(compareBy<PinnedPlanArtifact> { it.sha256 }.thenBy { it.label })
            .map { artifact ->
                PinnedPlanArtifact(
                    label = artifact.label,
                    sha256 = artifact.sha256,
                    canonicalPath = null,
                )
            }
    val normalizedCorridors =
        plan.corridors.sortedWith(
            compareBy<LiveCorridorEntry> { it.route.name }
                .thenBy { it.access.name }
                .thenBy { entry -> entry.pathPrefixes.joinToString("\u0000") }
                .thenBy { entry ->
                    entry.frames.joinToString("->") { "${it.owner}#${it.name}${it.descriptor}" }
                },
        )
    val normalizedPlan =
        LiveCorridorPlan(
            provenance = LiveCorridorProvenance(NORMALIZED_PROVENANCE_TOKEN, NORMALIZED_PROVENANCE_TOKEN),
            entry = plan.entry,
            pinnedArtifacts = normalizedArtifacts,
            corridors = normalizedCorridors,
        )
    return normalizedPlan.toJson()
}

/** Computes the lowercase SHA-256 hex digest of [canonicalAuthorizationJson]. */
public fun authorizationSha256(plan: LiveCorridorPlan): String {
    val digest = MessageDigest.getInstance("SHA-256")
    return HexFormat.of().formatHex(digest.digest(canonicalAuthorizationJson(plan).toByteArray(Charsets.UTF_8)))
}

/** Asserts two [LiveCorridorPlan] instances have identical authorization-bearing structure and digest. */
public fun assertStructuralParity(
    leftLabel: String,
    left: LiveCorridorPlan,
    rightLabel: String,
    right: LiveCorridorPlan,
) {
    val leftJson = canonicalAuthorizationJson(left)
    val rightJson = canonicalAuthorizationJson(right)
    val leftSha = authorizationSha256(left)
    val rightSha = authorizationSha256(right)
    if (leftSha != rightSha || leftJson != rightJson) {
        throw AssertionError(
            "LiveCorridorPlan structural parity mismatch between $leftLabel (sha256=$leftSha) and " +
                "$rightLabel (sha256=$rightSha)\n$leftLabel=$leftJson\n$rightLabel=$rightJson",
        )
    }
}

/** Asserts that [plan] carries truthful provenance matching [contract]. */
public fun assertProvenanceTruthful(
    contract: ProfilerFlavourContract,
    plan: LiveCorridorPlan,
) {
    val expectedSource =
        contract.expectedProvenanceSource
            ?: failAssertion(
                "Flavour ${contract.flavourId} does not declare an expected LiveCorridorPlan provenance source",
            )
    if (plan.provenance.source != expectedSource) {
        failAssertion(
            "Flavour ${contract.flavourId} expected provenance source '$expectedSource', " +
                "but got '${plan.provenance.source}'",
        )
    }
    when (contract.policyEligibility) {
        PolicyEligibility.OBSERVATIONAL_INCOMPLETE -> {
            val note = plan.provenance.policyEligibilityNote.lowercase(Locale.ROOT)
            if ("policy_eligibility=true" in note) {
                failAssertion(
                    "Flavour ${contract.flavourId} provenance must not claim policy_eligibility=true: " +
                        plan.provenance.policyEligibilityNote,
                )
            }
            val honestMarkerPresent =
                "observational" in note ||
                    "incomplete" in note ||
                    "non-policy" in note ||
                    "policy_eligibility=false" in note
            if (!honestMarkerPresent) {
                failAssertion(
                    "Flavour ${contract.flavourId} provenance note must state observational/incomplete/non-policy " +
                        "honesty, but got: '${plan.provenance.policyEligibilityNote}'",
                )
            }
        }
        PolicyEligibility.KERNEL_COMPLETE,
        PolicyEligibility.KERNEL_COMPLETE_PROCESS_SPEC_ONLY,
        -> Unit
    }
}

private fun failAssertion(message: String): Nothing = throw AssertionError(message)
