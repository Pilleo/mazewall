package io.mazewall.sbob

import io.mazewall.enforcer.api.Policy
import io.mazewall.enforcer.api.PolicyBuilder
import io.mazewall.enforcer.api.PolicyScope
import io.mazewall.enforcer.api.RuntimeProfile
import io.mazewall.enforcer.api.SbobFidelityEntry
import io.mazewall.enforcer.api.SbobFidelityReport
import io.mazewall.enforcer.api.SbobProjection
import io.mazewall.enforcer.api.SbobProjectionCategory
import io.mazewall.enforcer.api.SbobProjectionDisposition
import io.mazewall.enforcer.api.Uncompiled
import io.mazewall.enforcer.api.baseAny
import io.mazewall.enforcer.api.forRuntime
import io.mazewall.sbob.schema.RuntimeProfileDocument
import java.nio.file.Path

// @ref: docs/architecture/proposal-sbob-spec-interop.md

/**
 * Best-effort kernel projection of a validated SBOB v0.4.0 [RuntimeProfileDocument]
 * onto an immutable `:enforcer` [Policy] with an explicit [SbobFidelityReport].
 */
internal object SbobProjector {
    private const val API_VERSION_PREFIX = "profiles.sbob/"
    private const val MANAGED_BY_USER = "User"

    fun validateEnvelope(document: RuntimeProfileDocument) {
        require(document.kind == RuntimeProfileDocument.KIND_RUNTIME_PROFILE) {
            "Expected kind '${RuntimeProfileDocument.KIND_RUNTIME_PROFILE}', got '${document.kind}'"
        }
        require(document.apiVersion.startsWith(API_VERSION_PREFIX)) {
            "Expected apiVersion starting with '$API_VERSION_PREFIX', got '${document.apiVersion}'"
        }
        val subjectLabel = document.metadata.labels[RuntimeProfileDocument.LABEL_SUBJECT_TYPE]
        if (subjectLabel != null) {
            require(subjectLabel == document.subject) {
                "Label '${RuntimeProfileDocument.LABEL_SUBJECT_TYPE}' ('$subjectLabel') disagrees with document subject '${document.subject}'"
            }
        }
    }

    fun project(
        document: RuntimeProfileDocument,
        base: Policy<*, Uncompiled>,
        runtime: RuntimeProfile,
        container: String?,
        baseCwd: Path?,
    ): SbobProjection {
        validateEnvelope(document)
        val entries = mutableListOf<SbobFidelityEntry>()
        val isGoverning = document.metadata.annotations[RuntimeProfileDocument.ANNOTATION_MANAGED_BY] == MANAGED_BY_USER
        if (!isGoverning) {
            entries +=
                SbobFidelityEntry(
                    category = SbobProjectionCategory.GOVERNANCE,
                    disposition = SbobProjectionDisposition.NOT_ENFORCED,
                    source = "metadata.annotations[${RuntimeProfileDocument.ANNOTATION_MANAGED_BY}]",
                    detail = "Document lacks '${RuntimeProfileDocument.ANNOTATION_MANAGED_BY}: $MANAGED_BY_USER'; treated as learned/non-governing profile under SBOB 1.2.4.",
                )
        }

        val sections = resolveSections(document, container)
        var builder =
            PolicyBuilder<PolicyScope.ThreadLocalOnly>()
                .baseAny(base.definition)
                .forRuntime(runtime)

        val (afterSyscalls, subtractedSyscalls) = SbobProjectionSections.projectSyscalls(builder, base.definition, sections, entries)
        builder = SbobProjectionSections.projectOpens(afterSyscalls, base.definition, sections, baseCwd, entries)
        builder = SbobProjectionSections.projectExecs(builder, base.definition, sections, subtractedSyscalls, baseCwd, entries)
        val (afterNetwork, requiresAbi4) = SbobProjectionSections.projectNetwork(builder, sections, entries)
        builder = afterNetwork
        recordUnsupportedSections(sections, entries)

        val report =
            SbobFidelityReport(
                entries = entries.toList(),
                requiresLandlockNetAbi4 = requiresAbi4,
                isGoverningDocument = isGoverning,
            )
        return SbobProjection(Policy(builder.build()), report)
    }

    private fun resolveSections(
        document: RuntimeProfileDocument,
        container: String?,
    ): BehavioralSections {
        val spec = document.spec
        val isGrouped = spec.containers != null || spec.initContainers != null || spec.ephemeralContainers != null
        if (!isGrouped) {
            require(container == null) {
                "Container name '${container.orEmpty()}' provided for ungrouped RuntimeProfile '${document.metadata.name}'"
            }
            return BehavioralSections.fromSpec(spec)
        }
        val nonNullContainer =
            requireNotNull(container) {
                "Grouped RuntimeProfile '${document.metadata.name}' requires a container name for projection"
            }
        val requestedContainer =
            requireNotNull(nonNullContainer.takeIf(String::isNotBlank)) {
                "Grouped RuntimeProfile '${document.metadata.name}' requires a container name for projection"
            }
        val candidates =
            listOf(
                "spec.containers" to spec.containers.orEmpty(),
                "spec.initContainers" to spec.initContainers.orEmpty(),
                "spec.ephemeralContainers" to spec.ephemeralContainers.orEmpty(),
            )
        var resolved: BehavioralSections? = null
        for ((groupPrefix, list) in candidates) {
            val match = list.firstOrNull { it.name == requestedContainer }
            if (match != null) {
                resolved = BehavioralSections.fromContainer(groupPrefix, match)
                break
            }
        }
        return requireNotNull(resolved) {
            "Container '$requestedContainer' not found in grouped RuntimeProfile '${document.metadata.name}'"
        }
    }

    private fun recordUnsupportedSections(
        sections: BehavioralSections,
        entries: MutableList<SbobFidelityEntry>,
    ) {
        if (sections.capabilities.isNotEmpty()) {
            entries +=
                SbobFidelityEntry(
                    category = SbobProjectionCategory.CAPABILITY,
                    disposition = SbobProjectionDisposition.WIDENED,
                    source = "${sections.sourcePrefix}.capabilities",
                    detail = "Linux capabilities (${sections.capabilities.joinToString()}) are not managed by seccomp/Landlock projection.",
                )
        }
        if (sections.endpoints.isNotEmpty()) {
            entries +=
                SbobFidelityEntry(
                    category = SbobProjectionCategory.ENDPOINT,
                    disposition = SbobProjectionDisposition.WIDENED,
                    source = "${sections.sourcePrefix}.endpoints",
                    detail = "HTTP/gRPC endpoints (${sections.endpoints.size}) are not enforced at L7.",
                )
        }
        if (sections.seccompProfile != null) {
            entries +=
                SbobFidelityEntry(
                    category = SbobProjectionCategory.SECCOMP_PROFILE,
                    disposition = SbobProjectionDisposition.NOT_ENFORCED,
                    source = "${sections.sourcePrefix}.seccompProfile",
                    detail = "Carried seccompProfile is preserved by codec and not evaluated by projection.",
                )
        }
        if (!sections.rulePolicies.isNullOrEmpty()) {
            entries +=
                SbobFidelityEntry(
                    category = SbobProjectionCategory.RULE_POLICY,
                    disposition = SbobProjectionDisposition.NOT_ENFORCED,
                    source = "${sections.sourcePrefix}.rulePolicies",
                    detail = "rulePolicies are not evaluated by kernel projection.",
                )
        }
        val subCaps = sections.subtract?.capabilities.orEmpty()
        if (subCaps.isNotEmpty()) {
            entries +=
                SbobFidelityEntry(
                    category = SbobProjectionCategory.SUBTRACT_UNENFORCED,
                    disposition = SbobProjectionDisposition.WIDENED,
                    source = "${sections.sourcePrefix}.subtract.capabilities",
                    detail = "Capability subtracts (${subCaps.joinToString()}) are not enforced by kernel projection.",
                )
        }
        val subEndpoints = sections.subtract?.endpoints.orEmpty()
        if (subEndpoints.isNotEmpty()) {
            entries +=
                SbobFidelityEntry(
                    category = SbobProjectionCategory.SUBTRACT_UNENFORCED,
                    disposition = SbobProjectionDisposition.WIDENED,
                    source = "${sections.sourcePrefix}.subtract.endpoints",
                    detail = "Endpoint subtracts (${subEndpoints.size}) are not enforced at L7.",
                )
        }
    }
}
