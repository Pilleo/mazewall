package dev.mazewall.enforcer.internal.artifact

import dev.mazewall.enforcer.api.CoverageFacet
import dev.mazewall.enforcer.api.OperationAdapter
import dev.mazewall.enforcer.api.OperationBinding
import dev.mazewall.enforcer.api.OperationPolicyDocument

/** Versioned framework-neutral binding envelope; trusted approval is deliberately external. */
internal object OperationDocumentJson {
    private const val VERSION = 1

    fun encode(document: OperationPolicyDocument): String =
        buildArtifactJsonObject {
            put("formatVersion", VERSION)
            put(
                "binding",
                buildArtifactJsonObject {
                    val binding = document.binding
                    put("operationId", binding.operationId)
                    put("adapter", binding.adapter.name)
                    put("implementationSha256", binding.implementationSha256)
                    put("resourceGeneration", binding.resourceGeneration)
                    put("identity", buildArtifactJsonObject { binding.adapterIdentity.toSortedMap().forEach { (key, value) -> put(key, value) } })
                },
            )
            put("policy", CanonicalPolicyJson.toJsonObject(document.policy))
            put(
                "missingCoverage",
                ArtifactJson.Arr(
                    document.missingCoverage
                        .map { it.name }
                        .sorted()
                        .map { ArtifactJson.Str(it) },
                ),
            )
            put(
                "reviewedExceptions",
                buildArtifactJsonObject {
                    document.reviewedExceptions.entries
                        .sortedBy { it.key.name }
                        .forEach { (facet, reason) -> put(facet.name, reason) }
                },
            )
        }.toJson()

    fun decode(document: String): OperationPolicyDocument {
        val root = StrictArtifactJson.parse(document).fields("formatVersion", "binding", "policy", "missingCoverage", "reviewedExceptions")
        require(root.getValue("formatVersion").intValue() == VERSION) { "Unsupported operation document version" }
        val binding = root.getValue("binding").objectValue().fields("operationId", "adapter", "implementationSha256", "resourceGeneration", "identity")
        val identity = binding
            .getValue("identity")
            .objectValue()
            .entries
            .mapValues { (_, value) -> value.stringValue() }
        val missing = root.getValue("missingCoverage").arrayValue().map { CoverageFacet.valueOf(it.stringValue()) }
        require(missing.distinct().size == missing.size) { "Duplicate missing-coverage facet" }
        val exceptions = root
            .getValue("reviewedExceptions")
            .objectValue()
            .entries
            .entries
            .associate { (facet, reason) -> CoverageFacet.valueOf(facet) to reason.stringValue() }
        return OperationPolicyDocument(
            OperationBinding(
                binding.getValue("operationId").stringValue(),
                OperationAdapter.valueOf(binding.getValue("adapter").stringValue()),
                binding.getValue("implementationSha256").stringValue(),
                binding.getValue("resourceGeneration").stringValue(),
                identity,
            ),
            CanonicalPolicyJson.decodeObject(root.getValue("policy").objectValue()),
            missing.toSet(),
            exceptions,
        )
    }
}
