package dev.mazewall.sbob.schema

import kotlinx.serialization.Serializable
import kotlinx.serialization.json.JsonElement

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Typed representation of an SBoB v0.4.0 `RuntimeProfile` YAML/JSON document (`sbob.base.yaml`),
 * aligned to `github.com/k8sstormcenter/sbob-go/profile` and preserving Clause 1.9 extra fields.
 */
@Serializable
public data class RuntimeProfileDocument(
    public val apiVersion: String = API_VERSION_V1BETA1,
    public val kind: String = KIND_RUNTIME_PROFILE,
    public val subject: String = SUBJECT_CONTAINER,
    public val metadata: Metadata,
    public val spec: Spec,
    public val status: Map<String, JsonElement>? = null,
    public val extra: Map<String, JsonElement> = emptyMap(),
) {
    /** SBoB metadata block carrying `sbob/subject-type`, `sbob/fragment-class`, and annotations. */
    @Serializable
    public data class Metadata(
        public val name: String,
        public val namespace: String? = null,
        public val labels: Map<String, String> = emptyMap(),
        public val annotations: Map<String, String> = emptyMap(),
        public val extra: Map<String, JsonElement> = emptyMap(),
    )

    /** Top-level or container-scoped behavioral spec block. */
    @Serializable
    public data class Spec(
        public val architectures: List<String> = emptyList(),
        public val capabilities: List<String> = emptyList(),
        public val execs: List<ExecCall> = emptyList(),
        public val opens: List<OpenCall> = emptyList(),
        public val syscalls: List<String> = emptyList(),
        public val endpoints: List<Endpoint> = emptyList(),
        public val ingress: List<NetworkNeighbor> = emptyList(),
        public val egress: List<NetworkNeighbor> = emptyList(),
        public val seccompProfile: JsonElement? = null,
        public val imageID: String? = null,
        public val imageTag: String? = null,
        public val rulePolicies: Map<String, JsonElement>? = null,
        public val identifiedCallStacks: JsonElement? = null,
        public val subtract: Subtract? = null,
        public val matchLabels: Map<String, String>? = null,
        public val matchExpressions: List<JsonElement>? = null,
        public val containers: List<ContainerSpec>? = null,
        public val initContainers: List<ContainerSpec>? = null,
        public val ephemeralContainers: List<ContainerSpec>? = null,
        public val extra: Map<String, JsonElement> = emptyMap(),
    )

    /** Process execution allowance or subtraction rule. */
    @Serializable
    public data class ExecCall(
        public val path: String,
        public val args: List<String>? = null,
        public val envs: List<String> = emptyList(),
        public val argsRequired: Boolean? = null,
        public val argsRegex: String? = null,
        public val extra: Map<String, JsonElement> = emptyMap(),
    )

    /** File open allowance or subtraction rule. */
    @Serializable
    public data class OpenCall(
        public val path: String,
        public val flags: List<String> = emptyList(),
        public val processes: List<String> = emptyList(),
        public val extra: Map<String, JsonElement> = emptyMap(),
    )

    /** HTTP/gRPC endpoint descriptor inside `spec.endpoints` or `spec.subtract.endpoints`. */
    @Serializable
    public data class Endpoint(
        public val endpoint: String,
        public val methods: List<String> = emptyList(),
        public val internal: Boolean? = null,
        public val direction: String,
        public val headers: JsonElement? = null,
        public val extensions: JsonElement? = null,
        public val extra: Map<String, JsonElement> = emptyMap(),
    )

    /** Network neighbor descriptor inside `ingress` or `egress`. */
    @Serializable
    public data class NetworkNeighbor(
        public val identifier: String? = null,
        public val type: String? = null,
        public val dns: String? = null,
        public val dnsNames: List<String> = emptyList(),
        public val ports: List<Port> = emptyList(),
        public val podSelector: Map<String, JsonElement>? = null,
        public val namespaceSelector: Map<String, JsonElement>? = null,
        public val ipAddress: String? = null,
        public val ipAddresses: List<String> = emptyList(),
        public val serviceRefNamespace: String? = null,
        public val serviceRefName: String? = null,
        public val serviceSelector: Map<String, JsonElement>? = null,
        public val entity: String? = null,
        public val extensions: JsonElement? = null,
        public val extra: Map<String, JsonElement> = emptyMap(),
    )

    /** Layer-4 protocol and port tuple on a [NetworkNeighbor]. */
    @Serializable
    public data class Port(
        public val name: String? = null,
        public val protocol: String = "",
        public val port: Int? = null,
        public val extra: Map<String, JsonElement> = emptyMap(),
    )

    /** Negative capability/exec/open/syscall/network assertions under `spec.subtract`. */
    @Serializable
    public data class Subtract(
        public val capabilities: List<String> = emptyList(),
        public val execs: List<ExecCall> = emptyList(),
        public val opens: List<OpenCall> = emptyList(),
        public val syscalls: List<String> = emptyList(),
        public val endpoints: List<Endpoint> = emptyList(),
        public val ingress: List<NetworkNeighbor> = emptyList(),
        public val egress: List<NetworkNeighbor> = emptyList(),
        public val extra: Map<String, JsonElement> = emptyMap(),
    )

    /** Per-container override block supported under `spec.containers`. */
    @Serializable
    public data class ContainerSpec(
        public val name: String,
        public val capabilities: List<String> = emptyList(),
        public val execs: List<ExecCall> = emptyList(),
        public val opens: List<OpenCall> = emptyList(),
        public val syscalls: List<String> = emptyList(),
        public val endpoints: List<Endpoint> = emptyList(),
        public val ingress: List<NetworkNeighbor> = emptyList(),
        public val egress: List<NetworkNeighbor> = emptyList(),
        public val seccompProfile: JsonElement? = null,
        public val imageID: String? = null,
        public val imageTag: String? = null,
        public val rulePolicies: Map<String, JsonElement>? = null,
        public val identifiedCallStacks: JsonElement? = null,
        public val subtract: Subtract? = null,
        public val extra: Map<String, JsonElement> = emptyMap(),
    )

    public companion object {
        public const val API_VERSION_V1BETA1: String = "profiles.sbob/v1beta1"
        public const val KIND_RUNTIME_PROFILE: String = "RuntimeProfile"
        public const val SUBJECT_CONTAINER: String = "container"
        public const val SBOB_SPEC_VERSION: String = "0.4.0"
        public const val LABEL_SUBJECT_TYPE: String = "sbob/subject-type"
        public const val LABEL_FRAGMENT_CLASS: String = "sbob/fragment-class"
        public const val ANNOTATION_MANAGED_BY: String = "sbob/managed-by"
        public const val ANNOTATION_SPEC_VERSION: String = "sbob/spec-version"
        public const val ANNOTATION_STATUS: String = "sbob/status"
        public const val ANNOTATION_COMPLETION: String = "sbob/completion"
        public const val ANNOTATION_PROVENANCE: String = "sbob.mazewall.dev/provenance"
        public const val ANNOTATION_WAIVER_COUNT: String = "sbob.mazewall.dev/waiver-count"
        public const val ANNOTATION_CANONICAL_JAR_SHA256: String = "sbob.mazewall.dev/canonical-jar-sha256"
        public const val ANNOTATION_JVM_PROFILE_SHA256: String = "sbob.mazewall.dev/jvm-profile-sha256"
    }
}
