package dev.mazewall.sbob.schema

import dev.mazewall.sbob.schema.internal.YamlSupport
import dev.mazewall.sbob.schema.internal.invalidConfig
import dev.mazewall.sbob.schema.internal.optionalMap
import dev.mazewall.sbob.schema.internal.optionalMapList
import dev.mazewall.sbob.schema.internal.requireString
import kotlinx.serialization.Serializable

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Cryptographic integrity manifest (`META-INF/sbob/sbob-seal.yaml`) binding all companion artifacts
 * and the non-SBoB content hash (`canonicalContentSha256`).
 */
@Serializable
public data class SbobSealManifest(
    public val schemaVersion: String = SbobJvmProfile.SCHEMA_VERSION,
    public val sbobSpecVersion: String = RuntimeProfileDocument.SBOB_SPEC_VERSION,
    public val subject: Subject,
    public val artifacts: List<ArtifactEntry>,
) {
    /** Archive identity and canonical non-SBoB ZIP content digest. */
    @Serializable
    public data class Subject(
        public val jarName: String,
        public val canonicalContentSha256: String,
    )

    /** Signed digest metadata for one artifact inside `META-INF/sbob/`. */
    @Serializable
    public data class ArtifactEntry(
        public val path: String,
        public val role: String,
        public val sizeBytes: Long,
        public val sha256: String,
    )

    /** Serializes this seal manifest into deterministic YAML. */
    public fun toYaml(): String = YamlSupport.dumpYaml(encodeMap())

    private fun encodeMap(): Map<String, Any?> =
        linkedMapOf(
            "schemaVersion" to schemaVersion,
            "sbobSpecVersion" to sbobSpecVersion,
            "subject" to linkedMapOf(
                "jarName" to subject.jarName,
                "canonicalContentSha256" to subject.canonicalContentSha256,
            ),
            "artifacts" to artifacts.map { entry ->
                linkedMapOf(
                    "path" to entry.path,
                    "role" to entry.role,
                    "sizeBytes" to entry.sizeBytes,
                    "sha256" to entry.sha256,
                )
            },
        )

    public companion object {
        public const val SBOB_PREFIX: String = "META-INF/sbob/"
        public const val PATH_BASE_YAML: String = "META-INF/sbob/sbob.base.yaml"
        public const val PATH_JVM_YAML: String = "META-INF/sbob/sbob-jvm.yaml"
        public const val PATH_CLASSES_ALLOW: String = "META-INF/sbob/sbob-classes.allow"
        public const val PATH_PROXIES_ALLOW: String = "META-INF/sbob/sbob-proxies.allow"
        public const val PATH_LOADER_SHA256: String = "META-INF/sbob/sbob-loader.sha256"
        public const val PATH_SEAL_YAML: String = "META-INF/sbob/sbob-seal.yaml"
        public const val PATH_SEAL_SIGNATURE: String = "META-INF/sbob/sbob-seal.yaml.sigstore.json"
        public const val PATH_LIBRARY_YAML: String = "META-INF/sbob/sbob-library.yaml"

        public val ROLE_BY_PATH: Map<String, String> = linkedMapOf(
            PATH_BASE_YAML to "sbob-runtime-profile-base",
            PATH_JVM_YAML to "sbob-jvm-companion",
            PATH_CLASSES_ALLOW to "jvm-class-allowlist",
            PATH_PROXIES_ALLOW to "jvm-proxy-allowlist",
            PATH_LOADER_SHA256 to "jvm-loader-digests",
        )

        /** Exact closed set of permitted entries under `META-INF/sbob/`. */
        public val CLOSED_ENTRY_SET: Set<String> = linkedSetOf(
            PATH_BASE_YAML,
            PATH_JVM_YAML,
            PATH_CLASSES_ALLOW,
            PATH_PROXIES_ALLOW,
            PATH_LOADER_SHA256,
            PATH_SEAL_YAML,
            PATH_SEAL_SIGNATURE,
        )

        /** Parses `META-INF/sbob/sbob-seal.yaml` and validates digests. */
        public fun fromYaml(yaml: String): SbobSealManifest {
            val root = YamlSupport.loadRootMap(yaml, "sbob-seal.yaml")
            val subjectMap = root.optionalMap("subject")
                ?: throw invalidConfig("Missing 'subject' in sbob-seal.yaml")
            val canonical = subjectMap.requireString("canonicalContentSha256", "subject")
            if (!Sha256.isValidHex(canonical)) {
                throw invalidConfig("Invalid 'canonicalContentSha256' in sbob-seal.yaml")
            }
            val artifacts = root.optionalMapList("artifacts").map(::decodeArtifact)
            return SbobSealManifest(
                schemaVersion = root.requireString("schemaVersion", "sbob-seal.yaml"),
                sbobSpecVersion = root.requireString("sbobSpecVersion", "sbob-seal.yaml"),
                subject = Subject(
                    jarName = subjectMap.requireString("jarName", "subject"),
                    canonicalContentSha256 = canonical,
                ),
                artifacts = artifacts,
            )
        }

        private fun decodeArtifact(entry: Map<String, Any?>): ArtifactEntry {
            val sizeNum = entry["sizeBytes"] as? Number
                ?: throw invalidConfig("Artifact 'sizeBytes' must be numeric")
            val digest = entry.requireString("sha256", "artifacts")
            if (!Sha256.isValidHex(digest)) {
                throw invalidConfig("Invalid artifact 'sha256' in sbob-seal.yaml")
            }
            return ArtifactEntry(
                path = entry.requireString("path", "artifacts"),
                role = entry.requireString("role", "artifacts"),
                sizeBytes = sizeNum.toLong(),
                sha256 = digest,
            )
        }
    }
}
