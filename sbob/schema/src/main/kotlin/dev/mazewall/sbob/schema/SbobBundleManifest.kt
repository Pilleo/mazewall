package dev.mazewall.sbob.schema

import dev.mazewall.sbob.schema.internal.YamlSupport
import dev.mazewall.sbob.schema.internal.invalidConfig
import dev.mazewall.sbob.schema.internal.optionalMapList
import dev.mazewall.sbob.schema.internal.requireString
import kotlinx.serialization.Serializable

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Optional SBoB Chapter 5 Merkle fragment bundle manifest (`bundle.yaml`) for multi-fragment CI signing.
 */
@Serializable
public data class SbobBundleManifest(
    public val apiVersion: String = API_VERSION,
    public val kind: String = KIND,
    public val merkleRoot: String,
    public val fragments: List<FragmentDigest>,
) {
    /** Hash commitment for a single SBoB fragment inside the bundle. */
    @Serializable
    public data class FragmentDigest(
        public val path: String,
        public val fragmentClass: String,
        public val sha256: String,
    )

    /** Serializes this bundle manifest into deterministic YAML. */
    public fun toYaml(): String =
        YamlSupport.dumpYaml(
            linkedMapOf(
                "apiVersion" to apiVersion,
                "kind" to kind,
                "merkleRoot" to merkleRoot,
                "fragments" to fragments.map { fragment ->
                    linkedMapOf(
                        "path" to fragment.path,
                        "fragmentClass" to fragment.fragmentClass,
                        "sha256" to fragment.sha256,
                    )
                },
            ),
        )

    public companion object {
        public const val API_VERSION: String = "bundles.sbob/v1beta1"
        public const val KIND: String = "RuntimeBundle"

        /** Computes a deterministic binary Merkle root over ordered fragment digests. */
        public fun computeMerkleRoot(fragments: List<FragmentDigest>): String {
            if (fragments.isEmpty()) {
                return Sha256.hexUtf8("")
            }
            var layer = fragments.sortedBy { it.path }.map { it.sha256 }
            while (layer.size > 1) {
                val next = ArrayList<String>((layer.size + 1) / 2)
                var index = 0
                while (index < layer.size) {
                    val left = layer[index]
                    val right = if (index + 1 < layer.size) layer[index + 1] else left
                    next.add(Sha256.hexUtf8("$left:$right"))
                    index += 2
                }
                layer = next
            }
            return layer.first()
        }

        /** Parses a Chapter 5 `bundle.yaml` payload and validates fragment digests. */
        public fun fromYaml(yaml: String): SbobBundleManifest {
            val root = YamlSupport.loadRootMap(yaml, "bundle.yaml")
            val merkleRoot = root.requireString("merkleRoot", "bundle.yaml")
            if (!Sha256.isValidHex(merkleRoot)) {
                throw invalidConfig("Invalid 'merkleRoot' in bundle.yaml")
            }
            val fragments = root.optionalMapList("fragments").map { entry ->
                val sha = entry.requireString("sha256", "fragments")
                if (!Sha256.isValidHex(sha)) {
                    throw invalidConfig("Invalid fragment 'sha256' in bundle.yaml")
                }
                FragmentDigest(
                    path = entry.requireString("path", "fragments"),
                    fragmentClass = entry.requireString("fragmentClass", "fragments"),
                    sha256 = sha,
                )
            }
            return SbobBundleManifest(
                apiVersion = root.requireString("apiVersion", "bundle.yaml"),
                kind = root.requireString("kind", "bundle.yaml"),
                merkleRoot = merkleRoot,
                fragments = fragments,
            )
        }
    }
}
