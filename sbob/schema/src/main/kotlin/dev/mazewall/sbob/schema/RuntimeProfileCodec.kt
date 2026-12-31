package dev.mazewall.sbob.schema

import dev.mazewall.sbob.schema.internal.RuntimeProfileDecoder
import dev.mazewall.sbob.schema.internal.RuntimeProfileEncoder
import dev.mazewall.sbob.schema.internal.YamlSupport

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Deterministic SBoB v0.4.0 YAML and JSON codec for [RuntimeProfileDocument].
 */
public object RuntimeProfileCodec {
    /** Serializes [doc] into deterministic SBoB v0.4.0 YAML. */
    public fun toYaml(doc: RuntimeProfileDocument): String = YamlSupport.dumpYaml(RuntimeProfileEncoder.encodeDocumentMap(doc))

    /** Serializes [doc] into compact JSON suitable for `sbob-go` ingestion and hashing. */
    public fun toJson(doc: RuntimeProfileDocument): String = YamlSupport.encodeCanonicalJson(YamlSupport.toJsonElement(RuntimeProfileEncoder.encodeDocumentMap(doc)))

    /** Parses an SBoB `RuntimeProfile` YAML or JSON string into [RuntimeProfileDocument]. */
    public fun fromYaml(yaml: String): RuntimeProfileDocument = RuntimeProfileDecoder.decode(yaml)
}
