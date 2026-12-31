package dev.mazewall.sbob.adapters.internal

import dev.mazewall.sbob.core.internal.BoundedYamlConfigLoader

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Thin wrapper delegating Spring `application.yml` / `application.yaml` parsing to `:sbob:core`'s
 * bounded `snakeyaml-engine` loader ([BoundedYamlConfigLoader]).
 */
public object SpringYamlLoggingParser {
    public fun parseDocuments(
        rawYaml: String,
        sourcePath: String,
    ): List<Any?> =
        BoundedYamlConfigLoader.parseDocuments(
            rawYaml = rawYaml,
            sourcePath = sourcePath,
            label = "Spring logging YAML",
        )
}
