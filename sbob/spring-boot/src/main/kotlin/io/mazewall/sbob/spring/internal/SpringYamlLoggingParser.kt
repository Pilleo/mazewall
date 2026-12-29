package io.mazewall.sbob.spring.internal

import io.mazewall.sbob.core.internal.BoundedYamlConfigLoader

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Thin wrapper delegating Spring `application.yml` / `application.yaml` parsing to `:sbob:core`'s
 * bounded `snakeyaml-engine` loader ([BoundedYamlConfigLoader]).
 */
internal object SpringYamlLoggingParser {
    fun parseDocuments(
        rawYaml: String,
        sourcePath: String,
    ): List<Any?> =
        BoundedYamlConfigLoader.parseDocuments(
            rawYaml = rawYaml,
            sourcePath = sourcePath,
            label = "Spring logging YAML",
        )
}
