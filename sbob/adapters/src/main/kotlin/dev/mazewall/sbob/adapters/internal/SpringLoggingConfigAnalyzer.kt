package dev.mazewall.sbob.adapters.internal

import dev.mazewall.sbob.core.ClasspathUniverse
import dev.mazewall.sbob.core.internal.BoundedYamlConfigLoader
import dev.mazewall.sbob.core.internal.LoggingConfigAnalyzer
import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.SbobFailureException
import java.nio.charset.StandardCharsets

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Spring-specific logging configuration analyzer for `application*.properties|yml|yaml` (including
 * `config/application*` and `WEB-INF/classes/` WAR layouts).
 * XML logging descriptors (`logback-spring.xml`, `log4j2-spring.xml`, etc.) are passed to
 * `:sbob:core` via `FrameworkContribution.additionalLoggingXmlPaths` so XXE-hardened DOM
 * parsing lives in a single implementation.
 */
public object SpringLoggingConfigAnalyzer {
    public const val MAX_CONFIG_BYTES: Int = 4 * 1024 * 1024
    private const val MAX_WALK_DEPTH = 32

    private val configPrefixes =
        listOf(
            "BOOT-INF/classes/config/application",
            "WEB-INF/classes/config/application",
            "config/application",
            "BOOT-INF/classes/application",
            "WEB-INF/classes/application",
            "application",
        )

    public val loggingOverrideKeys: List<String> =
        listOf(
            "logging.file.name",
            "logging.file.path",
            "LOGGING_FILE_NAME",
            "LOGGING_FILE_PATH",
            "logger.config",
            "logging.config",
            "LOGGING_CONFIG",
            "logback.configurationFile",
            "logback.configuration.file",
            "log4j2.configurationFile",
            "log4j2.configuration.file",
            "log4j.configurationFile",
            "log4j.configuration.file",
            "java.util.logging.config.file",
        )

    public fun isLoggingOverrideKey(key: String): Boolean = LoggingConfigAnalyzer.isLoggingOverrideKey(key)

    public fun writesLogFile(universe: ClasspathUniverse): Boolean {
        val propertyPaths = configPrefixes.flatMap { prefix -> universe.listResources(prefix) }.distinct()
        return propertyPaths.any { cfgPath ->
            universe.readAllResources(cfgPath).any { raw ->
                configWritesLogFile(cfgPath, raw)
            }
        }
    }

    public fun configWritesLogFile(
        path: String,
        bytes: ByteArray,
    ): Boolean =
        when {
            path.endsWith(".properties") -> {
                enforceMaxSize(bytes, path)
                val props = SpringPropertiesMergeSupport.loadPropertiesUtf8(bytes, path)
                props.stringPropertyNames().any { key ->
                    isLoggingOverrideKey(key) && !props.getProperty(key).isNullOrBlank()
                }
            }
            path.endsWith(".yml") || path.endsWith(".yaml") -> {
                enforceMaxSize(bytes, path)
                yamlWritesLogFile(String(bytes, StandardCharsets.UTF_8), path)
            }
            else -> false
        }

    public fun yamlWritesLogFile(
        yaml: String,
        sourcePath: String = "application.yml",
    ): Boolean {
        val docs = SpringYamlLoggingParser.parseDocuments(yaml, sourcePath)
        val visited = IntArray(1)
        return docs.any { doc -> nodeWritesLogFile(doc, prefix = "", depth = 0, sourcePath = sourcePath, visited = visited) }
    }

    private fun enforceMaxSize(
        bytes: ByteArray,
        path: String,
    ) {
        if (bytes.size > MAX_CONFIG_BYTES) {
            throw SbobFailureException(
                ExitCode.ERR_INVALID_CONFIGURATION,
                "Spring logging config '$path' exceeds maximum allowed size ($MAX_CONFIG_BYTES bytes)",
            )
        }
    }

    private fun nodeWritesLogFile(
        node: Any?,
        prefix: String,
        depth: Int,
        sourcePath: String,
        visited: IntArray,
    ): Boolean {
        if (depth > MAX_WALK_DEPTH) {
            throw SbobFailureException(
                ExitCode.ERR_INVALID_CONFIGURATION,
                "Spring logging YAML '$sourcePath' nesting depth exceeds $MAX_WALK_DEPTH",
            )
        }
        visited[0]++
        if (visited[0] > BoundedYamlConfigLoader.MAX_EXPANDED_NODES) {
            throw SbobFailureException(
                ExitCode.ERR_INVALID_CONFIGURATION,
                "Spring logging YAML '$sourcePath' expanded node count exceeds ${BoundedYamlConfigLoader.MAX_EXPANDED_NODES}",
            )
        }
        return when (node) {
            is Map<*, *> -> mapWritesLogFile(node, prefix, depth, sourcePath, visited)
            is List<*> -> node.any { item -> nodeWritesLogFile(item, prefix, depth + 1, sourcePath, visited) }
            else -> false
        }
    }

    private fun mapWritesLogFile(
        map: Map<*, *>,
        prefix: String,
        depth: Int,
        sourcePath: String,
        visited: IntArray,
    ): Boolean =
        map.entries.any { (rawKey, rawValue) ->
            val key = rawKey?.toString().orEmpty()
            val fullKey = if (prefix.isEmpty()) key else "$prefix.$key"
            when (rawValue) {
                is Map<*, *>, is List<*> -> nodeWritesLogFile(rawValue, fullKey, depth + 1, sourcePath, visited)
                null -> false
                else -> isLoggingOverrideKey(fullKey) && rawValue.toString().isNotBlank()
            }
        }
}
