package io.mazewall.sbob.core.internal

import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.SbobFailureException
import kotlinx.serialization.SerializationException
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Merges staging `-javaagent` `kernelMode=observe` JSON reports into
 * [ReachabilityMetadataParser.ParsedMetadata] for turnkey `observe -> seal` workflows.
 */
internal object ObserveReportIngestor {
    private val json = Json { ignoreUnknownKeys = true }

    fun merge(
        base: ReachabilityMetadataParser.ParsedMetadata,
        reportPaths: List<Path>,
    ): ReachabilityMetadataParser.ParsedMetadata {
        if (reportPaths.isEmpty()) {
            return base
        }
        val extraClasses = linkedSetOf<String>()
        val extraProxies = mutableListOf<List<String>>()
        for (path in reportPaths) {
            parseOneReport(path, extraClasses, extraProxies)
        }
        if (extraClasses.isEmpty() && extraProxies.isEmpty()) {
            return base
        }
        val mergedProxies =
            (base.unconditionalProxies + extraProxies)
                .map { it.sorted() }
                .distinct()
        return base.copy(
            unconditionalReflection = base.unconditionalReflection + extraClasses,
            allRegisteredReflectionTargets = base.allRegisteredReflectionTargets + extraClasses,
            instantiableReflectionTypes = base.instantiableReflectionTypes + extraClasses,
            unconditionalProxies = mergedProxies,
        )
    }

    private fun parseOneReport(
        path: Path,
        outClasses: MutableSet<String>,
        outProxies: MutableList<List<String>>,
    ) {
        if (Files.isSymbolicLink(path) || !Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS)) {
            throw SbobFailureException(
                ExitCode.ERR_INVALID_CONFIGURATION,
                "Observe report is missing, a symbolic link, or not a regular file: $path",
            )
        }
        val raw = Files.readString(path, StandardCharsets.UTF_8)
        val root = parseJsonObjectOrThrow(raw, path)
        val missing = root["missingClasses"] as? JsonArray
        missing?.forEach { elem ->
            val cls = (elem as? JsonPrimitive)?.contentOrNull?.trim()?.replace('.', '/')
            if (!cls.isNullOrEmpty()) {
                outClasses.add(cls)
            }
        }
        val proxies = root["missingProxyTuples"] as? JsonArray
        proxies?.forEach { elem ->
            val tuple = (elem as? JsonArray)?.mapNotNull { (it as? JsonPrimitive)?.contentOrNull?.trim()?.replace('.', '/') }
            if (!tuple.isNullOrEmpty()) {
                outProxies.add(tuple.sorted())
            }
        }
    }

    private fun parseJsonObjectOrThrow(
        raw: String,
        path: Path,
    ): JsonObject =
        try {
            json.parseToJsonElement(raw) as? JsonObject
        } catch (ex: SerializationException) {
            throw SbobFailureException(
                ExitCode.ERR_INVALID_CONFIGURATION,
                "Invalid observe report JSON in $path: ${ex.message.orEmpty()}",
                cause = ex,
            )
        } ?: throw SbobFailureException(
            ExitCode.ERR_INVALID_CONFIGURATION,
            "Observe report root must be a JSON object: $path",
        )
}
