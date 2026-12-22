package io.mazewall.sbob.core.internal

import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.SbobFailureException
import kotlinx.serialization.SerializationException
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.contentOrNull
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.util.ArrayDeque
import java.util.TreeMap
import java.util.TreeSet
import java.util.regex.PatternSyntaxException

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Parses GraalVM Reachability Metadata Repository catalog/version `index.json` files,
 * expands transitive `requires` closures, and selects version directories.
 */
internal object MetadataCatalogIndex {
    private val json = Json { ignoreUnknownKeys = true }

    internal data class CatalogEntry(
        val directory: String,
        val module: String,
        val requires: List<String>,
    )

    internal data class VersionEntry(
        val metadataVersion: String,
        val testedVersions: List<String>,
        val defaultFor: String?,
        val latest: Boolean,
    )

    internal fun parseCatalogIndex(indexFile: Path): List<CatalogEntry> {
        val array = parseJsonArray(indexFile)
        return array.mapNotNull { elem ->
            val obj = elem as? JsonObject ?: return@mapNotNull null
            val directory = obj.stringField("directory") ?: return@mapNotNull null
            val module = obj.stringField("module") ?: return@mapNotNull null
            val requires =
                (obj["requires"] as? JsonArray)
                    ?.mapNotNull { (it as? JsonPrimitive)?.contentOrNull?.trim()?.takeIf(String::isNotEmpty) }
                    .orEmpty()
            CatalogEntry(directory, module, requires)
        }
    }

    internal fun parseVersionIndex(indexFile: Path): List<VersionEntry> {
        val array = parseJsonArray(indexFile)
        return array.mapNotNull { elem ->
            val obj = elem as? JsonObject ?: return@mapNotNull null
            val metadataVersion = obj.stringField("metadata-version") ?: return@mapNotNull null
            val tested =
                (obj["tested-versions"] as? JsonArray)
                    ?.mapNotNull { (it as? JsonPrimitive)?.contentOrNull?.trim()?.takeIf(String::isNotEmpty) }
                    .orEmpty()
            val defaultFor = obj.stringField("default-for")
            val latest = (obj["latest"] as? JsonPrimitive)?.booleanOrNull == true
            VersionEntry(metadataVersion, tested, defaultFor, latest)
        }
    }

    internal fun expandCatalogClosure(
        seedModules: Set<String>,
        byModule: Map<String, List<CatalogEntry>>,
    ): List<CatalogEntry> {
        val queue = ArrayDeque<String>()
        val visited = TreeSet<String>()
        for (module in seedModules.sorted()) {
            if (module in byModule && visited.add(module)) {
                queue.add(module)
            }
        }
        val matched = TreeMap<String, CatalogEntry>()
        while (queue.isNotEmpty()) {
            val current = queue.removeFirst()
            for (entry in byModule[current].orEmpty()) {
                matched.putIfAbsent("${entry.module}|${entry.directory}", entry)
                for (req in entry.requires) {
                    if (req in byModule && visited.add(req)) {
                        queue.add(req)
                    }
                }
            }
        }
        return matched.values.toList()
    }

    internal fun selectVersionDir(
        entries: List<VersionEntry>,
        artifactVersion: String?,
    ): String? {
        if (artifactVersion != null) {
            entries.firstOrNull { artifactVersion in it.testedVersions }?.let { return it.metadataVersion }
            entries.firstOrNull { matchesDefaultFor(it.defaultFor, artifactVersion) }?.let { return it.metadataVersion }
        }
        return (entries.firstOrNull { it.latest } ?: entries.lastOrNull())?.metadataVersion
    }

    internal fun invalidRepo(
        message: String,
        cause: Throwable? = null,
    ): SbobFailureException = SbobFailureException(ExitCode.ERR_INVALID_CONFIGURATION, message, cause = cause)

    private fun matchesDefaultFor(
        pattern: String?,
        version: String,
    ): Boolean {
        if (pattern.isNullOrBlank()) {
            return false
        }
        return try {
            Regex(pattern).matches(version)
        } catch (ex: PatternSyntaxException) {
            throw invalidRepo("Invalid default-for regex '$pattern' in metadata repository index", ex)
        }
    }

    private fun parseJsonArray(indexFile: Path): JsonArray {
        val raw = Files.readString(indexFile, StandardCharsets.UTF_8)
        val root =
            try {
                json.parseToJsonElement(raw)
            } catch (ex: SerializationException) {
                failInvalidJson(indexFile, ex)
            } catch (ex: IllegalArgumentException) {
                failInvalidJson(indexFile, ex)
            }
        return root as? JsonArray
            ?: throw invalidRepo("Expected JSON array in metadata index $indexFile")
    }

    private fun failInvalidJson(
        indexFile: Path,
        ex: Exception,
    ): Nothing = throw invalidRepo("Invalid JSON in metadata index $indexFile: ${ex.message.orEmpty()}", ex)

    private fun JsonObject.stringField(key: String): String? = (this[key] as? JsonPrimitive)?.contentOrNull?.trim()?.takeIf(String::isNotEmpty)
}
