package dev.mazewall.sbob.core.internal

import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.SbobFailureException
import kotlinx.serialization.SerializationException
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.contentOrNull
import java.io.IOException
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.attribute.BasicFileAttributes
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
    const val MAX_METADATA_FILE_BYTES: Long = 16L * 1024L * 1024L
    private const val MAX_DEFAULT_FOR_REGEX_LENGTH = 256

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
        val compiledDefaultFor: Regex? = null,
    )

    internal fun parseCatalogIndex(indexFile: Path): List<CatalogEntry> {
        val array = parseJsonArray(indexFile)
        return array.mapIndexed { idx, elem ->
            val obj = elem as? JsonObject ?: throw invalidRepo("Catalog index entry [$idx] must be a JSON object in $indexFile")
            val directory = requireNonBlankString(obj, "directory", indexFile)
            validateRelativeDirSegment(directory, "directory", indexFile)
            val module = requireNonBlankString(obj, "module", indexFile)
            val requires = optionalStrictStringList(obj, "requires", indexFile)
            CatalogEntry(directory, module, requires)
        }
    }

    internal fun parseVersionIndex(indexFile: Path): List<VersionEntry> {
        val array = parseJsonArray(indexFile)
        return array.mapIndexed { idx, elem ->
            val obj = elem as? JsonObject ?: throw invalidRepo("Version index entry [$idx] must be a JSON object in $indexFile")
            val metadataVersion = requireNonBlankString(obj, "metadata-version", indexFile)
            validateRelativeDirSegment(metadataVersion, "metadata-version", indexFile)
            val tested = optionalStrictStringList(obj, "tested-versions", indexFile)
            val defaultFor = optionalStrictString(obj, "default-for", indexFile)
            val compiled = compileDefaultFor(defaultFor, indexFile)
            val latest = optionalStrictBoolean(obj, "latest", indexFile) ?: false
            VersionEntry(metadataVersion, tested, defaultFor, latest, compiled)
        }
    }

    internal fun readBoundedUtf8(file: Path): String =
        try {
            val attrs = Files.readAttributes(file, BasicFileAttributes::class.java, LinkOption.NOFOLLOW_LINKS)
            if (attrs.isSymbolicLink || !attrs.isRegularFile) {
                throw invalidRepo("Metadata file is missing, a symbolic link, or not a regular file: $file")
            }
            if (attrs.size() > MAX_METADATA_FILE_BYTES) {
                throw invalidRepo("Metadata file exceeds maximum allowed size ($MAX_METADATA_FILE_BYTES bytes): $file")
            }
            Files.readString(file, StandardCharsets.UTF_8)
        } catch (ex: IOException) {
            throw invalidRepo("Failed reading metadata file $file: ${ex.message.orEmpty()}", ex)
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
            entries.firstOrNull { matchesDefaultFor(it, artifactVersion) }?.let { return it.metadataVersion }
        }
        return (entries.firstOrNull { it.latest } ?: entries.lastOrNull())?.metadataVersion
    }

    internal fun invalidRepo(
        message: String,
        cause: Throwable? = null,
    ): SbobFailureException = SbobFailureException(ExitCode.ERR_INVALID_CONFIGURATION, message, cause = cause)

    private fun validateRelativeDirSegment(
        raw: String,
        field: String,
        indexFile: Path,
    ) {
        val normalized = raw.replace('\\', '/')
        if (normalized.startsWith('/') || normalized.contains(':') || normalized.contains('\u0000')) {
            throw invalidRepo("Absolute or invalid path '$raw' in '$field' of $indexFile")
        }
        val segments = normalized.split('/')
        if (segments.any { it.isEmpty() || it == ".." || it == "." }) {
            throw invalidRepo("Path traversal or empty segment '$raw' in '$field' of $indexFile")
        }
    }

    private fun compileDefaultFor(
        pattern: String?,
        indexFile: Path,
    ): Regex? {
        if (pattern.isNullOrBlank()) return null
        if (pattern.length > MAX_DEFAULT_FOR_REGEX_LENGTH) {
            failRepo("default-for regex exceeds max length ($MAX_DEFAULT_FOR_REGEX_LENGTH) in $indexFile")
        }
        if (isUnsafeDefaultForRegex(pattern)) {
            failRepo("Unsafe default-for regex '$pattern' in $indexFile")
        }
        return try {
            Regex(pattern)
        } catch (ex: PatternSyntaxException) {
            failRepo("Invalid default-for regex '$pattern' in metadata repository index $indexFile", ex)
        }
    }

    private data class RegexScanState(
        val index: Int = 0,
        val depth: Int = 0,
        val inCharClass: Boolean = false,
        val wildcards: Int = 0,
        val unsafe: Boolean = false,
    )

    private fun isUnsafeDefaultForRegex(pattern: String): Boolean {
        var state = RegexScanState()
        while (state.index < pattern.length && !state.unsafe) {
            state = stepRegexChar(pattern, state)
        }
        return state.unsafe
    }

    private fun stepRegexChar(
        pattern: String,
        state: RegexScanState,
    ): RegexScanState {
        val i = state.index
        val ch = pattern[i]
        return when {
            ch == '\\' ->
                state.copy(index = i + 2, unsafe = i + 1 < pattern.length && pattern[i + 1] in '1'..'9')
            ch == '[' -> state.copy(index = i + 1, inCharClass = true)
            ch == ']' -> state.copy(index = i + 1, inCharClass = false)
            !state.inCharClass && ch == '(' -> stepOpenGroup(pattern, state)
            !state.inCharClass && ch == ')' -> stepCloseGroup(pattern, state)
            !state.inCharClass && ch == '.' && i + 1 < pattern.length && pattern[i + 1] in "*+" ->
                state.copy(index = i + 1, wildcards = state.wildcards + 1, unsafe = state.wildcards + 1 > 1)
            else -> state.copy(index = i + 1)
        }
    }

    private fun stepOpenGroup(
        pattern: String,
        state: RegexScanState,
    ): RegexScanState {
        val nextDepth = state.depth + 1
        val isSpecial = state.index + 1 < pattern.length && pattern[state.index + 1] == '?'
        return state.copy(index = state.index + 1, depth = nextDepth, unsafe = nextDepth > 1 || isSpecial)
    }

    private fun stepCloseGroup(
        pattern: String,
        state: RegexScanState,
    ): RegexScanState {
        var next = state.index + 1
        while (next < pattern.length && pattern[next].isWhitespace()) next++
        val quantified = next < pattern.length && pattern[next] in "*+?{"
        return state.copy(index = state.index + 1, depth = (state.depth - 1).coerceAtLeast(0), unsafe = quantified)
    }

    private fun failRepo(
        message: String,
        cause: Throwable? = null,
    ): Nothing = throw SbobFailureException(ExitCode.ERR_INVALID_CONFIGURATION, message, cause = cause)

    private fun matchesDefaultFor(
        entry: VersionEntry,
        version: String,
    ): Boolean {
        val compiled = entry.compiledDefaultFor ?: return false
        return compiled.matches(version)
    }

    private fun parseJsonArray(indexFile: Path): JsonArray {
        val raw = readBoundedUtf8(indexFile)
        val root =
            try {
                json.parseToJsonElement(raw)
            } catch (ex: SerializationException) {
                failInvalidJson(indexFile, ex)
            } catch (ex: IllegalArgumentException) {
                failInvalidJson(indexFile, ex)
            }
        return root as? JsonArray
            ?: failRepo("Expected JSON array in metadata index $indexFile")
    }

    private fun failInvalidJson(
        indexFile: Path,
        ex: Exception,
    ): Nothing = failRepo("Invalid JSON in metadata index $indexFile: ${ex.message.orEmpty()}", ex)

    private fun requireNonBlankString(
        obj: JsonObject,
        key: String,
        indexFile: Path,
    ): String {
        val elem = obj[key] ?: failRepo("Missing required '$key' in $indexFile")
        val value = strictString(elem, key, indexFile)
        if (value.isBlank()) {
            failRepo("Field '$key' must not be blank in $indexFile")
        }
        return value.trim()
    }

    private fun optionalStrictString(
        obj: JsonObject,
        key: String,
        indexFile: Path,
    ): String? {
        val elem = obj[key] ?: return null
        return strictString(elem, key, indexFile).trim().takeIf(String::isNotEmpty)
    }

    private fun optionalStrictStringList(
        obj: JsonObject,
        key: String,
        indexFile: Path,
    ): List<String> {
        val elem = obj[key] ?: return emptyList()
        val array = elem as? JsonArray ?: failRepo("Field '$key' must be a JSON array in $indexFile")
        return array.map { item ->
            val value = strictString(item, key, indexFile).trim()
            if (value.isEmpty()) {
                failRepo("Field '$key' must not contain blank items in $indexFile")
            }
            value
        }
    }

    private fun optionalStrictBoolean(
        obj: JsonObject,
        key: String,
        indexFile: Path,
    ): Boolean? {
        val elem = obj[key] ?: return null
        val prim = elem as? JsonPrimitive ?: failRepo("Field '$key' must be a boolean in $indexFile")
        return if (!prim.isString) {
            prim.booleanOrNull ?: failRepo("Field '$key' must be a boolean in $indexFile")
        } else {
            failRepo("Field '$key' must be a boolean in $indexFile")
        }
    }

    private fun strictString(
        elem: JsonElement,
        key: String,
        indexFile: Path,
    ): String {
        val prim = elem as? JsonPrimitive ?: failRepo("Field '$key' must be a JSON string in $indexFile")
        if (!prim.isString) {
            failRepo("Field '$key' must be a JSON string primitive in $indexFile")
        }
        return prim.contentOrNull.orEmpty()
    }
}
