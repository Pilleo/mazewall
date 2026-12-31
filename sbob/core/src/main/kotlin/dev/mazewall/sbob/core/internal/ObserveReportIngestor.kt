package dev.mazewall.sbob.core.internal

import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.SbobFailureException
import kotlinx.serialization.SerializationException
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull
import java.io.IOException
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.attribute.BasicFileAttributes

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Merges staging `-javaagent` `kernelMode=observe` JSON reports into
 * [ReachabilityMetadataParser.ParsedMetadata] for turnkey `observe -> seal` workflows.
 */
internal object ObserveReportIngestor {
    private const val MAX_REPORT_BYTES = 16L * 1024L * 1024L
    private val VALID_INTERNAL_NAME_REGEX = Regex("^[A-Za-z0-9_/$]+$")
    private val violationKeys = listOf("unauthorizedHiddenClasses", "otherBytecodeViolations", "deniedNativeLibraries")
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
        val raw = readBoundedUtf8(path)
        val root = parseJsonObjectOrThrow(raw, path)
        val mode = requireStringField(root["mode"], "mode", path)
        if (mode != "observe") {
            throw invalidReport("Observe report 'mode' must be 'observe', got '$mode': $path")
        }
        rejectRecordedViolations(root, path)
        parseMissingClasses(root["missingClasses"], path, outClasses)
        parseMissingProxies(root["missingProxyTuples"], path, outProxies)
    }

    private fun readBoundedUtf8(path: Path): String =
        try {
            val attrs = Files.readAttributes(path, BasicFileAttributes::class.java, LinkOption.NOFOLLOW_LINKS)
            if (attrs.isSymbolicLink || !attrs.isRegularFile) {
                throw invalidReport("Observe report is missing, a symbolic link, or not a regular file: $path")
            }
            if (attrs.size() > MAX_REPORT_BYTES) {
                throw invalidReport("Observe report exceeds maximum allowed size ($MAX_REPORT_BYTES bytes): $path")
            }
            Files.readString(path, StandardCharsets.UTF_8)
        } catch (ex: IOException) {
            throw invalidReport("Failed reading observe report $path: ${ex.message.orEmpty()}", ex)
        }

    private fun rejectRecordedViolations(
        root: JsonObject,
        path: Path,
    ) {
        for (key in violationKeys) {
            val elem = root[key] ?: continue
            val array =
                elem as? JsonArray
                    ?: throw invalidReport("Observe report field '$key' must be a JSON array: $path")
            if (array.isNotEmpty()) {
                throw invalidReport("Observe report contains non-empty '$key' (${array.size} entries); resolve before sealing: $path")
            }
        }
    }

    private fun parseMissingClasses(
        elem: JsonElement?,
        path: Path,
        outClasses: MutableSet<String>,
    ) {
        if (elem == null) return
        val array =
            elem as? JsonArray
                ?: throw invalidReport("Observe report field 'missingClasses' must be a JSON array: $path")
        for (item in array) {
            outClasses.add(parseValidatedClassName(item, "missingClasses", path))
        }
    }

    private fun parseMissingProxies(
        elem: JsonElement?,
        path: Path,
        outProxies: MutableList<List<String>>,
    ) {
        if (elem == null) return
        val array =
            elem as? JsonArray
                ?: throw invalidReport("Observe report field 'missingProxyTuples' must be a JSON array: $path")
        for (tupleElem in array) {
            val tupleArray =
                tupleElem as? JsonArray
                    ?: failReport("Observe report 'missingProxyTuples' entries must be JSON arrays: $path")
            if (tupleArray.isEmpty()) {
                failReport("Observe report 'missingProxyTuples' contains an empty tuple: $path")
            }
            val normalized = tupleArray.map { parseValidatedClassName(it, "missingProxyTuples", path) }
            outProxies.add(normalized.sorted())
        }
    }

    private fun parseValidatedClassName(
        elem: JsonElement,
        fieldName: String,
        path: Path,
    ): String {
        val raw = requireStringField(elem, fieldName, path)
        if (raw.any { it == '\r' || it == '\n' || it == '\u0000' || it == ',' || it.isWhitespace() }) {
            failReport("Invalid control/separator character in '$fieldName' value '$raw': $path")
        }
        val internal = raw.replace('.', '/')
        if (!VALID_INTERNAL_NAME_REGEX.matches(internal)) {
            failReport("Invalid JVM internal class name '$raw' in '$fieldName': $path")
        }
        return internal
    }

    private fun requireStringField(
        elem: JsonElement?,
        fieldName: String,
        path: Path,
    ): String {
        val primitive =
            elem as? JsonPrimitive
                ?: failReport("Observe report field '$fieldName' must be a string: $path")
        if (!primitive.isString) {
            failReport("Observe report field '$fieldName' must be a JSON string primitive: $path")
        }
        val value = primitive.contentOrNull.orEmpty()
        if (value.isEmpty()) {
            failReport("Observe report field '$fieldName' must not be empty: $path")
        }
        return value
    }

    private fun parseJsonObjectOrThrow(
        raw: String,
        path: Path,
    ): JsonObject =
        try {
            json.parseToJsonElement(raw) as? JsonObject
        } catch (ex: SerializationException) {
            failReport("Invalid observe report JSON in $path: ${ex.message.orEmpty()}", ex)
        } catch (ex: IllegalArgumentException) {
            failReport("Invalid observe report JSON in $path: ${ex.message.orEmpty()}", ex)
        } ?: failReport("Observe report root must be a JSON object: $path")

    private fun failReport(
        message: String,
        cause: Throwable? = null,
    ): Nothing = throw SbobFailureException(ExitCode.ERR_INVALID_CONFIGURATION, message, cause = cause)

    private fun invalidReport(
        message: String,
        cause: Throwable? = null,
    ): SbobFailureException = SbobFailureException(ExitCode.ERR_INVALID_CONFIGURATION, message, cause = cause)
}
