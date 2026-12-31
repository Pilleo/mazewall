package dev.mazewall.sbob.core.internal

import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.SbobFailureException
import kotlinx.serialization.SerializationException
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import java.io.IOException
import java.net.URLDecoder
import java.nio.ByteBuffer
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.NoSuchFileException
import java.nio.file.Path
import java.nio.file.attribute.BasicFileAttributes
import java.util.Locale

// @ref: docs/architecture/proposal-sbob-dependency-xray.md

public data class ParsedDependencyManifest(
    public val subjectName: String,
    public val coordinates: List<GavCoordinate>,
    public val skippedNonMavenComponents: List<String> = emptyList(),
    public val skippedNonMavenCount: Int = skippedNonMavenComponents.size,
)

/** Strict, bounded, no-symlink parsers for `gradle.lockfile` and CycloneDX JSON SBOMs. */
public object DependencyManifestParser {
    internal const val MAX_MANIFEST_BYTES: Long = 4L * 1024L * 1024L
    internal const val MAX_MANIFEST_COORDINATES: Int = 500
    private const val MAX_SKIPPED_SAMPLES = 25
    private const val MAX_COMPONENT_DEPTH = 16
    private const val MAX_TOTAL_COMPONENTS = 10_000
    private const val MAVEN_PURL_PREFIX = "pkg:maven/"

    private val preferredGradleConfigs = setOf("runtimeclasspath", "compileclasspath", "productionruntimeclasspath")
    private val excludedGradleConfigFragments = listOf("test", "annotationprocessor", "kapt")
    private val allowedCycloneDxTypes = setOf("library", "framework", "application")
    private val skippedMavenClassifiers = setOf("sources", "javadoc", "tests")

    private class ComponentWalkState {
        var totalSeen: Int = 0
        val coordinates: MutableSet<GavCoordinate> = linkedSetOf()
        val skipped: MutableList<String> = mutableListOf()
    }

    public fun parseGradleLockfile(path: Path): ParsedDependencyManifest {
        val text = readBoundedUtf8NoSymlink(path, "Gradle lockfile")
        val rawEntries = mutableListOf<Pair<GavCoordinate, Set<String>>>()
        for ((index, rawLine) in text.lineSequence().withIndex()) {
            val lineNo = index + 1
            val clean = if (index == 0) rawLine.removePrefix("\uFEFF") else rawLine
            val trimmed = clean.trim()
            if (trimmed.isEmpty() || trimmed.startsWith("#") || trimmed.startsWith("empty=")) continue
            val eqIdx = trimmed.indexOf('=')
            if (eqIdx <= 0 || eqIdx == trimmed.lastIndex) {
                failConfig("Gradle lockfile '$path' line $lineNo must match group:artifact:version=configs")
            }
            val coordRaw = trimmed.substring(0, eqIdx).trim()
            val configs =
                trimmed
                    .substring(eqIdx + 1)
                    .split(',')
                    .map { it.trim().lowercase(Locale.ROOT) }
                    .filter { it.isNotEmpty() }
                    .toSet()
            if (configs.isEmpty()) {
                failConfig("Gradle lockfile '$path' line $lineNo declares no configurations for '$coordRaw'")
            }
            val coord = parseCoordinateOrFail(coordRaw, "Gradle lockfile '$path' line $lineNo")
            rawEntries.add(coord to configs)
        }
        val selected = selectGradleLockCoordinates(rawEntries)
        validateCoordinateSet(selected, "Gradle lockfile '$path'")
        val subject = path.fileName?.toString() ?: path.toString()
        return ParsedDependencyManifest(subjectName = subject, coordinates = selected)
    }

    public fun parseCycloneDxJson(path: Path): ParsedDependencyManifest {
        val text = readBoundedUtf8NoSymlink(path, "CycloneDX SBOM")
        val root = parseJsonObject(text, path)
        val bomFormat = (root["bomFormat"] as? JsonPrimitive)?.takeIf { it.isString }?.content
        if (bomFormat != "CycloneDX") {
            failConfig("CycloneDX SBOM '$path' must declare \"bomFormat\": \"CycloneDX\"")
        }
        val components =
            root["components"] as? JsonArray
                ?: failConfig("CycloneDX SBOM '$path' must contain a \"components\" array")
        val subject = extractCycloneDxSubject(root, path)
        val state = ComponentWalkState()
        walkComponentArray(components, "components", depth = 0, path = path, state = state)
        validateCoordinateSet(state.coordinates.toList(), "CycloneDX SBOM '$path'")
        return ParsedDependencyManifest(
            subjectName = subject,
            coordinates = state.coordinates.toList(),
            skippedNonMavenComponents = state.skipped.take(MAX_SKIPPED_SAMPLES),
            skippedNonMavenCount = state.skipped.size,
        )
    }

    internal fun readBoundedUtf8NoSymlink(
        path: Path,
        label: String,
    ): String {
        val attrs =
            try {
                Files.readAttributes(path, BasicFileAttributes::class.java, LinkOption.NOFOLLOW_LINKS)
            } catch (_: NoSuchFileException) {
                failConfig("Missing $label: $path")
            } catch (ex: IOException) {
                failConfig("Failed to stat $label '$path': ${ex.message.orEmpty()}", ex)
            }
        if (attrs.isSymbolicLink) {
            failConfig("Refusing symlink $label: $path")
        }
        if (!attrs.isRegularFile) {
            failConfig("$label path is not a regular file: $path")
        }
        if (attrs.size() > MAX_MANIFEST_BYTES) {
            failConfig("$label '$path' (${attrs.size()} bytes) exceeds limit ($MAX_MANIFEST_BYTES bytes)")
        }
        val bytes =
            try {
                Files.newInputStream(path, LinkOption.NOFOLLOW_LINKS).use { input ->
                    input.readNBytes((MAX_MANIFEST_BYTES + 1L).toInt())
                }
            } catch (ex: IOException) {
                failConfig("Failed to read $label '$path': ${ex.message.orEmpty()}", ex)
            }
        if (bytes.size.toLong() > MAX_MANIFEST_BYTES) {
            failConfig("$label '$path' exceeds limit ($MAX_MANIFEST_BYTES bytes)")
        }
        val text = decodeStrictUtf8(bytes, label, path)
        if (text.any(::isDisallowedManifestChar)) {
            failConfig("$label '$path' contains disallowed control or BiDi characters")
        }
        return text
    }

    private fun walkComponentArray(
        components: JsonArray,
        arrayPath: String,
        depth: Int,
        path: Path,
        state: ComponentWalkState,
    ) {
        if (depth > MAX_COMPONENT_DEPTH) {
            failConfig("CycloneDX SBOM '$path' nested components exceeded max depth ($MAX_COMPONENT_DEPTH) at $arrayPath")
        }
        for ((idx, element) in components.withIndex()) {
            state.totalSeen += 1
            if (state.totalSeen > MAX_TOTAL_COMPONENTS) {
                failConfig("CycloneDX SBOM '$path' exceeded max component count ($MAX_TOTAL_COMPONENTS)")
            }
            val itemPath = "$arrayPath[$idx]"
            val comp =
                element as? JsonObject
                    ?: failConfig("CycloneDX SBOM '$path' $itemPath must be a JSON object")
            processCycloneDxComponent(comp, itemPath, path, state)
            val nestedEl = comp["components"] ?: continue
            val nested =
                nestedEl as? JsonArray
                    ?: failConfig("CycloneDX SBOM '$path' $itemPath.components must be a JSON array")
            walkComponentArray(nested, "$itemPath.components", depth + 1, path, state)
        }
    }

    private fun selectGradleLockCoordinates(rawEntries: List<Pair<GavCoordinate, Set<String>>>): List<GavCoordinate> {
        val hasPreferred = rawEntries.any { (_, configs) -> configs.any { it in preferredGradleConfigs } }
        val filtered =
            if (hasPreferred) {
                rawEntries.filter { (_, configs) -> configs.any { it in preferredGradleConfigs } }
            } else {
                rawEntries.filter { (_, configs) ->
                    configs.any { cfg -> excludedGradleConfigFragments.none { frag -> frag in cfg } }
                }
            }
        return filtered.map { it.first }.distinct().sortedBy { it.displayCoordinates }
    }

    private fun parseJsonObject(
        text: String,
        path: Path,
    ): JsonObject {
        val parsed =
            try {
                Json.parseToJsonElement(text.removePrefix("\uFEFF"))
            } catch (ex: SerializationException) {
                failConfig("Malformed CycloneDX SBOM JSON '$path': ${ex.message.orEmpty()}", ex)
            } catch (ex: IllegalArgumentException) {
                failConfig("Malformed CycloneDX SBOM JSON '$path': ${ex.message.orEmpty()}", ex)
            }
        return parsed as? JsonObject ?: failConfig("CycloneDX SBOM '$path' root must be a JSON object")
    }

    private fun extractCycloneDxSubject(
        root: JsonObject,
        path: Path,
    ): String {
        val metadata = root["metadata"] as? JsonObject
        val component = metadata?.get("component") as? JsonObject
        val name = optionalString(component, "name", path, "metadata.component.name")
        if (name != null) {
            val group = optionalString(component, "group", path, "metadata.component.group")
            val version = optionalString(component, "version", path, "metadata.component.version")
            val base = if (group != null) "$group:$name" else name
            return if (version != null) "$base:$version" else base
        }
        return path.fileName?.toString() ?: path.toString()
    }

    private fun processCycloneDxComponent(
        comp: JsonObject,
        itemPath: String,
        path: Path,
        state: ComponentWalkState,
    ) {
        val purl = optionalString(comp, "purl", path, "$itemPath.purl")
        if (purl != null) {
            if (purl.startsWith(MAVEN_PURL_PREFIX, ignoreCase = true)) {
                parseMavenPurl(purl, "CycloneDX SBOM '$path' $itemPath")?.let(state.coordinates::add)
                    ?: state.skipped.add(purl)
            } else {
                state.skipped.add(purl)
            }
            return
        }
        val type = optionalString(comp, "type", path, "$itemPath.type")?.lowercase(Locale.ROOT) ?: "library"
        val group = optionalString(comp, "group", path, "$itemPath.group")
        val name = optionalString(comp, "name", path, "$itemPath.name")
        val version = optionalString(comp, "version", path, "$itemPath.version")
        if (type in allowedCycloneDxTypes && group != null && name != null && version != null) {
            val coord =
                try {
                    GavCoordinate(groupId = group, artifactId = name, version = version)
                } catch (ex: SbobFailureException) {
                    failConfig("CycloneDX SBOM '$path' $itemPath has invalid Maven coordinate: ${ex.message.orEmpty()}", ex)
                }
            state.coordinates.add(coord)
        } else {
            state.skipped.add(listOfNotNull(group, name, version).joinToString(":").ifEmpty { "<$itemPath>" })
        }
    }

    private fun parseMavenPurl(
        purl: String,
        context: String,
    ): GavCoordinate? {
        val withoutFragment = purl.substringBefore('#')
        val queryIdx = withoutFragment.indexOf('?')
        val mainPart = if (queryIdx >= 0) withoutFragment.substring(0, queryIdx) else withoutFragment
        val queryPart = if (queryIdx >= 0) withoutFragment.substring(queryIdx + 1) else ""
        val remainder = mainPart.substring(MAVEN_PURL_PREFIX.length)
        val atIdx = remainder.lastIndexOf('@')
        if (atIdx <= 0 || atIdx == remainder.lastIndex) {
            failConfig("$context has malformed Maven PURL '$purl'")
        }
        val coordPath = remainder.substring(0, atIdx)
        val slashIdx = coordPath.lastIndexOf('/')
        if (slashIdx <= 0 || slashIdx == coordPath.lastIndex) {
            failConfig("$context has malformed Maven PURL '$purl'")
        }
        val group = decodePurlSegment(coordPath.substring(0, slashIdx), context, purl)
        val artifact = decodePurlSegment(coordPath.substring(slashIdx + 1), context, purl)
        val version = decodePurlSegment(remainder.substring(atIdx + 1), context, purl)
        val qualifiers = parsePurlQualifiers(queryPart, context, purl)
        val type = qualifiers["type"]?.lowercase(Locale.ROOT)
        val classifier = qualifiers["classifier"]?.takeIf { it.isNotBlank() }
        val isSkippedType = type != null && type !in MavenPomParser.JAR_PACKAGINGS
        val isSkippedClassifier = classifier != null && classifier.lowercase(Locale.ROOT) in skippedMavenClassifiers
        if (isSkippedType || isSkippedClassifier) {
            return null
        }
        return try {
            GavCoordinate(groupId = group, artifactId = artifact, version = version, classifier = classifier)
        } catch (ex: SbobFailureException) {
            failConfig("$context has invalid Maven PURL '$purl': ${ex.message.orEmpty()}", ex)
        }
    }

    private fun parsePurlQualifiers(
        queryPart: String,
        context: String,
        purl: String,
    ): Map<String, String> {
        if (queryPart.isEmpty()) return emptyMap()
        val result = LinkedHashMap<String, String>()
        for (pair in queryPart.split('&')) {
            if (pair.isEmpty()) continue
            val eqIdx = pair.indexOf('=')
            if (eqIdx <= 0 || eqIdx == pair.lastIndex) continue
            val key = decodePurlSegment(pair.substring(0, eqIdx), context, purl).lowercase(Locale.ROOT)
            val value = decodePurlSegment(pair.substring(eqIdx + 1), context, purl)
            result[key] = value
        }
        return result
    }

    private fun decodePurlSegment(
        raw: String,
        context: String,
        purl: String,
    ): String =
        try {
            URLDecoder.decode(raw.replace("+", "%2B"), StandardCharsets.UTF_8)
        } catch (ex: IllegalArgumentException) {
            failConfig("$context has invalid percent-encoding in PURL '$purl': ${ex.message.orEmpty()}", ex)
        }

    private fun optionalString(
        obj: JsonObject?,
        key: String,
        path: Path,
        fieldPath: String,
    ): String? {
        val el = obj?.get(key) as? JsonPrimitive ?: return null
        if (!el.isString) return null
        if (el.content.any(::isDisallowedManifestChar)) {
            failConfig("CycloneDX SBOM '$path' $fieldPath contains disallowed control or BiDi characters")
        }
        return el.content.trim().takeIf { it.isNotEmpty() }
    }

    private fun parseCoordinateOrFail(
        raw: String,
        context: String,
    ): GavCoordinate =
        try {
            GavCoordinate.parse(raw)
        } catch (ex: SbobFailureException) {
            failConfig("$context has invalid coordinate '$raw': ${ex.message.orEmpty()}", ex)
        }

    private fun validateCoordinateSet(
        coords: List<GavCoordinate>,
        label: String,
    ) {
        if (coords.isEmpty()) {
            failConfig("$label contains no resolvable Maven runtime/compile coordinates")
        }
        if (coords.size > MAX_MANIFEST_COORDINATES) {
            failConfig("$label declares ${coords.size} Maven coordinates, exceeding limit ($MAX_MANIFEST_COORDINATES)")
        }
    }

    private fun decodeStrictUtf8(
        bytes: ByteArray,
        label: String,
        path: Path,
    ): String =
        try {
            StandardCharsets.UTF_8
                .newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
                .decode(ByteBuffer.wrap(bytes))
                .toString()
        } catch (ex: CharacterCodingException) {
            failConfig("Failed to decode $label '$path' as UTF-8: ${ex.message.orEmpty()}", ex)
        }

    private fun isDisallowedManifestChar(ch: Char): Boolean {
        if (ch == '\n' || ch == '\r' || ch == '\t') return false
        return MarkdownSanitizer.isControlOrBidiChar(ch)
    }

    private fun failConfig(
        message: String,
        cause: Throwable? = null,
    ): Nothing = throw SbobFailureException(ExitCode.ERR_INVALID_CONFIGURATION, message, cause = cause)
}
