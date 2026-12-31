package dev.mazewall.sbob.core.internal

import dev.mazewall.sbob.core.RuntimeObservation
import dev.mazewall.sbob.core.RuntimeStackFrame
import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.JvmEffect
import dev.mazewall.sbob.schema.SbobFailureException
import kotlinx.serialization.SerializationException
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.longOrNull
import java.util.Locale

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Dependency-free parser for `mw-jvm-enricher` (`profiler/jvm-enricher`) JSON artifacts,
 * supporting both `DeltaDocument` (`containers[].observations[]`) and single-shot (`observations[]`).
 *
 * Also hosts shared observation, frame, and `--container` selection helpers reused by
 * [KubescapeEnrichmentDocumentParser] and [IgStackEventParser].
 */
internal object JvmEnricherDocumentParser {
    internal const val MAX_TRACE_BYTES = 16 * 1024 * 1024
    internal const val MAX_TRACE_EVENTS = 100_000
    private const val PROXY_PLACEHOLDER_SEGMENTS = 3

    internal val json: Json = Json { ignoreUnknownKeys = true }
    private val jvmFrameTypes = setOf("jvm", "hotspot")

    fun parse(
        rawJson: String,
        containerName: String? = null,
    ): List<RuntimeObservation> = parse(parseJsonObjectOrThrow(rawJson, "mw-jvm-enricher"), containerName)

    internal fun parse(
        root: JsonObject,
        containerName: String? = null,
    ): List<RuntimeObservation> {
        val normalizedTarget = containerName?.trim()?.takeIf(String::isNotEmpty)
        return when {
            root.containsKey("containers") -> parseDeltaContainers(root, normalizedTarget)
            root.containsKey("observations") -> {
                if (normalizedTarget != null) {
                    invalidConfig(
                        "Single-shot mw-jvm-enricher payload has no container metadata to match --container '$normalizedTarget'",
                    )
                }
                decodeObservationArray(root["observations"])
            }
            else ->
                invalidConfig("Unrecognized mw-jvm-enricher JSON shape; expected 'containers' or 'observations'")
        }
    }

    private fun parseDeltaContainers(
        root: JsonObject,
        normalizedTarget: String?,
    ): List<RuntimeObservation> {
        val rawContainers =
            root["containers"] as? JsonArray
                ?: invalidConfig("mw-jvm-enricher 'containers' field must be a JSON array")
        val containers =
            rawContainers.mapIndexed { idx, elem ->
                elem as? JsonObject
                    ?: invalidConfig("mw-jvm-enricher containers[$idx] must be a JSON object")
            }
        val selected =
            selectContainers(
                items = containers,
                requestedName = normalizedTarget,
                formatLabel = "mw-jvm-enricher DeltaDocument",
                primaryNameOf = ::deltaContainerKey,
                matchesName = { obj, target ->
                    obj.str("container_id") == target ||
                        obj.str("cgroup_id")?.takeIf { it != "0" } == target ||
                        obj.str("host_pid_fallback") == target ||
                        obj.str("pod_uid") == target
                },
            )
        val distinctSelected = selected.mapNotNull(::deltaContainerKey).distinct()
        if (normalizedTarget != null && distinctSelected.size > 1) {
            invalidConfig(
                "Multiple containers matched --container '$normalizedTarget' (${distinctSelected.sorted()}); " +
                    "specify container_id or cgroup_id",
            )
        }
        val observations = selected.flatMap { container -> decodeObservationArray(container["observations"]) }
        if (observations.size > MAX_TRACE_EVENTS) {
            invalidConfig("mw-jvm-enricher DeltaDocument exceeds max limit of $MAX_TRACE_EVENTS observations")
        }
        return observations
    }

    private fun deltaContainerKey(obj: JsonObject): String? =
        obj.str("container_id")?.takeIf(String::isNotBlank)
            ?: obj.str("cgroup_id")?.takeIf { it.isNotBlank() && it != "0" }
            ?: obj.str("host_pid_fallback")?.takeIf(String::isNotBlank)
            ?: obj.str("pod_uid")?.takeIf(String::isNotBlank)

    internal fun invalidConfig(
        message: String,
        cause: Throwable? = null,
    ): Nothing = throw SbobFailureException(ExitCode.ERR_INVALID_CONFIGURATION, message, cause = cause)

    internal fun parseJsonObjectOrThrow(
        rawJson: String,
        formatLabel: String,
    ): JsonObject {
        if (rawJson.length > MAX_TRACE_BYTES) {
            invalidConfig("$formatLabel payload exceeds maximum size of $MAX_TRACE_BYTES characters")
        }
        val trimmed = rawJson.trim()
        if (trimmed.isEmpty()) {
            invalidConfig("$formatLabel payload is blank")
        }
        val element =
            try {
                json.parseToJsonElement(trimmed)
            } catch (ex: SerializationException) {
                invalidConfig("Malformed $formatLabel JSON: ${ex.message ?: "parse error"}", cause = ex)
            }
        return element as? JsonObject
            ?: invalidConfig("Expected JSON object for $formatLabel payload")
    }

    internal fun decodeObservation(
        obj: JsonObject,
        extraPathKeys: List<String> = emptyList(),
        extraFlagKeys: List<String> = emptyList(),
        extraFrameKeys: List<String> = listOf("ustack", "user_stack"),
    ): RuntimeObservation {
        val syscall = obj.str("syscall").orEmpty().lowercase(Locale.ROOT)
        val openFlagsRaw =
            obj["open_flags"]
                ?: extraFlagKeys.firstNotNullOfOrNull { key -> obj[key] }
        val openEffects = parseOpenEffects(openFlagsRaw)
        val netProto =
            (obj.str("net_proto")?.takeIf(String::isNotBlank) ?: obj.str("proto")?.takeIf(String::isNotBlank))
                ?.trim()
                ?.lowercase(Locale.ROOT)
        val resources = extractResources(obj, extraPathKeys)
        val frames = extractJavaFrames(obj, extraFrameKeys)
        val effects = SyscallEffectMapper.deriveEffects(syscall, openEffects, netProto)
        return RuntimeObservation(
            syscall = syscall,
            effects = effects,
            resources = resources,
            stackTrace = frames,
        )
    }

    internal fun parseOpenEffects(raw: JsonElement?): Set<JvmEffect>? =
        when (raw) {
            is JsonArray -> {
                val names =
                    raw.map { elem ->
                        val prim = elem as? JsonPrimitive ?: invalidConfig("open_flags entries must be strings")
                        prim.contentOrNull ?: invalidConfig("open_flags entries must be strings")
                    }
                if (names.isEmpty()) null else SyscallEffectMapper.openEffectsFromFlagNames(names)
            }
            is JsonPrimitive -> raw.longOrNull?.let(SyscallEffectMapper::openEffectsFromBitmask)
            is JsonNull, null -> null
            is JsonObject -> invalidConfig("open_flags must be an array or integer bitmask")
        }

    internal fun extractResources(
        obj: JsonObject,
        extraPathKeys: List<String> = emptyList(),
    ): List<String> {
        val out = mutableListOf<String>()
        val primaryPath =
            obj.str("path")?.takeIf(String::isNotEmpty)
                ?: extraPathKeys.firstNotNullOfOrNull { key -> obj.str(key)?.takeIf(String::isNotEmpty) }
        primaryPath?.let(out::add)
        (obj.str("new_path") ?: obj.str("newname"))?.takeIf(String::isNotEmpty)?.let(out::add)
        formatEndpoint(obj)?.let(out::add)
        val execArgs = obj["exec_args"] ?: obj["args"]
        if (execArgs is JsonArray && out.isEmpty()) {
            execArgs
                .firstNotNullOfOrNull { (it as? JsonPrimitive)?.contentOrNull?.takeIf(String::isNotBlank) }
                ?.let(out::add)
        } else if (execArgs != null && execArgs !is JsonNull && execArgs !is JsonArray) {
            invalidConfig("exec_args/args must be a JSON array")
        }
        return out
    }

    private fun formatEndpoint(obj: JsonObject): String? {
        val addr = (obj.str("net_addr") ?: obj.str("addr"))?.takeIf(String::isNotEmpty) ?: return null
        val port = (obj["net_port"] as? JsonPrimitive)?.intOrNull ?: (obj["port"] as? JsonPrimitive)?.intOrNull
        return when {
            port == null || port <= 0 -> addr
            addr.startsWith("unix:") || addr.startsWith("unix-abstract:") -> addr
            addr.startsWith('[') && "]:" in addr -> addr
            addr.count { it == ':' } == 1 -> addr
            ':' in addr && !addr.startsWith('[') -> "[$addr]:$port"
            else -> "$addr:$port"
        }
    }

    internal fun extractJavaFrames(
        obj: JsonObject,
        extraFrameKeys: List<String> = emptyList(),
    ): List<RuntimeStackFrame> {
        val primary = obj["frames"]
        val primaryFrames =
            when (primary) {
                is JsonArray -> primary.mapNotNull(::decodeFrameElement)
                is JsonNull, null -> emptyList()
                is JsonObject, is JsonPrimitive -> invalidConfig("Expected JSON array for 'frames' field")
            }
        if (primaryFrames.isNotEmpty()) {
            return primaryFrames
        }
        for (key in extraFrameKeys) {
            val raw = obj[key] ?: continue
            val decoded =
                when (raw) {
                    is JsonArray -> raw.mapNotNull(::decodeFrameElement)
                    is JsonPrimitive -> raw.contentOrNull?.let(::decodeUstackString).orEmpty()
                    is JsonNull -> emptyList()
                    is JsonObject -> invalidConfig("Expected JSON array or string for '$key' field")
                }
            if (decoded.isNotEmpty()) return decoded
        }
        return emptyList()
    }

    internal fun decodeFrameElement(elem: JsonElement): RuntimeStackFrame? =
        when (elem) {
            is JsonObject -> decodeJavaFrame(elem)
            is JsonPrimitive -> elem.contentOrNull?.let(::decodeJavaSymbol)
            is JsonArray -> null
            is JsonNull -> null
        }

    internal fun decodeJavaFrame(f: JsonObject): RuntimeStackFrame? {
        val frameType = f.str("frame_type")?.lowercase(Locale.ROOT)
        val isJvmFrame = frameType == null || frameType in jvmFrameTypes
        val isError = (f["error_frame"] as? JsonPrimitive)?.booleanOrNull ?: false
        val isStub = f.str("scope_lookup")?.lowercase(Locale.ROOT) == "stub"
        val rawName = f.str("function_name") ?: f.str("symbol") ?: f.str("name")
        val qualified =
            if (isJvmFrame && !isError && !isStub) {
                parseQualifiedJavaMethod(rawName)
            } else {
                null
            }
        return qualified?.let { q ->
            val dotIdx = q.lastIndexOf('.')
            if (dotIdx > 0 && dotIdx < q.lastIndex) {
                RuntimeStackFrame(
                    className = q.substring(0, dotIdx),
                    methodName = q.substring(dotIdx + 1),
                    fileName = f.str("source_file"),
                    lineNumber = (f["source_line"] as? JsonPrimitive)?.intOrNull ?: -1,
                    bytecodeIndex = (f["bci"] as? JsonPrimitive)?.intOrNull ?: -1,
                )
            } else {
                null
            }
        }
    }

    internal fun decodeUstackString(raw: String): List<RuntimeStackFrame> =
        raw
            .split('\n', ';')
            .map(String::trim)
            .filter(String::isNotEmpty)
            .mapNotNull(::decodeJavaSymbol)

    internal fun decodeJavaSymbol(raw: String): RuntimeStackFrame? {
        val qualified = parseQualifiedJavaMethod(raw) ?: return null
        val dotIdx = qualified.lastIndexOf('.')
        if (dotIdx <= 0 || dotIdx >= qualified.lastIndex) return null
        return RuntimeStackFrame(
            className = qualified.substring(0, dotIdx),
            methodName = qualified.substring(dotIdx + 1),
        )
    }

    internal fun parseQualifiedJavaMethod(raw: String?): String? {
        val trimmed = raw?.trim().orEmpty()
        if (trimmed.isEmpty() || hasNativePrefixOrToken(trimmed)) {
            return null
        }
        val beforeParen = trimmed.substringBefore('(').trim()
        val qualified = beforeParen.substringAfterLast(' ')
        if (qualified.isEmpty() || "." !in qualified || isRejectedQualifiedSymbol(qualified)) {
            return null
        }
        return qualified.takeIf(::hasValidJavaOwnerAndMethod)
    }

    internal fun <T> selectContainers(
        items: List<T>,
        requestedName: String?,
        formatLabel: String,
        primaryNameOf: (T) -> String?,
        matchesName: (T, String) -> Boolean,
    ): List<T> {
        if (requestedName != null) {
            val matched = items.filter { matchesName(it, requestedName) }
            if (matched.isEmpty()) {
                val available = items.mapNotNull(primaryNameOf).distinct().sorted()
                throw SbobFailureException(
                    ExitCode.ERR_INVALID_CONFIGURATION,
                    "No $formatLabel entry matched --container '$requestedName' (available: $available)",
                )
            }
            return matched
        }
        val distinctIds =
            items
                .mapIndexed { idx, item -> primaryNameOf(item)?.takeIf(String::isNotBlank) ?: "entry-$idx" }
                .distinct()
        if (distinctIds.size > 1) {
            throw SbobFailureException(
                ExitCode.ERR_INVALID_CONFIGURATION,
                "Multiple containers/workloads found in $formatLabel trace (${distinctIds.sorted()}); specify --container <name>",
            )
        }
        return items
    }

    internal fun JsonObject.str(key: String): String? = (this[key] as? JsonPrimitive)?.contentOrNull

    private fun decodeObservationArray(raw: JsonElement?): List<RuntimeObservation> {
        if (raw == null || raw is JsonNull) {
            return emptyList()
        }
        val arr = raw as? JsonArray ?: invalidConfig("Expected JSON array for 'observations' field")
        if (arr.size > MAX_TRACE_EVENTS) {
            invalidConfig("observations array exceeds max limit of $MAX_TRACE_EVENTS entries")
        }
        return arr.mapIndexed { idx, elem ->
            val obj = elem as? JsonObject ?: invalidConfig("observations[$idx] must be a JSON object")
            decodeObservation(obj)
        }
    }

    private val gccCloneSuffixRegex = Regex("""\.(?:cold|part\.\d+|isra\.\d+|constprop\.\d+|lto_priv\.\d+)$""")
    private val hiddenClassHexSuffixRegex = Regex("""^(?:0[xX][0-9a-fA-F]+|<hex>)$""")

    private fun hasNativePrefixOrToken(trimmed: String): Boolean =
        "+0x" in trimmed ||
            "@" in trimmed ||
            "::" in trimmed ||
            trimmed.startsWith("/") ||
            trimmed.startsWith("[") ||
            trimmed.startsWith("0x", ignoreCase = true)

    private fun isRejectedQualifiedSymbol(qualified: String): Boolean =
        hasNativePrefixOrToken(qualified) ||
            isNativeLibrarySymbol(qualified) ||
            gccCloneSuffixRegex.containsMatchIn(qualified) ||
            ("/" in qualified && !looksLikeInternalClassName(qualified))

    private fun hasValidJavaOwnerAndMethod(qualified: String): Boolean {
        val dotIdx = qualified.lastIndexOf('.')
        if (dotIdx <= 0 || dotIdx >= qualified.lastIndex) return false
        val owner = qualified.substring(0, dotIdx)
        val method = qualified.substring(dotIdx + 1)
        return isValidJavaOwner(owner) && isValidJavaMethod(method)
    }

    private fun isValidJavaOwner(owner: String): Boolean {
        val segments = owner.split('.', '/')
        val isNormalizedProxy =
            segments.size == PROXY_PLACEHOLDER_SEGMENTS &&
                segments[0] == "jdk" &&
                segments[1] == "proxy" &&
                segments[2] == "<Proxy>"
        if (isNormalizedProxy) {
            return true
        }
        val coreSegments =
            if (
                segments.size >= 2 &&
                hiddenClassHexSuffixRegex.matches(segments.last()) &&
                '$' in segments[segments.size - 2]
            ) {
                segments.dropLast(1)
            } else {
                segments
            }
        return coreSegments.all { seg ->
            seg.isNotEmpty() && Character.isJavaIdentifierStart(seg[0]) && seg.all(Character::isJavaIdentifierPart)
        }
    }

    private fun isValidJavaMethod(method: String): Boolean =
        method == "<init>" ||
            method == "<clinit>" ||
            (
                method.isNotEmpty() &&
                    (Character.isJavaIdentifierStart(method[0]) || method[0] == '$') &&
                    method.all { ch -> Character.isJavaIdentifierPart(ch) || ch == '$' || ch == '-' }
            )

    private fun looksLikeInternalClassName(qualified: String): Boolean = !qualified.startsWith("/") && !qualified.endsWith(".so")

    private fun isNativeLibrarySymbol(qualified: String): Boolean = qualified.endsWith(".so") || ".so." in qualified || (qualified.startsWith("lib") && "+0x" in qualified)
}
