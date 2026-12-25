package io.mazewall.sbob.core.internal

import io.mazewall.sbob.core.RuntimeObservation
import io.mazewall.sbob.core.RuntimeStackFrame
import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.JvmEffect
import io.mazewall.sbob.schema.SbobFailureException
import kotlinx.serialization.SerializationException
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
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
    internal val json: Json = Json { ignoreUnknownKeys = true }
    private val jvmFrameTypes = setOf("jvm", "hotspot")

    fun parse(
        rawJson: String,
        containerName: String? = null,
    ): List<RuntimeObservation> {
        val root = parseJsonObjectOrThrow(rawJson, "mw-jvm-enricher")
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
        val containers =
            (root["containers"] as? JsonArray)
                ?.mapNotNull { it as? JsonObject }
                ?: invalidConfig("mw-jvm-enricher 'containers' field must be a JSON array")
        val selected =
            selectContainers(
                items = containers,
                requestedName = normalizedTarget,
                formatLabel = "mw-jvm-enricher DeltaDocument",
                primaryNameOf = { it.str("container_id") ?: it.str("pod_uid") ?: it.str("host_pid_fallback") ?: it.str("cgroup_id") },
                matchesName = { obj, target ->
                    obj.str("container_id") == target ||
                        obj.str("pod_uid") == target ||
                        obj.str("host_pid_fallback") == target ||
                        obj.str("cgroup_id") == target
                },
            )
        return selected.flatMap { container ->
            decodeObservationArray(container["observations"])
        }
    }

    internal fun invalidConfig(
        message: String,
        cause: Throwable? = null,
    ): Nothing = throw SbobFailureException(ExitCode.ERR_INVALID_CONFIGURATION, message, cause = cause)

    internal fun parseJsonObjectOrThrow(
        rawJson: String,
        formatLabel: String,
    ): JsonObject {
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
        extraFrameKeys: List<String> = emptyList(),
    ): RuntimeObservation {
        val syscall = obj.str("syscall").orEmpty()
        val openFlagsRaw =
            obj["open_flags"]
                ?: extraFlagKeys.firstNotNullOfOrNull { key -> obj[key] }
        val openEffects = parseOpenEffects(openFlagsRaw)
        val netProto = (obj.str("net_proto") ?: obj.str("proto"))?.lowercase(Locale.ROOT)
        val resources = extractResources(obj, extraPathKeys)
        val frames = extractJavaFrames(obj, extraFrameKeys)
        val effects = SyscallEffectMapper.deriveEffects(syscall.lowercase(Locale.ROOT), openEffects, netProto)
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
                val names = raw.mapNotNull { (it as? JsonPrimitive)?.contentOrNull }
                if (names.isEmpty()) null else SyscallEffectMapper.openEffectsFromFlagNames(names)
            }
            is JsonPrimitive -> raw.longOrNull?.let(SyscallEffectMapper::openEffectsFromBitmask)
            is JsonObject, null -> null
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
        val addr = (obj.str("net_addr") ?: obj.str("addr"))?.takeIf(String::isNotEmpty)
        val port = (obj["net_port"] as? JsonPrimitive)?.intOrNull ?: (obj["port"] as? JsonPrimitive)?.intOrNull
        if (addr != null) {
            val formatted =
                when {
                    port == null -> addr
                    ':' in addr && !addr.startsWith('[') -> "[$addr]:$port"
                    else -> "$addr:$port"
                }
            out.add(formatted)
        }
        val execArgs = (obj["exec_args"] ?: obj["args"]) as? JsonArray
        execArgs
            ?.mapNotNull { (it as? JsonPrimitive)?.contentOrNull }
            ?.takeIf { it.isNotEmpty() }
            ?.let { args ->
                if (out.isEmpty()) out.add(args.joinToString(" "))
            }
        return out
    }

    internal fun extractJavaFrames(
        obj: JsonObject,
        extraFrameKeys: List<String> = emptyList(),
    ): List<RuntimeStackFrame> {
        val primary = obj["frames"]
        if (primary is JsonArray) {
            return primary.mapNotNull(::decodeFrameElement)
        }
        for (key in extraFrameKeys) {
            val raw = obj[key] ?: continue
            val decoded =
                when (raw) {
                    is JsonArray -> raw.mapNotNull(::decodeFrameElement)
                    is JsonPrimitive -> raw.contentOrNull?.let(::decodeUstackString).orEmpty()
                    is JsonObject -> emptyList()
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
        val arr = raw as? JsonArray ?: return emptyList()
        return arr.mapNotNull { elem -> (elem as? JsonObject)?.let(::decodeObservation) }
    }

    private val gccCloneSuffixRegex = Regex("""\.(?:cold|part\.\d+|isra\.\d+|constprop\.\d+|lto_priv\.\d+)$""")
    private val hiddenClassHexSuffixRegex = Regex("""^0[xX][0-9a-fA-F]+$""")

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
