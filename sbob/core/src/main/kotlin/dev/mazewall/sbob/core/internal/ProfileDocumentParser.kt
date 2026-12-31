package dev.mazewall.sbob.core.internal

import dev.mazewall.sbob.core.RuntimeObservation
import dev.mazewall.sbob.core.RuntimeStackFrame
import dev.mazewall.sbob.core.internal.JvmEnricherDocumentParser.invalidConfig
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.longOrNull
import java.util.Locale

// @ref: docs/architecture/proposal-sbob-static-generator.md

internal data class ParsedProfileDocument(
    val observations: List<RuntimeObservation>,
    val traceHealthWarnings: List<String>,
)

/**
 * Dependency-free parser for `:profiler`'s `ProfileDocument` v1 JSON (`behavior.stackProfile[]`).
 */
internal object ProfileDocumentParser {
    private val tornOrUnavailableRegex = Regex("""torn_or_unavailable:(\d+)""")
    private val benignFloorSyscalls: Set<String> =
        setOf(
            "read",
            "write",
            "pread64",
            "pwrite64",
            "readv",
            "writev",
            "close",
            "lseek",
            "fstat",
            "futex",
            "rt_sigaction",
            "rt_sigprocmask",
            "rt_sigreturn",
            "sigaltstack",
            "epoll_wait",
            "epoll_pwait",
            "epoll_ctl",
            "epoll_create",
            "epoll_create1",
            "poll",
            "ppoll",
            "clock_gettime",
            "clock_getres",
            "gettimeofday",
            "nanosleep",
            "clock_nanosleep",
            "getpid",
            "gettid",
            "getppid",
            "getuid",
            "geteuid",
            "getgid",
            "getegid",
            "sched_yield",
            "sched_getaffinity",
            "getrandom",
            "prctl",
            "exit",
            "exit_group",
        )

    fun parse(rawJson: String): List<RuntimeObservation> = parseWithHealth(rawJson).observations

    internal fun parse(root: JsonObject): List<RuntimeObservation> = parseWithHealth(root).observations

    fun parseWithHealth(rawJson: String): ParsedProfileDocument = parseWithHealth(JvmEnricherDocumentParser.parseJsonObjectOrThrow(rawJson, "ProfileDocument v1"))

    internal fun parseWithHealth(root: JsonObject): ParsedProfileDocument {
        val traceHealthWarnings = extractTraceHealthWarnings(root)
        val behavior = root.optObject("behavior", "ProfileDocument v1") ?: return ParsedProfileDocument(emptyList(), traceHealthWarnings)
        val stackEntries = behavior.optArray("stackProfile", "ProfileDocument v1") ?: return ParsedProfileDocument(emptyList(), traceHealthWarnings)
        if (stackEntries.size > JvmEnricherDocumentParser.MAX_TRACE_EVENTS) {
            invalidConfig(
                "ProfileDocument v1 stackProfile exceeds max limit of ${JvmEnricherDocumentParser.MAX_TRACE_EVENTS} entries",
            )
        }
        val fsWritePaths = behavior.optStringList("fsWritePaths", "ProfileDocument v1").toSet()
        val connectProtocols = decodeConnectProtocols(behavior.optObject("sbobEvidence", "ProfileDocument v1"))
        val observations =
            stackEntries.mapIndexedNotNull { idx, elem ->
                val obj =
                    elem as? JsonObject
                        ?: invalidConfig("ProfileDocument v1 stackProfile[$idx] must be a JSON object")
                decodeStackEntry(obj, fsWritePaths, connectProtocols)
            }
        return ParsedProfileDocument(observations = observations, traceHealthWarnings = traceHealthWarnings)
    }

    private fun extractTraceHealthWarnings(root: JsonObject): List<String> {
        val coverage = root.optObject("coverage", "ProfileDocument v1") ?: return emptyList()
        val integrityWarnings =
            coverage.optObject("integrity", "ProfileDocument v1")?.optStringList("warnings", "ProfileDocument v1").orEmpty()
        val directWarnings = coverage.optStringList("warnings", "ProfileDocument v1")
        return (integrityWarnings + directWarnings).filter(::isTraceHealthWarning).distinct()
    }

    private fun isTraceHealthWarning(warning: String): Boolean =
        "stack_slot_saturation=" in warning ||
            "bootstrap file was never published" in warning ||
            (
                (
                    tornOrUnavailableRegex
                .find(warning)
                ?.groupValues
                ?.get(1)
                ?.toLongOrNull() ?: 0L
                ) > 0L
            )

    private fun decodeConnectProtocols(sbobEvidence: JsonObject?): Map<String, Set<String>> {
        val raw = sbobEvidence?.optObject("connectProtocols", "ProfileDocument v1") ?: return emptyMap()
        return raw.entries.associate { (endpoint, values) ->
            val arr =
                values as? JsonArray
                    ?: invalidConfig("ProfileDocument v1 connectProtocols['$endpoint'] must be a JSON array")
            val protos =
                arr
                    .map { elem -> requireString(elem, "ProfileDocument v1 connectProtocols['$endpoint']").lowercase(Locale.ROOT) }
                    .toSet()
            endpoint to protos
        }
    }

    private fun decodeStackEntry(
        obj: JsonObject,
        fsWritePaths: Set<String>,
        connectProtocols: Map<String, Set<String>>,
    ): RuntimeObservation? {
        val syscall = obj.optString("syscall", "ProfileDocument v1").orEmpty().lowercase(Locale.ROOT)
        val paths = obj.optStringList("paths", "ProfileDocument v1")
        val connectEndpoint = obj.optString("connectEndpoint", "ProfileDocument v1")?.takeIf(String::isNotBlank)
        val bindEndpoint = obj.optString("bindEndpoint", "ProfileDocument v1")?.takeIf(String::isNotBlank)
        val explicitProto = obj.optString("transportProtocol", "ProfileDocument v1")?.lowercase(Locale.ROOT)?.takeIf(String::isNotBlank)
        val resources = (paths + listOfNotNull(connectEndpoint, bindEndpoint)).distinct()
        val openFlags = obj.optLong("openFlagsEvidenceValue", "ProfileDocument v1")
        val unknownOpenFlags = obj.optStringList("openFlagsUnknownSymbols", "ProfileDocument v1")
        val frames = decodeFrames(obj.optArray("stackTrace", "ProfileDocument v1"))
        val openEffects =
            when {
                unknownOpenFlags.isNotEmpty() -> SyscallEffectMapper.conservativeOpenEffects
                openFlags != null -> SyscallEffectMapper.openEffectsFromBitmask(openFlags)
                paths.any { it in fsWritePaths } -> SyscallEffectMapper.conservativeOpenEffects
                else -> null
            }
        val netProto = resolveNetProto(explicitProto, connectEndpoint, bindEndpoint, connectProtocols)
        val effects = SyscallEffectMapper.deriveEffects(syscall, openEffects, netProto)
        return if (effects.isEmpty() && syscall in benignFloorSyscalls) {
            null
        } else {
            RuntimeObservation(
                syscall = syscall,
                effects = effects,
                resources = resources,
                stackTrace = frames,
            )
        }
    }

    private fun resolveNetProto(
        explicitProto: String?,
        connectEndpoint: String?,
        bindEndpoint: String?,
        connectProtocols: Map<String, Set<String>>,
    ): String? {
        if (explicitProto != null) return explicitProto
        val candidate = connectEndpoint ?: bindEndpoint
        if (candidate != null && (candidate.startsWith("unix:") || candidate.startsWith("unix-abstract:"))) {
            return "unix"
        }
        val protos = connectEndpoint?.let { connectProtocols[it] }.orEmpty()
        return if (protos.size == 1) protos.single() else null
    }

    private fun decodeFrames(rawFrames: JsonArray?): List<RuntimeStackFrame> =
        rawFrames
            ?.mapIndexed { idx, frameElem ->
                val f =
                    frameElem as? JsonObject
                        ?: invalidConfig("ProfileDocument v1 stackTrace[$idx] must be a JSON object")
                val bciLong = f.optLong("bci", "ProfileDocument v1")
                val bci = bciLong?.takeIf { it in 0L..Int.MAX_VALUE.toLong() }?.toInt() ?: -1
                RuntimeStackFrame(
                    className = f.optString("className", "ProfileDocument v1").orEmpty(),
                    methodName = f.optString("methodName", "ProfileDocument v1").orEmpty(),
                    fileName = f.optString("fileName", "ProfileDocument v1"),
                    lineNumber = f.optInt("lineNumber", "ProfileDocument v1") ?: -1,
                    bytecodeIndex = bci,
                    descriptor = f.optString("descriptor", "ProfileDocument v1")?.takeIf(String::isNotBlank),
                )
            }.orEmpty()

    private fun JsonObject.optObject(
        key: String,
        label: String,
    ): JsonObject? {
        val raw = this[key] ?: return null
        return when (raw) {
            is JsonNull -> null
            is JsonObject -> raw
            is JsonArray, is JsonPrimitive -> invalidConfig("$label '$key' must be a JSON object")
        }
    }

    private fun JsonObject.optArray(
        key: String,
        label: String,
    ): JsonArray? {
        val raw = this[key] ?: return null
        return when (raw) {
            is JsonNull -> null
            is JsonArray -> raw
            is JsonObject, is JsonPrimitive -> invalidConfig("$label '$key' must be a JSON array")
        }
    }

    private fun JsonObject.optString(
        key: String,
        label: String,
    ): String? {
        val raw = this[key] ?: return null
        return if (raw is JsonNull) null else requireString(raw, "$label '$key'")
    }

    private fun JsonObject.optStringList(
        key: String,
        label: String,
    ): List<String> = optArray(key, label)?.map { requireString(it, "$label '$key'") }.orEmpty()

    private fun JsonObject.optLong(
        key: String,
        label: String,
    ): Long? {
        val raw = this[key] ?: return null
        return if (raw is JsonNull) {
            null
        } else {
            val prim = raw as? JsonPrimitive ?: invalidConfig("$label '$key' must be an integer")
            if (prim.isString) {
                invalidConfig("$label '$key' must be an integer")
            }
            prim.longOrNull ?: invalidConfig("$label '$key' must be an integer")
        }
    }

    private fun JsonObject.optInt(
        key: String,
        label: String,
    ): Int? {
        val raw = this[key] ?: return null
        return if (raw is JsonNull) {
            null
        } else {
            val prim = raw as? JsonPrimitive ?: invalidConfig("$label '$key' must be an integer")
            if (prim.isString) {
                invalidConfig("$label '$key' must be an integer")
            }
            prim.intOrNull ?: invalidConfig("$label '$key' must be an integer")
        }
    }

    private fun requireString(
        elem: JsonElement,
        label: String,
    ): String {
        val prim = elem as? JsonPrimitive ?: invalidConfig("$label must contain strings")
        if (!prim.isString) {
            invalidConfig("$label must contain strings")
        }
        return prim.contentOrNull ?: invalidConfig("$label must contain strings")
    }
}
