package io.mazewall.sbob.core.internal

import io.mazewall.sbob.core.RuntimeObservation
import io.mazewall.sbob.core.RuntimeStackFrame
import io.mazewall.sbob.schema.JvmEffect
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.longOrNull

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Dependency-free parser for `mw-jvm-enricher` (`profiler/jvm-enricher`) JSON artifacts,
 * supporting both `DeltaDocument` (`containers[].observations[]`) and single-shot (`observations[]`).
 */
internal object JvmEnricherDocumentParser {
    private val json = Json { ignoreUnknownKeys = true }
    private val jvmFrameTypes = setOf("jvm", "hotspot")

    fun looksLikeJvmEnricher(rawJson: String): Boolean {
        val root = json.parseToJsonElement(rawJson) as? JsonObject ?: return false
        return root.containsKey("containers") || root.containsKey("observations")
    }

    fun parse(rawJson: String): List<RuntimeObservation> {
        val root = json.parseToJsonElement(rawJson) as? JsonObject ?: return emptyList()
        val obsArrays =
            if (root.containsKey("containers")) {
                (root["containers"] as? JsonArray)
                    ?.mapNotNull { container ->
                        ((container as? JsonObject)?.get("observations") as? JsonArray)
                    }.orEmpty()
            } else {
                listOfNotNull(root["observations"] as? JsonArray)
            }
        return obsArrays.flatMap { arr ->
            arr.mapNotNull { elem ->
                val obj = elem as? JsonObject ?: return@mapNotNull null
                decodeObservation(obj)
            }
        }
    }

    private fun decodeObservation(obj: JsonObject): RuntimeObservation {
        val syscall = (obj["syscall"] as? JsonPrimitive)?.contentOrNull.orEmpty()
        val openEffects = parseOpenEffects(obj["open_flags"])
        val netProto = (obj["net_proto"] as? JsonPrimitive)?.contentOrNull?.lowercase(java.util.Locale.ROOT)
        val resources = extractResources(obj)
        val frames = extractJavaFrames(obj)
        val effects = SyscallEffectMapper.deriveEffects(syscall.lowercase(java.util.Locale.ROOT), openEffects, netProto)
        return RuntimeObservation(
            syscall = syscall,
            effects = effects,
            resources = resources,
            stackTrace = frames,
        )
    }

    private fun parseOpenEffects(raw: JsonElement?): Set<JvmEffect>? =
        when (raw) {
            is JsonArray -> {
                val names = raw.mapNotNull { (it as? JsonPrimitive)?.contentOrNull }
                if (names.isEmpty()) null else SyscallEffectMapper.openEffectsFromFlagNames(names)
            }
            is JsonPrimitive -> raw.longOrNull?.let(SyscallEffectMapper::openEffectsFromBitmask)
            is JsonObject, null -> null
        }

    private fun extractResources(obj: JsonObject): List<String> {
        val out = mutableListOf<String>()
        (obj["path"] as? JsonPrimitive)
            ?.contentOrNull
            ?.takeIf(String::isNotEmpty)
            ?.let(out::add)
        (obj["new_path"] as? JsonPrimitive)
            ?.contentOrNull
            ?.takeIf(String::isNotEmpty)
            ?.let(out::add)
        val addr = (obj["net_addr"] as? JsonPrimitive)?.contentOrNull?.takeIf(String::isNotEmpty)
        val port = (obj["net_port"] as? JsonPrimitive)?.intOrNull
        if (addr != null) {
            out.add(if (port != null) "$addr:$port" else addr)
        }
        (obj["exec_args"] as? JsonArray)
            ?.mapNotNull { (it as? JsonPrimitive)?.contentOrNull }
            ?.takeIf { it.isNotEmpty() }
            ?.let { args ->
                if (out.isEmpty()) out.add(args.joinToString(" "))
            }
        return out
    }

    private fun extractJavaFrames(obj: JsonObject): List<RuntimeStackFrame> {
        val rawFrames = obj["frames"] as? JsonArray ?: return emptyList()
        return rawFrames.mapNotNull(::decodeJavaFrame)
    }

    private fun decodeJavaFrame(elem: JsonElement): RuntimeStackFrame? {
        val f = elem as? JsonObject ?: return null
        val frameType = (f["frame_type"] as? JsonPrimitive)?.contentOrNull?.lowercase(java.util.Locale.ROOT)
        val isJvmFrame = frameType == null || frameType in jvmFrameTypes
        val isError = (f["error_frame"] as? JsonPrimitive)?.booleanOrNull ?: false
        val isStub = (f["scope_lookup"] as? JsonPrimitive)?.contentOrNull?.lowercase(java.util.Locale.ROOT) == "stub"
        val qualified =
            if (isJvmFrame && !isError && !isStub) {
                parseQualifiedJavaMethod((f["function_name"] as? JsonPrimitive)?.contentOrNull)
            } else {
                null
            }
        val dotIdx = qualified?.lastIndexOf('.') ?: -1
        return if (qualified != null && dotIdx > 0 && dotIdx < qualified.lastIndex) {
            RuntimeStackFrame(
                className = qualified.substring(0, dotIdx),
                methodName = qualified.substring(dotIdx + 1),
                fileName = (f["source_file"] as? JsonPrimitive)?.contentOrNull,
                lineNumber = (f["source_line"] as? JsonPrimitive)?.intOrNull ?: -1,
                bytecodeIndex = (f["bci"] as? JsonPrimitive)?.intOrNull ?: -1,
            )
        } else {
            null
        }
    }

    private fun parseQualifiedJavaMethod(raw: String?): String? {
        val beforeParen = raw?.substringBefore('(')?.trim().orEmpty()
        val qualified = beforeParen.substringAfterLast(' ')
        return qualified.takeIf { it.isNotEmpty() && "+0x" !in it }
    }
}
