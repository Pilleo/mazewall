package io.mazewall.sbob.core.internal

import io.mazewall.sbob.core.RuntimeObservation
import io.mazewall.sbob.core.RuntimeStackFrame
import io.mazewall.sbob.schema.JvmEffect
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.longOrNull

import java.util.Locale

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Dependency-free parser for `:profiler`'s `ProfileDocument` v1 JSON (`behavior.stackProfile[]`).
 */
internal object ProfileDocumentParser {
    fun parse(rawJson: String): List<RuntimeObservation> {
        val root = JvmEnricherDocumentParser.parseJsonObjectOrThrow(rawJson, "ProfileDocument v1")
        val behavior = root["behavior"] as? JsonObject
        val stackEntries = behavior?.get("stackProfile") as? JsonArray ?: return emptyList()
        val fsWritePaths =
            (behavior["fsWritePaths"] as? JsonArray)
                ?.mapNotNull { (it as? JsonPrimitive)?.contentOrNull }
                ?.toSet()
                .orEmpty()
        val connectProtocols = decodeConnectProtocols(behavior["sbobEvidence"] as? JsonObject)
        return stackEntries.mapNotNull { elem ->
            (elem as? JsonObject)?.let { decodeStackEntry(it, fsWritePaths, connectProtocols) }
        }
    }

    private fun decodeConnectProtocols(sbobEvidence: JsonObject?): Map<String, Set<String>> {
        val raw = sbobEvidence?.get("connectProtocols") as? JsonObject ?: return emptyMap()
        return raw.entries.associate { (endpoint, values) ->
            val protos =
                (values as? JsonArray)
                    ?.mapNotNull { (it as? JsonPrimitive)?.contentOrNull?.lowercase(Locale.ROOT) }
                    ?.toSet()
                    .orEmpty()
            endpoint to protos
        }
    }

    private fun decodeStackEntry(
        obj: JsonObject,
        fsWritePaths: Set<String>,
        connectProtocols: Map<String, Set<String>>,
    ): RuntimeObservation? {
        val rawSyscall = (obj["syscall"] as? JsonPrimitive)?.contentOrNull.orEmpty()
        val syscall = rawSyscall.lowercase(Locale.ROOT)
        val paths =
            (obj["paths"] as? JsonArray)
                ?.mapNotNull { (it as? JsonPrimitive)?.contentOrNull }
                .orEmpty()
        val connectEndpoint =
            (obj["connectEndpoint"] as? JsonPrimitive)
                ?.contentOrNull
                ?.takeIf { it.isNotBlank() }
        val bindEndpoint =
            (obj["bindEndpoint"] as? JsonPrimitive)
                ?.contentOrNull
                ?.takeIf { it.isNotBlank() }
        val explicitProto =
            (obj["transportProtocol"] as? JsonPrimitive)
                ?.contentOrNull
                ?.lowercase(Locale.ROOT)
                ?.takeIf { it.isNotBlank() }
        val resources = (paths + listOfNotNull(connectEndpoint, bindEndpoint)).distinct()
        val openFlags = (obj["openFlagsEvidenceValue"] as? JsonPrimitive)?.longOrNull
        val frames = decodeFrames(obj["stackTrace"] as? JsonArray)
        val openEffects =
            when {
                openFlags != null -> SyscallEffectMapper.openEffectsFromBitmask(openFlags)
                paths.any { it in fsWritePaths } -> setOf(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE)
                else -> null
            }
        val netProto = resolveNetProto(explicitProto, connectEndpoint, bindEndpoint, connectProtocols)
        val effects = SyscallEffectMapper.deriveEffects(syscall, openEffects, netProto)
        return if (effects.isEmpty() && syscall != "socket" && syscall != "socketpair") {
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
            ?.mapNotNull { frameElem ->
                val f = frameElem as? JsonObject ?: return@mapNotNull null
                RuntimeStackFrame(
                    className = (f["className"] as? JsonPrimitive)?.contentOrNull.orEmpty(),
                    methodName = (f["methodName"] as? JsonPrimitive)?.contentOrNull.orEmpty(),
                    fileName = (f["fileName"] as? JsonPrimitive)?.contentOrNull,
                    lineNumber = (f["lineNumber"] as? JsonPrimitive)?.intOrNull ?: -1,
                )
            }.orEmpty()
}
