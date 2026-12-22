package io.mazewall.sbob.core.internal

import io.mazewall.sbob.core.RuntimeObservation
import io.mazewall.sbob.core.RuntimeStackFrame
import io.mazewall.sbob.schema.JvmEffect
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.longOrNull

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Dependency-free parser for `:profiler`'s `ProfileDocument` v1 JSON (`behavior.stackProfile[]`).
 */
internal object ProfileDocumentParser {
    private val json = Json { ignoreUnknownKeys = true }

    fun parse(rawJson: String): List<RuntimeObservation> {
        val behavior = (json.parseToJsonElement(rawJson) as? JsonObject)?.get("behavior") as? JsonObject
        val stackEntries = behavior?.get("stackProfile") as? JsonArray ?: return emptyList()
        val fsWritePaths =
            (behavior["fsWritePaths"] as? JsonArray)
                ?.mapNotNull { (it as? JsonPrimitive)?.contentOrNull }
                ?.toSet()
                .orEmpty()
        return stackEntries.mapNotNull { elem ->
            (elem as? JsonObject)?.let { decodeStackEntry(it, fsWritePaths) }
        }
    }

    private fun decodeStackEntry(
        obj: JsonObject,
        fsWritePaths: Set<String>,
    ): RuntimeObservation {
        val syscall = (obj["syscall"] as? JsonPrimitive)?.contentOrNull.orEmpty()
        val paths =
            (obj["paths"] as? JsonArray)
                ?.mapNotNull { (it as? JsonPrimitive)?.contentOrNull }
                .orEmpty()
        val connectEndpoint =
            (obj["connectEndpoint"] as? JsonPrimitive)
                ?.contentOrNull
                ?.takeIf { it.isNotBlank() }
        val resources = if (connectEndpoint != null) (paths + connectEndpoint).distinct() else paths
        val openFlags = (obj["openFlagsEvidenceValue"] as? JsonPrimitive)?.longOrNull
        val frames =
            (obj["stackTrace"] as? JsonArray)
                ?.mapNotNull { frameElem ->
                    val f = frameElem as? JsonObject ?: return@mapNotNull null
                    RuntimeStackFrame(
                        className = (f["className"] as? JsonPrimitive)?.contentOrNull.orEmpty(),
                        methodName = (f["methodName"] as? JsonPrimitive)?.contentOrNull.orEmpty(),
                        fileName = (f["fileName"] as? JsonPrimitive)?.contentOrNull,
                        lineNumber = (f["lineNumber"] as? JsonPrimitive)?.intOrNull ?: -1,
                    )
                }.orEmpty()
        val openEffects =
            if (openFlags != null) {
                SyscallEffectMapper.openEffectsFromBitmask(openFlags)
            } else if (paths.any { it in fsWritePaths }) {
                setOf(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE)
            } else {
                null
            }
        val effects = SyscallEffectMapper.deriveEffects(syscall.lowercase(java.util.Locale.ROOT), openEffects)
        return RuntimeObservation(
            syscall = syscall,
            effects = effects,
            resources = resources,
            stackTrace = frames,
        )
    }
}
