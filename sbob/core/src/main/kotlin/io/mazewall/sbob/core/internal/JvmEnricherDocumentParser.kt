package io.mazewall.sbob.core.internal

import io.mazewall.sbob.core.RuntimeObservation
import io.mazewall.sbob.core.RuntimeStackFrame
import io.mazewall.sbob.schema.JvmEffect
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.boolean
import kotlinx.serialization.json.int
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Dependency-free parser for `mw-jvm-enricher` (`profiler/jvm-enricher`) JSON artifacts,
 * supporting both `DeltaDocument` (`containers[].observations[]`) and single-shot (`observations[]`).
 */
internal object JvmEnricherDocumentParser {
    private val json = Json { ignoreUnknownKeys = true }
    private val writeOpenFlags = setOf("O_WRONLY", "O_RDWR", "O_CREAT", "O_TRUNC", "O_APPEND")

    fun looksLikeJvmEnricher(rawJson: String): Boolean {
        val root = json.parseToJsonElement(rawJson) as? JsonObject ?: return false
        return root.containsKey("containers") || root.containsKey("observations")
    }

    fun parse(rawJson: String): List<RuntimeObservation> {
        val root = json.parseToJsonElement(rawJson).jsonObject
        val obsArrays =
            if (root.containsKey("containers")) {
                root["containers"]?.jsonArray?.mapNotNull { it.jsonObject["observations"]?.jsonArray }.orEmpty()
            } else {
                listOfNotNull(root["observations"]?.jsonArray)
            }
        return obsArrays.flatMap { arr -> arr.map { decodeObservation(it.jsonObject) } }
    }

    private fun decodeObservation(obj: JsonObject): RuntimeObservation {
        val syscall = obj["syscall"]?.jsonPrimitive?.content.orEmpty()
        val openFlags = obj["open_flags"]
            ?.jsonArray
            ?.map { it.jsonPrimitive.content }
            ?.toSet()
            .orEmpty()
        val netProto = obj["net_proto"]?.jsonPrimitive?.content?.lowercase()
        val resources = extractResources(obj)
        val frames = extractJavaFrames(obj)
        val effects = deriveEffects(syscall.lowercase(), openFlags, netProto)
        return RuntimeObservation(
            syscall = syscall,
            effects = effects,
            resources = resources,
            stackTrace = frames,
        )
    }

    private fun extractResources(obj: JsonObject): List<String> {
        val out = mutableListOf<String>()
        obj["path"]
            ?.jsonPrimitive
            ?.content
            ?.takeIf(String::isNotEmpty)
            ?.let(out::add)
        val addr = obj["net_addr"]?.jsonPrimitive?.content?.takeIf(String::isNotEmpty)
        val port = obj["net_port"]?.jsonPrimitive?.int
        if (addr != null) {
            out.add(if (port != null) "$addr:$port" else addr)
        }
        obj["exec_args"]?.jsonArray?.map { it.jsonPrimitive.content }?.takeIf { it.isNotEmpty() }?.let { args ->
            if (out.isEmpty()) out.add(args.joinToString(" "))
        }
        return out
    }

    private fun extractJavaFrames(obj: JsonObject): List<RuntimeStackFrame> {
        val rawFrames = obj["frames"]?.jsonArray ?: return emptyList()
        return rawFrames.mapNotNull { elem ->
            val f = elem.jsonObject
            val isError = f["error_frame"]?.jsonPrimitive?.boolean ?: false
            val fn = f["function_name"]?.jsonPrimitive?.content.orEmpty()
            val dotIdx = fn.lastIndexOf('.')
            if (isError || dotIdx <= 0 || dotIdx >= fn.lastIndex) {
                null
            } else {
                RuntimeStackFrame(
                    className = fn.substring(0, dotIdx),
                    methodName = fn.substring(dotIdx + 1),
                    fileName = f["source_file"]?.jsonPrimitive?.content,
                    lineNumber = f["source_line"]?.jsonPrimitive?.int ?: -1,
                    bytecodeIndex = f["bci"]?.jsonPrimitive?.int ?: -1,
                )
            }
        }
    }

    private fun deriveEffects(
        syscall: String,
        openFlags: Set<String>,
        netProto: String?,
    ): Set<JvmEffect> =
        when (syscall) {
            "open", "openat", "openat2", "creat" -> {
                val isWrite = syscall == "creat" || openFlags.any { it in writeOpenFlags }
                if (isWrite) setOf(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE) else setOf(JvmEffect.JVM_EFFECT_FS_READ)
            }
            "unlink", "unlinkat", "rename", "renameat", "renameat2", "mkdir", "mkdirat", "rmdir", "chmod", "fchmodat", "chown" ->
                setOf(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE)
            "stat", "lstat", "newfstatat", "statx", "access", "faccessat", "faccessat2" ->
                setOf(JvmEffect.JVM_EFFECT_FS_READ)
            "connect" ->
                if (netProto == "udp") setOf(JvmEffect.JVM_EFFECT_NET_DATAGRAM) else setOf(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP)
            "bind", "listen" ->
                if (netProto == "udp") setOf(JvmEffect.JVM_EFFECT_NET_DATAGRAM) else setOf(JvmEffect.JVM_EFFECT_NET_BIND_LISTEN)
            "accept", "accept4" -> setOf(JvmEffect.JVM_EFFECT_NET_ACCEPT)
            "execve", "execveat" -> setOf(JvmEffect.JVM_EFFECT_PROCESS_EXEC)
            "io_uring_setup", "io_uring_enter" -> setOf(JvmEffect.JVM_EFFECT_IO_URING)
            else -> emptySet()
        }
}
