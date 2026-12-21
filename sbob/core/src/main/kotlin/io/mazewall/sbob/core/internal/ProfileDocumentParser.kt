package io.mazewall.sbob.core.internal

import io.mazewall.sbob.core.RuntimeObservation
import io.mazewall.sbob.core.RuntimeStackFrame
import io.mazewall.sbob.schema.JvmEffect
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.int
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.long

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Dependency-free parser for `:profiler`'s `ProfileDocument` v1 JSON (`behavior.stackProfile[]`).
 */
internal object ProfileDocumentParser {
    private val json = Json { ignoreUnknownKeys = true }

    private const val O_WRONLY = 1L
    private const val O_RDWR = 2L
    private const val O_CREAT = 64L
    private const val O_TRUNC = 512L
    private const val O_APPEND = 1024L
    private const val WRITE_FLAG_MASK = O_WRONLY or O_RDWR or O_CREAT or O_TRUNC or O_APPEND

    fun parse(rawJson: String): List<RuntimeObservation> {
        val root = json.parseToJsonElement(rawJson).jsonObject
        val behavior = root["behavior"]?.jsonObject ?: return emptyList()
        val fsWritePaths = behavior["fsWritePaths"]
            ?.jsonArray
            ?.map { it.jsonPrimitive.content }
            ?.toSet()
            .orEmpty()
        val stackEntries = behavior["stackProfile"]?.jsonArray ?: return emptyList()
        return stackEntries.map { elem ->
            val obj = elem.jsonObject
            val syscall = obj["syscall"]?.jsonPrimitive?.content.orEmpty()
            val paths = obj["paths"]?.jsonArray?.map { it.jsonPrimitive.content }.orEmpty()
            val connectEndpoint = obj["connectEndpoint"]?.jsonPrimitive?.content?.takeIf { it.isNotBlank() }
            val resources = if (connectEndpoint != null) (paths + connectEndpoint).distinct() else paths
            val openFlags = obj["openFlagsEvidenceValue"]?.jsonPrimitive?.long
            val frames =
                obj["stackTrace"]
                    ?.jsonArray
                    ?.map { frameElem ->
                    val f = frameElem.jsonObject
                    RuntimeStackFrame(
                        className = f["className"]?.jsonPrimitive?.content.orEmpty(),
                        methodName = f["methodName"]?.jsonPrimitive?.content.orEmpty(),
                        fileName = f["fileName"]?.jsonPrimitive?.content,
                        lineNumber = f["lineNumber"]?.jsonPrimitive?.int ?: -1,
                    )
                }.orEmpty()
            val effects = deriveEffects(syscall.lowercase(), paths, openFlags, fsWritePaths)
            RuntimeObservation(
                syscall = syscall,
                effects = effects,
                resources = resources,
                stackTrace = frames,
            )
        }
    }

    private fun deriveEffects(
        syscall: String,
        paths: List<String>,
        openFlags: Long?,
        fsWritePaths: Set<String>,
    ): Set<JvmEffect> =
        when (syscall) {
            "open", "openat", "openat2", "creat" -> {
                val isWrite =
                    syscall == "creat" ||
                        (openFlags != null && (openFlags and WRITE_FLAG_MASK) != 0L) ||
                        paths.any { it in fsWritePaths }
                if (isWrite) setOf(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE) else setOf(JvmEffect.JVM_EFFECT_FS_READ)
            }
            "unlink", "unlinkat", "rename", "renameat", "renameat2", "mkdir", "mkdirat", "rmdir", "chmod", "fchmodat", "chown", "link", "symlink" ->
                setOf(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE)
            "stat", "lstat", "newfstatat", "statx", "access", "faccessat", "faccessat2", "readlink", "readlinkat", "getdents", "getdents64" ->
                setOf(JvmEffect.JVM_EFFECT_FS_READ)
            "connect" -> setOf(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP)
            "bind", "listen" -> setOf(JvmEffect.JVM_EFFECT_NET_BIND_LISTEN)
            "accept", "accept4" -> setOf(JvmEffect.JVM_EFFECT_NET_ACCEPT)
            "sendto", "sendmsg", "recvfrom", "recvmsg" -> setOf(JvmEffect.JVM_EFFECT_NET_DATAGRAM)
            "execve", "execveat" -> setOf(JvmEffect.JVM_EFFECT_PROCESS_EXEC)
            "io_uring_setup", "io_uring_enter" -> setOf(JvmEffect.JVM_EFFECT_IO_URING)
            else -> emptySet()
        }
}
