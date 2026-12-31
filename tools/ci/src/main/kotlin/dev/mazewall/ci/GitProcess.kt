package dev.mazewall.ci

import java.io.IOException
import java.nio.charset.CodingErrorAction
import java.nio.file.Files
import java.nio.file.Path

internal data class ProcessOutcome(
    val exitCode: Int,
    val stdout: ByteArray,
    val stderr: ByteArray,
)

internal object GitProcess {
    fun runGit(
        repoRoot: Path,
        vararg args: String,
    ): ProcessOutcome {
        if (!Files.isDirectory(repoRoot)) {
            return ProcessOutcome(128, ByteArray(0), "missing repository directory: $repoRoot".toByteArray(Charsets.UTF_8))
        }
        return try {
            val command = arrayOf("git", "-C", repoRoot.toString(), *args)
            val process = ProcessBuilder(*command).start()
            var stdout = ByteArray(0)
            var stderr = ByteArray(0)
            val outThread = Thread { stdout = process.inputStream.readBytes() }
            val errThread = Thread { stderr = process.errorStream.readBytes() }
            outThread.start()
            errThread.start()
            val exitCode = process.waitFor()
            outThread.join()
            errThread.join()
            ProcessOutcome(exitCode, stdout, stderr)
        } catch (failure: IOException) {
            ProcessOutcome(128, ByteArray(0), (failure.message ?: "git I/O error").toByteArray(Charsets.UTF_8))
        }
    }
}

internal fun decodeStrictUtf8(bytes: ByteArray): Result<String> {
    val decoder = Charsets.UTF_8
        .newDecoder()
        .onMalformedInput(CodingErrorAction.REPORT)
        .onUnmappableCharacter(CodingErrorAction.REPORT)
    return try {
        Result.success(decoder.decode(java.nio.ByteBuffer.wrap(bytes)).toString())
    } catch (failure: CharacterCodingException) {
        Result.failure(failure)
    }
}

internal fun splitNullDelimitedStrictUtf8(bytes: ByteArray): Result<List<String>> {
    if (bytes.isEmpty()) {
        return Result.success(emptyList())
    }
    val paths = mutableListOf<String>()
    var start = 0
    for (index in bytes.indices) {
        if (bytes[index] == 0.toByte()) {
            if (index > start) {
                val slice = bytes.copyOfRange(start, index)
                val decoded = decodeStrictUtf8(slice).getOrElse { return Result.failure(it) }
                paths.add(decoded)
            }
            start = index + 1
        }
    }
    if (start < bytes.size) {
        val slice = bytes.copyOfRange(start, bytes.size)
        val decoded = decodeStrictUtf8(slice).getOrElse { return Result.failure(it) }
        paths.add(decoded)
    }
    return Result.success(paths)
}
