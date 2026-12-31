package dev.mazewall.profiler.jvmtiebpf.tools

import java.nio.file.Files
import java.nio.file.Path
import java.util.Comparator

/** Stage only infra/dev/Containerfile into an empty temp directory for source-free docker build. */
internal inline fun <T> withMinimalContainerfileContext(
    containerfile: Path,
    block: (stagedContainerfile: Path, buildContext: Path) -> T,
): T {
    val source = containerfile.toRealPath()
    require(Files.isRegularFile(source)) { "Missing Containerfile: $containerfile" }
    val context = Files.createTempDirectory("tier-e-container-build-context-")
    val result = try {
        val staged = context.resolve("Containerfile")
        Files.copy(source, staged)
        block(staged, context)
    } catch (
        @Suppress("TooGenericExceptionCaught")
        primary: Throwable,
    ) {
        deleteContextTree(context)?.let { primary.addSuppressed(it) }
        throw primary
    }
    deleteContextTree(context)?.let { throw it }
    return result
}

internal fun deleteContextTree(context: Path): Throwable? =
    runCatching {
        Files.walk(context).use { stream ->
            stream.sorted(Comparator.reverseOrder()).forEach(Files::deleteIfExists)
        }
    }.exceptionOrNull()
