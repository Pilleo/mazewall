package io.mazewall.sbob.graalvm

import io.mazewall.sbob.core.GeneratorResult
import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.RuntimeProfileCodec
import io.mazewall.sbob.schema.SbobFailureException
import io.mazewall.sbob.schema.SbobSealManifest
import java.nio.charset.StandardCharsets
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption

// @ref: docs/architecture/proposal-sbob-graalvm-native.md

/**
 * Pure-JDK deterministic writer for all 6 `META-INF/sbob/` artifacts that carries no
 * references to compile-only GraalVM hosted SPI interfaces (`org.graalvm.nativeimage.*`).
 */
public object SbobArtifactWriter {
    /** Writes all 6 SBoB artifacts (`META-INF/sbob/`) deterministically and atomically into [outputRoot]. */
    public fun emitArtifacts(
        result: GeneratorResult,
        outputRoot: Path,
    ): List<Path> {
        if (Files.isSymbolicLink(outputRoot)) {
            failConfig("Refusing to write SBoB artifacts through symlinked outputRoot: $outputRoot")
        }
        val sbobDir = outputRoot.resolve(SbobSealManifest.SBOB_PREFIX.removeSuffix("/"))
        if (Files.isSymbolicLink(sbobDir)) {
            failConfig("Refusing to write SBoB artifacts through symlinked directory: $sbobDir")
        }
        Files.createDirectories(sbobDir)
        Files.deleteIfExists(outputRoot.resolve(SbobSealManifest.PATH_SEAL_SIGNATURE))
        val pairs =
            listOf(
                SbobSealManifest.PATH_BASE_YAML to RuntimeProfileCodec.toYaml(result.baseProfile),
                SbobSealManifest.PATH_JVM_YAML to result.jvmProfile.toYaml(),
                SbobSealManifest.PATH_CLASSES_ALLOW to result.classesAllow,
                SbobSealManifest.PATH_PROXIES_ALLOW to result.proxiesAllow,
                SbobSealManifest.PATH_LOADER_SHA256 to result.loaderSha256,
                SbobSealManifest.PATH_SEAL_YAML to result.sealManifest.toYaml(),
            )
        return pairs.map { (relPath, text) ->
            val dest = outputRoot.resolve(relPath)
            writeAtomicallyNoSymlink(dest, text)
            dest
        }
    }

    private fun writeAtomicallyNoSymlink(
        dest: Path,
        text: String,
    ) {
        if (Files.isSymbolicLink(dest)) {
            failConfig("Refusing to overwrite symlinked SBoB artifact: $dest")
        }
        val parent = dest.toAbsolutePath().normalize().parent ?: failConfig("Artifact path has no parent: $dest")
        if (Files.isSymbolicLink(parent)) {
            failConfig("Refusing to write into symlinked directory: $parent")
        }
        Files.createDirectories(parent)
        val tmp = Files.createTempFile(parent, ".sbob-artifact-", ".tmp")
        try {
            Files.writeString(tmp, text, StandardCharsets.UTF_8)
            try {
                Files.move(tmp, dest, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE)
            } catch (_: AtomicMoveNotSupportedException) {
                Files.move(tmp, dest, StandardCopyOption.REPLACE_EXISTING)
            }
        } finally {
            Files.deleteIfExists(tmp)
        }
    }

    private fun failConfig(message: String): Nothing = throw SbobFailureException(ExitCode.ERR_INVALID_CONFIGURATION, message)
}
