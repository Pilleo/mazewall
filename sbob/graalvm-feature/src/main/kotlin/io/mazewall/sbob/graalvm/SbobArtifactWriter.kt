package io.mazewall.sbob.graalvm

import io.mazewall.sbob.core.GeneratorResult
import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.RuntimeProfileCodec
import io.mazewall.sbob.schema.SbobFailureException
import io.mazewall.sbob.schema.SbobSealManifest
import java.nio.charset.StandardCharsets
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.nio.file.attribute.PosixFileAttributeView
import java.nio.file.attribute.PosixFilePermissions

// @ref: docs/architecture/proposal-sbob-graalvm-native.md

/**
 * Pure-JDK deterministic writer for all 6 `META-INF/sbob/` artifacts that carries no
 * references to compile-only GraalVM hosted SPI interfaces (`org.graalvm.nativeimage.*`).
 */
public object SbobArtifactWriter {
    private val filePermissions = PosixFilePermissions.fromString("rw-r--r--")

    /** Writes all 6 SBoB artifacts (`META-INF/sbob/`) deterministically and atomically into [outputRoot]. */
    public fun emitArtifacts(
        result: GeneratorResult,
        outputRoot: Path,
    ): List<Path> {
        validateNotSymlinkOrDotDotSymlink(outputRoot, "outputRoot")
        val normalizedRoot = outputRoot.toAbsolutePath().normalize()
        val sbobDir = normalizedRoot.resolve(SbobSealManifest.SBOB_PREFIX.removeSuffix("/"))
        if (Files.isSymbolicLink(sbobDir) || (Files.exists(sbobDir, LinkOption.NOFOLLOW_LINKS) && !Files.isDirectory(sbobDir, LinkOption.NOFOLLOW_LINKS))) {
            failConfig("Refusing to write SBoB artifacts through non-directory or symlinked path: $sbobDir")
        }
        val sigPath = normalizedRoot.resolve(SbobSealManifest.PATH_SEAL_SIGNATURE)
        if (Files.isSymbolicLink(sigPath) || Files.isDirectory(sigPath, LinkOption.NOFOLLOW_LINKS)) {
            failConfig("Refusing to remove symlinked or directory signature path: $sigPath")
        }
        val pairs =
            listOf(
                SbobSealManifest.PATH_BASE_YAML to RuntimeProfileCodec.toYaml(result.baseProfile),
                SbobSealManifest.PATH_JVM_YAML to result.jvmProfile.toYaml(),
                SbobSealManifest.PATH_CLASSES_ALLOW to result.classesAllow,
                SbobSealManifest.PATH_PROXIES_ALLOW to result.proxiesAllow,
                SbobSealManifest.PATH_LOADER_SHA256 to result.loaderSha256,
                SbobSealManifest.PATH_SEAL_YAML to result.sealManifest.toYaml(),
            )
        val targets =
            pairs.map { (relPath, text) ->
                val rawDest = outputRoot.resolve(relPath)
                validateNotSymlinkOrDotDotSymlink(rawDest, "SBoB artifact")
                val dest = normalizedRoot.resolve(relPath).normalize()
                if (Files.isSymbolicLink(dest) || Files.isDirectory(dest, LinkOption.NOFOLLOW_LINKS)) {
                    failConfig("Refusing to overwrite symlinked or directory SBoB artifact: $dest")
                }
                val parent = dest.parent ?: failConfig("Artifact path has no parent: $dest")
                if (Files.isSymbolicLink(parent)) {
                    failConfig("Refusing to write into symlinked directory: $parent")
                }
                Triple(rawDest, dest, text)
            }
        Files.createDirectories(sbobDir)
        val staged = ArrayList<Pair<Path, Path>>(targets.size)
        try {
            for ((_, dest, text) in targets) {
                val parent = checkNotNull(dest.parent)
                Files.createDirectories(parent)
                val tmp = Files.createTempFile(parent, ".sbob-artifact-", ".tmp")
                staged.add(tmp to dest)
                Files.writeString(tmp, text, StandardCharsets.UTF_8)
                Files.getFileAttributeView(tmp, PosixFileAttributeView::class.java)?.setPermissions(filePermissions)
            }
            Files.deleteIfExists(sigPath)
            for ((tmp, dest) in staged) {
                try {
                    Files.move(tmp, dest, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE)
                } catch (_: AtomicMoveNotSupportedException) {
                    Files.move(tmp, dest, StandardCopyOption.REPLACE_EXISTING)
                }
            }
        } finally {
            for ((tmp, _) in staged) {
                Files.deleteIfExists(tmp)
            }
        }
        return targets.map { it.first }
    }

    private fun validateNotSymlinkOrDotDotSymlink(
        path: Path,
        label: String,
    ) {
        val abs = path.toAbsolutePath()
        if (Files.isSymbolicLink(path) || Files.isSymbolicLink(abs.normalize())) {
            failConfig("Refusing to write SBoB artifacts through symlinked $label: $path")
        }
        if (abs.any { it.toString() == ".." }) {
            var prefix: Path? = abs.root
            for (part in abs) {
                prefix = if (prefix == null) part else prefix.resolve(part)
                if (part.toString() == "..") {
                    break
                }
                if (Files.isSymbolicLink(prefix)) {
                    failConfig("Refusing to traverse symlinked ancestor before '..' for $label: $path")
                }
            }
        }
    }

    private fun failConfig(message: String): Nothing = throw SbobFailureException(ExitCode.ERR_INVALID_CONFIGURATION, message)
}
