package io.mazewall.sbob.core

import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.PackagingLayout
import io.mazewall.sbob.schema.RuntimeProfileCodec
import io.mazewall.sbob.schema.SbobFailureException
import io.mazewall.sbob.schema.SbobSealManifest
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Deterministic sealer for multi-JAR `CLASSPATH_DIR` distributions (such as Gradle `installDist`
 * or Jib `/app/{classes,resources,libs}` directories), writing `META-INF/sbob/` side-by-side.
 */
public object ClasspathDirSealer {
    /** Analyzes [appRoot] and seals `META-INF/sbob/` artifacts into [outputDir] (copying files when distinct). */
    public fun sealClasspathDir(
        appRoot: Path,
        outputDir: Path = appRoot,
        options: GeneratorOptions = GeneratorOptions(packagingLayout = PackagingLayout.CLASSPATH_DIR),
    ): GeneratorResult {
        if (Files.isSymbolicLink(appRoot) || !Files.isDirectory(appRoot, LinkOption.NOFOLLOW_LINKS)) {
            throw SbobFailureException(
                ExitCode.ERR_UNSUPPORTED_PACKAGING_LAYOUT,
                "CLASSPATH_DIR root is missing, a symlink, or not a directory: $appRoot",
            )
        }
        val normalizedIn = appRoot.toAbsolutePath().normalize()
        val normalizedOut = outputDir.toAbsolutePath().normalize()
        if (normalizedOut != normalizedIn) {
            copyDirectoryWithoutSymlinks(normalizedIn, normalizedOut)
        }
        val effectiveOptions = options.copy(packagingLayout = PackagingLayout.CLASSPATH_DIR)
        val universe = ExplodedAotUniverse.openClasspathDir(normalizedOut)
        val result = SbobGenerator.analyze(universe, effectiveOptions)
        writeSbobArtifacts(normalizedOut, result)
        return result
    }

    private fun copyDirectoryWithoutSymlinks(
        srcRoot: Path,
        dstRoot: Path,
    ) {
        Files.createDirectories(dstRoot)
        Files.walk(srcRoot).use { stream ->
            for (path in stream.toList()) {
                if (Files.isSymbolicLink(path)) {
                    throw SbobFailureException(
                        ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED,
                        "Symbolic link prohibited inside CLASSPATH_DIR root: $path",
                    )
                }
                val rel = srcRoot.relativize(path)
                val relStr = rel.toString().replace('\\', '/')
                if (relStr.startsWith(SbobSealManifest.SBOB_PREFIX)) continue
                val target = dstRoot.resolve(rel)
                if (Files.isDirectory(path)) {
                    Files.createDirectories(target)
                } else if (Files.isRegularFile(path)) {
                    target.parent?.let { Files.createDirectories(it) }
                    Files.write(target, Files.readAllBytes(path))
                }
            }
        }
    }

    private fun writeSbobArtifacts(
        targetRoot: Path,
        result: GeneratorResult,
    ) {
        val entries =
            mapOf(
                SbobSealManifest.PATH_BASE_YAML to RuntimeProfileCodec.toYaml(result.baseProfile),
                SbobSealManifest.PATH_JVM_YAML to result.jvmProfile.toYaml(),
                SbobSealManifest.PATH_CLASSES_ALLOW to result.classesAllow,
                SbobSealManifest.PATH_PROXIES_ALLOW to result.proxiesAllow,
                SbobSealManifest.PATH_LOADER_SHA256 to result.loaderSha256,
                SbobSealManifest.PATH_SEAL_YAML to result.sealManifest.toYaml(),
            )
        for ((relPath, content) in entries) {
            val dest = targetRoot.resolve(relPath)
            dest.parent?.let { Files.createDirectories(it) }
            Files.writeString(dest, content, StandardCharsets.UTF_8)
        }
    }
}
