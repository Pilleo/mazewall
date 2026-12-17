package io.mazewall.sbob.graalvm

import io.mazewall.sbob.core.GeneratorResult
import io.mazewall.sbob.schema.RuntimeProfileCodec
import io.mazewall.sbob.schema.SbobSealManifest
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path

// @ref: docs/architecture/proposal-sbob-graalvm-native.md

/**
 * Pure-JDK deterministic writer for all 6 `META-INF/sbob/` artifacts that carries no
 * references to compile-only GraalVM hosted SPI interfaces (`org.graalvm.nativeimage.*`).
 */
public object SbobArtifactWriter {
    /** Writes all 6 SBoB artifacts (`META-INF/sbob/`) deterministically into [outputRoot]. */
    public fun emitArtifacts(
        result: GeneratorResult,
        outputRoot: Path,
    ): List<Path> {
        Files.createDirectories(outputRoot.resolve(SbobSealManifest.SBOB_PREFIX.removeSuffix("/")))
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
            Files.createDirectories(dest.parent)
            Files.writeString(dest, text, StandardCharsets.UTF_8)
            dest
        }
    }
}
