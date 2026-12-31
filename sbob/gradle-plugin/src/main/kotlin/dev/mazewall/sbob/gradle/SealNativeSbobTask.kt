package dev.mazewall.sbob.gradle

import dev.mazewall.sbob.core.NativeBinarySealer
import dev.mazewall.sbob.core.NativeSealMode
import org.gradle.api.DefaultTask
import org.gradle.api.file.DirectoryProperty
import org.gradle.api.file.RegularFileProperty
import org.gradle.api.provider.Property
import org.gradle.api.tasks.CacheableTask
import org.gradle.api.tasks.Input
import org.gradle.api.tasks.InputDirectory
import org.gradle.api.tasks.InputFile
import org.gradle.api.tasks.Optional
import org.gradle.api.tasks.OutputFile
import org.gradle.api.tasks.PathSensitive
import org.gradle.api.tasks.PathSensitivity
import org.gradle.api.tasks.TaskAction

// @ref: docs/architecture/proposal-sbob-graalvm-native.md

/**
 * Cacheable Gradle task sealing a GraalVM native ELF64 binary ([inputBinary]) with SBoB artifacts from
 * [sbobDir], either embedded in `.note.sbob` ([outputBinary]) or as a detached sidecar ([detachedSealFile]).
 */
@CacheableTask
public abstract class SealNativeSbobTask : DefaultTask() {
    @get:InputFile
    @get:PathSensitive(PathSensitivity.RELATIVE)
    public abstract val inputBinary: RegularFileProperty

    @get:InputDirectory
    @get:PathSensitive(PathSensitivity.RELATIVE)
    public abstract val sbobDir: DirectoryProperty

    @get:Input
    public abstract val detached: Property<Boolean>

    @get:Input
    public abstract val objcopyExecutable: Property<String>

    @get:Optional
    @get:OutputFile
    public abstract val outputBinary: RegularFileProperty

    @get:Optional
    @get:OutputFile
    public abstract val detachedSealFile: RegularFileProperty

    @TaskAction
    public fun sealNative() {
        val isDetached = detached.getOrElse(false)
        val mode = if (isDetached) NativeSealMode.DETACHED_SIDECAR else NativeSealMode.EMBEDDED_ELF_SECTION
        val destination =
            if (isDetached) {
                requireNotNull(detachedSealFile.orNull) {
                    "sealNativeSbob with detached=true requires detachedSealFile"
                }.asFile.toPath()
            } else {
                requireNotNull(outputBinary.orNull) {
                    "sealNativeSbob with detached=false requires outputBinary"
                }.asFile.toPath()
            }
        val _ = NativeBinarySealer.sealFromArtifactsDir(
            inputBinary = inputBinary.get().asFile.toPath(),
            sbobArtifactsDir = sbobDir.get().asFile.toPath(),
            outputPath = destination,
            mode = mode,
            objcopyExecutable = objcopyExecutable.getOrElse("objcopy"),
        )
    }
}
