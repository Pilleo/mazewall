package io.mazewall.sbob.gradle

import io.mazewall.sbob.schema.SbobJvmProfile
import org.gradle.api.DefaultTask
import org.gradle.api.file.RegularFileProperty
import org.gradle.api.provider.Property
import org.gradle.api.tasks.CacheableTask
import org.gradle.api.tasks.Input
import org.gradle.api.tasks.InputFile
import org.gradle.api.tasks.OutputFile
import org.gradle.api.tasks.PathSensitive
import org.gradle.api.tasks.PathSensitivity
import org.gradle.api.tasks.TaskAction
import java.nio.charset.StandardCharsets
import java.nio.file.Files

// @ref: docs/architecture/proposal-sbob-static-generator.md

/** Reads a generated `sbob-jvm.yaml` and emits the minimal stripped `jlink` command line. */
@CacheableTask
public abstract class PrintJlinkCommandTask : DefaultTask() {
    @get:InputFile
    @get:PathSensitive(PathSensitivity.RELATIVE)
    public abstract val sbobJvmFile: RegularFileProperty

    @get:Input
    public abstract val jlinkOutputDir: Property<String>

    @get:OutputFile
    public abstract val jlinkCommandFile: RegularFileProperty

    @TaskAction
    public fun printCommand() {
        val jvm = SbobJvmProfile.fromYaml(Files.readString(sbobJvmFile.get().asFile.toPath(), StandardCharsets.UTF_8))
        val modules = jvm.jdkModules.jlinkModules.joinToString(",")
        val cmd = "jlink --add-modules $modules --strip-debug --no-man-pages --no-header-files --output ${jlinkOutputDir.get()}"
        val dest = jlinkCommandFile.get().asFile.toPath()
        Files.createDirectories(dest.parent)
        Files.writeString(dest, "$cmd\n", StandardCharsets.UTF_8)
        logger.lifecycle(cmd)
    }
}
