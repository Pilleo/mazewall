package dev.mazewall.sbob.gradle

import dev.mazewall.sbob.gradle.internal.GradleTaskIoSupport
import dev.mazewall.sbob.schema.SbobJvmProfile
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
        val yaml = GradleTaskIoSupport.readRegularTextFile(sbobJvmFile.get().asFile.toPath(), "sbob-jvm.yaml")
        val jvm = SbobJvmProfile.fromYaml(yaml)
        val cmd = GradleTaskIoSupport.buildJlinkCommand(jvm.jdkModules.jlinkModules, jlinkOutputDir.get())
        val dest = jlinkCommandFile.get().asFile.toPath()
        GradleTaskIoSupport.writeTextAtomicallyNoSymlink(dest, "$cmd\n")
        logger.lifecycle(cmd)
    }
}
