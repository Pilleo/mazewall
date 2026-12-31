package dev.mazewall.build

import org.gradle.api.DefaultTask
import org.gradle.api.file.ConfigurableFileCollection
import org.gradle.api.file.DirectoryProperty
import org.gradle.api.file.RegularFileProperty
import org.gradle.api.provider.ListProperty
import org.gradle.api.provider.Property
import org.gradle.api.tasks.CacheableTask
import org.gradle.api.tasks.Classpath
import org.gradle.api.tasks.Input
import org.gradle.api.tasks.InputFiles
import org.gradle.api.tasks.Internal
import org.gradle.api.tasks.OutputFile
import org.gradle.api.tasks.PathSensitive
import org.gradle.api.tasks.PathSensitivity
import org.gradle.api.tasks.TaskAction
import org.gradle.process.ExecOperations
import java.io.File
import javax.inject.Inject

/** Cacheable, relocatable PMD Kotlin CPD check task. */
@CacheableTask
abstract class CpdCheckTask : DefaultTask() {
    @get:Classpath
    abstract val pmdClasspath: ConfigurableFileCollection

    @get:Input
    abstract val minimumTokens: Property<Int>

    @get:Input
    abstract val relativeSourceDirs: ListProperty<String>

    @get:InputFiles
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val sourceFiles: ConfigurableFileCollection

    @get:Internal
    abstract val repositoryRoot: DirectoryProperty

    @get:OutputFile
    abstract val reportFile: RegularFileProperty

    @get:Inject
    protected abstract val execOperations: ExecOperations

    @TaskAction
    fun runCpd() {
        val report = reportFile.get().asFile
        report.parentFile?.mkdirs()
        val cpdArgs =
            buildArguments(
                minimumTokens = minimumTokens.get(),
                reportFile = report,
                repositoryRoot = repositoryRoot.get().asFile,
                relativeSourceDirs = relativeSourceDirs.get(),
            )
        execOperations.javaexec {
            classpath = pmdClasspath
            mainClass.set("net.sourceforge.pmd.cli.PmdCli")
            isIgnoreExitValue = false
            args = cpdArgs
        }
    }

    companion object {
        fun buildArguments(
            minimumTokens: Int,
            reportFile: File,
            repositoryRoot: File,
            relativeSourceDirs: List<String>,
        ): List<String> =
            buildList {
                add("cpd")
                add("--minimum-tokens")
                add(minimumTokens.toString())
                add("--language")
                add("kotlin")
                add("--format")
                add("text")
                add("--report-file")
                add(reportFile.absolutePath)
                for (relDir in relativeSourceDirs) {
                    add("--dir")
                    add(repositoryRoot.resolve(relDir).absolutePath)
                }
            }
    }
}
