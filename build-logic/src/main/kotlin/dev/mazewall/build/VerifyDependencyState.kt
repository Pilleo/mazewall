package dev.mazewall.build

import org.gradle.api.DefaultTask
import org.gradle.api.file.ConfigurableFileCollection
import org.gradle.api.file.RegularFileProperty
import org.gradle.api.tasks.CacheableTask
import org.gradle.api.tasks.InputFile
import org.gradle.api.tasks.InputFiles
import org.gradle.api.tasks.OutputFile
import org.gradle.api.tasks.PathSensitive
import org.gradle.api.tasks.PathSensitivity
import org.gradle.api.tasks.TaskAction
import java.nio.file.Files

@CacheableTask
abstract class VerifyDependencyState : DefaultTask() {
    @get:InputFile
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val verificationMetadata: RegularFileProperty

    @get:InputFile
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val buildLogicVerificationMetadata: RegularFileProperty

    @get:InputFile
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val ciToolsVerificationMetadata: RegularFileProperty

    @get:InputFiles
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val lockfiles: ConfigurableFileCollection

    @get:InputFiles
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val libraryLockfiles: ConfigurableFileCollection

    @get:OutputFile
    abstract val stampFile: RegularFileProperty

    @TaskAction
    fun verify() {
        val rootMetadata = verificationMetadata.asFile.get()
        check(rootMetadata.isFile && rootMetadata.readText().contains("<component ")) {
            "Missing or empty Gradle checksum metadata: ${rootMetadata.path}"
        }
        val buildLogicMetadata = buildLogicVerificationMetadata.asFile.get()
        check(buildLogicMetadata.isFile && buildLogicMetadata.readText().contains("<component ")) {
            "Missing or empty build-logic Gradle checksum metadata: ${buildLogicMetadata.path}"
        }
        val ciToolsMetadata = ciToolsVerificationMetadata.asFile.get()
        check(ciToolsMetadata.isFile && ciToolsMetadata.readText().contains("<component ")) {
            "Missing or empty tools/ci Gradle checksum metadata: ${ciToolsMetadata.path}"
        }
        val missing = lockfiles.files.filterNot { it.isFile }
        check(missing.isEmpty()) { "Missing dependency locks: ${missing.joinToString { it.path }}" }
        for (file in lockfiles.files) {
            val hasEntries = file.readLines().any { line -> !line.startsWith("#") && line.contains("=") }
            check(hasEntries) { "Dependency lockfile ${file.path} has no lock entries" }
        }
        for (file in libraryLockfiles.files) {
            check(file.isFile) { "Missing library dependency lockfile: ${file.path}" }
            val lockedConfigs =
                file
                    .readLines()
                    .asSequence()
                    .filter { line -> !line.startsWith("#") && line.contains("=") }
                    .flatMap { line ->
                        line
                            .substringAfter('=')
                            .splitToSequence(',')
                            .map(String::trim)
                            .filter(String::isNotEmpty)
                    }.toSet()
            check("compileClasspath" in lockedConfigs && "runtimeClasspath" in lockedConfigs) {
                "Library lockfile ${file.path} must lock both compileClasspath and runtimeClasspath (found: ${lockedConfigs.sorted()})"
            }
        }
        val stamp = stampFile.asFile.get().toPath()
        Files.createDirectories(stamp.parent)
        Files.writeString(stamp, "ok\n")
    }
}
