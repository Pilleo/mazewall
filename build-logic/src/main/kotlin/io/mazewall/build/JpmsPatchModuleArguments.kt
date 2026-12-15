package io.mazewall.build

import org.gradle.api.Project
import org.gradle.api.file.Directory
import org.gradle.api.provider.Provider
import org.gradle.api.tasks.Input
import org.gradle.api.tasks.InputFiles
import org.gradle.api.tasks.PathSensitive
import org.gradle.api.tasks.PathSensitivity
import org.gradle.api.tasks.compile.JavaCompile
import org.gradle.process.CommandLineArgumentProvider
import org.jetbrains.kotlin.gradle.tasks.KotlinCompile

/**
 * Passes `--patch-module <moduleName>=<kotlinClassesDir>` lazily during `compileJava`
 * so `javac` compiles `module-info.java` over Kotlin-compiled packages.
 */
class JpmsPatchModuleArguments(
    @get:Input
    val moduleName: String,
    @get:InputFiles
    @get:PathSensitive(PathSensitivity.RELATIVE)
    val kotlinClassesDir: Provider<Directory>,
) : CommandLineArgumentProvider {
    override fun asArguments(): Iterable<String> =
        listOf("--patch-module", "$moduleName=${kotlinClassesDir.get().asFile.absolutePath}")
}

/**
 * Wires `compileJava` on a Kotlin+Java project so `src/main/java/module-info.java` sees
 * Kotlin-compiled main classes via `--patch-module`.
 */
fun Project.configureJpmsModule(moduleName: String) {
    val compileKotlin = tasks.named("compileKotlin", KotlinCompile::class.java)
    val patchProvider =
        JpmsPatchModuleArguments(
            moduleName,
            compileKotlin.flatMap { it.destinationDirectory },
        )
    tasks.named("compileJava", JavaCompile::class.java) {
        dependsOn(compileKotlin)
        options.compilerArgs.add("-Xlint:-module")
        options.compilerArgumentProviders.add(patchProvider)
    }
}
