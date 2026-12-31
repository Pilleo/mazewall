package dev.mazewall.build

import org.gradle.api.DefaultTask
import org.gradle.api.GradleException
import org.gradle.api.file.ConfigurableFileCollection
import org.gradle.api.file.RegularFileProperty
import org.gradle.api.provider.SetProperty
import org.gradle.api.tasks.CacheableTask
import org.gradle.api.tasks.Input
import org.gradle.api.tasks.InputFiles
import org.gradle.api.tasks.OutputFile
import org.gradle.api.tasks.PathSensitive
import org.gradle.api.tasks.PathSensitivity
import org.gradle.api.tasks.TaskAction
import java.io.File
import java.nio.file.Files
import java.util.TreeSet
import java.util.regex.Pattern
import java.util.regex.PatternSyntaxException
import java.util.zip.ZipFile

@CacheableTask
abstract class VerifyPitestTargetInventory : DefaultTask() {
    @get:Input
    abstract val targetClasses: SetProperty<String>

    @get:Input
    abstract val targetTests: SetProperty<String>

    @get:Input
    abstract val excludedClasses: SetProperty<String>

    @get:Input
    abstract val excludedTestClasses: SetProperty<String>

    @get:InputFiles
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val mainClasses: ConfigurableFileCollection

    @get:InputFiles
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val testClasses: ConfigurableFileCollection

    @get:OutputFile
    abstract val stampFile: RegularFileProperty

    @TaskAction
    fun verifyInventory() {
        verifySelectors("targetClasses", targetClasses.get(), excludedClasses.get(), mainClasses.files)
        verifySelectors("targetTests", targetTests.get(), excludedTestClasses.get(), testClasses.files)
        val stamp = stampFile.asFile.get().toPath()
        Files.createDirectories(stamp.parent)
        Files.writeString(stamp, "ok\n")
    }

    private fun verifySelectors(
        kind: String,
        selectors: Set<String>,
        exclusions: Set<String>,
        roots: Set<File>,
    ) {
        if (selectors.isEmpty()) {
            throw GradleException("$path: PIT $kind must contain at least one selector")
        }
        val rawInventory = classNames(roots)
        for (exclusion in expandSelectors(exclusions).toSortedSet()) {
            val pattern = selectorPattern(exclusion, path)
            if (rawInventory.none { name -> pattern.matcher(name).matches() }) {
                throw GradleException(
                    "$path: PIT exclusion selector '$exclusion' has no compiled match in $kind; checked ${roots.sorted()}",
                )
            }
        }
        val excluded = expandSelectors(exclusions).map { selectorPattern(it, path) }
        val inventory = rawInventory.filter { name -> excluded.none { pattern -> pattern.matcher(name).matches() } }
        for (selector in expandSelectors(selectors).toSortedSet()) {
            val pattern = selectorPattern(selector, path)
            val matches = inventory.filter { name -> pattern.matcher(name).matches() }
            if (matches.isEmpty()) {
                throw GradleException(
                    "$path: PIT $kind selector '$selector' has no compiled match after exclusions ${exclusions.sorted()}; checked ${roots.sorted()}",
                )
            }
            logger.lifecycle("PIT $kind '$selector': ${matches.sorted().joinToString(", ")}")
        }
    }

    private companion object {
        fun expandSelectors(selectors: Set<String>): List<String> {
            if (selectors.isEmpty()) return emptyList()
            val argument = selectors.joinToString(",")
            val tokens = argument.split(',').filter { it.isNotEmpty() }
            return tokens.ifEmpty { listOf(argument) }
        }

        fun classNames(roots: Set<File>): Set<String> {
            val names = TreeSet<String>()
            for (root in roots) {
                if (root.isDirectory) {
                    Files.walk(root.toPath()).use { paths ->
                        paths
                            .filter { Files.isRegularFile(it) && it.fileName.toString().endsWith(".class") }
                            .forEach {
                                val relative = root
                                    .toPath()
                                    .relativize(it)
                                    .toString()
                                    .replace(File.separatorChar, '/')
                                names.add(binaryName(relative))
                            }
                    }
                } else if (root.isFile) {
                    ZipFile(root).use { archive ->
                        val entries = archive.entries()
                        while (entries.hasMoreElements()) {
                            val entry = entries.nextElement()
                            if (!entry.isDirectory && entry.name.endsWith(".class")) {
                                names.add(binaryName(entry.name))
                            }
                        }
                    }
                }
            }
            return names
        }

        fun binaryName(path: String): String = path.removeSuffix(".class").replace('/', '.')

        // Keep the conversion aligned with org.pitest.util.Glob, including regex '+' escaping.
        fun selectorPattern(
            selector: String,
            taskPath: String,
        ): Pattern {
            val regex =
                if (selector.startsWith("~")) {
                    selector.substring(1)
                } else {
                    val converted = StringBuilder("^")
                    for (character in selector.replace("**.", "#%#%#")) {
                        when (character) {
                            '*' -> converted.append(".*")
                            '?' -> converted.append('.')
                            '$', '.', '\\', '(', ')', '[', ']' -> converted.append('\\').append(character)
                            else -> converted.append(character)
                        }
                    }
                    converted.append('$').toString().replace("#%#%#", "(?:.*\\.)*")
                }
            return try {
                Pattern.compile(regex.replace("+", "\\+"))
            } catch (failure: PatternSyntaxException) {
                throw GradleException("$taskPath: Invalid PIT selector '$selector'", failure)
            }
        }
    }
}
