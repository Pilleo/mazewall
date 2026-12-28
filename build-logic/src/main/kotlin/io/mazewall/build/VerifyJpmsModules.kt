package io.mazewall.build

import org.gradle.api.DefaultTask
import org.gradle.api.file.ConfigurableFileCollection
import org.gradle.api.file.DirectoryProperty
import org.gradle.api.file.RegularFileProperty
import org.gradle.api.provider.MapProperty
import org.gradle.api.provider.Property
import org.gradle.api.tasks.CacheableTask
import org.gradle.api.tasks.Classpath
import org.gradle.api.tasks.Input
import org.gradle.api.tasks.Internal
import org.gradle.api.tasks.OutputDirectory
import org.gradle.api.tasks.OutputFile
import org.gradle.api.tasks.TaskAction
import java.io.File
import java.lang.module.Configuration
import java.lang.module.ModuleFinder
import java.nio.file.Files
import java.nio.file.Path

/** Discovers published modules that declare a JPMS `src/main/java/module-info.java` descriptor. */
object JpmsModuleDiscoveryPolicy {
    const val MODULE_INFO_RELATIVE_PATH = "src/main/java/module-info.java"

    fun discoverJpmsModulePaths(repositoryRoot: Path): Set<String> {
        val root = repositoryRoot.toAbsolutePath().normalize()
        return ArchitectureAtlasPolicy
            .discoverPublishedModules(root)
            .filter { Files.isRegularFile(root.resolve(it.directory).resolve(MODULE_INFO_RELATIVE_PATH)) }
            .mapTo(linkedSetOf()) { it.modulePath }
    }
}

/**
 * Verifies compiled JPMS `module-info.class` descriptors across all runtime library JARs
 * and compiles + executes a JDK 25 modular consumer with `--enable-native-access`.
 */
@CacheableTask
abstract class VerifyJpmsModules : DefaultTask() {
    @get:Classpath
    abstract val libraryJars: ConfigurableFileCollection

    @get:Classpath
    abstract val runtimeDependencies: ConfigurableFileCollection

    @get:Input
    abstract val expectedPublicExports: MapProperty<String, Set<String>>

    @get:Input
    abstract val javaVersion: Property<String>

    @get:Internal
    abstract val javaHome: Property<String>

    @get:OutputDirectory
    abstract val workDir: DirectoryProperty

    @get:OutputFile
    abstract val stampFile: RegularFileProperty

    @TaskAction
    fun verify() {
        val expected = expectedPublicExports.get()
        val libraryPaths = libraryJars.files.map(File::toPath).sortedBy { it.fileName.toString() }
        check(libraryPaths.size == expected.size) {
            "Expected ${expected.size} JPMS library JARs, found ${libraryPaths.size}: $libraryPaths"
        }

        val modulePackages = linkedMapOf<String, String>()
        val seenModules = linkedSetOf<String>()
        for (jarPath in libraryPaths) {
            val refs = ModuleFinder.of(jarPath).findAll()
            check(refs.size == 1) { "Expected one JPMS module in $jarPath, found ${refs.size}" }
            val descriptor = refs.single().descriptor()
            val moduleName = descriptor.name()
            check(!descriptor.isAutomatic) {
                "JAR $jarPath resolved as automatic module '$moduleName' instead of compiled module-info.class"
            }
            val expectedExports =
                expected[moduleName]
                    ?: error("Unexpected JPMS module '$moduleName' in $jarPath (expected: ${expected.keys})")
            check(seenModules.add(moduleName)) { "Duplicate JPMS module name '$moduleName'" }

            for (pkg in descriptor.packages()) {
                val previous = modulePackages.put(pkg, moduleName)
                check(previous == null) {
                    "Split package '$pkg' found in both '$previous' and '$moduleName'"
                }
            }

            val actualUnqualified =
                descriptor
                    .exports()
                    .filter { !it.isQualified }
                    .map { it.source() }
                    .toSet()
            check(actualUnqualified == expectedExports) {
                "Unqualified exports mismatch for '$moduleName':\n" +
                    "  actual:   ${actualUnqualified.sorted()}\n" +
                    "  expected: ${expectedExports.sorted()}"
            }
        }
        check(seenModules == expected.keys) {
            "Missing JPMS modules: ${(expected.keys - seenModules).sorted()}"
        }

        val externalJars =
            runtimeDependencies.files
                .asSequence()
                .filter { it.isFile && it.extension == "jar" }
                .map(File::toPath)
                .filter { jarPath ->
                    val refs = ModuleFinder.of(jarPath).findAll()
                    refs.isNotEmpty() && refs.none { it.descriptor().name() in expected.keys }
                }.distinctBy {
                    ModuleFinder
                    .of(it)
                    .findAll()
                    .single()
                    .descriptor()
                    .name()
                }.toList()

        val modulePathEntries = libraryPaths + externalJars
        val finder = ModuleFinder.of(*modulePathEntries.toTypedArray())
        Configuration.empty().resolve(finder, ModuleFinder.ofSystem(), expected.keys)

        verifyModularConsumer(modulePathEntries, expected.keys)

        val stamp = stampFile.get().asFile.toPath()
        Files.createDirectories(stamp.parent)
        Files.writeString(stamp, "ok\n")
    }

    private fun verifyModularConsumer(
        modulePathEntries: List<Path>,
        modulesToAdd: Set<String>,
    ) {
        val root = workDir.get().asFile.toPath()
        val srcRoot = root.resolve("src")
        val classesRoot = root.resolve("classes")
        if (Files.exists(root)) {
            root.toFile().deleteRecursively()
        }
        Files.createDirectories(srcRoot.resolve("test/consumer"))
        Files.createDirectories(classesRoot)

        Files.writeString(
            srcRoot.resolve("module-info.java"),
            """
            module test.consumer {
                requires io.mazewall.enforcer;
            }
            """.trimIndent() + "\n",
        )
        Files.writeString(
            srcRoot.resolve("test/consumer/Main.java"),
            """
            package test.consumer;

            import io.mazewall.enforcer.api.Policy;
            import io.mazewall.enforcer.diagnostics.ContainmentViolationDetector;
            import java.nio.file.AccessDeniedException;

            public final class Main {
                public static void main(String[] args) {
                    if (Policy.JVM_FLOOR_SYSCALLS == null) {
                        throw new AssertionError("Policy.JVM_FLOOR_SYSCALLS is null");
                    }
                    var detector = new ContainmentViolationDetector();
                    if (detector.diagnose(new AccessDeniedException("probe")) == null) {
                        throw new AssertionError("Expected diagnostic result");
                    }
                    System.out.println("JPMS_OK:" + Main.class.getModule().getName());
                }
            }
            """.trimIndent() + "\n",
        )

        val modulePathString = modulePathEntries.joinToString(File.pathSeparator) { it.toAbsolutePath().toString() }
        val home = Path.of(javaHome.get())
        val javac = home.resolve("bin/javac").toAbsolutePath().toString()
        val java = home.resolve("bin/java").toAbsolutePath().toString()

        runChecked(
            listOf(
                javac,
                "--release",
                BuildPolicy.RELEASE_VERSION.toString(),
                "--module-path",
                modulePathString,
                "-d",
                classesRoot.toAbsolutePath().toString(),
                srcRoot.resolve("module-info.java").toAbsolutePath().toString(),
                srcRoot.resolve("test/consumer/Main.java").toAbsolutePath().toString(),
            ),
            "Modular consumer javac compilation",
        )

        val runModulePath = "${classesRoot.toAbsolutePath()}${File.pathSeparator}$modulePathString"
        val output =
            runChecked(
                listOf(
                    java,
                    "--module-path",
                    runModulePath,
                    "--add-modules",
                    modulesToAdd.sorted().joinToString(","),
                    "--enable-native-access=io.mazewall.platform",
                    "-m",
                    "test.consumer/test.consumer.Main",
                ),
                "Modular consumer execution",
            )
        check(output.lines().any { it.trim() == "JPMS_OK:test.consumer" }) {
            "Expected JPMS_OK:test.consumer in modular execution output, got:\n$output"
        }
    }

    private fun runChecked(
        command: List<String>,
        label: String,
    ): String {
        val process =
            ProcessBuilder(command)
                .redirectErrorStream(true)
                .start()
        val output = process.inputStream.bufferedReader().readText()
        val exitCode = process.waitFor()
        check(exitCode == 0) {
            "$label failed (exit $exitCode):\n${command.joinToString(" ")}\n$output"
        }
        return output
    }
}
