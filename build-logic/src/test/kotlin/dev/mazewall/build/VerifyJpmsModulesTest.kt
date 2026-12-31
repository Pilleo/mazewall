package dev.mazewall.build

import org.gradle.testfixtures.ProjectBuilder
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.ByteArrayOutputStream
import java.nio.file.Files
import java.nio.file.Path
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream
import javax.tools.ToolProvider

class VerifyJpmsModulesTest {
    @TempDir
    lateinit var tempDir: Path

    @Test
    fun `verifies modular exports and runs JDK 25 consumer against compiled stubs`() {
        val work = Files.createDirectories(tempDir.resolve("happy"))
        val platformJar =
            compileModularJar(
                work.resolve("platform-build"),
                "dev.mazewall.platform.jar",
                mapOf(
                    "module-info.java" to "module dev.mazewall.platform { exports dev.mazewall.platform.api; }\n",
                    "dev/mazewall/platform/api/Marker.java" to "package dev.mazewall.platform.api; public final class Marker {}\n",
                ),
            )
        val enforcerJar =
            compileModularJar(
                work.resolve("enforcer-build"),
                "dev.mazewall.enforcer.jar",
                mapOf(
                    "module-info.java" to
                        """
                        module dev.mazewall.enforcer {
                            requires dev.mazewall.platform;
                            exports dev.mazewall.enforcer.api;
                            exports dev.mazewall.enforcer.diagnostics;
                        }
                        """.trimIndent() + "\n",
                    "dev/mazewall/enforcer/api/Policy.java" to
                        """
                        package dev.mazewall.enforcer.api;
                        public enum Policy { JVM_FLOOR_SYSCALLS }
                        """.trimIndent() + "\n",
                    "dev/mazewall/enforcer/api/ContainmentViolationDetector.java" to
                        """
                        package dev.mazewall.enforcer.api;
                        public final class ContainmentViolationDetector {
                            public static String diagnose(Throwable cause) { return cause.getMessage(); }
                        }
                        """.trimIndent() + "\n",
                    "dev/mazewall/enforcer/diagnostics/MazewallEvents.java" to
                        """
                        package dev.mazewall.enforcer.diagnostics;
                        public final class MazewallEvents {}
                        """.trimIndent() + "\n",
                ),
                modulePath = listOf(platformJar),
            )

        val task = createTask(work)
        task.libraryJars.from(platformJar.toFile(), enforcerJar.toFile())
        task.expectedPublicExports.set(
            mapOf(
                "dev.mazewall.platform" to setOf("dev.mazewall.platform.api"),
                "dev.mazewall.enforcer" to setOf("dev.mazewall.enforcer.api", "dev.mazewall.enforcer.diagnostics"),
            ),
        )
        task.verify()
        assertEquals(
            "ok\n",
            Files.readString(
                task.stampFile.asFile
            .get()
            .toPath(),
            ),
        )
    }

    @Test
    fun `rejects wrong jar count, automatic module, unexpected module, split package, and export drift`() {
        val work = Files.createDirectories(tempDir.resolve("errors"))
        val modAJar =
            compileModularJar(
                work.resolve("mod-a"),
                "mod-a.jar",
                mapOf(
                    "module-info.java" to "module example.a { exports example.shared; }\n",
                    "example/shared/A.java" to "package example.shared; public class A {}\n",
                ),
            )
        val modBJar =
            compileModularJar(
                work.resolve("mod-b"),
                "mod-b.jar",
                mapOf(
                    "module-info.java" to "module example.b { exports example.shared; }\n",
                    "example/shared/B.java" to "package example.shared; public class B {}\n",
                ),
            )
        val autoJar =
            compileModularJar(
                work.resolve("auto"),
                "auto-lib.jar",
                mapOf(
                    "example/plain/P.java" to "package example.plain; public class P {}\n",
                ),
            )

        // Wrong JAR count
        val wrongCount = createTask(work.resolve("c1")).apply {
            libraryJars.from(modAJar.toFile())
            expectedPublicExports.set(mapOf("example.a" to setOf("example.shared"), "example.b" to setOf("example.shared")))
        }
        assertThrows(IllegalStateException::class.java) { wrongCount.verify() }

        // Automatic module (no module-info.class)
        val autoTask = createTask(work.resolve("c2")).apply {
            libraryJars.from(autoJar.toFile())
            expectedPublicExports.set(mapOf("auto.lib" to emptySet()))
        }
        val autoError = assertThrows(IllegalStateException::class.java) { autoTask.verify() }
        assertTrue(autoError.message.orEmpty().contains("automatic module"))

        // Unexpected module name
        val unexpectedTask = createTask(work.resolve("c3")).apply {
            libraryJars.from(modAJar.toFile())
            expectedPublicExports.set(mapOf("example.other" to setOf("example.shared")))
        }
        val unexpectedErr = assertThrows(IllegalStateException::class.java) { unexpectedTask.verify() }
        assertTrue(unexpectedErr.message.orEmpty().contains("Unexpected JPMS module"))

        // Split package across two modules
        val splitTask = createTask(work.resolve("c4")).apply {
            libraryJars.from(modAJar.toFile(), modBJar.toFile())
            expectedPublicExports.set(
                mapOf(
                    "example.a" to setOf("example.shared"),
                    "example.b" to setOf("example.shared"),
                ),
            )
        }
        val splitErr = assertThrows(IllegalStateException::class.java) { splitTask.verify() }
        assertTrue(splitErr.message.orEmpty().contains("Split package"))

        // Unqualified exports mismatch
        val exportMismatch = createTask(work.resolve("c5")).apply {
            libraryJars.from(modAJar.toFile())
            expectedPublicExports.set(mapOf("example.a" to setOf("example.different")))
        }
        val exportErr = assertThrows(IllegalStateException::class.java) { exportMismatch.verify() }
        assertTrue(exportErr.message.orEmpty().contains("Unqualified exports mismatch"))
    }

    @Test
    fun `discovers newly added published JPMS modules from settings and module-info`() {
        val repo = Files.createDirectories(tempDir.resolve("jpms-discovery"))
        Files.writeString(
            repo.resolve("settings.gradle.kts"),
            """
            include(":platform")
            include(":new:jpms")
            include(":new:auto")
            include(":unpublished:jpms")
            """.trimIndent() + "\n",
        )
        for (dir in listOf("platform", "new/jpms", "new/auto")) {
            Files.createDirectories(repo.resolve(dir))
            Files.writeString(repo.resolve("$dir/build.gradle.kts"), """id("mazewall.publishing-conventions")""")
        }
        Files.createDirectories(repo.resolve("unpublished/jpms"))
        Files.writeString(repo.resolve("unpublished/jpms/build.gradle.kts"), "")
        for (dir in listOf("platform", "new/jpms", "unpublished/jpms")) {
            Files.createDirectories(repo.resolve("$dir/src/main/java"))
            Files.writeString(repo.resolve("$dir/src/main/java/module-info.java"), "module test {}\n")
        }

        val discovered = JpmsModuleDiscoveryPolicy.discoverJpmsModulePaths(repo)
        assertEquals(setOf(":platform", ":new:jpms"), discovered)
    }

    private fun createTask(root: Path): VerifyJpmsModules {
        Files.createDirectories(root)
        val project = ProjectBuilder.builder().withProjectDir(root.toFile()).build()
        return project.tasks.register("verifyJpms", VerifyJpmsModules::class.java).get().apply {
            javaVersion.set(BuildPolicy.TOOLCHAIN_VERSION.toString())
            javaHome.set(System.getProperty("java.home"))
            workDir.set(root.resolve("jpms-work").toFile())
            stampFile.set(root.resolve("jpms.stamp").toFile())
        }
    }

    private fun compileModularJar(
        buildDir: Path,
        jarName: String,
        sources: Map<String, String>,
        modulePath: List<Path> = emptyList(),
    ): Path {
        val srcRoot = Files.createDirectories(buildDir.resolve("src"))
        val classesRoot = Files.createDirectories(buildDir.resolve("classes"))
        val sourceFiles = mutableListOf<String>()
        for ((rel, body) in sources) {
            val file = srcRoot.resolve(rel)
            Files.createDirectories(file.parent)
            Files.writeString(file, body)
            sourceFiles.add(file.toAbsolutePath().toString())
        }

        val compiler = ToolProvider.getSystemJavaCompiler() ?: error("JDK compiler required")
        val args = mutableListOf("--release", BuildPolicy.RELEASE_VERSION.toString(), "-d", classesRoot.toAbsolutePath().toString())
        if (modulePath.isNotEmpty()) {
            args.add("--module-path")
            args.add(modulePath.joinToString(java.io.File.pathSeparator) { it.toAbsolutePath().toString() })
        }
        args.addAll(sourceFiles)

        val errBuf = ByteArrayOutputStream()
        val status = compiler.run(null, null, errBuf, *args.toTypedArray())
        check(status == 0) { "javac failed ($status): ${errBuf.toString(Charsets.UTF_8)}" }

        val jarPath = buildDir.resolve(jarName)
        JarOutputStream(Files.newOutputStream(jarPath)).use { jos ->
            Files.walk(classesRoot).use { paths ->
                paths
                    .filter { Files.isRegularFile(it) }
                    .sorted()
                    .forEach { file ->
                        val entryName = classesRoot.relativize(file).toString().replace('\\', '/')
                        jos.putNextEntry(JarEntry(entryName))
                        Files.copy(file, jos)
                        jos.closeEntry()
                    }
            }
        }
        return jarPath
    }
}
