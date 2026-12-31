package dev.mazewall.profiler.api

import dev.mazewall.enforcer.api.BaseIntegrationTest
import dev.mazewall.enforcer.api.IsolatedProcessTester
import dev.mazewall.enforcer.api.NeedsFreshJvm
import org.junit.jupiter.api.AfterAll
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.NoSuchFileException
import java.nio.file.Path
import javax.tools.ToolProvider

@NeedsFreshJvm
class BootstrapDirectoryQualificationNativeTest : BaseIntegrationTest() {
    @TempDir
    lateinit var tempDir: Path

    @Test
    fun `unfiltered bootstrap directory class load succeeds`() {
        runIsolatedMode("unfiltered")
    }

    @Test
    fun `synchronous stack capture rejects appended bootstrap directory before installing seccomp`() {
        runIsolatedMode("stack-capture-enabled")
    }

    @Test
    fun `disabled stack capture completes bootstrap directory class load under USER_NOTIF`() {
        runIsolatedMode("stack-capture-disabled")
    }

    private fun runIsolatedMode(mode: String) {
        val bootExtra = compileBootstrapFixture()
        IsolatedProcessTester.runIsolatedTestWithJvmArgs(
            SubprocessMain::class.java.name,
            listOf("-Xbootclasspath/a:${bootExtra.toAbsolutePath()}"),
            mode,
        )
    }

    private fun compileBootstrapFixture(): Path {
        val sourceRoot = Files.createDirectories(tempDir.resolve("src/fixture"))
        val bootExtra = Files.createDirectories(tempDir.resolve("boot-extra"))
        val sourceFile = sourceRoot.resolve("BootOnly.java")
        Files.writeString(
            sourceFile,
            """
            package fixture;

            public final class BootOnly {
                public static String marker() {
                    return "boot-ok";
                }
            }
            """.trimIndent(),
        )
        val compiler = requireNotNull(ToolProvider.getSystemJavaCompiler()) { "System Java compiler is required" }
        val exitCode = compiler.run(null, null, null, "-d", bootExtra.toString(), sourceFile.toString())
        assertEquals(0, exitCode, "Bootstrap fixture compilation must succeed")
        return bootExtra
    }

    object SubprocessMain {
        @JvmStatic
        fun main(args: Array<String>) {
            when (val mode = args.single()) {
                "unfiltered" -> {
                    val loaded = Class.forName("fixture.BootOnly", true, null)
                    assertNull(loaded.classLoader, "Fixture class must load on bootstrap loader")
                    assertEquals("boot-ok", loaded.getMethod("marker").invoke(null))
                }
                "stack-capture-enabled" -> {
                    val before = readSeccompStatus()
                    assertThrows(UnsupportedOperationException::class.java) {
                        Profiler.profile(processWide = true, captureStackTraces = true) {
                            Class.forName("fixture.BootOnly", true, null)
                        }
                    }
                    val after = readSeccompStatus()
                    assertEquals(
                        before,
                        after,
                        "Boundary rejection must not install any seccomp filter (before=$before, after=$after)",
                    )
                    for ((tid, taskStatus) in readAllTaskSeccompStatuses()) {
                        assertEquals(
                            before,
                            taskStatus,
                            "Boundary rejection must not install any seccomp filter on thread $tid (before=$before, after=$taskStatus)",
                        )
                    }
                    val loaded = Class.forName("fixture.BootOnly", true, null)
                    assertEquals("boot-ok", loaded.getMethod("marker").invoke(null))
                }
                "stack-capture-disabled" -> {
                    try {
                        val result = Profiler.profile(processWide = true, captureStackTraces = false) {
                            Class
                                .forName("fixture.BootOnly", true, null)
                                .getMethod("marker")
                                .invoke(null) as String
                        }
                        assertEquals("boot-ok", result.value)
                    } finally {
                        Profiler.shutdown()
                    }
                }
                else -> error("Unknown qualification mode: $mode")
            }
        }
    }

    companion object {
        private data class SeccompStatus(
            val mode: Int,
            val filters: Int,
        )

        private fun readSeccompStatus(statusPath: Path = Path.of("/proc/self/status")): SeccompStatus {
            val lines = Files.readAllLines(statusPath)
            val mode =
                lines
                    .first { it.startsWith("Seccomp:") }
                    .substringAfter(':')
                    .trim()
                    .toInt()
            val filters =
                lines
                    .first { it.startsWith("Seccomp_filters:") }
                    .substringAfter(':')
                    .trim()
                    .toInt()
            return SeccompStatus(mode = mode, filters = filters)
        }

        private fun readAllTaskSeccompStatuses(): Map<String, SeccompStatus> {
            val statuses = LinkedHashMap<String, SeccompStatus>()
            Files.list(Path.of("/proc/self/task")).use { tasks ->
                for (taskDir in tasks) {
                    val tid = taskDir.fileName.toString()
                    try {
                        statuses[tid] = readSeccompStatus(taskDir.resolve("status"))
                    } catch (_: NoSuchFileException) {
                        // Short-lived helper thread exited during traversal.
                    }
                }
            }
            return statuses
        }

        @AfterAll
        @JvmStatic
        fun tearDownAll() {
            Profiler.shutdown()
        }
    }
}
