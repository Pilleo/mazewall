package dev.mazewall.profiler.jvmtiebpf.tools

import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.net.URLClassLoader
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.TimeUnit
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class TierEInstalledLauncherTest {
    @TempDir lateinit var directory: Path

    @Test
    fun `installed distribution launches real CLI from another working directory`() {
        val version = invoke("version")
        assertEquals(0, version.exitCode, version.combined)
        assertEquals("jvmti-ebpf-tools-1", version.stdout.trim(), version.stderr)
        val invalid = invoke("unknown-command")
        assertEquals(2, invalid.exitCode, invalid.combined)
    }

    @Test
    fun `installed CLI stdout stays clean when JAVA_TOOL_OPTIONS is set`() {
        val version = invoke(
            "version",
            environmentOverrides = mapOf("JAVA_TOOL_OPTIONS" to "-Djava.util.prefs.userRoot=${directory.resolve("prefs")}"),
        )
        assertEquals(0, version.exitCode, version.combined)
        assertEquals("jvmti-ebpf-tools-1", version.stdout.trim(), version.stderr)
    }

    @Test
    fun `installed distribution packages tooling classes without superseded triage jar`() {
        val libDir = Path.of("build/install/jvmti-ebpf-daemon/lib").toAbsolutePath()
        val launcher = Path.of("build/install/jvmti-ebpf-daemon/bin/jvmti-ebpf-tools").toAbsolutePath()
        assertTrue(Files.isDirectory(libDir), "Missing installed lib directory: $libDir")
        assertTrue(Files.isRegularFile(launcher), "Missing installed launcher script: $launcher")
        val jarUrls = Files.list(libDir).use { stream ->
            stream
                .filter { it.fileName.toString().endsWith(".jar") }
                .map { it.toUri().toURL() }
                .toList()
        }
        assertFalse(jarUrls.any { it.toString().endsWith("-triage.jar") }, "Unexpected -triage.jar in $libDir: $jarUrls")
        URLClassLoader(jarUrls.toTypedArray(), ClassLoader.getPlatformClassLoader()).use { loader ->
            Class.forName("dev.mazewall.profiler.jvmtiebpf.tools.JvmtiEbpfToolsMainKt", false, loader)
            Class.forName("dev.mazewall.profiler.jvmtiebpf.tools.CorridorPlanCommand", false, loader)
        }
        assertFalse(Files.readString(launcher).contains("-triage.jar"), "Launcher classpath must not include -triage.jar: $launcher")
    }

    private data class CliOutput(
        val exitCode: Int,
        val stdout: String,
        val stderr: String,
    ) {
        val combined: String
            get() = stdout + stderr
    }

    private fun invoke(
        vararg args: String,
        environmentOverrides: Map<String, String> = emptyMap(),
    ): CliOutput {
        val launcher = Path.of("build/install/jvmti-ebpf-daemon/bin/jvmti-ebpf-tools").toAbsolutePath()
        assertTrue(Files.isExecutable(launcher), "Missing generated installed launcher: $launcher")
        val stdout = Files.createTempFile(directory, "cli-stdout-", ".log")
        val stderr = Files.createTempFile(directory, "cli-stderr-", ".log")
        val child = ProcessBuilder(listOf(launcher.toString()) + args)
            .apply {
                environment().keys.removeIf {
                    it.startsWith("MAZEWALL_TIER_E_") ||
                        it.startsWith("TIER_E_SUSTAINED_") ||
                        it in setOf("TIER_E_DOCKER_IMAGE", "TIER_E_CONTAINER_ENGINE")
                }
                environment().putAll(environmentOverrides)
            }.directory(directory.toFile())
            .redirectOutput(stdout.toFile())
            .redirectError(stderr.toFile())
            .start()
        try {
            assertTrue(child.waitFor(30, TimeUnit.SECONDS), "Installed launcher exceeded bound")
            return CliOutput(child.exitValue(), Files.readString(stdout), Files.readString(stderr))
        } finally {
            if (child.isAlive) {
                child.destroyForcibly()
                check(child.waitFor(5, TimeUnit.SECONDS)) { "Installed CLI did not reap" }
            }
        }
    }
}
