package io.mazewall.profiler.jvmtiebpf.tools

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
    fun `installed CLI resolves typed profile and rejects malformed input`() {
        val repository = Path.of("..").toAbsolutePath().normalize()
        val profile = repository.resolve("profiler-jvmti-ebpf/config/trustworthy.json")
        val output = directory.resolve("resolved.json")
        val result = invoke("experiment-config", profile.toString(), output.toString())
        assertEquals(0, result.exitCode, result.combined)
        assertTrue(Files.readString(output).contains("trustworthy"))
        val conflictingOutput = directory.resolve("conflicting.json")
        val conflicting = invoke(
            "experiment-config",
            profile.toString(),
            conflictingOutput.toString(),
            environmentOverrides = mapOf("TIER_E_CONTAINER_ENGINE" to "docker"),
        )
        assertTrue(conflicting.exitCode != 0 && conflicting.stderr.contains("conflicts with legacy settings"), conflicting.combined)
        assertFalse(Files.exists(conflictingOutput))
        val malformed = directory.resolve("malformed.json")
        Files.writeString(malformed, "{not json}")
        val refusedOutput = directory.resolve("refused.json")
        val refused = invoke("experiment-config", malformed.toString(), refusedOutput.toString())
        assertTrue(refused.exitCode != 0, refused.combined)
        assertFalse(Files.exists(refusedOutput))
    }

    @Test
    fun `installed distribution packages triage classes for Tier E tooling and benchmark bundles`() {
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
        assertTrue(jarUrls.any { it.toString().endsWith("-triage.jar") }, "Missing -triage.jar in $libDir: $jarUrls")
        URLClassLoader(jarUrls.toTypedArray(), ClassLoader.getPlatformClassLoader()).use { loader ->
            Class.forName("io.mazewall.profiler.triage.ManagedProcessCapture", false, loader)
            Class.forName("io.mazewall.profiler.jvmtiebpf.stress.TierEKernelSmoke", false, loader)
        }
        assertTrue(Files.readString(launcher).contains("-triage.jar"), "Launcher classpath missing -triage.jar: $launcher")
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
