@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.profiler.api

import dev.mazewall.enforcer.api.execution.LiveCorridorFrame
import dev.mazewall.enforcer.api.execution.PinnedArtifactsManifest
import dev.mazewall.enforcer.api.execution.PinnedManifestEntry
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.ByteArrayOutputStream
import java.io.PrintStream
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.security.MessageDigest
import java.util.HexFormat
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class CorridorSeedCommandTest {
    @TempDir
    lateinit var tempDir: Path

    @Test
    fun `parseArgs parses valid full options`() {
        val agent = Files.writeString(tempDir.resolve("libmazewall_stack_slot.so"), "stub")
        val artifacts = tempDir.resolve("pinned-artifacts.json")
        val cp1 = tempDir.resolve("app.jar")
        val cp2 = tempDir.resolve("lib.jar")
        val workDir = Files.createDirectories(tempDir.resolve("work"))
        val out = tempDir.resolve("profile.json")

        val req =
            CorridorSeedCommand.parseArgs(
                listOf(
                    "--agent",
                    agent.toString(),
                    "--artifacts",
                    artifacts.toString(),
                    "--classpath",
                    cp1.toString(),
                    "--classpath",
                    cp2.toString(),
                    "--working-dir",
                    workDir.toString(),
                    "--timeout-seconds",
                    "120",
                    "--out",
                    out.toString(),
                    "--",
                    "/usr/bin/java",
                    "-cp",
                    cp1.toString(),
                    "com.example.App",
                ),
            )

        assertEquals(agent.toAbsolutePath().normalize(), req.agentLibrary)
        assertEquals(artifacts.toAbsolutePath().normalize(), req.artifactsPath)
        assertEquals(listOf(cp1.toAbsolutePath().normalize(), cp2.toAbsolutePath().normalize()), req.classpathEntries)
        assertEquals(workDir.toAbsolutePath().normalize(), req.workingDir)
        assertEquals(120L, req.timeoutSeconds)
        assertEquals(out.toAbsolutePath().normalize(), req.outputPath)
        assertEquals(listOf("/usr/bin/java", "-cp", cp1.toString(), "com.example.App"), req.command)
    }

    @Test
    fun `parseArgs applies defaults for optional flags`() {
        val agent = tempDir.resolve("libmazewall_stack_slot.so")
        val out = tempDir.resolve("profile.json")

        val req =
            CorridorSeedCommand.parseArgs(
                listOf(
                    "--agent",
                    agent.toString(),
                    "--out",
                    out.toString(),
                    "--",
                    "/usr/bin/java",
                ),
            )

        assertNull(req.artifactsPath)
        assertEquals(emptyList(), req.classpathEntries)
        assertNull(req.workingDir)
        assertEquals(60L, req.timeoutSeconds)
        assertEquals(listOf("/usr/bin/java"), req.command)
    }

    @Test
    fun `parseArgs rejects missing separator, empty command, and relative executable`() {
        val agent = tempDir.resolve("libmazewall_stack_slot.so").toString()
        val out = tempDir.resolve("profile.json").toString()

        assertFailsWith<IllegalArgumentException> {
            CorridorSeedCommand.parseArgs(listOf("--agent", agent, "--out", out, "--", "/usr/bin/java", "bad\u0000arg"))
        }
        assertFailsWith<IllegalArgumentException> {
            CorridorSeedCommand.parseArgs(listOf("--agent", agent, "--classpath", "/tmp/a\u0000b.jar", "--out", out, "--", "/usr/bin/java"))
        }
        assertFailsWith<IllegalArgumentException> {
            CorridorSeedCommand.parseArgs(listOf("--agent", agent, "--out", out, "/usr/bin/java"))
        }
        assertFailsWith<IllegalArgumentException> {
            CorridorSeedCommand.parseArgs(listOf("--", "/usr/bin/java"))
        }
        assertFailsWith<IllegalArgumentException> {
            CorridorSeedCommand.parseArgs(listOf("--agent", agent, "--out", out, "--"))
        }
        assertFailsWith<IllegalArgumentException> {
            CorridorSeedCommand.parseArgs(listOf("--agent", agent, "--out", out, "--", "java"))
        }
        assertFailsWith<IllegalArgumentException> {
            CorridorSeedCommand.parseArgs(listOf("--agent", agent, "--out", out, "--", "/usr/bin/java", ""))
        }
    }

    @Test
    fun `parseArgs rejects missing required flags, duplicates, and unknown flags`() {
        val agent = tempDir.resolve("libmazewall_stack_slot.so").toString()
        val out = tempDir.resolve("profile.json").toString()
        val artifacts = tempDir.resolve("pinned.json").toString()
        val workDir = tempDir.resolve("work").toString()

        assertFailsWith<IllegalArgumentException> {
            CorridorSeedCommand.parseArgs(listOf("--out", out, "--", "/usr/bin/java"))
        }
        assertFailsWith<IllegalArgumentException> {
            CorridorSeedCommand.parseArgs(listOf("--agent", agent, "--", "/usr/bin/java"))
        }
        assertFailsWith<IllegalArgumentException> {
            CorridorSeedCommand.parseArgs(listOf("--agent", agent, "--agent", agent, "--out", out, "--", "/usr/bin/java"))
        }
        assertFailsWith<IllegalArgumentException> {
            CorridorSeedCommand.parseArgs(
                listOf("--agent", agent, "--artifacts", artifacts, "--artifacts", artifacts, "--out", out, "--", "/usr/bin/java"),
            )
        }
        assertFailsWith<IllegalArgumentException> {
            CorridorSeedCommand.parseArgs(
                listOf("--agent", agent, "--working-dir", workDir, "--working-dir", workDir, "--out", out, "--", "/usr/bin/java"),
            )
        }
        assertFailsWith<IllegalArgumentException> {
            CorridorSeedCommand.parseArgs(
                listOf("--agent", agent, "--timeout-seconds", "10", "--timeout-seconds", "20", "--out", out, "--", "/usr/bin/java"),
            )
        }
        assertFailsWith<IllegalArgumentException> {
            CorridorSeedCommand.parseArgs(listOf("--agent", agent, "--out", out, "--out", out, "--", "/usr/bin/java"))
        }
        assertFailsWith<IllegalArgumentException> {
            CorridorSeedCommand.parseArgs(listOf("--agent", agent, "--out", out, "--bogus", "1", "--", "/usr/bin/java"))
        }
    }

    @Test
    fun `parseArgs rejects invalid timeout, relative paths, and blank classpath`() {
        val agent = tempDir.resolve("libmazewall_stack_slot.so").toString()
        val out = tempDir.resolve("profile.json").toString()

        for (bad in listOf("0", "-1", "3601", "abc")) {
            assertFailsWith<IllegalArgumentException> {
                CorridorSeedCommand.parseArgs(
                    listOf("--agent", agent, "--timeout-seconds", bad, "--out", out, "--", "/usr/bin/java"),
                )
            }
        }
        assertFailsWith<IllegalArgumentException> {
            CorridorSeedCommand.parseArgs(listOf("--agent", "relative.so", "--out", out, "--", "/usr/bin/java"))
        }
        assertFailsWith<IllegalArgumentException> {
            CorridorSeedCommand.parseArgs(
                listOf("--agent", agent, "--artifacts", "relative.json", "--out", out, "--", "/usr/bin/java"),
            )
        }
        assertFailsWith<IllegalArgumentException> {
            CorridorSeedCommand.parseArgs(
                listOf("--agent", agent, "--classpath", "relative.jar", "--out", out, "--", "/usr/bin/java"),
            )
        }
        assertFailsWith<IllegalArgumentException> {
            CorridorSeedCommand.parseArgs(
                listOf("--agent", agent, "--classpath", "   ", "--out", out, "--", "/usr/bin/java"),
            )
        }
        assertFailsWith<IllegalArgumentException> {
            CorridorSeedCommand.parseArgs(
                listOf("--agent", agent, "--working-dir", "relative-dir", "--out", out, "--", "/usr/bin/java"),
            )
        }
        assertFailsWith<IllegalArgumentException> {
            CorridorSeedCommand.parseArgs(listOf("--agent", agent, "--out", "relative-profile.json", "--", "/usr/bin/java"))
        }
    }

    @Test
    fun `execute fails closed for missing, symlink, or wrong agent library`() {
        val out = tempDir.resolve("profile.json")
        val missingAgent = tempDir.resolve("missing.so")
        assertFailsWith<IllegalArgumentException> {
            CorridorSeedCommand.execute(
                listOf("--agent", missingAgent.toString(), "--out", out.toString(), "--", "/usr/bin/true"),
            )
        }

        val realAgent = Files.writeString(tempDir.resolve("libmazewall_stack_slot.so"), "stub")
        val symlinkAgent = Files.createSymbolicLink(tempDir.resolve("link_stack_slot.so"), realAgent)
        assertFailsWith<IllegalArgumentException> {
            CorridorSeedCommand.execute(
                listOf("--agent", symlinkAgent.toString(), "--out", out.toString(), "--", "/usr/bin/true"),
            )
        }

        for (wrongName in listOf("libmazewall_jvmti_ebpf_profiler.so", "libmazewall_live_stack.so")) {
            val wrongAgent = Files.writeString(tempDir.resolve(wrongName), "stub")
            val error =
                assertFailsWith<IllegalArgumentException> {
                    CorridorSeedCommand.execute(
                        listOf("--agent", wrongAgent.toString(), "--out", out.toString(), "--", "/usr/bin/true"),
                    )
                }
            assertTrue(
                error.message.orEmpty().contains("libmazewall_stack_slot.so"),
                "expected actionable error naming libmazewall_stack_slot.so, got: ${error.message}",
            )
        }
        assertFalse(Files.exists(out))
    }

    @Test
    fun `execute refuses existing output, tampered artifacts JAR, and missing working dir before spawning`() {
        val agent = Files.writeString(tempDir.resolve("libmazewall_stack_slot.so"), "stub")
        val existingOut = Files.writeString(tempDir.resolve("existing-profile.json"), "{}")
        val markerFile = tempDir.resolve("must-not-exist")

        assertFailsWith<IllegalArgumentException> {
            CorridorSeedCommand.execute(
                listOf(
                    "--agent",
                    agent.toString(),
                    "--out",
                    existingOut.toString(),
                    "--",
                    "/usr/bin/touch",
                    markerFile.toString(),
                ),
            )
        }
        assertFalse(Files.exists(markerFile))

        val appJar = Files.writeString(tempDir.resolve("app.jar"), "original-bytes")
        val manifest =
            PinnedArtifactsManifest(
                entry = LiveCorridorFrame.parse("com.example.App#main([Ljava/lang/String;)V"),
                readRoot = tempDir,
                modulePath = emptyList(),
                classPath = listOf(PinnedManifestEntry("app", appJar.toAbsolutePath().normalize(), sha256(appJar))),
                liveDir = null,
            )
        val manifestPath = tempDir.resolve("pinned-artifacts.json")
        Files.writeString(manifestPath, manifest.toJson())
        Files.writeString(appJar, "tampered-bytes")

        val freshOut = tempDir.resolve("tampered-profile.json")
        assertFailsWith<IllegalArgumentException> {
            CorridorSeedCommand.execute(
                listOf(
                    "--agent",
                    agent.toString(),
                    "--artifacts",
                    manifestPath.toString(),
                    "--out",
                    freshOut.toString(),
                    "--",
                    "/usr/bin/touch",
                    markerFile.toString(),
                ),
            )
        }
        assertFalse(Files.exists(markerFile))
        assertFalse(Files.exists(freshOut))

        val missingWorkDir = tempDir.resolve("no-such-dir")
        assertFailsWith<IllegalArgumentException> {
            CorridorSeedCommand.execute(
                listOf(
                    "--agent",
                    agent.toString(),
                    "--working-dir",
                    missingWorkDir.toString(),
                    "--out",
                    freshOut.toString(),
                    "--",
                    "/usr/bin/touch",
                    markerFile.toString(),
                ),
            )
        }
        assertFalse(Files.exists(markerFile))
        assertFalse(Files.exists(freshOut))
    }

    @Test
    fun `execute refuses tampered or wrong-path pinned stack_slot_agent before spawning`() {
        val agent = Files.writeString(tempDir.resolve("libmazewall_stack_slot.so"), "original-agent")
        val otherDir = Files.createDirectories(tempDir.resolve("other-agent"))
        val otherAgent = Files.writeString(otherDir.resolve("libmazewall_stack_slot.so"), "original-agent")
        val appJar = Files.writeString(tempDir.resolve("app-pin.jar"), "jar-bytes")
        val manifest =
            PinnedArtifactsManifest(
                entry = LiveCorridorFrame.parse("com.example.App#main([Ljava/lang/String;)V"),
                classPath = listOf(PinnedManifestEntry("app", appJar.toAbsolutePath().normalize(), sha256(appJar))),
                nativeAgents = listOf(PinnedManifestEntry("stack_slot_agent", agent.toAbsolutePath().normalize(), sha256(agent))),
            )
        val manifestPath = tempDir.resolve("pinned-agent.json")
        Files.writeString(manifestPath, manifest.toJson())
        val markerFile = tempDir.resolve("must-not-spawn")
        val out = tempDir.resolve("seed-out.json")

        // Wrong path rejected
        assertFailsWith<IllegalArgumentException> {
            CorridorSeedCommand.execute(
                listOf(
                    "--agent",
                    otherAgent.toString(),
                    "--artifacts",
                    manifestPath.toString(),
                    "--out",
                    out.toString(),
                    "--",
                    "/usr/bin/touch",
                    markerFile.toString(),
                ),
            )
        }
        assertFalse(Files.exists(markerFile))

        // Tampered .so rejected
        Files.writeString(agent, "tampered-agent")
        assertFailsWith<IllegalArgumentException> {
            CorridorSeedCommand.execute(
                listOf(
                    "--agent",
                    agent.toString(),
                    "--artifacts",
                    manifestPath.toString(),
                    "--out",
                    out.toString(),
                    "--",
                    "/usr/bin/touch",
                    markerFile.toString(),
                ),
            )
        }
        assertFalse(Files.exists(markerFile))
        assertFalse(Files.exists(out))
    }

    @Test
    fun `LiveCorridorCli returns exit code 2 for invalid corridor-seed arguments`() {
        val stderr = ByteArrayOutputStream()
        val exit =
            LiveCorridorCli.run(
                arrayOf("corridor-seed", "--bogus"),
                stderr = PrintStream(stderr, true, StandardCharsets.UTF_8),
            )
        assertEquals(2, exit)
        assertTrue(stderr.toString(StandardCharsets.UTF_8).isNotBlank())
        assertTrue(LiveCorridorCli.USAGE.contains("corridor-seed"))
    }

    private fun sha256(path: Path): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(path))
        return HexFormat.of().formatHex(digest)
    }
}
