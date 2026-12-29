@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.profiler.jvmtiebpf.tools

import io.mazewall.enforcer.api.execution.LiveCorridorFrame
import io.mazewall.enforcer.api.execution.PinnedArtifactsManifest
import io.mazewall.enforcer.api.execution.PinnedManifestEntry
import io.mazewall.platform.lifecycle.Tid
import io.mazewall.platform.syscall.Syscall
import io.mazewall.profiler.api.BillOfBehavior
import io.mazewall.profiler.api.EbpfLoad
import io.mazewall.profiler.api.IoUringVisibility
import io.mazewall.profiler.api.PathResolutionQuality
import io.mazewall.profiler.api.ProfileEnvironment
import io.mazewall.profiler.api.ProfileIntegrity
import io.mazewall.profiler.api.ProfileStrategy
import io.mazewall.profiler.api.ProfilingCoverage
import io.mazewall.profiler.api.ProfilingResult
import io.mazewall.profiler.api.StackAttribution
import io.mazewall.profiler.api.TraceEvent
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.ByteArrayOutputStream
import java.io.PrintStream
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.security.MessageDigest
import java.util.HexFormat
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream
import javax.tools.ToolProvider
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

class CorridorSealCommandTest {
    @TempDir
    lateinit var tempDir: Path

    @Test
    fun `dry-run validates review receipt and renders spec conf and canonical launch command`() {
        val fixture = exportReviewedFixture()
        val targetAgent = Files.writeString(tempDir.resolve("libmazewall_live_stack.so"), "stub-live-agent")
        val probeAgent = Files.writeString(tempDir.resolve("libmazewall_manifest_probe.so"), "stub-probe-agent")
        val stdout = ByteArrayOutputStream()

        val exit =
            CorridorSealCommand.execute(
                listOf(
                    "--artifacts",
                    fixture.manifestPath.toString(),
                    "--plan",
                    fixture.planPath.toString(),
                    "--approve-review",
                    fixture.reviewSha256.take(12),
                    "--target-main",
                    "com.example.seal.SealFixture",
                    "--target-agent",
                    targetAgent.toString(),
                    "--probe-agent",
                    probeAgent.toString(),
                    "--target-arg",
                    "--port=8080",
                    "--dry-run",
                ),
                stdout = PrintStream(stdout, true, StandardCharsets.UTF_8),
            )
        assertEquals(0, exit)
        val output = stdout.toString(StandardCharsets.UTF_8)
        assertTrue(output.contains("dump_class=io/mazewall/enforcer/api/execution/LiveCorridorProbeMain"))
        assertTrue(output.contains("target_main=com.example.seal.SealFixture"))
        assertTrue(output.contains("target_arg=--port=8080"))
        assertTrue(output.contains("-agentpath:$targetAgent=live-stack=only,live-dir=/etc/mazewall/live"))
        assertTrue(output.contains("com.example.seal.SealFixture --port=8080"))
    }

    @Test
    fun `rejects short or mismatched approve-review prefix`() {
        val fixture = exportReviewedFixture()
        val targetAgent = Files.writeString(tempDir.resolve("libmazewall_live_stack.so"), "stub-live-agent")
        val probeAgent = Files.writeString(tempDir.resolve("libmazewall_manifest_probe.so"), "stub-probe-agent")

        // Too short (< 12 hex chars)
        assertFailsWith<IllegalArgumentException> {
            CorridorSealCommand.parseArgs(
                listOf(
                    "--artifacts",
                    fixture.manifestPath.toString(),
                    "--plan",
                    fixture.planPath.toString(),
                    "--approve-review",
                    fixture.reviewSha256.take(11),
                    "--target-main",
                    "com.example.seal.SealFixture",
                    "--target-agent",
                    targetAgent.toString(),
                    "--probe-agent",
                    probeAgent.toString(),
                ),
            )
        }

        // Valid length, mismatched digest
        val stderr = ByteArrayOutputStream()
        val exit =
            CorridorSealCommand.execute(
                listOf(
                    "--artifacts",
                    fixture.manifestPath.toString(),
                    "--plan",
                    fixture.planPath.toString(),
                    "--approve-review",
                    "0".repeat(12),
                    "--target-main",
                    "com.example.seal.SealFixture",
                    "--target-agent",
                    targetAgent.toString(),
                    "--probe-agent",
                    probeAgent.toString(),
                    "--dry-run",
                ),
                stderr = PrintStream(stderr, true, StandardCharsets.UTF_8),
            )
        assertEquals(2, exit)
        assertTrue(stderr.toString(StandardCharsets.UTF_8).contains("REVIEW APPROVAL MISMATCH"))
    }

    @Test
    fun `rejects tampered review txt and tampered plan`() {
        val fixture = exportReviewedFixture()
        val targetAgent = Files.writeString(tempDir.resolve("libmazewall_live_stack.so"), "stub-live-agent")
        val probeAgent = Files.writeString(tempDir.resolve("libmazewall_manifest_probe.so"), "stub-probe-agent")

        // Tamper review.txt body while keeping old review_sha256
        val originalReview = Files.readString(fixture.reviewPath)
        Files.writeString(fixture.reviewPath, originalReview.replace("OBSERVATIONAL", "TAMPERED"))
        val reviewErr = ByteArrayOutputStream()
        val reviewExit =
            CorridorSealCommand.execute(
                listOf(
                    "--artifacts",
                    fixture.manifestPath.toString(),
                    "--plan",
                    fixture.planPath.toString(),
                    "--approve-review",
                    fixture.reviewSha256.take(12),
                    "--target-main",
                    "com.example.seal.SealFixture",
                    "--target-agent",
                    targetAgent.toString(),
                    "--probe-agent",
                    probeAgent.toString(),
                    "--dry-run",
                ),
                stderr = PrintStream(reviewErr, true, StandardCharsets.UTF_8),
            )
        assertEquals(2, reviewExit)
        assertTrue(reviewErr.toString(StandardCharsets.UTF_8).contains("INVALID review receipt"))

        // Restore review.txt, then tamper plan JSON
        Files.writeString(fixture.reviewPath, originalReview)
        val originalPlan = Files.readString(fixture.planPath)
        Files.writeString(fixture.planPath, originalPlan.replace("readSecret", "readOther"))
        val planErr = ByteArrayOutputStream()
        val planExit =
            CorridorSealCommand.execute(
                listOf(
                    "--artifacts",
                    fixture.manifestPath.toString(),
                    "--plan",
                    fixture.planPath.toString(),
                    "--approve-review",
                    fixture.reviewSha256.take(12),
                    "--target-main",
                    "com.example.seal.SealFixture",
                    "--target-agent",
                    targetAgent.toString(),
                    "--probe-agent",
                    probeAgent.toString(),
                    "--dry-run",
                ),
                stderr = PrintStream(planErr, true, StandardCharsets.UTF_8),
            )
        assertEquals(2, planExit)
        assertTrue(planErr.toString(StandardCharsets.UTF_8).contains("INVALID LiveCorridorPlan"))
    }

    private data class ExportedFixture(
        val manifestPath: Path,
        val planPath: Path,
        val reviewPath: Path,
        val reviewSha256: String,
    )

    private fun exportReviewedFixture(): ExportedFixture {
        val appJar = compileFixtureJar()
        val appSha = sha256(appJar)
        val manifest =
            PinnedArtifactsManifest(
                entry = LiveCorridorFrame.parse("com.example.seal.SealFixture#readSecret(Ljava/nio/file/Path;)[B"),
                readRoot = Path.of("/srv/secret"),
                classPath = listOf(PinnedManifestEntry("app", appJar.toAbsolutePath().normalize(), appSha)),
                liveDir = Path.of("/etc/mazewall/live"),
            )
        val manifestPath = tempDir.resolve("pinned-artifacts.json")
        Files.writeString(manifestPath, manifest.toJson())

        val profilePath = writeProfileDocument()
        val planPath = tempDir.resolve("live-corridors.json")
        val exportExit =
            CorridorPlanCommand.execute(
                listOf("--profile", profilePath.toString(), "--artifacts", manifestPath.toString(), "--out", planPath.toString()),
            )
        assertEquals(0, exportExit)

        val reviewPath = CorridorPlanCommand.defaultReviewSidecar(planPath)
        val reviewSha =
            Files
                .readAllLines(reviewPath)
                .last()
                .removePrefix("review_sha256=")
        return ExportedFixture(manifestPath, planPath, reviewPath, reviewSha)
    }

    private fun writeProfileDocument(): Path {
        val open0Trace =
            arrayOf(
                StackTraceElement("sun.nio.fs.UnixNativeDispatcher", "open0", "UnixNativeDispatcher.java", -2),
                StackTraceElement("sun.nio.fs.UnixNativeDispatcher", "open", "UnixNativeDispatcher.java", 101),
                StackTraceElement("sun.nio.fs.UnixChannelFactory", "open", "UnixChannelFactory.java", 258),
                StackTraceElement("sun.nio.fs.UnixChannelFactory", "newFileChannel", "UnixChannelFactory.java", 162),
                StackTraceElement("sun.nio.fs.UnixFileSystemProvider", "newByteChannel", "UnixFileSystemProvider.java", 214),
                StackTraceElement("java.nio.file.Files", "newByteChannel", "Files.java", 357),
                StackTraceElement("java.nio.file.Files", "readAllBytes", "Files.java", 3288),
                StackTraceElement("com.example.seal.SealFixture", "readSecret", "SealFixture.java", 7),
                StackTraceElement("java.lang.Thread", "run", "Thread.java", 1500),
            )
        val openEvent = TraceEvent.Open(Tid(1), "OPENAT", "/srv/secret/config.properties", 0L, 0)
        val behavior =
            BillOfBehavior(
                opens = setOf("/srv/secret/config.properties"),
                syscalls = setOf(Syscall.OPENAT),
                stackProfile = mapOf(openEvent to listOf(open0Trace)),
            )
        val coverage =
            ProfilingCoverage(
                strategy = ProfileStrategy.USER_NOTIF,
                strategyReason = "test seal fixture",
                processWide = true,
                ioUring = IoUringVisibility.UNSEEN,
                pathResolution = PathResolutionQuality.RESOLVED,
                stacks = StackAttribution.CAPTURED,
                droppedEvents = 0,
                drainComplete = false,
                environment = ProfileEnvironment("test", EbpfLoad.Denied("test")),
                integrity = ProfileIntegrity(complete = false, warnings = listOf("observational")),
            )
        val path = tempDir.resolve("profile.json")
        Files.writeString(path, ProfilingResult(Unit, behavior, behavior.stackProfile, coverage).toProfileDocumentJson())
        return path
    }

    private fun sha256(path: Path): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(path))
        return HexFormat.of().formatHex(digest)
    }

    private fun compileFixtureJar(): Path {
        val srcRoot = tempDir.resolve("src")
        val classesRoot = tempDir.resolve("classes")
        val pkgDir = srcRoot.resolve("com/example/seal")
        Files.createDirectories(pkgDir)
        Files.createDirectories(classesRoot)
        val sourceFile = pkgDir.resolve("SealFixture.java")
        Files.writeString(
            sourceFile,
            """
            package com.example.seal;
            import java.io.IOException;
            import java.nio.file.Files;
            import java.nio.file.Path;
            public final class SealFixture {
                public byte[] readSecret(Path p) throws IOException {
                    return Files.readAllBytes(p);
                }
            }
            """.trimIndent(),
        )
        val compiler = requireNotNull(ToolProvider.getSystemJavaCompiler()) { "JDK compiler required" }
        val exitCode = compiler.run(null, null, null, "-g", "-d", classesRoot.toString(), sourceFile.toString())
        assertEquals(0, exitCode, "Fixture compilation failed")
        val jarPath = tempDir.resolve("seal-fixture.jar")
        JarOutputStream(Files.newOutputStream(jarPath)).use { jar ->
            val classRel = "com/example/seal/SealFixture.class"
            jar.putNextEntry(JarEntry(classRel))
            jar.write(Files.readAllBytes(classesRoot.resolve(classRel)))
            jar.closeEntry()
        }
        return jarPath
    }
}
