@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.profiler.jvmtiebpf.tools

import io.mazewall.enforcer.api.execution.LiveCorridorFrame
import io.mazewall.enforcer.api.execution.LiveCorridorPlan
import io.mazewall.enforcer.api.execution.PinnedArtifactsManifest
import io.mazewall.enforcer.api.execution.PinnedManifestEntry
import io.mazewall.ffi.enforcer.internal.LiveCorridorPlanResolver
import io.mazewall.platform.lifecycle.Tid
import io.mazewall.platform.syscall.Arch
import io.mazewall.platform.syscall.Syscall
import io.mazewall.profiler.api.BillOfBehavior
import io.mazewall.profiler.api.EbpfLoad
import io.mazewall.profiler.api.IncompleteProfileException
import io.mazewall.profiler.api.IoUringVisibility
import io.mazewall.profiler.api.PathResolutionQuality
import io.mazewall.profiler.api.ProfileEnvironment
import io.mazewall.profiler.api.ProfileIntegrity
import io.mazewall.profiler.api.ProfileStrategy
import io.mazewall.profiler.api.ProfilingCoverage
import io.mazewall.profiler.api.ProfilingResult
import io.mazewall.profiler.api.StackAttribution
import io.mazewall.profiler.api.TraceEvent
import io.mazewall.profiler.jvmtiebpf.agent.AgentCollection
import io.mazewall.profiler.jvmtiebpf.agent.AgentEvent
import io.mazewall.profiler.jvmtiebpf.agent.AgentFrame
import io.mazewall.profiler.jvmtiebpf.agent.AgentRunOutcome
import io.mazewall.profiler.jvmtiebpf.api.AgentOptions
import io.mazewall.profiler.jvmtiebpf.api.JvmtiEbpfProfiler
import io.mazewall.profiler.jvmtiebpf.attribution.ManagedFrameKind
import io.mazewall.profiler.jvmtiebpf.ringbuf.CapturedOperand
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.ByteArrayOutputStream
import java.io.PrintStream
import java.net.URLClassLoader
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
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class CorridorPlanCommandTest {
    @TempDir
    lateinit var tempDir: Path

    @Test
    fun `both MazewallProfiler USER_NOTIF and JvmtiEbpfProfiler export plans accepted by LiveCorridorPlanResolver`() {
        val appJar = compileFixtureJar()
        val entrySpec = "com.example.e2e.CorridorFixture#readSecret(Ljava/nio/file/Path;)[B"

        // 1. MazewallProfiler USER_NOTIF profile document (descriptor == null)
        val userNotifDoc = writeUserNotifProfileDocument()
        val userNotifOut = tempDir.resolve("live-corridors-usernotif.json")
        val userNotifStdout = ByteArrayOutputStream()
        val userNotifExit =
            CorridorPlanCommand.execute(
                listOf(
                    "--profile",
                    userNotifDoc.toString(),
                    "--entry",
                    entrySpec,
                    "--pin-jar",
                    "fixture=$appJar",
                    "--read-root",
                    "/srv/secret",
                    "--out",
                    userNotifOut.toString(),
                ),
                stdout = PrintStream(userNotifStdout, true, StandardCharsets.UTF_8),
            )
        assertEquals(0, userNotifExit)
        val userNotifReport = userNotifStdout.toString(StandardCharsets.UTF_8)
        assertTrue(userNotifReport.contains("OBSERVATIONAL SEED"))

        // 2. JvmtiEbpfProfiler profile document (descriptor != null, toPolicy() still fails closed!)
        val ebpfDoc = writeJvmtiEbpfProfileDocument(appJar)
        val ebpfOut = tempDir.resolve("live-corridors-ebpf.json")
        val ebpfStdout = ByteArrayOutputStream()
        val ebpfExit =
            CorridorPlanCommand.execute(
                listOf(
                    "--profile",
                    ebpfDoc.toString(),
                    "--entry",
                    entrySpec,
                    "--pin-jar",
                    "fixture=$appJar",
                    "--read-root",
                    "/srv/secret",
                    "--out",
                    ebpfOut.toString(),
                ),
                stdout = PrintStream(ebpfStdout, true, StandardCharsets.UTF_8),
            )
        assertEquals(0, ebpfExit)
        val ebpfReport = ebpfStdout.toString(StandardCharsets.UTF_8)
        assertTrue(ebpfReport.contains("UNTRUSTED OBSERVATIONAL SEED"))

        // 3. Verify BOTH exported plans match exact file SHA-256 and resolve cleanly in :enforcer's LiveCorridorPlanResolver!
        URLClassLoader(arrayOf(appJar.toUri().toURL()), ClassLoader.getSystemClassLoader()).use { loader ->
            val fixtureClass = Class.forName("com.example.e2e.CorridorFixture", false, loader)
            for ((outPath, report) in listOf(userNotifOut to userNotifReport, ebpfOut to ebpfReport)) {
                val rawBytes = Files.readAllBytes(outPath)
                val fileSha = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(rawBytes))
                assertTrue(report.contains("plan_sha256: $fileSha"), "Report SHA mismatch for $outPath: $report")
                val reviewed = LiveCorridorPlan.loadReviewed(String(rawBytes, StandardCharsets.UTF_8), fileSha)
                val resolved = LiveCorridorPlanResolver.resolve(reviewed, fixtureClass, loader)
                assertTrue(resolved.corridors.isNotEmpty(), "Expected resolved corridors for $outPath")

                // 4. Offline pre-flight --verify passes for valid plan/SHA/JAR and fails with exit 2 on tampered SHA.
                val verifyOut = ByteArrayOutputStream()
                val verifyExit =
                    CorridorPlanCommand.execute(
                        listOf("--verify", outPath.toString(), "--sha256", fileSha, "--pin-jar", "fixture=$appJar"),
                        stdout = PrintStream(verifyOut, true, StandardCharsets.UTF_8),
                    )
                assertEquals(0, verifyExit)
                assertTrue(verifyOut.toString(StandardCharsets.UTF_8).contains("VALID LiveCorridorPlan sha256=$fileSha"))

                val badShaErr = ByteArrayOutputStream()
                val badShaExit =
                    CorridorPlanCommand.execute(
                        listOf("--verify", outPath.toString(), "--sha256", "0".repeat(64), "--pin-jar", "fixture=$appJar"),
                        stderr = PrintStream(badShaErr, true, StandardCharsets.UTF_8),
                    )
                assertEquals(2, badShaExit)
                assertTrue(badShaErr.toString(StandardCharsets.UTF_8).contains("INVALID LiveCorridorPlan"))
            }
        }
    }

    @Test
    fun `rejects invalid CLI flags and returns exit code 2 without writing file when no corridors match`() {
        val appJar = compileFixtureJar()
        val doc = writeUserNotifProfileDocument()
        assertFailsWith<IllegalArgumentException> { CorridorPlanCommand.parseArgs(emptyList()) }
        assertFailsWith<IllegalArgumentException> {
            CorridorPlanCommand.parseArgs(listOf("--profile", doc.toString(), "--entry", "a#b()V", "--pin-jar", "relative.jar", "--out", tempDir.resolve("p.json").toString()))
        }
        assertFailsWith<IllegalArgumentException> {
            CorridorPlanCommand.parseArgs(listOf("--profile", doc.toString(), "--profile", doc.toString(), "--entry", "a#b()V", "--pin-jar", "$appJar", "--out", tempDir.resolve("p.json").toString()))
        }
        val missingOut = tempDir.resolve("empty-plan.json")
        val stderr = ByteArrayOutputStream()
        val exitCode =
            CorridorPlanCommand.execute(
                listOf(
                    "--profile",
                    doc.toString(),
                    "--entry",
                    "com.example.e2e.CorridorFixture#readSecret(Ljava/nio/file/Path;)[B",
                    "--pin-jar",
                    "$appJar",
                    "--read-root",
                    "/nonexistent/root",
                    "--out",
                    missingOut.toString(),
                ),
                stderr = PrintStream(stderr, true, StandardCharsets.UTF_8),
            )
        assertEquals(2, exitCode)
        assertFalse(Files.exists(missingOut))
        assertTrue(stderr.toString(StandardCharsets.UTF_8).contains("skipped_candidates"))
    }

    @Test
    fun `artifacts manifest drives export with sha256 sidecar and verify with implicit or explicit sha256-file`() {
        val appJar = compileFixtureJar()
        val appSha = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(appJar)))
        val manifest =
            PinnedArtifactsManifest(
                entry = LiveCorridorFrame.parse("com.example.e2e.CorridorFixture#readSecret(Ljava/nio/file/Path;)[B"),
                readRoot = Path.of("/srv/secret"),
                classPath = listOf(PinnedManifestEntry("fixture", appJar.toAbsolutePath().normalize(), appSha)),
            )
        val manifestPath = tempDir.resolve("pinned-artifacts.json")
        Files.writeString(manifestPath, manifest.toJson())

        assertFailsWith<IllegalArgumentException> {
            CorridorPlanCommand.parseArgs(
                listOf("--profile", "p.json", "--artifacts", manifestPath.toString(), "--entry", "a#b()V", "--out", tempDir.resolve("o.json").toString()),
            )
        }
        assertFailsWith<IllegalArgumentException> {
            CorridorPlanCommand.parseVerifyArgs(
                listOf("--verify", tempDir.resolve("o.json").toString(), "--artifacts", manifestPath.toString(), "--pin-jar", "fixture=$appJar"),
            )
        }

        val doc = writeUserNotifProfileDocument()
        val planOut = tempDir.resolve("artifact-plan.json")
        val sidecar = tempDir.resolve("artifact-plan.json.sha256")
        val exportStdout = ByteArrayOutputStream()
        val exportExit =
            CorridorPlanCommand.execute(
                listOf("--profile", doc.toString(), "--artifacts", manifestPath.toString(), "--out", planOut.toString()),
                stdout = PrintStream(exportStdout, true, StandardCharsets.UTF_8),
            )
        assertEquals(0, exportExit)
        assertTrue(Files.isRegularFile(sidecar))
        val fileSha = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(planOut)))
        assertEquals("$fileSha  artifact-plan.json\n", Files.readString(sidecar))

        // Verify using default <plan>.sha256 sidecar
        val verifyOut = ByteArrayOutputStream()
        assertEquals(
            0,
            CorridorPlanCommand.execute(
                listOf("--verify", planOut.toString(), "--artifacts", manifestPath.toString()),
                stdout = PrintStream(verifyOut, true, StandardCharsets.UTF_8),
            ),
        )
        assertTrue(verifyOut.toString(StandardCharsets.UTF_8).contains("VALID LiveCorridorPlan sha256=$fileSha"))

        // Verify using explicit --sha256-file
        val explicitShaFile = tempDir.resolve("explicit.sha256")
        Files.writeString(explicitShaFile, "$fileSha\n")
        assertEquals(
            0,
            CorridorPlanCommand.execute(
                listOf("--verify", planOut.toString(), "--artifacts", manifestPath.toString(), "--sha256-file", explicitShaFile.toString()),
            ),
        )

        // Review receipt sidecar is generated and bound to plan bytes + review body
        val reviewSidecar = tempDir.resolve("artifact-plan.json.review.txt")
        assertTrue(Files.isRegularFile(reviewSidecar))
        val reviewLines = Files.readAllLines(reviewSidecar)
        assertTrue(reviewLines.last().startsWith("review_sha256="))
        val reviewSha = reviewLines.last().removePrefix("review_sha256=")
        assertEquals(64, reviewSha.length)
        assertTrue(exportStdout.toString(StandardCharsets.UTF_8).contains("review_sha256=$reviewSha"))

        val verifyReviewOut = ByteArrayOutputStream()
        assertEquals(
            0,
            CorridorPlanCommand.execute(
                listOf("--verify", planOut.toString(), "--artifacts", manifestPath.toString(), "--verify-review"),
                stdout = PrintStream(verifyReviewOut, true, StandardCharsets.UTF_8),
            ),
        )
        assertTrue(verifyReviewOut.toString(StandardCharsets.UTF_8).contains("review_sha256=$reviewSha"))

        // Tampered review receipt fails closed
        val tamperedReview = tempDir.resolve("tampered.review.txt")
        Files.writeString(tamperedReview, Files.readString(reviewSidecar).replace("OBSERVATIONAL", "STALE"))
        val tamperedErr = ByteArrayOutputStream()
        assertEquals(
            2,
            CorridorPlanCommand.execute(
                listOf(
                    "--verify",
                    planOut.toString(),
                    "--artifacts",
                    manifestPath.toString(),
                    "--review-file",
                    tamperedReview.toString(),
                ),
                stderr = PrintStream(tamperedErr, true, StandardCharsets.UTF_8),
            ),
        )
        assertTrue(tamperedErr.toString(StandardCharsets.UTF_8).contains("INVALID LiveCorridorPlan review receipt"))
    }

    @Test
    fun `review report surfaces stack_origin_counts diagnostics on success and empty export`() {
        val appJar = compileFixtureJar()
        val entrySpec = "com.example.e2e.CorridorFixture#readSecret(Ljava/nio/file/Path;)[B"
        val countsSuffix = "captured:4,unknown:2,virtual_thread_unsupported:1,torn_or_unavailable:0"
        val docWithDiagnostics = writeUserNotifProfileDocument(extraWarnings = listOf("stack_origin_counts=$countsSuffix"))

        val successOut = tempDir.resolve("diag-plan.json")
        val stdout = ByteArrayOutputStream()
        assertEquals(
            0,
            CorridorPlanCommand.execute(
                listOf(
                    "--profile",
                    docWithDiagnostics.toString(),
                    "--entry",
                    entrySpec,
                    "--pin-jar",
                    "fixture=$appJar",
                    "--read-root",
                    "/srv/secret",
                    "--out",
                    successOut.toString(),
                ),
                stdout = PrintStream(stdout, true, StandardCharsets.UTF_8),
            ),
        )
        assertTrue(stdout.toString(StandardCharsets.UTF_8).contains("stack_slot_diagnostics: $countsSuffix"))

        val stderr = ByteArrayOutputStream()
        assertEquals(
            2,
            CorridorPlanCommand.execute(
                listOf(
                    "--profile",
                    docWithDiagnostics.toString(),
                    "--entry",
                    entrySpec,
                    "--pin-jar",
                    "fixture=$appJar",
                    "--read-root",
                    "/nonexistent/root",
                    "--out",
                    tempDir.resolve("diag-empty.json").toString(),
                ),
                stderr = PrintStream(stderr, true, StandardCharsets.UTF_8),
            ),
        )
        assertTrue(stderr.toString(StandardCharsets.UTF_8).contains("stack_slot_diagnostics: $countsSuffix"))
    }

    private fun writeUserNotifProfileDocument(extraWarnings: List<String> = emptyList()): Path {
        val open0Trace =
            arrayOf(
                StackTraceElement("sun.nio.fs.UnixNativeDispatcher", "open0", "UnixNativeDispatcher.java", -2),
                StackTraceElement("sun.nio.fs.UnixNativeDispatcher", "open", "UnixNativeDispatcher.java", 101),
                StackTraceElement("sun.nio.fs.UnixChannelFactory", "open", "UnixChannelFactory.java", 258),
                StackTraceElement("sun.nio.fs.UnixChannelFactory", "newFileChannel", "UnixChannelFactory.java", 162),
                StackTraceElement("sun.nio.fs.UnixFileSystemProvider", "newByteChannel", "UnixFileSystemProvider.java", 214),
                StackTraceElement("java.nio.file.Files", "newByteChannel", "Files.java", 357),
                StackTraceElement("java.nio.file.Files", "readAllBytes", "Files.java", 3288),
                StackTraceElement("com.example.e2e.CorridorFixture", "readSecret", "CorridorFixture.java", 7),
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
                strategyReason = "test user_notif profile",
                processWide = true,
                ioUring = IoUringVisibility.UNSEEN,
                pathResolution = PathResolutionQuality.RESOLVED,
                stacks = StackAttribution.CAPTURED,
                droppedEvents = 0,
                drainComplete = false,
                environment = ProfileEnvironment("test", EbpfLoad.Denied("test")),
                integrity = ProfileIntegrity(complete = false, warnings = listOf("observational") + extraWarnings),
            )
        val path = tempDir.resolve(if (extraWarnings.isEmpty()) "usernotif-profile.json" else "usernotif-diag-profile.json")
        Files.writeString(path, ProfilingResult(Unit, behavior, behavior.stackProfile, coverage).toProfileDocumentJson())
        return path
    }

    private fun writeJvmtiEbpfProfileDocument(appJar: Path): Path {
        val openatNr = checkNotNull(Syscall.OPENAT.numberFor(Arch.current()))
        val frames =
            listOf(
                AgentFrame("sun.nio.fs.UnixNativeDispatcher", "open0", "(JII)I", -1L, ManagedFrameKind.NATIVE_METHOD),
                AgentFrame("sun.nio.fs.UnixNativeDispatcher", "open", "(Lsun/nio/fs/UnixPath;II)I", 12L, ManagedFrameKind.JAVA),
                AgentFrame("sun.nio.fs.UnixChannelFactory", "open", "(ILsun/nio/fs/UnixPath;Lsun/nio/fs/UnixChannelFactory\$Flags;I)Ljava/io/FileDescriptor;", 8L, ManagedFrameKind.JAVA),
                AgentFrame("sun.nio.fs.UnixChannelFactory", "newFileChannel", "(Lsun/nio/fs/UnixPath;Ljava/util/Set;I)Ljava/nio/channels/FileChannel;", 4L, ManagedFrameKind.JAVA),
                AgentFrame(
                    "sun.nio.fs.UnixFileSystemProvider",
                    "newByteChannel",
                    "(Ljava/nio/file/Path;Ljava/util/Set;[Ljava/nio/file/attribute/FileAttribute;)Ljava/nio/channels/SeekableByteChannel;",
                    4L,
                    ManagedFrameKind.JAVA,
                ),
                AgentFrame(
                    "java.nio.file.Files",
                    "newByteChannel",
                    "(Ljava/nio/file/Path;Ljava/util/Set;[Ljava/nio/file/attribute/FileAttribute;)Ljava/nio/channels/SeekableByteChannel;",
                    4L,
                    ManagedFrameKind.JAVA,
                ),
                AgentFrame("java.nio.file.Files", "readAllBytes", "(Ljava/nio/file/Path;)[B", 4L, ManagedFrameKind.JAVA),
                AgentFrame("com.example.e2e.CorridorFixture", "readSecret", "(Ljava/nio/file/Path;)[B", 1L, ManagedFrameKind.JAVA),
            )
        val collection =
            AgentCollection(
                events =
                    listOf(
                        AgentEvent(
                            tid = 42,
                            syscallNumber = openatNr,
                            args = listOf(-100L, 0L, 0L, 0L, 0L, 0L),
                            operand = CapturedOperand.Path("/srv/secret/config.properties", truncated = false, readFailed = false),
                            frames = frames,
                        ),
                    ),
                agentLosses = 0L,
                kernelLosses = 0L,
                resolvedSyscalls = 1,
            )
        val agentSo = Files.writeString(tempDir.resolve("fake-agent.so"), "stub")
        val defsFile = Files.writeString(tempDir.resolve("fake.mzse"), "stub")
        val result =
            JvmtiEbpfProfiler
                .open(
                    AgentOptions(agentSo, defsFile, classpathEntries = listOf(appJar)),
                    runner = { _, _, _ -> AgentRunOutcome(0, collection) },
                ).use { it.profileCommand(listOf("java", "-cp", appJar.toString(), "com.example.e2e.CorridorFixture")) }
        assertFailsWith<IncompleteProfileException> { result.toPolicy() }
        val path = tempDir.resolve("ebpf-profile.json")
        Files.writeString(path, result.toProfileDocumentJson())
        return path
    }

    private fun compileFixtureJar(): Path {
        val srcRoot = tempDir.resolve("src")
        val classesRoot = tempDir.resolve("classes")
        val pkgDir = srcRoot.resolve("com/example/e2e")
        Files.createDirectories(pkgDir)
        Files.createDirectories(classesRoot)
        val sourceFile = pkgDir.resolve("CorridorFixture.java")
        Files.writeString(
            sourceFile,
            """
            package com.example.e2e;
            import java.io.IOException;
            import java.nio.file.Files;
            import java.nio.file.Path;
            public final class CorridorFixture {
                public byte[] readSecret(Path p) throws IOException {
                    return Files.readAllBytes(p);
                }
            }
            """.trimIndent(),
        )
        val compiler = requireNotNull(ToolProvider.getSystemJavaCompiler()) { "JDK compiler required" }
        val exitCode = compiler.run(null, null, null, "-g", "-d", classesRoot.toString(), sourceFile.toString())
        assertEquals(0, exitCode, "Fixture compilation failed")
        val jarPath = tempDir.resolve("corridor-fixture.jar")
        JarOutputStream(Files.newOutputStream(jarPath)).use { jar ->
            val classRel = "com/example/e2e/CorridorFixture.class"
            jar.putNextEntry(JarEntry(classRel))
            jar.write(Files.readAllBytes(classesRoot.resolve(classRel)))
            jar.closeEntry()
        }
        return jarPath
    }
}
