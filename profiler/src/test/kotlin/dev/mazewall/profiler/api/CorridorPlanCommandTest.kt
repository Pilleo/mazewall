@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.profiler.api

import dev.mazewall.enforcer.api.execution.LiveCorridorFrame
import dev.mazewall.enforcer.api.execution.LiveCorridorPlan
import dev.mazewall.enforcer.api.execution.PinnedArtifactsManifest
import dev.mazewall.enforcer.api.execution.PinnedManifestEntry
import dev.mazewall.platform.lifecycle.Tid
import dev.mazewall.platform.syscall.Syscall
import dev.mazewall.profiler.compiler.LiveCorridorPlanExporter
import dev.mazewall.profiler.compiler.LiveCorridorVerifyResult
import dev.mazewall.profiler.compiler.PinnedJarSpec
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
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class CorridorPlanCommandTest {
    @TempDir
    lateinit var tempDir: Path

    @Test
    fun `both USER_NOTIF and EBPF profile documents export plans accepted by LiveCorridorPlanResolver`() {
        val appJar = compileFixtureJar()
        val entrySpec = "com.example.e2e.CorridorFixture#readSecret(Ljava/nio/file/Path;)[B"

        val userNotifDoc = writeProfileDocument(ProfileStrategy.USER_NOTIF, "usernotif-profile.json")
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

        val ebpfDoc = writeProfileDocument(ProfileStrategy.EBPF, "ebpf-profile.json")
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

        for ((outPath, report) in listOf(userNotifOut to userNotifReport, ebpfOut to ebpfReport)) {
            val rawBytes = Files.readAllBytes(outPath)
            val fileSha = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(rawBytes))
            assertTrue(report.contains("plan_sha256: $fileSha"), "Report SHA mismatch for $outPath: $report")
            val planJson = String(rawBytes, StandardCharsets.UTF_8)
            val reviewed = LiveCorridorPlan.loadReviewed(planJson, fileSha)
            assertTrue(reviewed.plan.corridors.isNotEmpty(), "Expected corridors in $outPath")
            val verified =
                LiveCorridorPlanExporter.verify(
                    planJson = planJson,
                    expectedSha256 = fileSha,
                    pinnedJars = listOf(PinnedJarSpec("fixture", appJar, includeCanonicalPath = true)),
                )
            assertTrue(verified is LiveCorridorVerifyResult.Valid, "Expected valid plan for $outPath: $verified")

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

    @Test
    fun `supports no-canonical-path and sha256-file symmetrically on export and verify`() {
        val appJar = compileFixtureJar()
        val entrySpec = "com.example.e2e.CorridorFixture#readSecret(Ljava/nio/file/Path;)[B"
        val doc = writeProfileDocument(ProfileStrategy.USER_NOTIF, "sym-profile.json")
        val planOut = tempDir.resolve("pathless-plan.json")

        assertEquals(
            0,
            CorridorPlanCommand.execute(
                listOf(
                    "--profile",
                    doc.toString(),
                    "--entry",
                    entrySpec,
                    "--pin-jar",
                    "fixture=$appJar",
                    "--read-root",
                    "/srv/secret",
                    "--no-canonical-path",
                    "--out",
                    planOut.toString(),
                ),
            ),
        )
        val fileSha = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(planOut)))
        val shaFile = tempDir.resolve("standalone.sha256")
        Files.writeString(shaFile, "$fileSha\n")

        // Verify with --no-canonical-path and --sha256-file WITHOUT --artifacts
        val verifyOut = ByteArrayOutputStream()
        val verifyExit =
            CorridorPlanCommand.execute(
                listOf(
                    "--verify",
                    planOut.toString(),
                    "--sha256-file",
                    shaFile.toString(),
                    "--pin-jar",
                    "fixture=$appJar",
                    "--no-canonical-path",
                ),
                stdout = PrintStream(verifyOut, true, StandardCharsets.UTF_8),
            )
        assertEquals(0, verifyExit)
        assertTrue(verifyOut.toString(StandardCharsets.UTF_8).contains("VALID LiveCorridorPlan sha256=$fileSha"))

        // Reject --no-canonical-path verify when plan actually carries canonicalPath
        val pinnedOut = tempDir.resolve("pinned-plan.json")
        assertEquals(
            0,
            CorridorPlanCommand.execute(
                listOf(
                    "--profile",
                    doc.toString(),
                    "--entry",
                    entrySpec,
                    "--pin-jar",
                    "fixture=$appJar",
                    "--read-root",
                    "/srv/secret",
                    "--out",
                    pinnedOut.toString(),
                ),
            ),
        )
        val pinnedSha = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(pinnedOut)))
        val mismatchErr = ByteArrayOutputStream()
        val mismatchExit =
            CorridorPlanCommand.execute(
                listOf(
                    "--verify",
                    pinnedOut.toString(),
                    "--sha256",
                    pinnedSha,
                    "--pin-jar",
                    "fixture=$appJar",
                    "--no-canonical-path",
                ),
                stderr = PrintStream(mismatchErr, true, StandardCharsets.UTF_8),
            )
        assertEquals(2, mismatchExit)
        val mismatchText = mismatchErr.toString(StandardCharsets.UTF_8)
        assertTrue(
            mismatchText.contains("canonicalPath"),
            "Expected canonicalPath error, got: $mismatchText",
        )
    }

    @Test
    fun `prechecks sidecars with NOFOLLOW_LINKS before writing plan json`() {
        val appJar = compileFixtureJar()
        val entrySpec = "com.example.e2e.CorridorFixture#readSecret(Ljava/nio/file/Path;)[B"
        val doc = writeProfileDocument(ProfileStrategy.USER_NOTIF, "precheck-profile.json")
        val planOut = tempDir.resolve("orphan-check.json")
        val danglingReview = tempDir.resolve("orphan-check.json.review.txt")
        Files.createSymbolicLink(danglingReview, tempDir.resolve("missing-review-target.txt"))

        assertFailsWith<IllegalArgumentException> {
            CorridorPlanCommand.execute(
                listOf(
                    "--profile",
                    doc.toString(),
                    "--entry",
                    entrySpec,
                    "--pin-jar",
                    "fixture=$appJar",
                    "--read-root",
                    "/srv/secret",
                    "--out",
                    planOut.toString(),
                ),
            )
        }
        assertFalse(Files.exists(planOut), "plan.json must not be created when review sidecar precheck fails")
    }

    @Test
    fun `rejects invalid UTF-8 in profile input and review receipt`() {
        val appJar = compileFixtureJar()
        val invalidUtf8Profile = tempDir.resolve("bad-utf8.json")
        Files.write(invalidUtf8Profile, byteArrayOf(0x7B, 0xFF.toByte(), 0x7D))
        val out = tempDir.resolve("bad-out.json")
        val failure =
            assertFailsWith<IllegalArgumentException> {
                CorridorPlanCommand.execute(
                    listOf(
                        "--profile",
                        invalidUtf8Profile.toString(),
                        "--entry",
                        "com.example.e2e.CorridorFixture#readSecret(Ljava/nio/file/Path;)[B",
                        "--pin-jar",
                        "fixture=$appJar",
                        "--out",
                        out.toString(),
                    ),
                )
            }
        assertTrue(failure.message.orEmpty().contains("UTF-8"))

        val planBytes = "{}".toByteArray(StandardCharsets.UTF_8)
        val badReviewBytes = byteArrayOf(0xFF.toByte(), '\n'.code.toByte()) + "review_sha256=${"0".repeat(64)}\n".toByteArray(StandardCharsets.UTF_8)
        val verification =
            CorridorPlanCommand.verifyReviewReceiptBytes(planBytes, badReviewBytes, tempDir.resolve("bad.review.txt"))
        assertTrue(verification is ReviewReceiptVerification.Invalid)
        assertTrue(verification.reason.contains("UTF-8"))
    }

    @Test
    fun `rejects invalid CLI flags and returns exit code 2 without writing file when no corridors match`() {
        val appJar = compileFixtureJar()
        val doc = writeProfileDocument(ProfileStrategy.USER_NOTIF, "usernotif-profile.json")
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

        val doc = writeProfileDocument(ProfileStrategy.USER_NOTIF, "usernotif-profile.json")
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

        val verifyOut = ByteArrayOutputStream()
        assertEquals(
            0,
            CorridorPlanCommand.execute(
                listOf("--verify", planOut.toString(), "--artifacts", manifestPath.toString()),
                stdout = PrintStream(verifyOut, true, StandardCharsets.UTF_8),
            ),
        )
        assertTrue(verifyOut.toString(StandardCharsets.UTF_8).contains("VALID LiveCorridorPlan sha256=$fileSha"))

        val explicitShaFile = tempDir.resolve("explicit.sha256")
        Files.writeString(explicitShaFile, "$fileSha\n")
        assertEquals(
            0,
            CorridorPlanCommand.execute(
                listOf("--verify", planOut.toString(), "--artifacts", manifestPath.toString(), "--sha256-file", explicitShaFile.toString()),
            ),
        )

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
        val docWithDiagnostics =
            writeProfileDocument(
                ProfileStrategy.USER_NOTIF,
                "usernotif-diag-profile.json",
                extraWarnings = listOf("stack_origin_counts=$countsSuffix"),
            )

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

    @Test
    fun `review report includes saturation line and fails closed on degraded stack slots unless overridden`() {
        val appJar = compileFixtureJar()
        val entrySpec = "com.example.e2e.CorridorFixture#readSecret(Ljava/nio/file/Path;)[B"
        val satSuffix = "slot_overflows:1,dict_entry_overflows:0,dict_string_overflows:0,truncated_frames:2"
        val countsSuffix = "captured:4,unknown:0,virtual_thread_unsupported:0,torn_or_unavailable:1"
        val degradedCases =
            listOf(
                "saturation" to
                    listOf(
                        "stack_origin_counts=captured:4,unknown:0,virtual_thread_unsupported:0,torn_or_unavailable:0",
                        "stack_slot_saturation=$satSuffix",
                    ),
                "torn" to listOf("stack_origin_counts=$countsSuffix"),
                "missing-bootstrap" to
                    listOf("JVMTI stack-slot bootstrap file was never published; Java stack attribution unavailable"),
            )

        for ((label, warnings) in degradedCases) {
            val doc = writeProfileDocument(ProfileStrategy.USER_NOTIF, "$label-profile.json", extraWarnings = warnings)
            val blockedOut = tempDir.resolve("$label-blocked.json")
            val stderr = ByteArrayOutputStream()
            val exitCode =
                CorridorPlanCommand.execute(
                    listOf(
                        "--profile",
                        doc.toString(),
                        "--entry",
                        entrySpec,
                        "--pin-jar",
                        "fixture=$appJar",
                        "--read-root",
                        "/srv/secret",
                        "--out",
                        blockedOut.toString(),
                    ),
                    stderr = PrintStream(stderr, true, StandardCharsets.UTF_8),
                )
            assertEquals(2, exitCode, "expected fail-closed exit 2 for $label")
            assertFalse(Files.exists(blockedOut), "plan must not be written when degraded ($label)")
            assertTrue(stderr.toString(StandardCharsets.UTF_8).contains("--allow-degraded-stack-slots"))
        }

        val satDoc =
            writeProfileDocument(
                ProfileStrategy.USER_NOTIF,
                "override-sat-profile.json",
                extraWarnings =
                    listOf(
                        "stack_origin_counts=captured:4,unknown:0,virtual_thread_unsupported:0,torn_or_unavailable:0",
                        "stack_slot_saturation=$satSuffix",
                    ),
            )
        val overrideOut = tempDir.resolve("override-sat-plan.json")
        val stdout = ByteArrayOutputStream()
        assertEquals(
            0,
            CorridorPlanCommand.execute(
                listOf(
                    "--profile",
                    satDoc.toString(),
                    "--entry",
                    entrySpec,
                    "--pin-jar",
                    "fixture=$appJar",
                    "--read-root",
                    "/srv/secret",
                    "--allow-degraded-stack-slots",
                    "--out",
                    overrideOut.toString(),
                ),
                stdout = PrintStream(stdout, true, StandardCharsets.UTF_8),
            ),
        )
        val reviewText = Files.readString(tempDir.resolve("override-sat-plan.json.review.txt"))
        assertTrue(reviewText.contains("stack_slot_diagnostics: captured:4"))
        assertTrue(reviewText.contains("stack_slot_saturation: $satSuffix"))
    }

    @Test
    fun `corridor-plan accepts write-root defaulting to manifest writeRoot and marks WRITE in review sidecar`() {
        val appJar = compileFixtureJar()
        val appSha = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(appJar)))
        val manifest =
            PinnedArtifactsManifest(
                entry = LiveCorridorFrame.parse("com.example.e2e.CorridorFixture#readSecret(Ljava/nio/file/Path;)[B"),
                readRoot = Path.of("/srv/secret"),
                classPath = listOf(PinnedManifestEntry("fixture", appJar.toAbsolutePath().normalize(), appSha)),
                writeRoot = Path.of("/srv/out"),
            )
        val manifestPath = tempDir.resolve("write-artifacts.json")
        Files.writeString(manifestPath, manifest.toJson())

        val fosTrace =
            arrayOf(
                StackTraceElement("java.io.FileOutputStream", "open0", "FileOutputStream.java", -2),
                StackTraceElement("com.example.e2e.CorridorFixture", "readSecret", "CorridorFixture.java", 7),
            )
        val writeEvent = TraceEvent.Open(Tid(2), "OPENAT", "/srv/out/result.txt", 1L, 0)
        val behavior =
            BillOfBehavior(
                opens = setOf("/srv/out/result.txt"),
                syscalls = setOf(Syscall.OPENAT),
                stackProfile = mapOf(writeEvent to listOf(fosTrace)),
            )
        val coverage =
            ProfilingCoverage(
                strategy = ProfileStrategy.USER_NOTIF,
                strategyReason = "test write profile",
                processWide = true,
                ioUring = IoUringVisibility.UNSEEN,
                pathResolution = PathResolutionQuality.RESOLVED,
                stacks = StackAttribution.CAPTURED,
                droppedEvents = 0,
                drainComplete = false,
                environment = ProfileEnvironment("test", EbpfLoad.Denied("test")),
                integrity = ProfileIntegrity(complete = false, warnings = listOf("observational")),
            )
        val profilePath = tempDir.resolve("write-profile.json")
        Files.writeString(profilePath, ProfilingResult(Unit, behavior, behavior.stackProfile, coverage).toProfileDocumentJson())

        val planOut = tempDir.resolve("write-plan.json")
        val stdout = ByteArrayOutputStream()
        assertEquals(
            0,
            CorridorPlanCommand.execute(
                listOf("--profile", profilePath.toString(), "--artifacts", manifestPath.toString(), "--out", planOut.toString()),
                stdout = PrintStream(stdout, true, StandardCharsets.UTF_8),
            ),
        )
        val reviewText = Files.readString(tempDir.resolve("write-plan.json.review.txt"))
        assertTrue(reviewText.contains("write_corridors: 1"), "Expected write_corridors summary: $reviewText")
        assertTrue(reviewText.contains("[WRITE] route=FOS_OPEN0"), "Expected [WRITE] tag: $reviewText")

        val overrideError =
            assertFailsWith<IllegalArgumentException> {
                CorridorPlanCommand.parseArgs(
                    listOf(
                        "--profile",
                        profilePath.toString(),
                        "--artifacts",
                        manifestPath.toString(),
                        "--write-root",
                        "relative/out",
                        "--out",
                        tempDir.resolve("bad-write-plan.json").toString(),
                    ),
                )
            }
        assertEquals(
            "corridor-plan cannot combine --artifacts with --entry, --pin-jar, --read-root, or --write-root",
            overrideError.message,
        )
        val relativeError =
            assertFailsWith<IllegalArgumentException> {
                CorridorPlanCommand.parseArgs(
                    listOf(
                        "--profile",
                        profilePath.toString(),
                        "--entry",
                        "com.example.write.WriteFixture#writeFile(Ljava/nio/file/Path;)V",
                        "--pin-jar",
                        "app=$appJar",
                        "--write-root",
                        "relative/out",
                        "--out",
                        tempDir.resolve("bad-write-plan.json").toString(),
                    ),
                )
            }
        assertTrue(relativeError.message.orEmpty().contains("corridor-plan --write-root must be absolute"))
    }

    private fun writeProfileDocument(
        strategy: ProfileStrategy,
        fileName: String,
        extraWarnings: List<String> = emptyList(),
    ): Path {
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
                strategy = strategy,
                strategyReason = "test $strategy profile",
                processWide = true,
                ioUring = IoUringVisibility.UNSEEN,
                pathResolution = PathResolutionQuality.RESOLVED,
                stacks = StackAttribution.CAPTURED,
                droppedEvents = 0,
                drainComplete = false,
                environment = ProfileEnvironment("test", EbpfLoad.Denied("test")),
                integrity = ProfileIntegrity(complete = false, warnings = listOf("observational") + extraWarnings),
            )
        val path = tempDir.resolve(fileName)
        Files.writeString(path, ProfilingResult(Unit, behavior, behavior.stackProfile, coverage).toProfileDocumentJson())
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
