@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.profiler.api

import dev.mazewall.enforcer.api.execution.LiveCorridorFrame
import dev.mazewall.enforcer.api.execution.LiveCorridorPlan
import dev.mazewall.enforcer.api.execution.PinnedArtifactsManifest
import dev.mazewall.enforcer.api.execution.PinnedManifestEntry
import dev.mazewall.platform.lifecycle.Tid
import dev.mazewall.platform.syscall.Syscall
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
        assertTrue(output.contains("corridor_plan=${fixture.planPath}"))
        assertTrue(output.contains("dump_class=dev/mazewall/enforcer/api/execution/LiveCorridorProbeMain"))
        assertTrue(output.contains("target_main=com.example.seal.SealFixture"))
        assertTrue(output.contains("target_arg=--port=8080"))
        assertTrue(output.contains("-XX:+DisableAttachMechanism"))
        assertTrue(output.contains("-XX:-EnableDynamicAgentLoading"))
        assertTrue(output.contains("-Xshare:off"))
        assertTrue(output.contains("-XX:-EnableJVMCI"))
        assertTrue(output.contains("--enable-native-access=dev.mazewall.platform"))
        assertTrue(output.contains("--illegal-native-access=deny"))
        assertTrue(output.contains("--sun-misc-unsafe-memory-access=deny"))
        assertTrue(output.contains("--module-path=${fixture.enforcerJar}:${fixture.platformJar}"))
        assertTrue(output.contains("--add-modules=dev.mazewall.enforcer"))
        assertTrue(output.contains("-agentpath:$targetAgent=live-stack=only,live-dir=/etc/mazewall/live"))
        assertTrue(output.contains("com.example.seal.SealFixture --port=8080"))
    }

    @Test
    fun `out-dir overrides manifest liveDir in printed launch command`() {
        val fixture = exportReviewedFixture(liveDir = Path.of("/etc/mazewall/default-live"))
        val customOutDir = tempDir.resolve("custom-live")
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
                    "--out-dir",
                    customOutDir.toString(),
                    "--dry-run",
                ),
                stdout = PrintStream(stdout, true, StandardCharsets.UTF_8),
            )
        assertEquals(0, exit)
        val output = stdout.toString(StandardCharsets.UTF_8)
        assertTrue(output.contains("-agentpath:$targetAgent=live-stack=only,live-dir=$customOutDir"))
        assertFalse(output.contains("live-dir=/etc/mazewall/default-live"))
    }

    @Test
    fun `rejects missing target-agent regular file`() {
        val fixture = exportReviewedFixture()
        val missingTargetAgent = tempDir.resolve("does-not-exist.so")
        val probeAgent = Files.writeString(tempDir.resolve("libmazewall_manifest_probe.so"), "stub-probe-agent")

        val failure =
            assertFailsWith<IllegalArgumentException> {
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
                        missingTargetAgent.toString(),
                        "--probe-agent",
                        probeAgent.toString(),
                        "--dry-run",
                    ),
                )
            }
        assertTrue(failure.message.orEmpty().contains("Target agent"))
    }

    @Test
    fun `LiveCorridorCli reports version usage with sha256-file and typed exit codes`() {
        val versionOut = ByteArrayOutputStream()
        assertEquals(
            0,
            LiveCorridorCli.run(arrayOf("version"), stdout = PrintStream(versionOut, true, StandardCharsets.UTF_8)),
        )
        assertEquals("live-corridor-cli-1\n", versionOut.toString(StandardCharsets.UTF_8))
        assertTrue(LiveCorridorCli.USAGE.contains("[--sha256-file <abs>]"))

        val usageErr = ByteArrayOutputStream()
        assertEquals(
            2,
            LiveCorridorCli.run(arrayOf("unknown"), stderr = PrintStream(usageErr, true, StandardCharsets.UTF_8)),
        )
        assertTrue(usageErr.toString(StandardCharsets.UTF_8).contains("usage:"))

        val malformedJson = tempDir.resolve("malformed.json")
        Files.writeString(malformedJson, "{not json")
        val serErr = ByteArrayOutputStream()
        val serExit =
            LiveCorridorCli.run(
                arrayOf(
                    "corridor-plan",
                    "--profile",
                    malformedJson.toString(),
                    "--entry",
                    "com.example.seal.SealFixture#readSecret(Ljava/nio/file/Path;)[B",
                    "--pin-jar",
                    "app=${tempDir.resolve("dummy.jar")}",
                    "--out",
                    tempDir.resolve("out.json").toString(),
                ),
                stderr = PrintStream(serErr, true, StandardCharsets.UTF_8),
            )
        assertEquals(4, serExit)
        assertTrue(serErr.toString(StandardCharsets.UTF_8).isNotBlank())
    }

    @Test
    fun `rejects short or mismatched approve-review prefix`() {
        val fixture = exportReviewedFixture()
        val targetAgent = Files.writeString(tempDir.resolve("libmazewall_live_stack.so"), "stub-live-agent")
        val probeAgent = Files.writeString(tempDir.resolve("libmazewall_manifest_probe.so"), "stub-probe-agent")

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

    @Test
    fun `missing sha256 sidecar fails closed`() {
        val fixture = exportReviewedFixture()
        val targetAgent = Files.writeString(tempDir.resolve("libmazewall_live_stack.so"), "stub-live-agent")
        val probeAgent = Files.writeString(tempDir.resolve("libmazewall_manifest_probe.so"), "stub-probe-agent")
        Files.delete(CorridorPlanCommand.defaultSha256Sidecar(fixture.planPath))

        val stderr = ByteArrayOutputStream()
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
                    "--dry-run",
                ),
                stderr = PrintStream(stderr, true, StandardCharsets.UTF_8),
            )
        assertEquals(2, exit)
        assertTrue(stderr.toString(StandardCharsets.UTF_8).contains("SHA-256 sidecar missing"))
    }

    @Test
    fun `modulePath with fewer than two entries fails closed`() {
        val fixture = exportReviewedFixture(includePlatformModule = false)
        val targetAgent = Files.writeString(tempDir.resolve("libmazewall_live_stack.so"), "stub-live-agent")
        val probeAgent = Files.writeString(tempDir.resolve("libmazewall_manifest_probe.so"), "stub-probe-agent")

        assertFailsWith<IllegalArgumentException> {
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
            )
        }
    }

    @Test
    fun `omits live-dir agent option when manifest liveDir is null`() {
        val fixture = exportReviewedFixture(liveDir = null)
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
                    "--dry-run",
                ),
                stdout = PrintStream(stdout, true, StandardCharsets.UTF_8),
            )
        assertEquals(0, exit)
        val output = stdout.toString(StandardCharsets.UTF_8)
        assertTrue(output.contains("-agentpath:$targetAgent=live-stack=only"))
        assertFalse(output.contains(",live-dir="))
    }

    @Test
    fun `rejects empty or at-prefixed target-arg`() {
        val fixture = exportReviewedFixture()
        val targetAgent = Files.writeString(tempDir.resolve("libmazewall_live_stack.so"), "stub-live-agent")
        val probeAgent = Files.writeString(tempDir.resolve("libmazewall_manifest_probe.so"), "stub-probe-agent")

        for (badArg in listOf("", "@args.txt")) {
            assertFailsWith<IllegalArgumentException> {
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
                        badArg,
                        "--dry-run",
                    ),
                )
            }
        }
    }

    @Test
    fun `shell-escapes production launch command tokens with spaces or dollar signs`() {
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
                    "hello world",
                    "--target-arg",
                    "\$HOME/it's",
                    "--dry-run",
                ),
                stdout = PrintStream(stdout, true, StandardCharsets.UTF_8),
            )
        assertEquals(0, exit)
        val output = stdout.toString(StandardCharsets.UTF_8)
        assertTrue(output.contains("'hello world'"))
        assertTrue(output.contains("'\$HOME/it'\\''s'"))
    }

    @Test
    fun `oversized plan file fails closed`() {
        val fixture = exportReviewedFixture()
        val targetAgent = Files.writeString(tempDir.resolve("libmazewall_live_stack.so"), "stub-live-agent")
        val probeAgent = Files.writeString(tempDir.resolve("libmazewall_manifest_probe.so"), "stub-probe-agent")
        Files.write(fixture.planPath, ByteArray(LiveCorridorPlan.MAX_JSON_BYTES + 1) { ' '.code.toByte() })

        assertFailsWith<IllegalArgumentException> {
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
            )
        }
    }

    @Test
    fun `verifyManifestCorridorPlan enforces single file row matching expected sha256`() {
        val expectedSha = "a".repeat(64)
        val otherSha = "b".repeat(64)
        val manifestPath = tempDir.resolve("distribution.v1").toAbsolutePath().normalize()

        // Missing file
        assertTrue(CorridorSealCommand.verifyManifestCorridorPlan(manifestPath, expectedSha)!!.contains("missing"))

        // Valid single row
        val validRow = "ARTIFACT\t10\tcorridor_plan\tfile\tL3RtcC9wbGFu\t$expectedSha\tsha256:$expectedSha\tc291cmNl"
        Files.writeString(manifestPath, "MAZEWALL-MANIFEST\t2\n$validRow\nEND\n")
        assertEquals(null, CorridorSealCommand.verifyManifestCorridorPlan(manifestPath, expectedSha))

        // Missing corridor_plan row
        Files.writeString(manifestPath, "MAZEWALL-MANIFEST\t2\nARTIFACT\t0\tagent\telf\tL2E\t$expectedSha\tab\tc291cmNl\nEND\n")
        assertTrue(CorridorSealCommand.verifyManifestCorridorPlan(manifestPath, expectedSha)!!.contains("found 0"))

        // Duplicate corridor_plan row
        Files.writeString(manifestPath, "MAZEWALL-MANIFEST\t2\n$validRow\n$validRow\nEND\n")
        assertTrue(CorridorSealCommand.verifyManifestCorridorPlan(manifestPath, expectedSha)!!.contains("found 2"))

        // Wrong artifact kind
        Files.writeString(
            manifestPath,
            "MAZEWALL-MANIFEST\t2\nARTIFACT\t10\tcorridor_plan\telf\tL3RtcC9wbGFu\t$expectedSha\tab\tc291cmNl\nEND\n",
        )
        assertTrue(CorridorSealCommand.verifyManifestCorridorPlan(manifestPath, expectedSha)!!.contains("kind 'file'"))

        // SHA-256 mismatch
        Files.writeString(
            manifestPath,
            "MAZEWALL-MANIFEST\t2\nARTIFACT\t10\tcorridor_plan\tfile\tL3RtcC9wbGFu\t$otherSha\tsha256:$otherSha\tc291cmNl\nEND\n",
        )
        assertTrue(CorridorSealCommand.verifyManifestCorridorPlan(manifestPath, expectedSha)!!.contains("sha256 mismatch"))
    }

    @Test
    fun `corridor-seal fails closed on LD_PRELOAD or LD_AUDIT and scrubs all five injection vars from probe env`() {
        val fixture = exportReviewedFixture()
        val targetAgent = tempDir.resolve("libmazewall_live_stack.so").also { Files.write(it, byteArrayOf(1)) }
        val probeAgent = tempDir.resolve("libmazewall_manifest_probe.so").also { Files.write(it, byteArrayOf(2)) }
        val outDir = Files.createDirectories(tempDir.resolve("seal-env-out"))

        for (linkerVar in listOf("LD_PRELOAD", "LD_AUDIT")) {
            val stderr = ByteArrayOutputStream()
            val dryRunExit =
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
                        "--out-dir",
                        outDir.toString(),
                        "--dry-run",
                    ),
                    stdout = PrintStream(ByteArrayOutputStream(), true, StandardCharsets.UTF_8),
                    stderr = PrintStream(stderr, true, StandardCharsets.UTF_8),
                    envLookup = { name -> if (name == linkerVar) "/tmp/injected.so" else null },
                )
            assertEquals(2, dryRunExit, "Expected fail-closed exit 2 for $linkerVar")
            assertTrue(
                stderr.toString(StandardCharsets.UTF_8).contains("FORBIDDEN ENVIRONMENT: $linkerVar"),
                "Expected diagnostic mentioning $linkerVar, got: ${stderr.toString(StandardCharsets.UTF_8)}",
            )
        }

        // Empty string is permitted by fail-closed check (matches live_startup_capture.cpp) and scrubbed from probe child.
        val fakeJava = tempDir.resolve("fake-java-env.sh")
        val envDump = tempDir.resolve("probe-env.txt")
        Files.writeString(
            fakeJava,
            """
            #!/bin/sh
            env > "$envDump"
            exit 17
            """.trimIndent() + "\n",
        )
        assertTrue(fakeJava.toFile().setExecutable(true))

        val probeStderr = ByteArrayOutputStream()
        val probeExit =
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
                    "--out-dir",
                    outDir.toString(),
                    "--java",
                    fakeJava.toString(),
                ),
                stdout = PrintStream(ByteArrayOutputStream(), true, StandardCharsets.UTF_8),
                stderr = PrintStream(probeStderr, true, StandardCharsets.UTF_8),
                envLookup = { "" },
            )
        assertEquals(17, probeExit)
        val childEnvLines = Files.readAllLines(envDump)
        for (forbidden in listOf("JAVA_TOOL_OPTIONS", "JDK_JAVA_OPTIONS", "_JAVA_OPTIONS", "LD_PRELOAD", "LD_AUDIT")) {
            assertTrue(
                childEnvLines.none { it.startsWith("$forbidden=") },
                "Probe child inherited forbidden env var $forbidden",
            )
        }
    }

    @Test
    fun `verifies pinned live_stack_agent and manifest_probe_agent before probe execution`() {
        val targetAgent = Files.writeString(tempDir.resolve("libmazewall_live_stack.so"), "live-agent-v1")
        val probeAgent = Files.writeString(tempDir.resolve("libmazewall_manifest_probe.so"), "probe-agent-v1")
        val imposterDir = Files.createDirectories(tempDir.resolve("imposter-agents"))
        val imposterTarget = Files.writeString(imposterDir.resolve("libmazewall_live_stack.so"), "live-agent-v1")
        val fixture =
            exportReviewedFixture(
                nativeAgents =
                    listOf(
                        PinnedManifestEntry("live_stack_agent", targetAgent.toAbsolutePath().normalize(), sha256(targetAgent)),
                        PinnedManifestEntry("manifest_probe_agent", probeAgent.toAbsolutePath().normalize(), sha256(probeAgent)),
                    ),
            )

        // Matching pins pass dry-run
        val okExit =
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
            )
        assertEquals(0, okExit)

        // Wrong path rejected
        assertFailsWith<IllegalArgumentException> {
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
                    imposterTarget.toString(),
                    "--probe-agent",
                    probeAgent.toString(),
                    "--dry-run",
                ),
            )
        }

        // Tampered probe agent rejected
        Files.writeString(probeAgent, "probe-agent-tampered")
        assertFailsWith<IllegalArgumentException> {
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
            )
        }
    }

    private data class ExportedFixture(
        val manifestPath: Path,
        val planPath: Path,
        val reviewPath: Path,
        val reviewSha256: String,
        val enforcerJar: Path,
        val platformJar: Path,
    )

    private fun exportReviewedFixture(
        liveDir: Path? = Path.of("/etc/mazewall/live"),
        includePlatformModule: Boolean = true,
        nativeAgents: List<PinnedManifestEntry> = emptyList(),
    ): ExportedFixture {
        val appJar = compileFixtureJar()
        val appSha = sha256(appJar)
        val enforcerJar = writeStubJar("enforcer-stub.jar")
        val platformJar = writeStubJar("platform-stub.jar")
        val moduleEntries =
            buildList {
                add(PinnedManifestEntry("enforcer", enforcerJar.toAbsolutePath().normalize(), sha256(enforcerJar)))
                if (includePlatformModule) {
                    add(PinnedManifestEntry("platform", platformJar.toAbsolutePath().normalize(), sha256(platformJar)))
                }
            }
        val manifest =
            PinnedArtifactsManifest(
                entry = LiveCorridorFrame.parse("com.example.seal.SealFixture#readSecret(Ljava/nio/file/Path;)[B"),
                readRoot = Path.of("/srv/secret"),
                modulePath = moduleEntries,
                classPath = listOf(PinnedManifestEntry("app", appJar.toAbsolutePath().normalize(), appSha)),
                liveDir = liveDir,
                nativeAgents = nativeAgents,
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
        return ExportedFixture(manifestPath, planPath, reviewPath, reviewSha, enforcerJar, platformJar)
    }

    private fun writeStubJar(name: String): Path {
        val jarPath = tempDir.resolve(name)
        JarOutputStream(Files.newOutputStream(jarPath)).use { jar ->
            jar.putNextEntry(JarEntry("META-INF/MANIFEST.MF"))
            jar.write("Manifest-Version: 1.0\n".toByteArray(StandardCharsets.UTF_8))
            jar.closeEntry()
        }
        return jarPath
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
