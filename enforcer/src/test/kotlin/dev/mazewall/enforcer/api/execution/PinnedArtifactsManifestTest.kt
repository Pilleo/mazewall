@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.enforcer.api.execution

import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path
import java.security.MessageDigest
import java.util.HexFormat
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.test.assertTrue

class PinnedArtifactsManifestTest {
    @TempDir
    lateinit var tempDir: Path

    @Test
    fun `round-trips canonical JSON with optional fields omitted and populated`() {
        val appJar = createFile("app.jar", "app-bytes")
        val helperJar = createFile("platform.jar", "helper-bytes")
        val appSha = sha256(appJar)
        val helperSha = sha256(helperJar)
        val entry = LiveCorridorFrame.parse("com.example.App#handle(Ljava/lang/String;)V")

        val minimal =
            PinnedArtifactsManifest(
                entry = entry,
                classPath = listOf(PinnedManifestEntry("app", appJar, appSha)),
            )
        val minimalJson = minimal.toJson()
        assertTrue("\"schema\":\"mazewall-artifacts/v1\"" in minimalJson)
        assertTrue("\"read_root\"" !in minimalJson)
        assertTrue("\"module_path\"" !in minimalJson)
        assertTrue("\"live_dir\"" !in minimalJson)
        val decodedMinimal = PinnedArtifactsManifest.fromJson(minimalJson)
        assertEquals(minimal, decodedMinimal)
        assertNull(decodedMinimal.readRoot)
        assertNull(decodedMinimal.liveDir)
        assertTrue(decodedMinimal.modulePath.isEmpty())

        val full =
            PinnedArtifactsManifest(
                entry = entry,
                readRoot = tempDir.resolve("data").toAbsolutePath().normalize(),
                modulePath = listOf(PinnedManifestEntry("helper", helperJar, helperSha)),
                classPath = listOf(PinnedManifestEntry("app", appJar, appSha)),
                liveDir = Path.of("/etc/mazewall/live-custom"),
            )
        val manifestFile = tempDir.resolve("pinned-artifacts.json")
        Files.writeString(manifestFile, full.toJson())
        val loaded = PinnedArtifactsManifest.load(manifestFile)
        assertEquals(full, loaded)
        loaded.verifyFilesOnDisk()
    }

    @Test
    fun `enforces schema role path sha256 duplicates and liveDir invariants`() {
        val appJar = createFile("app.jar", "app")
        val otherJar = createFile("other.jar", "other")
        val appSha = sha256(appJar)
        val otherSha = sha256(otherJar)
        val entry = LiveCorridorFrame.parse("com.example.App#run()V")

        assertFailsWith<IllegalArgumentException> {
            PinnedManifestEntry("bad role!", appJar, appSha)
        }
        assertFailsWith<IllegalArgumentException> {
            PinnedManifestEntry("App", appJar, appSha)
        }
        assertFailsWith<IllegalArgumentException> {
            PinnedManifestEntry("a".repeat(49), appJar, appSha)
        }
        for (reserved in listOf("agent", "release", "modules", "corridor_plan")) {
            assertFailsWith<IllegalArgumentException>("expected reserved role rejection for $reserved") {
                PinnedManifestEntry(reserved, appJar, appSha)
            }
        }
        val maxRole = "a".repeat(48)
        assertEquals(maxRole, PinnedManifestEntry(maxRole, appJar, appSha).role)
        assertEquals("app+v1_2.3-4", PinnedManifestEntry("app+v1_2.3-4", appJar, appSha).role)
        assertFailsWith<IllegalArgumentException> {
            PinnedManifestEntry("app", Path.of("relative.jar"), appSha)
        }
        assertFailsWith<IllegalArgumentException> {
            PinnedManifestEntry("app", appJar.resolve("./app.jar"), appSha)
        }
        assertFailsWith<IllegalArgumentException> {
            PinnedManifestEntry("app", appJar, appSha.uppercase())
        }
        assertFailsWith<IllegalArgumentException> {
            PinnedArtifactsManifest(schema = "mazewall-artifacts/v2", entry = entry, classPath = listOf(PinnedManifestEntry("app", appJar, appSha)))
        }
        assertFailsWith<IllegalArgumentException> {
            PinnedArtifactsManifest(entry = entry, classPath = emptyList())
        }
        assertFailsWith<IllegalArgumentException> {
            PinnedArtifactsManifest(
                entry = entry,
                modulePath = listOf(PinnedManifestEntry("dup", appJar, appSha)),
                classPath = listOf(PinnedManifestEntry("dup", otherJar, otherSha)),
            )
        }
        assertFailsWith<IllegalArgumentException> {
            PinnedArtifactsManifest(
                entry = entry,
                modulePath = listOf(PinnedManifestEntry("helper", appJar, appSha)),
                classPath = listOf(PinnedManifestEntry("app", appJar, appSha)),
            )
        }
        assertFailsWith<IllegalArgumentException> {
            PinnedArtifactsManifest.fromJson(
                """{"schema":"mazewall-artifacts/v1","entry":"com.example.App#run()V","class_path":[{"role":"app","path":"$appJar","sha256":"$appSha"}],"live_dir":"/etc/mazewall/live/"}""",
            )
        }
        assertFailsWith<IllegalArgumentException> {
            PinnedArtifactsManifest.fromJson(
                """{"schema":"mazewall-artifacts/v1","entry":"com.example.App#run()V","class_path":[{"role":"app","path":"$appJar","sha256":"$appSha"}],"live_dir":"/etc/mazewall//live"}""",
            )
        }
        assertFailsWith<IllegalArgumentException> {
            PinnedArtifactsManifest(
                entry = entry,
                classPath = listOf(PinnedManifestEntry("app", appJar, appSha)),
                liveDir = Path.of("/etc/mazewall/bad space"),
            )
        }
        assertFailsWith<IllegalArgumentException> {
            PinnedArtifactsManifest.fromJson(
                """{"schema":"mazewall-artifacts/v1","entry":"com.example.App#run()V","class_path":[{"role":"app","path":"$appJar","sha256":"$appSha"}],"extra":true}""",
            )
        }
        assertFailsWith<IllegalArgumentException> {
            PinnedArtifactsManifest.load(Path.of("relative-manifest.json"))
        }
    }

    @Test
    fun `verifyFilesOnDisk fails closed on missing or tampered files`() {
        val appJar = createFile("app.jar", "original")
        val entry = LiveCorridorFrame.parse("com.example.App#run()V")
        val manifest =
            PinnedArtifactsManifest(
                entry = entry,
                classPath = listOf(PinnedManifestEntry("app", appJar, sha256(appJar))),
            )
        manifest.verifyFilesOnDisk()

        Files.writeString(appJar, "tampered")
        val mismatch = assertFailsWith<IllegalArgumentException> { manifest.verifyFilesOnDisk() }
        assertTrue(mismatch.message!!.contains("app"))
        assertTrue(mismatch.message!!.contains(appJar.toString()))

        Files.delete(appJar)
        val missing = assertFailsWith<IllegalArgumentException> { manifest.verifyFilesOnDisk() }
        assertTrue(missing.message!!.contains("app"))
        assertTrue(missing.message!!.contains(appJar.toString()))
    }

    @Test
    fun `renderProbeSpec emits exact spec lines and rejects invalid witness role or control chars`() {
        val helperJar = createFile("platform.jar", "helper")
        val enforcerJar = createFile("enforcer.jar", "enforcer")
        val appJar = createFile("app.jar", "app")
        val agentSo = createFile("libmazewall_live_stack.so", "agent")
        val manifest =
            PinnedArtifactsManifest(
                entry = LiveCorridorFrame.parse("com.example.App#run()V"),
                readRoot = tempDir.resolve("data"),
                modulePath =
                    listOf(
                        PinnedManifestEntry("helper", helperJar, sha256(helperJar)),
                        PinnedManifestEntry("enforcer", enforcerJar, sha256(enforcerJar)),
                    ),
                classPath = listOf(PinnedManifestEntry("app", appJar, sha256(appJar))),
                liveDir = Path.of("/etc/mazewall/live-test"),
            )

        val spec =
            LiveCorridorBootstrap.renderProbeSpec(
                manifest = manifest,
                targetAgent = agentSo,
                source = "probe:test",
                dumpClass = "LiveManifestProbeDriver",
                targetMain = "com.example.App",
                targetArgs = listOf("--flag", "value"),
                witnesses = listOf("com.example.App" to "app", "dev.mazewall.enforcer.api.Policy" to "enforcer"),
                outDir = tempDir.resolve("out"),
            )
        assertEquals(
            listOf(
                "out_dir=${tempDir.resolve("out")}",
                "live_dir=/etc/mazewall/live-test",
                "target_agent=$agentSo",
                "source=probe:test",
                "dump_class=LiveManifestProbeDriver",
                "target_main=com.example.App",
                "target_arg=--flag",
                "target_arg=value",
                "mp_role=0:helper",
                "mp_role=1:enforcer",
                "cp_role=0:app",
                "witness=com.example.App:app",
                "witness=dev.mazewall.enforcer.api.Policy:enforcer",
                "",
            ).joinToString("\n"),
            spec,
        )

        val planFile = createFile("live-corridors.json", "{}")
        val specWithPlan =
            LiveCorridorBootstrap.renderProbeSpec(
                manifest = manifest,
                targetAgent = agentSo,
                source = "probe:test",
                dumpClass = "LiveManifestProbeDriver",
                targetMain = "com.example.App",
                targetArgs = emptyList(),
                witnesses = emptyList(),
                outDir = tempDir.resolve("out"),
                corridorPlanPath = planFile,
            )
        assertTrue(specWithPlan.contains("target_agent=$agentSo\ncorridor_plan=$planFile\nsource=probe:test\n"))

        val planSymlink = tempDir.resolve("live-corridors-link.json").toAbsolutePath().normalize()
        Files.createSymbolicLink(planSymlink, planFile)
        assertFailsWith<IllegalArgumentException> {
            LiveCorridorBootstrap.renderProbeSpec(
                manifest = manifest,
                targetAgent = agentSo,
                source = "probe:test",
                dumpClass = "LiveManifestProbeDriver",
                targetMain = "com.example.App",
                targetArgs = emptyList(),
                witnesses = emptyList(),
                corridorPlanPath = planSymlink,
            )
        }
        assertFailsWith<IllegalArgumentException> {
            LiveCorridorBootstrap.renderProbeSpec(
                manifest = manifest,
                targetAgent = agentSo,
                source = "probe:test",
                dumpClass = "LiveManifestProbeDriver",
                targetMain = "com.example.App",
                targetArgs = emptyList(),
                witnesses = emptyList(),
                corridorPlanPath = Path.of("relative-plan.json"),
            )
        }

        assertFailsWith<IllegalArgumentException> {
            LiveCorridorBootstrap.renderProbeSpec(
                manifest = manifest,
                targetAgent = agentSo,
                source = "probe:test",
                dumpClass = "LiveManifestProbeDriver",
                targetMain = "com.example.App",
                targetArgs = emptyList(),
                witnesses = listOf("com.example.App" to "unknown-role"),
            )
        }
        assertFailsWith<IllegalArgumentException> {
            LiveCorridorBootstrap.renderProbeSpec(
                manifest = manifest,
                targetAgent = agentSo,
                source = "probe:bad\nline",
                dumpClass = "LiveManifestProbeDriver",
                targetMain = "com.example.App",
                targetArgs = emptyList(),
                witnesses = emptyList(),
            )
        }
    }

    @Test
    fun `loadReviewedPlan accepts bare hex and sha256sum sidecars and rejects invalid digest files`() {
        val plan =
            LiveCorridorPlan(
                provenance = LiveCorridorProvenance("test", "operator reviewed"),
                entry = LiveCorridorFrame.parse("com.example.App#run()V"),
                pinnedArtifacts = listOf(PinnedPlanArtifact("app", "a".repeat(64))),
                corridors =
                    listOf(
                        LiveCorridorEntry(
                            LiveCorridorRoute.OPEN0,
                            listOf(
                                LiveCorridorRoute.OPEN0.boundaryFrame(),
                                LiveCorridorFrame.parse("com.example.App#run()V"),
                            ),
                        ),
                    ),
            )
        val planFile = createFile("live-corridors.json", plan.toJson())
        val expectedSha = plan.sha256()

        val bareShaFile = createFile("bare.sha256", "$expectedSha\n")
        assertEquals(expectedSha, LiveCorridorBootstrap.loadReviewedPlan(planFile, bareShaFile).documentSha256)

        val sumShaFile = createFile("live-corridors.json.sha256", "$expectedSha  live-corridors.json\n")
        assertEquals(expectedSha, LiveCorridorBootstrap.loadReviewedPlan(planFile, sumShaFile).documentSha256)

        val badFormat = createFile("bad.sha256", "$expectedSha live-corridors.json\n")
        assertFailsWith<IllegalArgumentException> { LiveCorridorBootstrap.loadReviewedPlan(planFile, badFormat) }

        val multiLine = createFile("multi.sha256", "$expectedSha\nextra\n")
        assertFailsWith<IllegalArgumentException> { LiveCorridorBootstrap.loadReviewedPlan(planFile, multiLine) }

        val wrongSha = createFile("wrong.sha256", "${"0".repeat(64)}\n")
        assertFailsWith<IllegalArgumentException> { LiveCorridorBootstrap.loadReviewedPlan(planFile, wrongSha) }
    }

    @Test
    fun `loadPinnedReviewedPlan validates nofollow regular file and exact manifest sha256`() {
        val plan =
            LiveCorridorPlan(
                provenance = LiveCorridorProvenance("test", "operator reviewed"),
                entry = LiveCorridorFrame.parse("com.example.App#run()V"),
                pinnedArtifacts = listOf(PinnedPlanArtifact("app", "a".repeat(64))),
                corridors =
                    listOf(
                        LiveCorridorEntry(
                            LiveCorridorRoute.OPEN0,
                            listOf(
                                LiveCorridorRoute.OPEN0.boundaryFrame(),
                                LiveCorridorFrame.parse("com.example.App#run()V"),
                            ),
                        ),
                    ),
            )
        val planFile = createFile("pinned-plan.json", plan.toJson())
        val expectedSha = plan.sha256()

        assertEquals(expectedSha, LiveCorridorBootstrap.loadPinnedReviewedPlan(planFile, expectedSha).documentSha256)

        val symlink = tempDir.resolve("pinned-plan-link.json").toAbsolutePath().normalize()
        Files.createSymbolicLink(symlink, planFile)
        assertFailsWith<IllegalArgumentException> {
            LiveCorridorBootstrap.loadPinnedReviewedPlan(symlink, expectedSha)
        }
        assertFailsWith<IllegalArgumentException> {
            LiveCorridorBootstrap.loadPinnedReviewedPlan(tempDir.resolve("missing.json"), expectedSha)
        }
        assertFailsWith<IllegalArgumentException> {
            LiveCorridorBootstrap.loadPinnedReviewedPlan(Path.of("relative.json"), expectedSha)
        }
        assertFailsWith<IllegalArgumentException> {
            LiveCorridorBootstrap.loadPinnedReviewedPlan(planFile, "not-a-sha256")
        }
        assertFailsWith<IllegalArgumentException> {
            LiveCorridorBootstrap.loadPinnedReviewedPlan(planFile, "0".repeat(64))
        }
    }

    @Test
    fun `writeRoot round-trips and enforces absolute normalized control-char and non-overlap invariants`() {
        val appJar = createFile("app-write.jar", "app-bytes")
        val appSha = sha256(appJar)
        val entry = LiveCorridorFrame.parse("com.example.App#run()V")
        val readRoot = Path.of("/srv/read")
        val writeRoot = Path.of("/srv/write")
        val liveDir = Path.of("/etc/mazewall/live-write")

        val withoutWrite =
            PinnedArtifactsManifest(
                entry = entry,
                readRoot = readRoot,
                classPath = listOf(PinnedManifestEntry("app", appJar, appSha)),
                liveDir = liveDir,
            )
        assertTrue("\"write_root\"" !in withoutWrite.toJson())
        assertNull(PinnedArtifactsManifest.fromJson(withoutWrite.toJson()).writeRoot)

        val withWrite =
            PinnedArtifactsManifest(
                entry = entry,
                readRoot = readRoot,
                classPath = listOf(PinnedManifestEntry("app", appJar, appSha)),
                liveDir = liveDir,
                writeRoot = writeRoot,
            )
        val encoded = withWrite.toJson()
        assertTrue("\"write_root\":\"/srv/write\"" in encoded)
        assertEquals(withWrite, PinnedArtifactsManifest.fromJson(encoded))
        assertEquals(withWrite.hashCode(), PinnedArtifactsManifest.fromJson(encoded).hashCode())
        assertTrue(withWrite.toString().contains("writeRoot=/srv/write"))
        val minimal = PinnedArtifactsManifest(entry = entry, classPath = listOf(PinnedManifestEntry("app", appJar, appSha)))
        assertTrue(minimal.hashCode() != withWrite.hashCode())
        assertTrue(minimal.toString().contains("writeRoot=null"))
        assertTrue(
            minimal.classPath
                .single()
                .toString()
                .contains("role=app"),
        )
        assertEquals(minimal.classPath.single().hashCode(), PinnedManifestEntry("app", appJar, appSha).hashCode())

        // Invalid writeRoot shapes
        for (bad in listOf(
            Path.of("relative/write"),
            Path.of("/srv/write/../other"),
            Path.of("/srv/write\tbad"),
            Path.of("/srv/write\nbad"),
        )) {
            assertFailsWith<IllegalArgumentException>("expected rejection for writeRoot=$bad") {
                PinnedArtifactsManifest(
                    entry = entry,
                    classPath = listOf(PinnedManifestEntry("app", appJar, appSha)),
                    writeRoot = bad,
                )
            }
        }

        // Overlapping pairs among {readRoot, writeRoot, liveDir}
        for (triple in listOf(
            Triple(Path.of("/srv/data"), Path.of("/srv/data"), Path.of("/etc/mazewall/live")),
            Triple(Path.of("/srv/data"), Path.of("/srv/data/out"), Path.of("/etc/mazewall/live")),
            Triple(Path.of("/srv/data/in"), Path.of("/srv/data"), Path.of("/etc/mazewall/live")),
            Triple(Path.of("/srv/read"), Path.of("/etc/mazewall"), Path.of("/etc/mazewall/live")),
            Triple(Path.of("/srv/read"), Path.of("/etc/mazewall/live/sub"), Path.of("/etc/mazewall/live")),
            Triple(Path.of("/etc/mazewall"), Path.of("/srv/write"), Path.of("/etc/mazewall/live")),
        )) {
            val (r, w, l) = triple
            assertFailsWith<IllegalArgumentException>("expected overlap rejection for read=$r write=$w live=$l") {
                PinnedArtifactsManifest(
                    entry = entry,
                    readRoot = r,
                    classPath = listOf(PinnedManifestEntry("app", appJar, appSha)),
                    liveDir = l,
                    writeRoot = w,
                )
            }
        }
    }

    @Test
    fun `nativeAgents round-trips enforces uniqueness and verifies pinned native agent paths and sha256`() {
        val appJar = createFile("app-native.jar", "app-bytes")
        val stackSlotSo = createFile("libmazewall_stack_slot.so", "stack-slot-v1")
        val liveStackSo = createFile("libmazewall_live_stack.so", "live-stack-v1")
        val probeSo = createFile("libmazewall_manifest_probe.so", "probe-v1")
        val imposterSo = createFile("imposter.so", "stack-slot-v1")
        val entry = LiveCorridorFrame.parse("com.example.App#run()V")

        // Backward compatibility: legacy manifest without native_agents parses and verifyPinnedNativeAgent is a no-op
        val legacyJson =
            """{"schema":"mazewall-artifacts/v1","entry":"com.example.App#run()V","class_path":[{"role":"app","path":"$appJar","sha256":"${sha256(appJar)}"}]}"""
        val legacy = PinnedArtifactsManifest.fromJson(legacyJson)
        assertTrue(legacy.nativeAgents.isEmpty())
        assertTrue("\"native_agents\"" !in legacy.toJson())
        legacy.verifyPinnedNativeAgent("stack_slot_agent", imposterSo)

        val pinned =
            PinnedArtifactsManifest(
                entry = entry,
                classPath = listOf(PinnedManifestEntry("app", appJar, sha256(appJar))),
                nativeAgents =
                    listOf(
                        PinnedManifestEntry("stack_slot_agent", stackSlotSo, sha256(stackSlotSo)),
                        PinnedManifestEntry("live_stack_agent", liveStackSo, sha256(liveStackSo)),
                        PinnedManifestEntry("manifest_probe_agent", probeSo, sha256(probeSo)),
                    ),
            )
        val encoded = pinned.toJson()
        assertTrue("\"native_agents\":" in encoded)
        val decoded = PinnedArtifactsManifest.fromJson(encoded)
        assertEquals(pinned, decoded)
        assertEquals(pinned.hashCode(), decoded.hashCode())
        assertTrue(decoded.toString().contains("nativeAgents="))
        decoded.verifyFilesOnDisk()
        decoded.verifyPinnedNativeAgent("stack_slot_agent", stackSlotSo)
        decoded.verifyPinnedNativeAgent("live_stack_agent", liveStackSo)
        decoded.verifyPinnedNativeAgent("manifest_probe_agent", probeSo)

        // Role uniqueness across modulePath + classPath + nativeAgents
        assertFailsWith<IllegalArgumentException> {
            PinnedArtifactsManifest(
                entry = entry,
                classPath = listOf(PinnedManifestEntry("app", appJar, sha256(appJar))),
                nativeAgents = listOf(PinnedManifestEntry("app", stackSlotSo, sha256(stackSlotSo))),
            )
        }

        // Wrong path rejected even with identical contents
        assertFailsWith<IllegalArgumentException> {
            decoded.verifyPinnedNativeAgent("stack_slot_agent", imposterSo)
        }

        // Tampered .so rejected by both verifyFilesOnDisk and verifyPinnedNativeAgent
        Files.writeString(stackSlotSo, "stack-slot-tampered")
        assertFailsWith<IllegalArgumentException> { decoded.verifyFilesOnDisk() }
        assertFailsWith<IllegalArgumentException> {
            decoded.verifyPinnedNativeAgent("stack_slot_agent", stackSlotSo)
        }
    }

    private fun createFile(
        name: String,
        content: String,
    ): Path = Files.writeString(tempDir.resolve(name), content).toAbsolutePath().normalize()

    private fun sha256(path: Path): String = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(path)))
}
