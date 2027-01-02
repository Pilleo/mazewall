@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.profiler.compiler

import dev.mazewall.enforcer.api.execution.LiveCorridorAccess
import dev.mazewall.enforcer.api.execution.LiveCorridorEntry
import dev.mazewall.enforcer.api.execution.LiveCorridorFrame
import dev.mazewall.enforcer.api.execution.LiveCorridorPlan
import dev.mazewall.enforcer.api.execution.LiveCorridorProvenance
import dev.mazewall.enforcer.api.execution.LiveCorridorRoute
import dev.mazewall.enforcer.api.execution.PinnedArtifactsManifest
import dev.mazewall.enforcer.api.execution.PinnedManifestEntry
import dev.mazewall.enforcer.api.execution.PinnedPlanArtifact
import dev.mazewall.platform.lifecycle.Tid
import dev.mazewall.platform.syscall.Syscall
import dev.mazewall.profiler.api.BillOfBehavior
import dev.mazewall.profiler.api.CorridorDiffCommand
import dev.mazewall.profiler.api.CorridorXrayCommand
import dev.mazewall.profiler.api.EbpfLoad
import dev.mazewall.profiler.api.IoUringVisibility
import dev.mazewall.profiler.api.PathResolutionQuality
import dev.mazewall.profiler.api.ProfileDocument
import dev.mazewall.profiler.api.ProfileEnvironment
import dev.mazewall.profiler.api.ProfileIntegrity
import dev.mazewall.profiler.api.ProfileStrategy
import dev.mazewall.profiler.api.ProfilingCoverage
import dev.mazewall.profiler.api.ProfilingResult
import dev.mazewall.profiler.api.StackAttribution
import dev.mazewall.profiler.api.TraceEvent
import dev.mazewall.profiler.api.UnattributedEventOrigin
import dev.mazewall.profiler.api.UnattributedSyscallEvent
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.ByteArrayOutputStream
import java.io.PrintStream
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream
import javax.tools.ToolProvider
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class CorridorDiffAndXrayTest {
    @TempDir
    lateinit var tempDir: Path

    @Test
    fun `corridor-diff classifies lattice narrowing, widening, shift, and write gates`() {
        val entry = LiveCorridorFrame("com.example.App", "handle", "()V")
        val frames = listOf(LiveCorridorRoute.OPENAT0.boundaryFrame(), entry)
        val sha = "a".repeat(64)

        val base = makePlan(entry, sha, listOf(LiveCorridorEntry(LiveCorridorRoute.OPENAT0, frames, LiveCorridorAccess.APPEND_ONLY, listOf("logs/"))))
        val narrowed = makePlan(entry, sha, listOf(LiveCorridorEntry(LiveCorridorRoute.OPENAT0, frames, LiveCorridorAccess.READ, listOf("logs/app.log"))))
        val widenedWrite = makePlan(entry, sha, listOf(LiveCorridorEntry(LiveCorridorRoute.OPENAT0, frames, LiveCorridorAccess.WRITE, listOf("logs/"))))
        val widenedPrefix = makePlan(entry, sha, listOf(LiveCorridorEntry(LiveCorridorRoute.OPENAT0, frames, LiveCorridorAccess.APPEND_ONLY, listOf("logs/", "tmp/"))))
        val shifted = makePlan(entry, sha, listOf(LiveCorridorEntry(LiveCorridorRoute.OPENAT0, frames, LiveCorridorAccess.READ, listOf("other/"))))
        val otherEntry = LiveCorridorFrame("com.example.App", "other", "()V")
        val entryChanged = makePlan(otherEntry, sha, listOf(LiveCorridorEntry(LiveCorridorRoute.OPENAT0, listOf(LiveCorridorRoute.OPENAT0.boundaryFrame(), otherEntry), LiveCorridorAccess.READ)))

        val basePath = tempDir.resolve("base.json").also { Files.writeString(it, base.toJson()) }
        val narrowedPath = tempDir.resolve("narrowed.json").also { Files.writeString(it, narrowed.toJson()) }
        val widenedWritePath = tempDir.resolve("widened-write.json").also { Files.writeString(it, widenedWrite.toJson()) }
        val widenedPrefixPath = tempDir.resolve("widened-prefix.json").also { Files.writeString(it, widenedPrefix.toJson()) }
        val shiftedPath = tempDir.resolve("shifted.json").also { Files.writeString(it, shifted.toJson()) }
        val entryChangedPath = tempDir.resolve("entry-changed.json").also { Files.writeString(it, entryChanged.toJson()) }

        // Narrowed passes --fail-on-expansion
        assertEquals(
            0,
            CorridorDiffCommand.execute(
                listOf("--baseline", basePath.toString(), "--candidate", narrowedPath.toString(), "--fail-on-expansion"),
                stdout = silentStream(),
            ),
        )
        // APPEND_ONLY -> WRITE fails --fail-on-write-additions
        val writeErr = ByteArrayOutputStream()
        assertEquals(
            1,
            CorridorDiffCommand.execute(
                listOf("--baseline", basePath.toString(), "--candidate", widenedWritePath.toString(), "--fail-on-write-additions"),
                stderr = PrintStream(writeErr, true, StandardCharsets.UTF_8),
            ),
        )
        assertTrue(writeErr.toString(StandardCharsets.UTF_8).contains("SCOPE_WIDENED"))
        // Prefix widening on APPEND_ONLY fails --fail-on-write-additions
        assertEquals(
            1,
            CorridorDiffCommand.execute(
                listOf("--baseline", basePath.toString(), "--candidate", widenedPrefixPath.toString(), "--fail-on-write-additions"),
                stderr = silentStream(),
            ),
        )
        // Shifted fails --fail-on-expansion
        assertEquals(
            1,
            CorridorDiffCommand.execute(
                listOf("--baseline", basePath.toString(), "--candidate", shiftedPath.toString(), "--fail-on-expansion"),
                stderr = silentStream(),
            ),
        )
        // ENTRY_CHANGED fails --fail-on-additions
        assertEquals(
            1,
            CorridorDiffCommand.execute(
                listOf("--baseline", basePath.toString(), "--candidate", entryChangedPath.toString(), "--fail-on-additions"),
                stderr = silentStream(),
            ),
        )
    }

    @Test
    fun `corridor-diff plan-vs-profile refuses degraded stack slots and evaluates open flags against prefix`() {
        val classes = compileJava(
            "diff-prof",
            "com/example/diff/App.java",
            """
            package com.example.diff;
            public class App {
                public static void run() {}
            }
            """.trimIndent(),
        )
        val jar = writeJar("diff-app.jar", classes, listOf("com/example/diff/App.class"))
        val sha = LiveCorridorClassIndex.sha256File(jar)
        val entry = LiveCorridorFrame("com.example.diff.App", "run", "()V")
        val plan =
            makePlan(
                entry,
                sha,
                listOf(
                    LiveCorridorEntry(
                        route = LiveCorridorRoute.OPENAT0,
                        frames = listOf(LiveCorridorRoute.OPENAT0.boundaryFrame(), entry),
                        access = LiveCorridorAccess.READ,
                        pathPrefixes = listOf("allowed/"),
                    ),
                ),
            )
        val planPath = tempDir.resolve("diff-base.json").also { Files.writeString(it, plan.toJson()) }
        val readRoot = Files.createDirectories(tempDir.resolve("rroot")).toRealPath()
        val manifest =
            PinnedArtifactsManifest(
                entry = entry,
                readRoot = readRoot,
                liveDir = null,
                modulePath = emptyList(),
                classPath = listOf(PinnedManifestEntry("app", jar.toRealPath(), sha)),
            )
        val manifestPath = tempDir.resolve("diff-manifest.json").also { Files.writeString(it, manifest.toJson()) }

        val degradedDoc =
            makeProfileDoc(
                stackProfile = emptyMap(),
                unattributed = emptyList(),
                warnings = listOf("stack_slot_saturation=slot_full=1"),
            )
        val degradedPath = tempDir.resolve("degraded.json").also { Files.writeString(it, degradedDoc.toJson()) }
        assertEquals(
            2,
            CorridorDiffCommand.execute(
                listOf("--baseline", planPath.toString(), "--profile", degradedPath.toString(), "--artifacts", manifestPath.toString()),
                stderr = silentStream(),
            ),
        )
        assertEquals(
            0,
            CorridorDiffCommand.execute(
                listOf(
                    "--baseline",
                    planPath.toString(),
                    "--profile",
                    degradedPath.toString(),
                    "--artifacts",
                    manifestPath.toString(),
                    "--allow-degraded-stack-slots",
                ),
                stdout = silentStream(),
            ),
        )

        val outsideOpen =
            TraceEvent.Open(
                tid = Tid(1),
                syscallName = "openat",
                path = readRoot.resolve("forbidden/secret.txt").toString(),
                flags = 0L,
                mode = 0,
            )
        val statEvent = TraceEvent.Generic(tid = Tid(1), syscallName = "statx", args = emptyList(), paths = listOf("/tmp/x"))
        val boundary = LiveCorridorRoute.OPENAT0.boundaryFrame()
        val driftDoc =
            makeProfileDoc(
                stackProfile =
                    mapOf(
                        outsideOpen to
                            listOf(
                                arrayOf(
                                    StackTraceElement(boundary.owner, boundary.name, null, 1),
                                    StackTraceElement(entry.owner, entry.name, null, 10),
                                ),
                            ),
                        statEvent to listOf(arrayOf(StackTraceElement(entry.owner, entry.name, null, 12))),
                    ),
                unattributed = emptyList(),
            )
        val driftPath = tempDir.resolve("drift.json").also { Files.writeString(it, driftDoc.toJson()) }
        val out = ByteArrayOutputStream()
        assertEquals(
            1,
            CorridorDiffCommand.execute(
                listOf(
                    "--baseline",
                    planPath.toString(),
                    "--profile",
                    driftPath.toString(),
                    "--artifacts",
                    manifestPath.toString(),
                    "--fail-on-expansion",
                    "--fail-on-unmediated-drift",
                    "--json",
                ),
                stderr = PrintStream(out, true, StandardCharsets.UTF_8),
            ),
        )
        val text = out.toString(StandardCharsets.UTF_8)
        assertTrue(text.contains("SCOPE_WIDENED"))
        assertTrue(text.contains("UNMEDIATED_DRIFT"))
    }

    @Test
    fun `corridor-xray classifies unattributed origins strictly and detects shadow dependency io`() {
        val appClasses = compileJava(
            "xr-app",
            "com/example/xr/App.java",
            "package com.example.xr; public class App { public static void run() {} }",
        )
        val depClasses = compileJava(
            "xr-dep",
            "com/vendor/lib/Shadow.java",
            "package com.vendor.lib; public class Shadow { public static void touch() {} }",
        )
        val appJar = writeJar("xr-app.jar", appClasses, listOf("com/example/xr/App.class"))
        val depJar = writeJar("xr-dep.jar", depClasses, listOf("com/vendor/lib/Shadow.class"))

        val ev = TraceEvent.Open(Tid(1), "openat", "/srv/data/x", 0L, 0)
        val boundary = LiveCorridorRoute.OPENAT0.boundaryFrame()
        val doc =
            makeProfileDoc(
                stackProfile =
                    mapOf(
                        ev to
                            listOf(
                                arrayOf(
                                    StackTraceElement(boundary.owner, boundary.name, null, 1),
                                    StackTraceElement("com.vendor.lib.Shadow", "touch", null, 5),
                                    StackTraceElement("com.example.xr.App", "run", null, 10),
                                ),
                            ),
                    ),
                unattributed =
                    listOf(
                        UnattributedSyscallEvent("openat", UnattributedEventOrigin.TORN_OR_UNAVAILABLE, "/srv/torn"),
                        UnattributedSyscallEvent("openat", UnattributedEventOrigin.VIRTUAL_THREAD_UNSUPPORTED, "/srv/vt"),
                        UnattributedSyscallEvent("openat", UnattributedEventOrigin.AUXILIARY_MISMATCH, "/srv/aux"),
                        UnattributedSyscallEvent("openat", UnattributedEventOrigin.UNKNOWN, "/proc/self/stat"),
                        UnattributedSyscallEvent("openat", UnattributedEventOrigin.UNKNOWN, "/srv/secret/native-bypass.txt"),
                        UnattributedSyscallEvent("openat", UnattributedEventOrigin.UNKNOWN, "/tmp/evil.so"),
                        UnattributedSyscallEvent("openat", UnattributedEventOrigin.UNKNOWN, "/srv/plugins/backdoor.jar"),
                    ),
            )
        val profilePath = tempDir.resolve("xr-profile.json").also { Files.writeString(it, doc.toJson()) }
        val out = ByteArrayOutputStream()
        val exit =
            CorridorXrayCommand.execute(
                listOf(
                    "--profile",
                    profilePath.toString(),
                    "--pin-jar",
                    "app=$appJar",
                    "--pin-jar",
                    "dep=$depJar",
                    "--app-role",
                    "app",
                    "--fail-on-native-bypass",
                    "--json",
                ),
                stderr = PrintStream(out, true, StandardCharsets.UTF_8),
            )
        assertEquals(1, exit)
        val json = out.toString(StandardCharsets.UTF_8)
        assertTrue(json.contains("DEPENDENCY_SHADOW_IO"))
        assertTrue(json.contains("DEGRADED_TELEMETRY"))
        assertTrue(json.contains("VIRTUAL_THREAD_UNATTRIBUTED"))
        assertTrue(json.contains("AUXILIARY_MISMATCH"))
        assertTrue(json.contains("NATIVE_BYPASS_IO"))
        assertTrue(json.contains("/srv/secret/native-bypass.txt"))
        assertTrue(json.contains("/tmp/evil.so"))
        assertTrue(json.contains("/srv/plugins/backdoor.jar"))
        assertFalse(json.contains("/proc/self/stat"))
    }

    @Test
    fun `corridor-xray plan mode flags MULTI_CALLSITE_ALIASING with line numbers and preflight blockers`() {
        val classes = compileJava(
            "xr-alias",
            "com/example/alias/Aliaser.java",
            """
            package com.example.alias;
            import java.io.FileInputStream;
            import java.io.IOException;
            public class Aliaser {
                static { /* clinit */ }
                public static void call(String p) throws IOException {
                    open(p);
                    open(p);
                }
                public static void open(String p) throws IOException {
                    try (FileInputStream fis = new FileInputStream(p)) {
                        fis.read();
                    }
                }
            }
            """.trimIndent(),
        )
        val jar = writeJar("alias.jar", classes, listOf("com/example/alias/Aliaser.class"))
        val sha = LiveCorridorClassIndex.sha256File(jar)
        val entry = LiveCorridorFrame("com.example.alias.Aliaser", "call", "(Ljava/lang/String;)V")
        val plan =
            makePlan(
                entry,
                sha,
                listOf(
                    LiveCorridorEntry(
                        route = LiveCorridorRoute.FIS_OPEN0,
                        frames =
                            listOf(
                                LiveCorridorRoute.FIS_OPEN0.boundaryFrame(),
                                LiveCorridorFrame("java.io.FileInputStream", "open", "(Ljava/lang/String;)V"),
                                LiveCorridorFrame("java.io.FileInputStream", "<init>", "(Ljava/io/File;)V"),
                                LiveCorridorFrame("java.io.FileInputStream", "<init>", "(Ljava/lang/String;)V"),
                                LiveCorridorFrame("com.example.alias.Aliaser", "open", "(Ljava/lang/String;)V"),
                                entry,
                            ),
                        access = LiveCorridorAccess.READ,
                    ),
                ),
            )
        val planPath = tempDir.resolve("alias-plan.json").also { Files.writeString(it, plan.toJson()) }
        val err = ByteArrayOutputStream()
        val exit =
            CorridorXrayCommand.execute(
                listOf(
                    "--plan",
                    planPath.toString(),
                    "--pin-jar",
                    "app=$jar",
                    "--fail-on-aliasing",
                    "--json",
                ),
                stderr = PrintStream(err, true, StandardCharsets.UTF_8),
            )
        assertEquals(1, exit)
        val json = err.toString(StandardCharsets.UTF_8)
        assertTrue(json.contains("MULTI_CALLSITE_ALIASING"))
        assertTrue(json.contains("PREFLIGHT_CLINIT_BLOCKER"))
        assertTrue(json.contains("PREFLIGHT_LEGACY_JAVA_IO_NON_ASCII"))
    }

    private fun makePlan(
        entry: LiveCorridorFrame,
        sha: String,
        corridors: List<LiveCorridorEntry>,
    ): LiveCorridorPlan =
        LiveCorridorPlan(
            provenance = LiveCorridorProvenance("test", "test-note"),
            entry = entry,
            pinnedArtifacts = listOf(PinnedPlanArtifact("app", sha)),
            corridors = corridors,
        )

    private fun makeProfileDoc(
        stackProfile: Map<TraceEvent, List<Array<StackTraceElement>>>,
        unattributed: List<UnattributedSyscallEvent>,
        warnings: List<String> = emptyList(),
    ): ProfileDocument {
        val behavior =
            BillOfBehavior(
                opens = emptySet(),
                fsWritePaths = emptySet(),
                syscalls = setOf(Syscall.OPENAT),
                execs = emptySet(),
                connects = emptySet(),
                ioUringOps = emptySet(),
                stackProfile = stackProfile,
                unattributedEvents = unattributed,
            )
        val coverage =
            ProfilingCoverage(
                strategy = ProfileStrategy.USER_NOTIF,
                strategyReason = "test",
                processWide = true,
                ioUring = IoUringVisibility.UNSEEN,
                pathResolution = PathResolutionQuality.RESOLVED,
                stacks = StackAttribution.CAPTURED,
                droppedEvents = 0,
                drainComplete = true,
                environment = ProfileEnvironment("6.12.0", EbpfLoad.Available, 5, false),
                integrity = ProfileIntegrity(complete = warnings.isEmpty(), warnings = warnings),
            )
        return ProfileDocument.from(ProfilingResult(Unit, behavior, coverage))
    }

    private fun silentStream(): PrintStream = PrintStream(ByteArrayOutputStream(), true, StandardCharsets.UTF_8)

    private fun compileJava(
        tag: String,
        relativePath: String,
        source: String,
    ): Path {
        val srcDir = Files.createDirectories(tempDir.resolve("src-$tag"))
        val outDir = Files.createDirectories(tempDir.resolve("out-$tag"))
        val srcFile = srcDir.resolve(relativePath)
        Files.createDirectories(srcFile.parent)
        Files.writeString(srcFile, source)
        val javac = checkNotNull(ToolProvider.getSystemJavaCompiler())
        val rc = javac.run(null, null, null, "-g", "-d", outDir.toString(), srcFile.toString())
        assertEquals(0, rc, "javac failed for $relativePath")
        return outDir
    }

    private fun writeJar(
        name: String,
        classesDir: Path,
        entries: List<String>,
    ): Path {
        val jar = tempDir.resolve(name)
        JarOutputStream(Files.newOutputStream(jar)).use { jos ->
            for (rel in entries) {
                jos.putNextEntry(JarEntry(rel))
                jos.write(Files.readAllBytes(classesDir.resolve(rel)))
                jos.closeEntry()
            }
        }
        return jar
    }

    @Test
    fun `corridor-xray classifies unpinned, lambda, direct app, jdk module, and preflight reflection or virtual thread`() {
        val appClasses = compileJava(
            "xr-cov",
            "com/example/xrcov/App.java",
            """
            package com.example.xrcov;
            public class App {
                public static void run() throws Exception {
                    Class.forName("java.lang.String");
                    Thread.ofVirtual();
                    Runnable r = () -> {};
                    r.run();
                }
            }
            """.trimIndent(),
        )
        val appJar = writeJar("xr-cov.jar", appClasses, listOf("com/example/xrcov/App.class"))
        val ev = TraceEvent.Open(Tid(1), "openat", "/srv/data/f", 0L, 0)
        val boundary = LiveCorridorRoute.OPENAT0.boundaryFrame()
        val doc =
            makeProfileDoc(
                stackProfile =
                    mapOf(
                        ev to
                            listOf(
                                arrayOf(
                                    StackTraceElement(boundary.owner, boundary.name, null, 1),
                                    StackTraceElement("com.example.xrcov.App", "run", null, 5),
                                ),
                                arrayOf(
                                    StackTraceElement(boundary.owner, boundary.name, null, 1),
                                    StackTraceElement("com.example.Missing", "go", null, 2),
                                ),
                                arrayOf(
                                    StackTraceElement(boundary.owner, boundary.name, null, 1),
                                    StackTraceElement("com.example.App$\$Lambda$1", "accept", null, 2),
                                ),
                                arrayOf(
                                    StackTraceElement(boundary.owner, boundary.name, null, 1),
                                    StackTraceElement("java.net.http.HttpClient", "newHttpClient", null, 2),
                                ),
                                arrayOf(
                                    StackTraceElement(boundary.owner, boundary.name, null, 1),
                                ),
                            ),
                    ),
                unattributed = listOf(UnattributedSyscallEvent("openat", UnattributedEventOrigin.UNKNOWN, "/proc/self/stat")),
            )
        val report =
            CorridorXrayAnalyzer.auditProfile(
                document = doc,
                pinnedJars = listOf(PinnedJarSpec("app", appJar)),
                entryOwner = "com.example.xrcov.App",
                explicitAppRoles = emptySet(),
                includeJvmBaseline = true,
                gates = XrayGates(failOnNativeBypass = true),
            )
        assertTrue(report.gateTriggered)
        val kinds = report.findings.map { it.kind }.toSet()
        assertTrue(XrayFindingKind.DIRECT_APP_IO in kinds)
        assertTrue(XrayFindingKind.UNPINNED_CLASS_IO in kinds)
        assertTrue(XrayFindingKind.JDK_MODULE in kinds)
        assertTrue(XrayFindingKind.NATIVE_BYPASS_IO in kinds)
        val text = report.formatText()
        assertTrue(text.contains("FAILED"))
        assertTrue(text.contains("jars=app"))

        val preflight =
            CorridorXrayAnalyzer.auditPreflightEntry(
                entry = LiveCorridorFrame("com.example.xrcov.App", "run", "()V"),
                pinnedJars = listOf(PinnedJarSpec("app", appJar)),
            )
        val pfKinds = preflight.findings.map { it.kind }.toSet()
        assertTrue(XrayFindingKind.PREFLIGHT_REFLECTION_FRONTIER in pfKinds)
        assertTrue(XrayFindingKind.PREFLIGHT_VIRTUAL_THREAD_ADR003 in pfKinds)
        assertTrue(XrayFindingKind.PREFLIGHT_INVOKEDYNAMIC_FRONTIER in pfKinds)
        assertTrue(preflight.formatText().contains("OK"))
    }

    @Test
    fun `corridor-diff covers removed, added, prefix subsumption, and plan-vs-profile write flags`() {
        val entry = LiveCorridorFrame("com.example.App", "run", "()V")
        val f1 = listOf(LiveCorridorRoute.OPENAT0.boundaryFrame(), entry)
        val f2 = listOf(LiveCorridorRoute.OPEN0.boundaryFrame(), entry)
        val sha = "c".repeat(64)
        val base = makePlan(entry, sha, listOf(LiveCorridorEntry(LiveCorridorRoute.OPENAT0, f1, LiveCorridorAccess.READ)))
        val cand = makePlan(entry, sha, listOf(LiveCorridorEntry(LiveCorridorRoute.OPEN0, f2, LiveCorridorAccess.WRITE)))
        val diff = CorridorDiffAnalyzer.diffPlans(base, cand, CorridorDiffGates(failOnWriteAdditions = true))
        assertTrue(diff.gateTriggered)
        assertTrue(diff.findingsContains(CorridorDiffKind.ADDED))
        assertTrue(diff.findingsContains(CorridorDiffKind.REMOVED))
        assertTrue(diff.formatText().contains("FAILED"))
        assertTrue(diff.toJson().contains("\"gateTriggered\": true"))

        assertTrue(CorridorDiffAnalyzer.prefixSubsumes("logs/", "logs/a.log"))
        assertFalse(CorridorDiffAnalyzer.prefixSubsumes("logs", "logs/a.log"))
        assertTrue(CorridorDiffAnalyzer.prefixSetSubsumes(emptyList(), listOf("a/")))
        assertFalse(CorridorDiffAnalyzer.prefixSetSubsumes(listOf("a/"), emptyList()))
        assertTrue(CorridorDiffAnalyzer.prefixSetSubsumes(listOf("a/"), listOf("a/b")))

        val classes = compileJava("dp-cov", "com/example/dpc/App.java", "package com.example.dpc; public class App { public static void run() {} }")
        val jar = writeJar("dp-cov.jar", classes, listOf("com/example/dpc/App.class"))
        val e = LiveCorridorFrame("com.example.dpc.App", "run", "()V")
        val b = LiveCorridorRoute.OPENAT0.boundaryFrame()
        val readRoot = Files.createDirectories(tempDir.resolve("dp-r")).toRealPath()
        val writeRoot = Files.createDirectories(tempDir.resolve("dp-w")).toRealPath()
        val basePlan =
            makePlan(
                e,
                LiveCorridorClassIndex.sha256File(jar),
                listOf(LiveCorridorEntry(LiveCorridorRoute.OPENAT0, listOf(b, e), LiveCorridorAccess.READ, listOf("ok/"))),
            )
        val okOpen = TraceEvent.Open(Tid(1), "openat", readRoot.resolve("ok/file.txt").toString(), 0L, 0)
        val appendOpen = TraceEvent.Open(Tid(1), "openat", writeRoot.resolve("a.log").toString(), 0x401L, 0)
        val writeOpen = TraceEvent.Open(Tid(1), "openat", writeRoot.resolve("b.log").toString(), 0x241L, 0)
        val outOfRootOpen = TraceEvent.Open(Tid(1), "openat", "/outside/x", 0L, 0)
        val trace = arrayOf(StackTraceElement(b.owner, b.name, null, 1), StackTraceElement(e.owner, e.name, null, 2))
        val newTrace = arrayOf(StackTraceElement(b.owner, b.name, null, 1), StackTraceElement("com.example.dpc.Extra", "m", null, 3), StackTraceElement(e.owner, e.name, null, 2))
        val doc =
            makeProfileDoc(
                stackProfile =
                    mapOf(
                        okOpen to listOf(trace),
                        appendOpen to listOf(trace),
                        writeOpen to listOf(trace),
                        outOfRootOpen to listOf(trace, newTrace),
                    ),
                unattributed = emptyList(),
            )
        val profReport =
            CorridorDiffAnalyzer.diffPlanVsProfile(
                baseline = basePlan,
                document = doc,
                pinnedJars = listOf(PinnedJarSpec("app", jar)),
                readRoot = readRoot,
                writeRoot = writeRoot,
                gates = CorridorDiffGates(failOnExpansion = true),
            )
        assertTrue(profReport.gateTriggered)
        assertTrue(profReport.findingsContains(CorridorDiffKind.UNCHANGED))
        assertTrue(profReport.findingsContains(CorridorDiffKind.SCOPE_WIDENED))
        assertTrue(profReport.findingsContains(CorridorDiffKind.ADDED))
    }

    private fun CorridorDiffReport.findingsContains(kind: CorridorDiffKind): Boolean = items.any { it.kind == kind }
}
