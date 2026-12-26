@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.profiler.compiler

import io.mazewall.enforcer.api.execution.LiveCorridorFrame
import io.mazewall.enforcer.api.execution.LiveCorridorPlan
import io.mazewall.enforcer.api.execution.LiveCorridorRoute
import io.mazewall.platform.lifecycle.Tid
import io.mazewall.platform.syscall.Syscall
import io.mazewall.profiler.api.BillOfBehavior
import io.mazewall.profiler.api.EbpfLoad
import io.mazewall.profiler.api.IncompleteProfileException
import io.mazewall.profiler.api.ProfileDocument
import io.mazewall.profiler.api.ProfileEnvironment
import io.mazewall.profiler.api.ProfileIntegrity
import io.mazewall.profiler.api.ProfileStrategy
import io.mazewall.profiler.api.ProfilingCoverage
import io.mazewall.profiler.api.ProfilingResult
import io.mazewall.profiler.api.StackAttribution
import io.mazewall.profiler.api.StackFrameDetail
import io.mazewall.profiler.api.TraceEvent
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream
import javax.tools.ToolProvider
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertTrue

class LiveCorridorPlanExporterTest {
    @TempDir
    lateinit var tempDir: Path

    @Test
    fun `exports USER_NOTIF profile with null descriptors including single-target bridge and trims worker tail`() {
        val appJar = compileFixtureJar()
        val entry = LiveCorridorPlanExporter.parseCorridorEntry("com.example.corridor.FixtureApp#readSecret(Ljava/nio/file/Path;)[B")
        val open0Trace =
            arrayOf(
                StackTraceElement("sun.nio.fs.UnixNativeDispatcher", "open0", "UnixNativeDispatcher.java", -2),
                StackTraceElement("sun.nio.fs.UnixNativeDispatcher", "open", "UnixNativeDispatcher.java", 101),
                StackTraceElement("sun.nio.fs.UnixChannelFactory", "open", "UnixChannelFactory.java", 258),
                StackTraceElement("sun.nio.fs.UnixChannelFactory", "newFileChannel", "UnixChannelFactory.java", 162),
                StackTraceElement("sun.nio.fs.UnixFileSystemProvider", "newByteChannel", "UnixFileSystemProvider.java", 214),
                StackTraceElement("java.nio.file.Files", "newByteChannel", "Files.java", 357),
                StackTraceElement("java.nio.file.Files", "readAllBytes", "Files.java", 3288),
                StackTraceElement("com.example.corridor.FixtureApp", "readSecret", "FixtureApp.java", 9),
                StackTraceElement("io.mazewall.enforcer.internal.execution.OwnedInvocation", "run", "OwnedInvocation.kt", 1),
            )
        val openat0BridgeTrace =
            arrayOf(
                StackTraceElement("sun.nio.fs.UnixNativeDispatcher", "openat0", "UnixNativeDispatcher.java", -2),
                StackTraceElement("sun.nio.fs.UnixNativeDispatcher", "openat", "UnixNativeDispatcher.java", 115),
                StackTraceElement("sun.nio.fs.UnixChannelFactory", "open", "UnixChannelFactory.java", 258),
                StackTraceElement("sun.nio.fs.UnixChannelFactory", "newFileChannel", "UnixChannelFactory.java", 162),
                StackTraceElement("sun.nio.fs.UnixSecureDirectoryStream", "newByteChannel", "UnixSecureDirectoryStream.java", 120),
                StackTraceElement("sun.nio.fs.UnixSecureDirectoryStream", "newByteChannel", "UnixSecureDirectoryStream.java", 65),
                StackTraceElement("com.example.corridor.FixtureApp", "readSecret", "FixtureApp.java", 10),
                StackTraceElement("java.lang.Thread", "run", "Thread.java", 1500),
            )
        val openEvent = TraceEvent.Open(Tid(1), "OPENAT", "/srv/secrets/a.txt", 0L, 0)
        val openAtEvent = TraceEvent.Open(Tid(2), "OPENAT", "/srv/secrets/b.txt", 0L, 0)
        val behavior =
            BillOfBehavior(
                opens = setOf("/srv/secrets/a.txt", "/srv/secrets/b.txt"),
                syscalls = setOf(Syscall.OPENAT),
                stackProfile =
                    linkedMapOf(
                        openEvent to listOf(open0Trace),
                        openAtEvent to listOf(openat0BridgeTrace),
                    ),
            )
        val document =
            ProfileDocument.fromJson(
                ProfilingResult(Unit, behavior, behavior.stackProfile, incompleteCoverage(ProfileStrategy.USER_NOTIF)).toProfileDocumentJson(),
            )
        val result =
            LiveCorridorPlanExporter.export(
                document,
                LiveCorridorExportOptions(
                    entry = entry,
                    pinnedJars = listOf(PinnedJarSpec("app", appJar)),
                    readRoot = Path.of("/srv/secrets"),
                ),
            )
        val success = assertIs<LiveCorridorExportResult.Success>(result)
        assertEquals("profiler-usernotif-seed", success.plan.provenance.source)
        assertEquals(2, success.plan.corridors.size)
        assertTrue(success.plan.corridors.any { it.route == LiveCorridorRoute.OPEN0 })
        assertTrue(success.plan.corridors.any { it.route == LiveCorridorRoute.OPENAT0 })
        assertTrue(success.plan.corridors.all { it.frames.last() == entry })
        val bridgeReview = success.review.corridors.single { it.route == LiveCorridorRoute.OPENAT0 }
        assertTrue(bridgeReview.frames.any { it.isBridge && it.frame.owner == "sun.nio.fs.UnixSecureDirectoryStream" })
        val reviewed = LiveCorridorPlan.loadReviewed(success.planJson, success.planSha256)
        assertEquals(success.planSha256, reviewed.documentSha256)
        assertTrue(success.review.formatReviewReport(success.planSha256).contains("OBSERVATIONAL SEED"))
    }

    @Test
    fun `exports EBPF profile with explicit descriptors while keeping toPolicy failing closed`() {
        val appJar = compileFixtureJar()
        val entry = LiveCorridorPlanExporter.parseCorridorEntry("com.example.corridor.FixtureApp#readSecret(Ljava/nio/file/Path;)[B")
        val trace =
            arrayOf(
                StackTraceElement("sun.nio.fs.UnixNativeDispatcher", "open0", "UnixNativeDispatcher.java", -2),
                StackTraceElement("sun.nio.fs.UnixNativeDispatcher", "open", "UnixNativeDispatcher.java", 101),
                StackTraceElement("java.nio.file.Files", "readAllBytes", "Files.java", 3288),
                StackTraceElement("com.example.corridor.FixtureApp", "readSecret", "FixtureApp.java", 9),
            )
        val event = TraceEvent.Open(Tid(9), "OPENAT", "/srv/data/token", 0L, 0)
        event.stackFrameDetails =
            listOf(
                StackFrameDetail("(JII)I", null),
                StackFrameDetail("(Lsun/nio/fs/UnixPath;II)I", 12L),
                StackFrameDetail("(Ljava/nio/file/Path;)[B", 4L),
                StackFrameDetail("(Ljava/nio/file/Path;)[B", 2L),
            )
        val behavior =
            BillOfBehavior(
                opens = setOf("/srv/data/token"),
                syscalls = setOf(Syscall.OPENAT),
                stackProfile = mapOf(event to listOf(trace)),
            )
        val document =
            ProfileDocument.fromJson(
                ProfilingResult(Unit, behavior, behavior.stackProfile, incompleteCoverage(ProfileStrategy.EBPF)).toProfileDocumentJson(),
            )
        assertFailsWith<IncompleteProfileException> {
            document.behavior.toPolicy(coverage = document.coverage)
        }
        val success =
            assertIs<LiveCorridorExportResult.Success>(
                LiveCorridorPlanExporter.export(
                    document,
                    LiveCorridorExportOptions(entry = entry, pinnedJars = listOf(PinnedJarSpec("app", appJar))),
                ),
            )
        assertEquals("jvmti-ebpf-seed", success.plan.provenance.source)
        assertTrue(
            success.plan.provenance.policyEligibilityNote
                .contains("policy_eligibility=false"),
        )
        assertTrue(success.review.formatReviewReport(success.planSha256).contains("UNTRUSTED OBSERVATIONAL SEED"))
    }

    @Test
    fun `rejects unpinned forbidden outside-root and ambiguous overload candidates deterministically`() {
        val appJar = compileFixtureJar()
        val entry = LiveCorridorPlanExporter.parseCorridorEntry("com.example.corridor.FixtureApp#readSecret(Ljava/nio/file/Path;)[B")
        val unpinned =
            arrayOf(
                StackTraceElement("sun.nio.fs.UnixNativeDispatcher", "open0", "UnixNativeDispatcher.java", -2),
                StackTraceElement("com.evil.Unpinned", "open", "Unpinned.java", 1),
                StackTraceElement("com.example.corridor.FixtureApp", "readSecret", "FixtureApp.java", 9),
            )
        val forbiddenInvoke =
            arrayOf(
                StackTraceElement("sun.nio.fs.UnixNativeDispatcher", "open0", "UnixNativeDispatcher.java", -2),
                StackTraceElement("java.lang.invoke.MethodHandle", "invokeExact", "MethodHandle.java", 580),
                StackTraceElement("com.example.corridor.FixtureApp", "readSecret", "FixtureApp.java", 9),
            )
        val forbiddenUnsafe =
            arrayOf(
                StackTraceElement("sun.nio.fs.UnixNativeDispatcher", "open0", "UnixNativeDispatcher.java", -2),
                StackTraceElement("sun.misc.Unsafe", "getInt", "Unsafe.java", 1),
                StackTraceElement("com.example.corridor.FixtureApp", "readSecret", "FixtureApp.java", 9),
            )
        val forbiddenClinit =
            arrayOf(
                StackTraceElement("sun.nio.fs.UnixNativeDispatcher", "open0", "UnixNativeDispatcher.java", -2),
                StackTraceElement("com.example.corridor.FixtureApp", "<clinit>", "FixtureApp.java", 1),
                StackTraceElement("com.example.corridor.FixtureApp", "readSecret", "FixtureApp.java", 9),
            )
        val forbiddenLambda =
            arrayOf(
                StackTraceElement("sun.nio.fs.UnixNativeDispatcher", "open0", "UnixNativeDispatcher.java", -2),
                StackTraceElement("com.example.corridor.FixtureApp$\$Lambda/0x1", "run", null, -1),
                StackTraceElement("com.example.corridor.FixtureApp", "readSecret", "FixtureApp.java", 9),
            )
        val ambiguousOverload =
            arrayOf(
                StackTraceElement("sun.nio.fs.UnixNativeDispatcher", "open0", "UnixNativeDispatcher.java", -2),
                StackTraceElement("com.example.corridor.FixtureApp", "helper", "FixtureApp.java", -1),
                StackTraceElement("com.example.corridor.FixtureApp", "readSecret", "FixtureApp.java", 9),
            )
        val wrongRoot = TraceEvent.Open(Tid(1), "OPENAT", "/etc/passwd", 0L, 0)
        val validRoot = TraceEvent.Open(Tid(2), "OPENAT", "/srv/allowed/file", 0L, 0)
        val behavior =
            BillOfBehavior(
                opens = setOf("/etc/passwd", "/srv/allowed/file"),
                syscalls = setOf(Syscall.OPENAT),
                stackProfile =
                    linkedMapOf(
                        wrongRoot to listOf(ambiguousOverload),
                        validRoot to listOf(unpinned, forbiddenInvoke, forbiddenUnsafe, forbiddenClinit, forbiddenLambda, ambiguousOverload),
                    ),
            )
        val document =
            ProfileDocument.fromJson(
                ProfilingResult(Unit, behavior, behavior.stackProfile, incompleteCoverage(ProfileStrategy.EBPF)).toProfileDocumentJson(),
            )
        val result =
            LiveCorridorPlanExporter.export(
                document,
                LiveCorridorExportOptions(
                    entry = entry,
                    pinnedJars = listOf(PinnedJarSpec("app", appJar)),
                    readRoot = Path.of("/srv/allowed"),
                ),
            )
        val rejected = assertIs<LiveCorridorExportResult.NoEligibleCorridors>(result)
        assertTrue(rejected.review.skipped.any { it.reason.contains("readRoot") })
        assertTrue(rejected.review.skipped.any { it.reason.contains("Unpinned class") })
        assertTrue(rejected.review.skipped.any { it.reason.contains("Forbidden frame owner") })
        assertTrue(rejected.review.skipped.any { it.reason.contains("<clinit>") })
        assertTrue(rejected.review.skipped.any { it.reason.contains("lambda") })
        assertTrue(rejected.review.skipped.any { it.reason.contains("uniquely resolve descriptor") })
    }

    @Test
    fun `export produces byte-identical JSON regardless of input event order`() {
        val appJar = compileFixtureJar()
        val entry = LiveCorridorFrame("com.example.corridor.FixtureApp", "readSecret", "(Ljava/nio/file/Path;)[B")
        val open0Trace =
            arrayOf(
                StackTraceElement("sun.nio.fs.UnixNativeDispatcher", "open0", "UnixNativeDispatcher.java", -2),
                StackTraceElement("java.nio.file.Files", "readAllBytes", "Files.java", 3288),
                StackTraceElement("com.example.corridor.FixtureApp", "readSecret", "FixtureApp.java", 9),
            )
        val openat0Trace =
            arrayOf(
                StackTraceElement("sun.nio.fs.UnixNativeDispatcher", "openat0", "UnixNativeDispatcher.java", -2),
                StackTraceElement("java.nio.file.Files", "readAllBytes", "Files.java", 3288),
                StackTraceElement("com.example.corridor.FixtureApp", "readSecret", "FixtureApp.java", 9),
            )
        val e1 = TraceEvent.Open(Tid(1), "OPENAT", "/srv/a", 0L, 0)
        val e2 = TraceEvent.Open(Tid(2), "OPENAT", "/srv/b", 0L, 0)
        val docA =
            ProfileDocument.fromJson(
                ProfilingResult(
                    Unit,
                    BillOfBehavior(opens = setOf("/srv/a", "/srv/b"), syscalls = setOf(Syscall.OPENAT), stackProfile = linkedMapOf(e1 to listOf(open0Trace), e2 to listOf(openat0Trace))),
                    linkedMapOf(e1 to listOf(open0Trace), e2 to listOf(openat0Trace)),
                    incompleteCoverage(ProfileStrategy.USER_NOTIF),
                ).toProfileDocumentJson(),
            )
        val docB =
            ProfileDocument.fromJson(
                ProfilingResult(
                    Unit,
                    BillOfBehavior(opens = setOf("/srv/b", "/srv/a"), syscalls = setOf(Syscall.OPENAT), stackProfile = linkedMapOf(e2 to listOf(openat0Trace), e1 to listOf(open0Trace))),
                    linkedMapOf(e2 to listOf(openat0Trace), e1 to listOf(open0Trace)),
                    incompleteCoverage(ProfileStrategy.USER_NOTIF),
                ).toProfileDocumentJson(),
            )
        val opts = LiveCorridorExportOptions(entry = entry, pinnedJars = listOf(PinnedJarSpec("app", appJar)))
        val resA = assertIs<LiveCorridorExportResult.Success>(LiveCorridorPlanExporter.export(docA, opts))
        val resB = assertIs<LiveCorridorExportResult.Success>(LiveCorridorPlanExporter.export(docB, opts))
        assertEquals(resA.planJson, resB.planJson)
        assertEquals(resA.planSha256, resB.planSha256)
    }

    @Test
    fun `public experimental ProfileDocument toLiveCorridorPlanJson exports plan and rejects empty corridors`() {
        val appJar = compileFixtureJar()
        val entry = LiveCorridorFrame.parse("com.example.corridor.FixtureApp#readSecret(Ljava/nio/file/Path;)[B")
        val trace =
            arrayOf(
                StackTraceElement("sun.nio.fs.UnixNativeDispatcher", "open0", "UnixNativeDispatcher.java", -2),
                StackTraceElement("java.nio.file.Files", "readAllBytes", "Files.java", 3288),
                StackTraceElement("com.example.corridor.FixtureApp", "readSecret", "FixtureApp.java", 9),
            )
        val openEvent = TraceEvent.Open(Tid(5), "OPENAT", "/srv/secrets/token", 0L, 0)
        val openAt2Event = TraceEvent.Open(Tid(6), "OPENAT2", "/srv/secrets/other", 0L, 0)
        val behavior =
            BillOfBehavior(
                opens = setOf("/srv/secrets/token", "/srv/secrets/other"),
                syscalls = setOf(Syscall.OPENAT, Syscall.OPENAT2),
                stackProfile = linkedMapOf(openEvent to listOf(trace), openAt2Event to listOf(trace)),
            )
        val doc =
            ProfileDocument.fromJson(
                ProfilingResult(Unit, behavior, behavior.stackProfile, incompleteCoverage(ProfileStrategy.EBPF)).toProfileDocumentJson(),
            )
        val exported =
            assertIs<LiveCorridorExportResult.Success>(
                LiveCorridorPlanExporter.export(
                    doc,
                    LiveCorridorExportOptions(entry = entry, pinnedJars = listOf(PinnedJarSpec("app", appJar)), readRoot = Path.of("/srv/secrets")),
                ),
            )
        assertEquals(setOf("OPENAT2"), exported.review.unmediatedSyscalls)
        assertTrue(exported.review.formatReviewReport(exported.planSha256).contains("unmediated_by_live_corridor (1):"))
        val json = doc.toLiveCorridorPlanJson(entry = entry, pinnedJars = mapOf("app" to appJar), readRoot = Path.of("/srv/secrets"))
        val parsed = LiveCorridorPlan.fromJson(json)
        assertEquals(1, parsed.corridors.size)
        assertEquals("jvmti-ebpf-seed", parsed.provenance.source)
        assertFailsWith<IncompleteProfileException> {
            doc.behavior.toPolicy(coverage = doc.coverage)
        }
        assertFailsWith<IllegalArgumentException> {
            doc.toLiveCorridorPlanJson(entry = entry, pinnedJars = mapOf("app" to appJar), readRoot = Path.of("/srv/other"))
        }
    }

    private fun incompleteCoverage(strategy: ProfileStrategy): ProfilingCoverage =
        ProfilingCoverage(
            strategy = strategy,
            strategyReason = "test observational capture",
            processWide = true,
            ioUring = io.mazewall.profiler.api.IoUringVisibility.UNSEEN,
            pathResolution = io.mazewall.profiler.api.PathResolutionQuality.RESOLVED,
            stacks = StackAttribution.CAPTURED,
            droppedEvents = 0,
            drainComplete = false,
            environment = ProfileEnvironment("test", EbpfLoad.Denied("test")),
            integrity = ProfileIntegrity(complete = false, warnings = listOf("observational")),
        )

    private fun compileFixtureJar(): Path {
        val srcRoot = tempDir.resolve("src")
        val classesRoot = tempDir.resolve("classes")
        val pkgDir = srcRoot.resolve("com/example/corridor")
        Files.createDirectories(pkgDir)
        Files.createDirectories(classesRoot)
        val sourceFile = pkgDir.resolve("FixtureApp.java")
        Files.writeString(
            sourceFile,
            """
            package com.example.corridor;
            import java.io.IOException;
            import java.nio.file.Files;
            import java.nio.file.Path;
            public final class FixtureApp {
                public byte[] readSecret(Path p) throws IOException {
                    return Files.readAllBytes(p);
                }
                public byte[] helper(Path p) throws IOException {
                    return Files.readAllBytes(p);
                }
                public byte[] helper(String name) throws IOException {
                    return Files.readAllBytes(Path.of(name));
                }
            }
            """.trimIndent(),
        )
        val compiler = requireNotNull(ToolProvider.getSystemJavaCompiler()) { "JDK compiler required" }
        val exitCode = compiler.run(null, null, null, "-g", "-d", classesRoot.toString(), sourceFile.toString())
        assertEquals(0, exitCode, "Fixture compilation failed")
        val jarPath = tempDir.resolve("fixture-app.jar")
        JarOutputStream(Files.newOutputStream(jarPath)).use { jar ->
            val classRel = "com/example/corridor/FixtureApp.class"
            jar.putNextEntry(JarEntry(classRel))
            jar.write(Files.readAllBytes(classesRoot.resolve(classRel)))
            jar.closeEntry()
        }
        return jarPath
    }
}
