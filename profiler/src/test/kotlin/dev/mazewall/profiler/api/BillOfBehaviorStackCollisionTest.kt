@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.profiler.api

import dev.mazewall.enforcer.api.execution.LiveCorridorFrame
import dev.mazewall.platform.lifecycle.Tid
import dev.mazewall.platform.syscall.Syscall
import dev.mazewall.profiler.compiler.LiveCorridorExportOptions
import dev.mazewall.profiler.compiler.LiveCorridorExportResult
import dev.mazewall.profiler.compiler.LiveCorridorPlanExporter
import dev.mazewall.profiler.compiler.PinnedJarSpec
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream
import javax.tools.ToolProvider
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertTrue

class BillOfBehaviorStackCollisionTest {
    @TempDir
    lateinit var tempDir: Path

    @Test
    fun `same-depth overloaded methods opening identical path and flags preserve both stackFrameDetails across json roundtrip`() {
        val dataDir = Files.createDirectories(tempDir.resolve("data")).toRealPath()
        val targetFile = Files.writeString(dataDir.resolve("shared.txt"), "ok").toRealPath()
        val workloadJar = compileOverloadJar(tempDir)

        val descriptorA = "(Ljava/nio/file/Path;)Ljava/lang/String;"
        val descriptorB = "(Ljava/nio/file/Path;I)Ljava/lang/String;"
        val stackKeysA =
            listOf(
                "sun.nio.fs.UnixNativeDispatcher.openat0(IJII)I@-1",
                "OverloadApp.openShared$descriptorA@5",
                "OverloadApp.run([Ljava/lang/String;)V@10",
            )
        val stackKeysB =
            listOf(
                "sun.nio.fs.UnixNativeDispatcher.openat0(IJII)I@-1",
                "OverloadApp.openShared$descriptorB@12",
                "OverloadApp.run([Ljava/lang/String;)V@24",
            )

        val eventA =
            TraceEvent
                .Open(
                    tid = Tid(10),
                    syscallName = "OPENAT",
                    path = targetFile.toString(),
                    flags = 0L,
                    mode = 0,
                    stackTrace = stackKeysA,
                    openFlagsEvidence = OpenFlagsEvidence.Complete(0L),
                ).also {
                    it.stackFrameDetails =
                        listOf(
                            StackFrameDetail(descriptor = "(IJII)I", bci = null),
                            StackFrameDetail(descriptor = descriptorA, bci = 5L),
                            StackFrameDetail(descriptor = "([Ljava/lang/String;)V", bci = 10L),
                        )
                }
        val eventB =
            TraceEvent
                .Open(
                    tid = Tid(11),
                    syscallName = "OPENAT",
                    path = targetFile.toString(),
                    flags = 0L,
                    mode = 0,
                    stackTrace = stackKeysB,
                    openFlagsEvidence = OpenFlagsEvidence.Complete(0L),
                ).also {
                    it.stackFrameDetails =
                        listOf(
                            StackFrameDetail(descriptor = "(IJII)I", bci = null),
                            StackFrameDetail(descriptor = descriptorB, bci = 12L),
                            StackFrameDetail(descriptor = "([Ljava/lang/String;)V", bci = 24L),
                        )
                }

        val framesA =
            arrayOf(
                StackTraceElement("sun.nio.fs.UnixNativeDispatcher", "openat0", null, -2),
                StackTraceElement("OverloadApp", "openShared", "OverloadApp.java", 10),
                StackTraceElement("OverloadApp", "run", "OverloadApp.java", 5),
            )
        val framesB =
            arrayOf(
                StackTraceElement("sun.nio.fs.UnixNativeDispatcher", "openat0", null, -2),
                StackTraceElement("OverloadApp", "openShared", "OverloadApp.java", 15),
                StackTraceElement("OverloadApp", "run", "OverloadApp.java", 6),
            )

        val bob =
            BillOfBehavior.withEvidence(
                opens = setOf(targetFile.toString()),
                syscalls = setOf(Syscall.OPENAT),
                stackProfile = mapOf(eventA to listOf(framesA), eventB to listOf(framesB)),
            )
        assertEquals(2, bob.stackProfile.size, "in-memory stackProfile must retain both distinct overloaded stacks")

        val coverage =
            ProfilingCoverage.inferSubprocess(
                strategyReason = "unit-test",
                observations = emptyList(),
                droppedEvents = 0,
                drainComplete = true,
                environment = ProfileEnvironment("6.8.0", EbpfLoad.Denied("unit-test"), ioUringDisabled = true),
                stacks = StackAttribution.CAPTURED,
            )
        val json = ProfileDocument.from(ProfilingResult(Unit, bob, bob.stackProfile, coverage, emptyList())).toJson()
        val decoded = ProfileDocument.fromJson(json)
        assertEquals(2, decoded.behavior.stackProfile.size, "JSON round-trip must preserve both overloaded stack entries")

        val decodedDescriptors =
            decoded.behavior.stackProfile.keys
                .mapNotNull { it.stackFrameDetails?.getOrNull(1)?.descriptor }
                .toSet()
        assertEquals(setOf(descriptorA, descriptorB), decodedDescriptors)

        val export =
            LiveCorridorPlanExporter.export(
                document = decoded,
                options =
                    LiveCorridorExportOptions(
                        entry = LiveCorridorFrame.parse("OverloadApp#run([Ljava/lang/String;)V"),
                        pinnedJars = listOf(PinnedJarSpec("app", workloadJar)),
                        readRoot = dataDir,
                    ),
            )
        val success = assertIs<LiveCorridorExportResult.Success>(export)
        assertTrue(success.plan.corridors.isNotEmpty())
        val framesInPlan =
            success.plan.corridors
                .flatMap { it.frames }
                .map { "${it.owner}#${it.name}${it.descriptor}" }
                .toSet()
        assertTrue(framesInPlan.contains("OverloadApp#openShared$descriptorA"), "missing overload A in $framesInPlan")
        assertTrue(framesInPlan.contains("OverloadApp#openShared$descriptorB"), "missing overload B in $framesInPlan")
    }

    private fun compileOverloadJar(workDir: Path): Path {
        val srcDir = Files.createDirectories(workDir.resolve("src"))
        val outDir = Files.createDirectories(workDir.resolve("classes"))
        val source = srcDir.resolve("OverloadApp.java")
        Files.writeString(
            source,
            """
            import java.io.IOException;
            import java.nio.file.Files;
            import java.nio.file.Path;

            public final class OverloadApp {
                public static void run(String[] args) throws IOException {
                    Path p = Path.of(args[0]);
                    openShared(p);
                    openShared(p, 1);
                }

                public static String openShared(Path p) throws IOException {
                    return Files.readString(p);
                }

                public static String openShared(Path p, int ignored) throws IOException {
                    return Files.readString(p);
                }
            }
            """.trimIndent(),
        )
        val compiler = ToolProvider.getSystemJavaCompiler() ?: error("JDK compiler required")
        val rc = compiler.run(null, null, null, "-d", outDir.toString(), source.toString())
        check(rc == 0) { "javac failed with exit code $rc" }

        val jarPath = workDir.resolve("overload-app.jar")
        JarOutputStream(Files.newOutputStream(jarPath)).use { jar ->
            Files.walk(outDir).use { paths ->
                paths
                    .filter { Files.isRegularFile(it) }
                    .forEach { file ->
                        val entryName = outDir.relativize(file).toString().replace('\\', '/')
                        jar.putNextEntry(JarEntry(entryName))
                        Files.copy(file, jar)
                        jar.closeEntry()
                    }
            }
        }
        return jarPath
    }
}
