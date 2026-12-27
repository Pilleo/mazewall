@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.profiler.jvmtiebpf

import io.mazewall.enforcer.api.execution.LiveCorridorFrame
import io.mazewall.profiler.api.ProfileDocument
import io.mazewall.profiler.compiler.LiveCorridorExportOptions
import io.mazewall.profiler.compiler.LiveCorridorExportResult
import io.mazewall.profiler.compiler.LiveCorridorPlanExporter
import io.mazewall.profiler.compiler.PinnedJarSpec
import io.mazewall.profiler.jvmtiebpf.agent.JvmtiUserNotifProfiler
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream
import javax.tools.ToolProvider
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertTrue

class JvmtiStackSlotUserNotifIntegrationTest {
    @TempDir
    lateinit var tempDir: Path

    @Test
    fun `unprivileged hybrid captures platform exact frames, unknown FFM openat, and virtual thread unsupported`() {
        val agentSo = resolveStackSlotAgent()
        assumeTrue(Files.isRegularFile(agentSo), "libmazewall_stack_slot.so not found at $agentSo")

        val dataDir = Files.createDirectories(tempDir.resolve("data")).toRealPath()
        val allowedFile = Files.writeString(dataDir.resolve("allowed.txt"), "allowed-ok")
        val rawFile = Files.writeString(dataDir.resolve("raw-ffm.txt"), "raw-ok")
        val vthreadFile = Files.writeString(dataDir.resolve("vthread.txt"), "vthread-ok")

        val workloadJar = compileWorkloadJar(tempDir)
        val javaBin =
            Path
                .of(System.getProperty("java.home"), "bin", "java")
                .toAbsolutePath()
                .normalize()
                .toString()

        val result =
            JvmtiUserNotifProfiler.run(
                agentLibrary = agentSo,
                command =
                    listOf(
                        javaBin,
                        "--enable-native-access=ALL-UNNAMED",
                        "-cp",
                        workloadJar.toString(),
                        "StackSlotWorkload",
                        allowedFile.toString(),
                        rawFile.toString(),
                        vthreadFile.toString(),
                    ),
            )

        assertEquals(0, result.value, "workload must exit 0; warnings=${result.coverage.warnings}")
        assertTrue(result.coverage.complete, "expected complete kernel coverage; warnings=${result.coverage.warnings}")

        val opens = result.behavior.opens
        assertTrue(allowedFile.toString() in opens, "expected allowedFile in opens=$opens")
        assertTrue(rawFile.toString() in opens, "expected rawFile (unhooked FFM openat) in opens=$opens")
        assertTrue(vthreadFile.toString() in opens, "expected vthreadFile (virtual thread) in opens=$opens")

        val originLine =
            result.coverage.warnings.firstOrNull { it.startsWith("stack_origin_counts=") }
                ?: error("missing stack_origin_counts diagnostic in warnings=${result.coverage.warnings}")
        val counts = parseOriginCounts(originLine)
        assertTrue((counts["captured"] ?: 0) > 0, "expected captured > 0 in $originLine")
        assertTrue((counts["unknown"] ?: 0) > 0, "expected unknown > 0 (FFM openat) in $originLine")
        assertTrue(
            (counts["virtual_thread_unsupported"] ?: 0) > 0,
            "expected virtual_thread_unsupported > 0 in $originLine",
        )

        val document = ProfileDocument.from(result)
        val rawStacks =
            document.behavior.stackProfile.entries
                .filter { (event, _) -> rawFile.toString() in event.paths }
        assertTrue(rawStacks.isEmpty(), "raw FFM openat must not carry stale Java stack frames: $rawStacks")

        val vthreadStacks =
            document.behavior.stackProfile.entries
                .filter { (event, _) -> vthreadFile.toString() in event.paths }
        assertTrue(vthreadStacks.isEmpty(), "virtual thread open must not leak carrier stack frames: $vthreadStacks")

        val allowedEntry =
            document.behavior.stackProfile.entries
                .firstOrNull { (event, traces) ->
                    allowedFile.toString() in event.paths &&
                        traces.any { frames ->
                            frames.any { it.className == "StackSlotWorkload" && it.methodName == "readAllowed" }
                        }
                } ?: error("expected exact StackSlotWorkload.readAllowed frame for allowedFile")

        val details = allowedEntry.key.stackFrameDetails
        val trace = allowedEntry.value.first()
        val readAllowedIdx = trace.indexOfFirst { it.className == "StackSlotWorkload" && it.methodName == "readAllowed" }
        assertTrue(readAllowedIdx >= 0)
        assertEquals("(Ljava/nio/file/Path;)Ljava/lang/String;", details?.getOrNull(readAllowedIdx)?.descriptor)
        assertTrue((details?.getOrNull(readAllowedIdx)?.bci ?: -1L) >= 0L)

        val runIdx = trace.indexOfFirst { it.className == "StackSlotWorkload" && it.methodName == "run" }
        assertTrue(runIdx >= 0)
        assertEquals("([Ljava/lang/String;)V", details?.getOrNull(runIdx)?.descriptor)
        assertFalse(result.coverage.warnings.none { it.contains("untrusted tracee memory") })

        val export =
            LiveCorridorPlanExporter.export(
                document = document,
                options =
                    LiveCorridorExportOptions(
                        entry = LiveCorridorFrame.parse("StackSlotWorkload#run([Ljava/lang/String;)V"),
                        pinnedJars = listOf(PinnedJarSpec("app", workloadJar)),
                        readRoot = dataDir,
                    ),
            )
        val success = assertIs<LiveCorridorExportResult.Success>(export)
        assertTrue(success.plan.corridors.isNotEmpty(), "expected exported corridor for allowedFile")
    }

    private fun parseOriginCounts(line: String): Map<String, Int> =
        line
            .removePrefix("stack_origin_counts=")
            .split(',')
            .associate { pair ->
                val (k, v) = pair.split(':')
                k to v.toInt()
            }

    private fun resolveStackSlotAgent(): Path {
        val explicit = System.getProperty("tier.e.stackSlotAgent")
        if (!explicit.isNullOrBlank()) return Path.of(explicit).toAbsolutePath().normalize()
        val candidates =
            listOf(
                Path.of("native/build/libmazewall_stack_slot.so"),
                Path.of("profiler-jvmti-ebpf/native/build/libmazewall_stack_slot.so"),
            )
        return candidates
            .firstOrNull { Files.isRegularFile(it) }
            ?.toAbsolutePath()
            ?.normalize()
            ?: Path.of("profiler-jvmti-ebpf/native/build/libmazewall_stack_slot.so").toAbsolutePath().normalize()
    }

    private fun compileWorkloadJar(workDir: Path): Path {
        val srcDir = Files.createDirectories(workDir.resolve("src"))
        val outDir = Files.createDirectories(workDir.resolve("classes"))
        val source = srcDir.resolve("StackSlotWorkload.java")
        Files.writeString(
            source,
            """
            import java.io.IOException;
            import java.lang.foreign.Arena;
            import java.lang.foreign.FunctionDescriptor;
            import java.lang.foreign.Linker;
            import java.lang.foreign.MemorySegment;
            import java.lang.foreign.ValueLayout;
            import java.lang.invoke.MethodHandle;
            import java.nio.file.Files;
            import java.nio.file.Path;

            public final class StackSlotWorkload {
                private static final int AT_FDCWD = -100;
                private static final int O_RDONLY = 0;

                public static void main(String[] args) throws Exception {
                    run(args);
                }

                public static void run(String[] args) throws Exception {
                    Path allowed = Path.of(args[0]);
                    Path raw = Path.of(args[1]);
                    Path vthread = Path.of(args[2]);

                    String a = readAllowed(allowed);
                    if (!"allowed-ok".equals(a)) {
                        throw new IllegalStateException("unexpected allowed content: " + a);
                    }

                    rawFfmOpen(raw.toString());

                    String[] vtResult = new String[1];
                    Throwable[] vtError = new Throwable[1];
                    Thread vt = Thread.ofVirtual().start(() -> {
                        try {
                            vtResult[0] = Files.readString(vthread);
                        } catch (Throwable t) {
                            vtError[0] = t;
                        }
                    });
                    vt.join();
                    if (vtError[0] != null) {
                        throw new RuntimeException(vtError[0]);
                    }
                    if (!"vthread-ok".equals(vtResult[0])) {
                        throw new IllegalStateException("unexpected vthread content: " + vtResult[0]);
                    }
                }

                public static String readAllowed(Path path) throws IOException {
                    return Files.readString(path);
                }

                private static void rawFfmOpen(String path) throws IOException {
                    try {
                        Linker linker = Linker.nativeLinker();
                        MemorySegment openatAddr = linker.defaultLookup().find("openat").orElseThrow();
                        MemorySegment closeAddr = linker.defaultLookup().find("close").orElseThrow();
                        MethodHandle openat = linker.downcallHandle(
                            openatAddr,
                            FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.JAVA_INT)
                        );
                        MethodHandle close = linker.downcallHandle(
                            closeAddr,
                            FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_INT)
                        );
                        try (Arena arena = Arena.ofConfined()) {
                            MemorySegment cPath = arena.allocateFrom(path);
                            int fd = (int) openat.invokeExact(AT_FDCWD, cPath, O_RDONLY);
                            if (fd < 0) {
                                throw new IOException("raw openat failed for " + path + ": fd=" + fd);
                            }
                            int ignored = (int) close.invokeExact(fd);
                            if (ignored < 0) {
                                throw new IOException("close failed: fd=" + fd);
                            }
                        }
                    } catch (IOException | RuntimeException | Error e) {
                        throw e;
                    } catch (Throwable t) {
                        throw new RuntimeException(t);
                    }
                }
            }
            """.trimIndent(),
        )
        val compiler = ToolProvider.getSystemJavaCompiler() ?: error("JDK compiler required")
        val rc = compiler.run(null, null, null, "-d", outDir.toString(), source.toString())
        check(rc == 0) { "javac failed with exit code $rc" }

        val jarPath = workDir.resolve("workload.jar")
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
