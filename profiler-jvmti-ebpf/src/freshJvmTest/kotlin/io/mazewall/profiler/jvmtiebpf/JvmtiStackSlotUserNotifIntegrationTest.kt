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
import java.util.jar.Attributes
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream
import java.util.jar.Manifest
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
        val agentSo = requireOrAssumeAgent()

        val dataDir = Files.createDirectories(tempDir.resolve("data")).toRealPath()
        val allowedFile = Files.writeString(dataDir.resolve("allowed.txt"), "allowed-ok")
        val rawFile = Files.writeString(dataDir.resolve("raw-ffm.txt"), "raw-ok")
        val vthreadFile = Files.writeString(dataDir.resolve("vthread.txt"), "vthread-ok")

        val workloadJar = compileWorkloadJar(tempDir)
        val javaBin = javaBinary()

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

    @Test
    fun `multi-threaded contention stress preserves exact platform frames and isolates virtual threads`() {
        val agentSo = requireOrAssumeAgent()
        val workDir = Files.createDirectories(tempDir.resolve("contention")).toRealPath()
        val platformFile = Files.writeString(workDir.resolve("platform.txt"), "platform-ok")
        val vthreadFile = Files.writeString(workDir.resolve("vthread.txt"), "vthread-ok")
        val workloadJar = compileContentionWorkloadJar(workDir)

        val result =
            JvmtiUserNotifProfiler.run(
                agentLibrary = agentSo,
                command =
                    listOf(
                        javaBinary(),
                        "-cp",
                        workloadJar.toString(),
                        "ContentionWorkload",
                        platformFile.toString(),
                        vthreadFile.toString(),
                    ),
            )

        assertEquals(0, result.value, "contention workload must exit 0; warnings=${result.coverage.warnings}")
        assertTrue(result.coverage.complete, "expected complete kernel coverage; warnings=${result.coverage.warnings}")

        val originLine = requireOriginCountsLine(result.coverage.warnings)
        val counts = parseOriginCounts(originLine)
        assertTrue((counts["captured"] ?: 0) > 0, "expected captured > 0 in $originLine")
        assertTrue(
            (counts["virtual_thread_unsupported"] ?: 0) > 0,
            "expected virtual_thread_unsupported > 0 in $originLine",
        )

        val document = ProfileDocument.from(result)
        val vthreadStacks =
            document.behavior.stackProfile.entries
                .filter { (event, _) -> vthreadFile.toString() in event.paths }
        assertTrue(vthreadStacks.isEmpty(), "virtual thread opens must not leak carrier stacks: $vthreadStacks")

        val platformCaptured =
            document.behavior.stackProfile.entries.any { (event, traces) ->
                platformFile.toString() in event.paths &&
                    traces.any { frames ->
                        frames.any { it.className == "ContentionWorkload" && it.methodName == "platformWork" }
                    }
            }
        assertTrue(platformCaptured, "expected platform thread exact ContentionWorkload.platformWork frame for $platformFile")
    }

    @Test
    fun `class retransformation invalidation keeps stack slot capture clean`() {
        val agentSo = requireOrAssumeAgent()
        val workDir = Files.createDirectories(tempDir.resolve("retransform")).toRealPath()
        val beforeFile = Files.writeString(workDir.resolve("before.txt"), "before-ok")
        val afterFile = Files.writeString(workDir.resolve("after.txt"), "after-ok")
        val retransformAgentJar = compileRetransformAgentJar(workDir)
        val workloadJar = compileRetransformWorkloadJar(workDir, retransformAgentJar)
        val classpath = "$retransformAgentJar${java.io.File.pathSeparator}$workloadJar"

        val result =
            JvmtiUserNotifProfiler.run(
                agentLibrary = agentSo,
                command =
                    listOf(
                        javaBinary(),
                        "-javaagent:$retransformAgentJar",
                        "-cp",
                        classpath,
                        "RetransformWorkload",
                        beforeFile.toString(),
                        afterFile.toString(),
                    ),
            )

        assertEquals(0, result.value, "retransform workload must exit 0; warnings=${result.coverage.warnings}")
        assertTrue(result.coverage.complete, "expected complete kernel coverage; warnings=${result.coverage.warnings}")
        assertTrue(beforeFile.toString() in result.behavior.opens, "expected beforeFile in opens")
        assertTrue(afterFile.toString() in result.behavior.opens, "expected afterFile in opens")

        val originLine = requireOriginCountsLine(result.coverage.warnings)
        val counts = parseOriginCounts(originLine)
        assertTrue((counts["captured"] ?: 0) > 0, "expected captured > 0 in $originLine")

        val document = ProfileDocument.from(result)
        val postRetransformCaptured =
            document.behavior.stackProfile.entries.any { (event, traces) ->
                afterFile.toString() in event.paths &&
                    traces.any { frames ->
                        frames.any { it.className == "RetransformWorkload" && it.methodName == "afterRetransform" }
                    }
            }
        assertTrue(postRetransformCaptured, "expected clean RetransformWorkload.afterRetransform frame after retransform")
    }

    private fun requireOrAssumeAgent(): Path {
        val agentSo = resolveStackSlotAgent()
        if (System.getProperty("tier.e.stackSlotAgentRequired") == "true") {
            assertTrue(Files.isRegularFile(agentSo), "required libmazewall_stack_slot.so not found at $agentSo")
        } else {
            assumeTrue(Files.isRegularFile(agentSo), "libmazewall_stack_slot.so not found at $agentSo")
        }
        return agentSo
    }

    private fun javaBinary(): String =
        Path
            .of(System.getProperty("java.home"), "bin", "java")
            .toAbsolutePath()
            .normalize()
            .toString()

    private fun requireOriginCountsLine(warnings: List<String>): String =
        warnings.firstOrNull { it.startsWith("stack_origin_counts=") }
            ?: error("missing stack_origin_counts diagnostic in warnings=$warnings")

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

    private fun compileContentionWorkloadJar(workDir: Path): Path {
        val srcDir = Files.createDirectories(workDir.resolve("src"))
        val outDir = Files.createDirectories(workDir.resolve("classes"))
        val source = srcDir.resolve("ContentionWorkload.java")
        Files.writeString(
            source,
            """
            import java.io.IOException;
            import java.net.InetAddress;
            import java.net.InetSocketAddress;
            import java.net.ServerSocket;
            import java.net.Socket;
            import java.nio.file.Files;
            import java.nio.file.Path;
            import java.util.ArrayList;
            import java.util.List;
            import java.util.concurrent.ConcurrentLinkedQueue;
            import java.util.concurrent.CountDownLatch;

            public final class ContentionWorkload {
                private static final int PLATFORM_THREADS = 8;
                private static final int VIRTUAL_THREADS = 4;

                public static void main(String[] args) throws Exception {
                    Path platformFile = Path.of(args[0]);
                    Path vthreadFile = Path.of(args[1]);
                    CountDownLatch gate = new CountDownLatch(1);
                    ConcurrentLinkedQueue<Throwable> errors = new ConcurrentLinkedQueue<>();

                    try (ServerSocket server = new ServerSocket(0, 32, InetAddress.getLoopbackAddress())) {
                        int port = server.getLocalPort();
                        Thread acceptor = startAcceptor(server);
                        List<Thread> workers = new ArrayList<>();
                        for (int i = 0; i < PLATFORM_THREADS; i++) {
                            workers.add(Thread.ofPlatform().name("platform-worker-" + i).start(() -> {
                                awaitGate(gate, errors);
                                try {
                                    platformWork(platformFile, port);
                                } catch (Throwable t) {
                                    errors.add(t);
                                }
                            }));
                        }
                        for (int i = 0; i < VIRTUAL_THREADS; i++) {
                            workers.add(Thread.ofVirtual().name("virtual-worker-" + i).start(() -> {
                                awaitGate(gate, errors);
                                try {
                                    virtualWork(vthreadFile, port);
                                } catch (Throwable t) {
                                    errors.add(t);
                                }
                            }));
                        }
                        gate.countDown();
                        for (Thread worker : workers) {
                            worker.join();
                        }
                        server.close();
                        acceptor.join(2000);
                    }
                    if (!errors.isEmpty()) {
                        Throwable first = errors.poll();
                        throw new RuntimeException("contention worker failed", first);
                    }
                }

                public static void platformWork(Path file, int port) throws IOException, InterruptedException {
                    String content = Files.readString(file);
                    if (!"platform-ok".equals(content)) {
                        throw new IllegalStateException("unexpected platform content: " + content);
                    }
                    connectLoopback(port);
                    runTrue();
                }

                public static void virtualWork(Path file, int port) throws IOException, InterruptedException {
                    String content = Files.readString(file);
                    if (!"vthread-ok".equals(content)) {
                        throw new IllegalStateException("unexpected vthread content: " + content);
                    }
                    connectLoopback(port);
                    runTrue();
                }

                private static void connectLoopback(int port) throws IOException {
                    try (Socket socket = new Socket()) {
                        socket.connect(new InetSocketAddress(InetAddress.getLoopbackAddress(), port), 2000);
                    }
                }

                private static void runTrue() throws IOException, InterruptedException {
                    int rc = new ProcessBuilder("/bin/true").start().waitFor();
                    if (rc != 0) {
                        throw new IllegalStateException("/bin/true exited with " + rc);
                    }
                }

                private static Thread startAcceptor(ServerSocket server) {
                    return Thread.ofPlatform().daemon(true).start(() -> {
                        while (!server.isClosed()) {
                            try (Socket ignored = server.accept()) {
                            } catch (IOException ignored) {
                                if (server.isClosed()) return;
                            }
                        }
                    });
                }

                private static void awaitGate(CountDownLatch gate, ConcurrentLinkedQueue<Throwable> errors) {
                    try {
                        gate.await();
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                        errors.add(e);
                    }
                }
            }
            """.trimIndent(),
        )
        compileJavaSources(listOf(source), outDir)
        return packageJar(outDir, workDir.resolve("contention-workload.jar"))
    }

    private fun compileRetransformAgentJar(workDir: Path): Path {
        val srcDir = Files.createDirectories(workDir.resolve("agent-src"))
        val outDir = Files.createDirectories(workDir.resolve("agent-classes"))
        val source = srcDir.resolve("RetransformAgent.java")
        Files.writeString(
            source,
            """
            import java.lang.instrument.ClassFileTransformer;
            import java.lang.instrument.Instrumentation;
            import java.security.ProtectionDomain;

            public final class RetransformAgent {
                private static volatile Instrumentation inst;

                public static void premain(String args, Instrumentation instrumentation) {
                    inst = instrumentation;
                    instrumentation.addTransformer(new ClassFileTransformer() {
                        @Override
                        public byte[] transform(
                            ClassLoader loader,
                            String className,
                            Class<?> classBeingRedefined,
                            ProtectionDomain protectionDomain,
                            byte[] classfileBuffer
                        ) {
                            return null;
                        }
                    }, true);
                }

                public static void retransform(Class<?> target) throws Exception {
                    Instrumentation current = inst;
                    if (current == null) {
                        throw new IllegalStateException("RetransformAgent not initialized");
                    }
                    current.retransformClasses(target);
                }
            }
            """.trimIndent(),
        )
        compileJavaSources(listOf(source), outDir)
        val manifest =
            Manifest().apply {
                mainAttributes[Attributes.Name.MANIFEST_VERSION] = "1.0"
                mainAttributes[Attributes.Name("Premain-Class")] = "RetransformAgent"
                mainAttributes[Attributes.Name("Can-Retransform-Classes")] = "true"
            }
        return packageJar(outDir, workDir.resolve("retransform-agent.jar"), manifest)
    }

    private fun compileRetransformWorkloadJar(
        workDir: Path,
        agentJar: Path,
    ): Path {
        val srcDir = Files.createDirectories(workDir.resolve("rt-src"))
        val outDir = Files.createDirectories(workDir.resolve("rt-classes"))
        val source = srcDir.resolve("RetransformWorkload.java")
        Files.writeString(
            source,
            """
            import java.io.IOException;
            import java.nio.file.Files;
            import java.nio.file.Path;

            public final class RetransformWorkload {
                public static void main(String[] args) throws Exception {
                    Path before = Path.of(args[0]);
                    Path after = Path.of(args[1]);
                    if (!"before-ok".equals(beforeRetransform(before))) {
                        throw new IllegalStateException("unexpected before content");
                    }
                    RetransformAgent.retransform(RetransformWorkload.class);
                    if (!"after-ok".equals(afterRetransform(after))) {
                        throw new IllegalStateException("unexpected after content");
                    }
                }

                public static String beforeRetransform(Path path) throws IOException {
                    return Files.readString(path);
                }

                public static String afterRetransform(Path path) throws IOException {
                    return Files.readString(path);
                }
            }
            """.trimIndent(),
        )
        compileJavaSources(listOf(source), outDir, listOf("-cp", agentJar.toString()))
        return packageJar(outDir, workDir.resolve("retransform-workload.jar"))
    }

    private fun compileJavaSources(
        sources: List<Path>,
        outDir: Path,
        extraArgs: List<String> = emptyList(),
    ) {
        val compiler = ToolProvider.getSystemJavaCompiler() ?: error("JDK compiler required")
        val args = extraArgs + listOf("-d", outDir.toString()) + sources.map(Path::toString)
        val rc = compiler.run(null, null, null, *args.toTypedArray())
        check(rc == 0) { "javac failed with exit code $rc" }
    }

    private fun packageJar(
        classesDir: Path,
        jarPath: Path,
        manifest: Manifest? = null,
    ): Path {
        val out = Files.newOutputStream(jarPath)
        val jar = if (manifest != null) JarOutputStream(out, manifest) else JarOutputStream(out)
        jar.use { stream ->
            Files.walk(classesDir).use { paths ->
                paths
                    .filter { Files.isRegularFile(it) }
                    .forEach { file ->
                        val entryName = classesDir.relativize(file).toString().replace('\\', '/')
                        stream.putNextEntry(JarEntry(entryName))
                        Files.copy(file, stream)
                        stream.closeEntry()
                    }
            }
        }
        return jarPath
    }
}
