package io.mazewall.profiler.jvmtiebpf

import io.mazewall.enforcer.api.MazewallExperimental
import io.mazewall.enforcer.api.execution.LiveCorridorFrame
import io.mazewall.platform.syscall.Arch
import io.mazewall.platform.syscall.Syscall
import io.mazewall.profiler.api.IncompleteProfileException
import io.mazewall.profiler.api.ProfileDocument
import io.mazewall.profiler.jvmtiebpf.agent.JvmtiOnlyProfiler
import io.mazewall.profiler.jvmtiebpf.api.AgentCollectionMode
import io.mazewall.profiler.jvmtiebpf.api.AgentOptions
import io.mazewall.profiler.jvmtiebpf.api.JvmtiEbpfProfiler
import io.mazewall.profiler.jvmtiebpf.attribution.AgentDefinitionFile
import io.mazewall.profiler.jvmtiebpf.attribution.ExecutionContext
import io.mazewall.profiler.jvmtiebpf.attribution.ExecutionId
import io.mazewall.profiler.jvmtiebpf.attribution.ExecutionKind
import io.mazewall.profiler.jvmtiebpf.attribution.InvocationDefinition
import io.mazewall.profiler.jvmtiebpf.attribution.InvocationId
import io.mazewall.profiler.jvmtiebpf.attribution.ManagedFrame
import io.mazewall.profiler.jvmtiebpf.attribution.ManagedFrameKind
import io.mazewall.profiler.jvmtiebpf.attribution.OpenBoundaryFile
import io.mazewall.profiler.jvmtiebpf.attribution.StackCaptureQuality
import io.mazewall.profiler.jvmtiebpf.attribution.StackDefinition
import io.mazewall.profiler.jvmtiebpf.attribution.StackTraceId
import io.mazewall.profiler.jvmtiebpf.ringbuf.CapturedOperand
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream
import javax.tools.ToolProvider
import kotlin.io.path.absolute

class JvmtiOnlyProfilerTest {
    @TempDir
    lateinit var tempDir: Path

    @Test
    fun `agentPathArgument emits unprivileged MZOB and MZSE options without ready-gate`() {
        val argument =
            JvmtiOnlyProfiler.agentPathArgument(
                agentLibrary = Path.of("/opt/libmazewall_jvmti_ebpf_profiler.so"),
                definitions = Path.of("/tmp/run/definitions.mzse"),
                openBoundary = Path.of("/tmp/run/definitions.mzse.mzob"),
            )
        assertTrue(argument.contains("session=4d5a"))
        assertTrue(argument.contains("session-bound-definitions"))
        assertTrue(argument.contains("definitions=/tmp/run/definitions.mzse"))
        assertTrue(argument.contains("open-boundary=/tmp/run/definitions.mzse.mzob"))
        assertTrue(argument.contains("mode=full-stream"))
        assertTrue(argument.contains("capture-profile=jdk25-unix-openat0"))
        assertFalse(argument.contains("ready-gate="))
        assertEquals(AgentCollectionMode.JVMTI_EBPF, AgentOptions(Path.of("/opt/agent.so")).collectionMode)
    }

    @Test
    fun `joinContents matches strictly by invocation id and folds all losses`() {
        val stack =
            StackDefinition(
                stackTraceId = StackTraceId(1L),
                frames =
                    listOf(
                        ManagedFrame(
                            classLoaderIdentity = "app",
                            className = "com.example.App",
                            methodName = "readSecret",
                            descriptor = "(Ljava/lang/String;)Ljava/lang/String;",
                            bytecodeLocation = 12L,
                            kind = ManagedFrameKind.JAVA,
                        ),
                    ),
                captureQuality = StackCaptureQuality.COMPLETE,
            )
        val exec = ExecutionContext(ExecutionId(10L), ExecutionKind.PLATFORM)
        val definitions =
            AgentDefinitionFile.Contents(
                stacks = listOf(stack),
                invocations =
                    listOf(
                        InvocationDefinition(
                            invocationId = InvocationId(42L),
                            parentInvocationId = null,
                            stackTraceId = StackTraceId(1L),
                            executionContext = exec,
                        ),
                    ),
                agentLosses = 3L,
                executions = listOf(exec),
            )
        val openBoundary =
            OpenBoundaryFile.Contents(
                header =
                    OpenBoundaryFile.Header(
                        session = 0x4d5aL,
                        capacity = 16,
                        attempted = 5L,
                        reserved = 4L,
                        entered = 2L,
                        returned = 2L,
                        overflow = 2L,
                        clockFailures = 1L,
                        inputFailures = 1L,
                        identityFailures = 1L,
                        producerClosed = true,
                        pid = 100L,
                    ),
                records =
                    listOf(
                        OpenBoundaryFile.Record(
                            commit = OpenBoundaryFile.Commit.RETURNED,
                            failures = OpenBoundaryFile.Failures(0),
                            invocationId = InvocationId(42L),
                            ordinal = 1L,
                            pid = 100,
                            tid = 101,
                            entryNanos = 999999L,
                            returnNanos = 1000000L,
                            flags = 0,
                            mode = 0,
                            result = 5,
                            path = "/tmp/matched.txt",
                            originalPresent = true,
                            executionId = ExecutionId(10L),
                            binding = OpenBoundaryFile.Binding.OPENAT0,
                            dirfd = -100,
                        ),
                        OpenBoundaryFile.Record(
                            commit = OpenBoundaryFile.Commit.RETURNED,
                            failures = OpenBoundaryFile.Failures(0),
                            invocationId = InvocationId(99L),
                            ordinal = 2L,
                            pid = 100,
                            tid = 101,
                            entryNanos = 999999L,
                            returnNanos = 1000000L,
                            flags = 0,
                            mode = 0,
                            result = 6,
                            path = "/tmp/unmatched.txt",
                            originalPresent = true,
                            executionId = ExecutionId(10L),
                            binding = OpenBoundaryFile.Binding.OPENAT0,
                            dirfd = -100,
                        ),
                    ),
                unpublishedSlots = 2,
            )

        val collection = JvmtiOnlyProfiler.joinContents(definitions, openBoundary, Arch.AMD64)
        assertEquals(1, collection.resolvedSyscalls)
        assertEquals(1, collection.events.size)
        val event = collection.events.single()
        assertEquals(Syscall.OPENAT.numberFor(Arch.AMD64), event.syscallNumber)
        assertEquals(CapturedOperand.Path("/tmp/matched.txt", truncated = false, readFailed = false), event.operand)
        assertEquals("com.example.App", event.frames.single().className)
        assertEquals("(Ljava/lang/String;)Ljava/lang/String;", event.frames.single().descriptor)
        assertEquals(12L, event.frames.single().bytecodeLocation)
        // agentLosses(3) + overflow(2) + clock(1) + input(1) + identity(1) + unpublished(2) + unmatched(1) = 11
        assertEquals(11L, collection.agentLosses)
        assertEquals(0L, collection.kernelLosses)
    }

    @OptIn(MazewallExperimental::class)
    @Test
    fun `unprivileged child JVM captures exact frames, paths, and exports LiveCorridorPlan without eBPF`() {
        val found = agentLibrary()
        assumeTrue(found != null) { "built libmazewall_jvmti_ebpf_profiler.so is required" }
        val library = checkNotNull(found)

        val sourceDir = Files.createDirectories(tempDir.resolve("src"))
        val classesDir = Files.createDirectories(tempDir.resolve("classes"))
        val dataRoot = Files.createDirectories(tempDir.resolve("data"))
        val targetFile = dataRoot.resolve("hello.txt")
        Files.writeString(targetFile, "hello-jvmti-only")

        val sourceFile = sourceDir.resolve("ReaderApp.java")
        Files.writeString(
            sourceFile,
            """
            import java.nio.file.Files;
            import java.nio.file.Path;

            public final class ReaderApp {
                public static String readTarget(String path) throws Exception {
                    return Files.readString(Path.of(path));
                }

                public static void main(String[] args) throws Exception {
                    String content = readTarget(args[0]);
                    if (!"hello-jvmti-only".equals(content)) {
                        throw new AssertionError("unexpected content: " + content);
                    }
                }
            }
            """.trimIndent(),
        )
        val javac = checkNotNull(ToolProvider.getSystemJavaCompiler()) { "JDK compiler required" }
        assertEquals(0, javac.run(null, null, null, "-d", classesDir.toString(), sourceFile.toString()))

        val appJar = tempDir.resolve("reader-app.jar")
        val classBytes = Files.readAllBytes(classesDir.resolve("ReaderApp.class"))
        JarOutputStream(Files.newOutputStream(appJar)).use { jar ->
            jar.putNextEntry(JarEntry("ReaderApp.class"))
            jar.write(classBytes)
            jar.closeEntry()
        }

        val definitions = tempDir.resolve("session.mzse")
        val java = Path.of(System.getProperty("java.home"), "bin", "java").toString()
        val options =
            AgentOptions(
                agentLibrary = library,
                definitions = definitions,
                classpathEntries = listOf(appJar),
                captureProfile = "full",
                collectionMode = AgentCollectionMode.JVMTI_ONLY,
            )
        val result =
            JvmtiEbpfProfiler.open(options).use { profiler ->
                profiler.profileCommand(listOf(java, "-cp", appJar.toString(), "ReaderApp", targetFile.toString()))
            }

        assertEquals(0, result.value)
        assertFalse(result.coverage.integrity.complete)
        assertFalse(result.coverage.complete)
        assertTrue(result.coverage.strategyReason.contains("JVMTI-only"))
        assertThrows(IncompleteProfileException::class.java) { result.toPolicy() }

        val matchedFrames =
            result.stackProfile.entries.firstOrNull { (trace, _) ->
                trace.paths.any { it == targetFile.toString() } &&
                    trace.jvmStackTrace?.any { it.className == "ReaderApp" && it.methodName == "readTarget" } == true
            }
        assertTrue(matchedFrames != null, "expected open event for $targetFile with ReaderApp.readTarget frame; got ${result.stackProfile.keys}")
        val trace = checkNotNull(matchedFrames).key
        val stack = checkNotNull(trace.jvmStackTrace)
        val frameIndex = stack.indexOfFirst { it.className == "ReaderApp" && it.methodName == "readTarget" }
        val detail = checkNotNull(trace.stackFrameDetails)[frameIndex]
        assertEquals("(Ljava/lang/String;)Ljava/lang/String;", detail.descriptor)
        assertTrue((detail.bci ?: -1L) >= 0L)

        val document = ProfileDocument.fromJson(result.toProfileDocumentJson())
        val planJson =
            document.toLiveCorridorPlanJson(
                entry = LiveCorridorFrame("ReaderApp", "readTarget", "(Ljava/lang/String;)Ljava/lang/String;"),
                pinnedJars = mapOf("app" to appJar),
                readRoot = dataRoot,
            )
        assertTrue(planJson.contains("ReaderApp"))
        assertTrue(planJson.contains("readTarget"))
    }
}

private fun agentLibrary(): Path? {
    var dir = Path.of("").absolute()
    repeat(4) {
        for (name in listOf("native/build/libmazewall_jvmti_ebpf_profiler.so", "profiler-jvmti-ebpf/native/build/libmazewall_jvmti_ebpf_profiler.so")) {
            val candidate = dir.resolve(name)
            if (Files.isRegularFile(candidate)) return candidate
        }
        dir = dir.parent ?: return null
    }
    return null
}
