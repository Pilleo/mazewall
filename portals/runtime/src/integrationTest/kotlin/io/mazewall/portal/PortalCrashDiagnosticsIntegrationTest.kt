package io.mazewall.portal

import io.mazewall.enforcer.api.execution.ExecutionDiagnosticState
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.portal.spi.PortalServiceManifestCodec
import io.mazewall.portal.wire.PortalCodec
import io.mazewall.portal.wire.PortalGeneratedContract
import io.mazewall.portal.wire.PortalMethod
import io.mazewall.portal.wire.PortalWireBroker
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import org.junit.jupiter.api.parallel.Execution
import org.junit.jupiter.api.parallel.ExecutionMode
import java.io.File
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import java.security.MessageDigest
import java.time.Duration
import java.util.Locale
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream
import java.util.zip.ZipOutputStream
import javax.tools.ToolProvider
import kotlin.test.assertNotNull

interface CrashDiagService {
    fun call(mode: String): String
}

@OptIn(io.mazewall.platform.lifecycle.MazewallInternal::class)
@PortalGeneratedContract("crash-diag-fixture")
class CrashDiagServicePortalStub(
    private val broker: PortalWireBroker,
) : CrashDiagService {
    override fun call(mode: String): String =
        broker.invokeValidated(PortalMethod.Generated(5151), PortalCodec.encodeString(mode)) { bytes ->
            val reader = PortalCodec.Reader(bytes, "io.mazewall.portal.CrashDiagService.call.return")
            val decoded = reader.string()
            reader.requireExhausted()
            decoded
        }
}

@Execution(ExecutionMode.SAME_THREAD)
internal class PortalCrashDiagnosticsIntegrationTest {
    @TempDir
    lateinit var directory: Path

    @Test
    fun `portal runtime captures OOM and SIGSYS crash reports and retains cumulative health after replacement`() {
        assumeTrue(isLinux())
        val manifest = PortalServiceManifest(
            PortalServiceId("crash-diag"),
            CrashDiagService::class.java.name,
            "fixture.CrashDiagImpl",
            "fixture.CrashDiagPortalDispatcher",
            "crash-diag-fixture",
            "crash-diag",
            PortalInstanceMode.STATELESS,
            "restricted",
            "worker",
        )
        val artifact = buildCrashWorkerBundle(directory, manifest)
        val config = PortalRuntimeConfig(
            manifests = listOf(manifest),
            workerArtifacts = mapOf("worker" to artifact),
            workerBundleCache = Files.createTempDirectory(directory, "crash-cache-"),
            workerProfiles = mapOf("restricted" to PortalWorkerProfile()),
            limits = PortalRuntimeLimits(callTimeout = java.time.Duration.ofMillis(10_000L)),
        )
        PortalRuntime
            .open(
                config,
                PortalRuntimeOptions(restartBudget = PortalRestartBudget(maxRestarts = 5, window = Duration.ofMinutes(1))),
            ).use { runtime ->
            val service = runtime.get(CrashDiagService::class.java, manifest.serviceId)
            val initialPid =
                runtime
                    .warmUp(listOf(manifest.serviceId.value))
                    .single()
                    .workerPids
                    .single()

            val oomFailure = assertThrows(PortalCallException::class.java) {
                service.call("oom")
            }
            assertEquals(PortalInvocationEvidence.UNKNOWN_COMPLETION, oomFailure.evidence)
            val oomCrash = assertNotNull(oomFailure.workerCrash, "expected workerCrash on OOM worker death")
            assertEquals(initialPid, oomCrash.pid)
            assertEquals(1, oomCrash.exitCode)
            assertFalse(oomCrash.oomKilled)
            assertTrue(
                oomCrash.lastOutputLines.any { it.contains("oom-sentinel-line") },
                "expected stderr sentinel in ${oomCrash.lastOutputLines}",
            )
            assertTrue(
                oomCrash.lastOutputLines.any { it.contains("OutOfMemoryError") },
                "expected OutOfMemoryError line in ${oomCrash.lastOutputLines}",
            )

            val replacementPid1 = awaitReplacementWorkerPid(runtime, initialPid)
            assertEquals("ok:$replacementPid1", service.call("ping"))

            val afterOomHealth = runtime.health().single()
            assertEquals(PortalServiceHealthState.AVAILABLE, afterOomHealth.state)
            assertEquals(oomCrash, afterOomHealth.lastCrash)
            assertEquals(2L, afterOomHealth.spawnCount)
            assertEquals(1L, afterOomHealth.retirementCount)
            assertEquals(1L, afterOomHealth.crashCount)
            assertEquals(0L, afterOomHealth.oomKillCount)

            service.call("prime-sigsys-stderr")
            val entered = CountDownLatch(1)
            val killer =
                Thread.ofPlatform().daemon().start {
                    assertTrue(entered.await(5L, TimeUnit.SECONDS), "caller did not enter await-sigsys within 5s")
                    CountDownLatch(1).await(250L, TimeUnit.MILLISECONDS)
                    val killResult = LinuxNative.process.kill(replacementPid1.toInt(), SIGSYS_SIGNAL)
                    assertTrue(killResult is LinuxNative.SyscallResult.Success, "expected kill(SIGSYS) to succeed: $killResult")
                }
            val sigsysFailure = assertThrows(PortalCallException::class.java) {
                entered.countDown()
                service.call("await-sigsys")
            }
            killer.join(2_000L)
            assertEquals(PortalInvocationEvidence.UNKNOWN_COMPLETION, sigsysFailure.evidence)
            val sigsysCrash = assertNotNull(sigsysFailure.workerCrash, "expected workerCrash on SIGSYS termination")
            assertEquals(replacementPid1, sigsysCrash.pid)
            assertEquals(SIGSYS_EXIT_CODE, sigsysCrash.exitCode)
            assertEquals(SIGSYS_SIGNAL, sigsysCrash.signal)
            assertFalse(sigsysCrash.oomKilled)
            assertTrue(
                sigsysCrash.lastOutputLines.any { it.contains("sigsys-sentinel-line") },
                "expected SIGSYS stderr sentinel in ${sigsysCrash.lastOutputLines}",
            )

            val replacementPid2 = awaitReplacementWorkerPid(runtime, replacementPid1)
            assertEquals("ok:$replacementPid2", service.call("ping"))

            val afterSigsysHealth = runtime.health().single()
            assertEquals(sigsysCrash, afterSigsysHealth.lastCrash)
            assertEquals(3L, afterSigsysHealth.spawnCount)
            assertEquals(2L, afterSigsysHealth.retirementCount)
            assertEquals(2L, afterSigsysHealth.crashCount)
            assertEquals(0L, afterSigsysHealth.oomKillCount)

            val remote = assertThrows(PortalRemoteCallException::class.java) {
                service.call("throw")
            }
            assertEquals(PortalInvocationEvidence.COMPLETED, remote.evidence)
            assertTrue(remote.stackSummary.isNotEmpty(), "expected sanitized stackSummary on PortalRemoteCallException")
            assertTrue(remote.stackSummary.size <= MAX_STACK_FRAMES)
            assertTrue(
                remote.stackSummary.any { it.contains("fixture.CrashDiagImpl.throwNested(") },
                "expected top helper frame in ${remote.stackSummary}",
            )
            assertTrue(
                remote.message.orEmpty().contains("fixture.CrashDiagImpl.throwNested("),
                "expected stack frame in exception message: ${remote.message}",
            )
        }
    }

    @Test
    fun `delegated cgroup OOM kill sets oomKilled memoryPeakBytes and oomKillCount`() {
        assumeTrue(isLinux())
        val delegatedRoot = System.getenv("MAZEWALL_TEST_DELEGATED_CGROUP_ROOT")
        assumeTrue(!delegatedRoot.isNullOrBlank(), "requires MAZEWALL_TEST_DELEGATED_CGROUP_ROOT")
        val manifest = PortalServiceManifest(
            PortalServiceId("cgroup-oom"),
            CrashDiagService::class.java.name,
            "fixture.CrashDiagImpl",
            "fixture.CrashDiagPortalDispatcher",
            "crash-diag-fixture",
            "cgroup-oom",
            PortalInstanceMode.STATELESS,
            "memory-limited",
            "worker",
        )
        val artifact = buildCrashWorkerBundle(directory, manifest)
        val config = PortalRuntimeConfig(
            manifests = listOf(manifest),
            workerArtifacts = mapOf("worker" to artifact),
            workerBundleCache = Files.createTempDirectory(directory, "cgroup-oom-cache-"),
            workerProfiles =
                mapOf(
                    "memory-limited" to
                        PortalWorkerProfile(
                            maxHeapBytes = 32L * MIB,
                            memoryMaxBytes = 64L * MIB,
                        ),
                ),
            cgroupRoot = Path.of(requireNotNull(delegatedRoot)),
            limits = PortalRuntimeLimits(callTimeout = java.time.Duration.ofMillis(15_000L)),
        )
        PortalRuntime
            .open(
                config,
                PortalRuntimeOptions(restartBudget = PortalRestartBudget(maxRestarts = 2, window = Duration.ofMinutes(1))),
            ).use { runtime ->
            val service = runtime.get(CrashDiagService::class.java, manifest.serviceId)
            val failure = assertThrows(PortalCallException::class.java) {
                service.call("cgroup-oom")
            }
            val crash = assertNotNull(failure.workerCrash)
            assertTrue(crash.oomKilled, "expected oomKilled=true for cgroup OOM kill: $crash")
            assertEquals(SIGKILL_SIGNAL, crash.signal)
            assertEquals(SIGKILL_EXIT_CODE, crash.exitCode)
            assertNotNull(crash.memoryPeakBytes)
            val health = runtime.health().single()
            assertEquals(1L, health.oomKillCount)
            assertEquals(1L, health.crashCount)
            assertEquals(crash, health.lastCrash)
        }
    }

    @Test
    fun `raw portal exposes warmUp health diagnostics timeout invoke and remote stack summary`() {
        assumeTrue(isLinux())
        val runtimeCp = workerRuntimeClasspath()
        val handlerJar = compileRawHandlerJar(directory)
        RawPortal
            .builder("test.raw.DiagHandler", runtimeCp, listOf(handlerJar))
            .limits(PortalRuntimeLimits(workers = 1, callTimeout = java.time.Duration.ofMillis(5_000L)))
            .open()
            .use { portal ->
                val warmed = portal.warmUp()
                assertEquals(1, warmed.workerPids.size)
                assertEquals(PortalServiceHealthState.AVAILABLE, warmed.state)
                assertEquals(1L, warmed.spawnCount)

                val health = portal.health()
                assertEquals(warmed.workerPids, health.workerPids)
                assertEquals(ExecutionDiagnosticState.READY, portal.diagnostics().state)

                val remote = assertThrows(PortalRemoteCallException::class.java) {
                    portal.invoke("throw", "raw-boom".toByteArray(Charsets.UTF_8), Duration.ofSeconds(2))
                }
                assertTrue(remote.stackSummary.any { it.contains("test.raw.DiagHandler.failNested(") }, remote.stackSummary.toString())

                val timedOut = assertThrows(PortalCallException::class.java) {
                    portal.invoke("slow", ByteArray(0), Duration.ofMillis(200))
                }
                assertEquals(PortalInvocationEvidence.UNKNOWN_COMPLETION, timedOut.evidence)
            }
    }

    private fun awaitReplacementWorkerPid(
        runtime: PortalRuntime,
        previousPid: Long,
    ): Long {
        val deadlineNanos = System.nanoTime() + TimeUnit.SECONDS.toNanos(15)
        val pause = CountDownLatch(1)
        while (System.nanoTime() < deadlineNanos) {
            val pids = runtime.health().single().workerPids
            if (pids.size == 1 && pids.single() != previousPid) {
                return pids.single()
            }
            if (pause.await(50L, TimeUnit.MILLISECONDS)) return pids.single()
        }
        error("replacement worker did not replace pid=$previousPid within 15s (health=${runtime.health().single()})")
    }

    private fun buildCrashWorkerBundle(
        root: Path,
        manifest: PortalServiceManifest,
    ): PortalWorkerArtifact {
        val work = Files.createTempDirectory(root, "crash-fixture-")
        val source = Files.createDirectory(work.resolve("src"))
        val classes = Files.createDirectory(work.resolve("classes"))
        val sources = mapOf(
            "CrashDiagService.java" to "package io.mazewall.portal; public interface CrashDiagService { String call(String mode); }",
            "CrashDiagImpl.java" to
                """
                package fixture;
                import java.nio.ByteBuffer;
                import java.util.ArrayList;
                import java.util.List;
                import java.util.concurrent.CountDownLatch;
                import java.util.concurrent.TimeUnit;
                public class CrashDiagImpl implements io.mazewall.portal.CrashDiagService {
                    public CrashDiagImpl() {}
                    public String call(String mode) {
                        if ("oom".equals(mode)) {
                            System.err.println("oom-sentinel-line");
                            System.err.flush();
                            throw new OutOfMemoryError("simulated worker heap exhaustion");
                        }
                        if ("prime-sigsys-stderr".equals(mode)) {
                            System.err.println("sigsys-sentinel-line");
                            System.err.flush();
                            return "primed";
                        }
                        if ("await-sigsys".equals(mode)) {
                            System.err.println("await-sigsys-entered");
                            System.err.flush();
                            try {
                                new CountDownLatch(1).await(10L, TimeUnit.SECONDS);
                            } catch (InterruptedException ignored) {
                                Thread.currentThread().interrupt();
                            }
                            return "unreachable";
                        }
                        if ("cgroup-oom".equals(mode)) {
                            System.err.println("cgroup-oom-sentinel");
                            System.err.flush();
                            List<ByteBuffer> buffers = new ArrayList<>();
                            while (true) {
                                ByteBuffer b = ByteBuffer.allocateDirect(4 * 1024 * 1024);
                                for (int i = 0; i < b.capacity(); i += 4096) b.put(i, (byte) 1);
                                buffers.add(b);
                            }
                        }
                        if ("throw".equals(mode)) {
                            throwNested("boom-trace");
                        }
                        return "ok:" + ProcessHandle.current().pid();
                    }
                    private static void throwNested(String msg) {
                        throw new IllegalStateException(msg);
                    }
                }
                """.trimIndent(),
            "CrashDiagPortalDispatcher.java" to
                """
                package fixture;
                import java.nio.ByteBuffer;
                import java.nio.ByteOrder;
                import java.nio.charset.StandardCharsets;
                @io.mazewall.portal.wire.PortalGeneratedContract(schemaId = "${manifest.schemaId}")
                public class CrashDiagPortalDispatcher {
                    public static final CrashDiagPortalDispatcher INSTANCE = new CrashDiagPortalDispatcher();
                    public int[] getMETHOD_IDS() { return new int[] {5151}; }
                    public byte[] handle(Object service, Object method, byte[] payload, java.util.List<?> capabilities) {
                        String mode = decodeString(payload);
                        String out = ((io.mazewall.portal.CrashDiagService) service).call(mode);
                        return encodeString(out);
                    }
                    private static String decodeString(byte[] payload) {
                        ByteBuffer buf = ByteBuffer.wrap(payload).order(ByteOrder.BIG_ENDIAN);
                        int len = buf.getInt();
                        byte[] raw = new byte[len];
                        buf.get(raw);
                        if (buf.hasRemaining()) throw new IllegalArgumentException("trailing bytes");
                        return new String(raw, StandardCharsets.UTF_8);
                    }
                    private static byte[] encodeString(String value) {
                        byte[] raw = value.getBytes(StandardCharsets.UTF_8);
                        return ByteBuffer.allocate(4 + raw.length).order(ByteOrder.BIG_ENDIAN).putInt(raw.length).put(raw).array();
                    }
                }
                """.trimIndent(),
        )
        val sourceFiles = sources.map { (name, text) -> source.resolve(name).also { Files.writeString(it, text) } }
        val args = listOf("-cp", System.getProperty("java.class.path"), "-d", classes.toString()) + sourceFiles.map(Path::toString)
        check(ToolProvider.getSystemJavaCompiler().run(null, null, null, *args.toTypedArray()) == 0) {
            "crash fixture compilation failed"
        }
        val jar = work.resolve("crash-fixture.jar")
        JarOutputStream(Files.newOutputStream(jar)).use { output ->
            Files.walk(classes).use { paths ->
                paths.filter { Files.isRegularFile(it) }.sorted().forEach { file ->
                    output.putNextEntry(JarEntry(classes.relativize(file).toString()))
                    Files.copy(file, output)
                    output.closeEntry()
                }
            }
            mapOf(
                "META-INF/mazewall/portal/services.index" to "${manifest.serviceId.value}\n",
                "META-INF/mazewall/portal/services/${manifest.serviceId.value}" to PortalServiceManifestCodec.encode(manifest),
                "META-INF/mazewall/portal/${manifest.contractName}" to "${manifest.dispatcherName}\n",
            ).forEach { (name, text) ->
                output.putNextEntry(JarEntry(name))
                output.write(text.toByteArray(Charsets.UTF_8))
                output.closeEntry()
            }
        }
        val bundle = work.resolve("worker.zip")
        ZipOutputStream(Files.newOutputStream(bundle)).use { zip ->
            System.getProperty("io.mazewall.portal.worker.classpath").split(File.pathSeparator).forEachIndexed { index, file ->
                val path = Path.of(file)
                check(Files.isRegularFile(path) && file.endsWith(".jar")) { "integration worker classpath must contain packaged JARs" }
                zip.putNextEntry(JarEntry("lib/$index-${path.fileName}"))
                Files.copy(path, zip)
                zip.closeEntry()
            }
            zip.putNextEntry(JarEntry("lib/crash-fixture.jar"))
            Files.copy(jar, zip)
            zip.closeEntry()
        }
        val digest = MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(bundle)).joinToString("") { "%02x".format(Locale.ROOT, it) }
        return PortalWorkerArtifact(bundle, digest)
    }

    private fun compileRawHandlerJar(root: Path): Path {
        val work = Files.createTempDirectory(root, "raw-diag-")
        val srcFile = work.resolve("test/raw/DiagHandler.java")
        Files.createDirectories(srcFile.parent)
        Files.writeString(
            srcFile,
            """
            package test.raw;
            import io.mazewall.portal.Capability;
            import io.mazewall.portal.RawPortalHandler;
            import java.nio.charset.StandardCharsets;
            import java.util.List;
            import java.util.concurrent.CountDownLatch;
            import java.util.concurrent.TimeUnit;
            public class DiagHandler implements RawPortalHandler {
                @Override
                public byte[] handle(String toolId, byte[] payload, List<Capability.ReadFd> capabilities) {
                    if ("throw".equals(toolId)) {
                        failNested(new String(payload, StandardCharsets.UTF_8));
                    }
                    if ("slow".equals(toolId)) {
                        try {
                            new CountDownLatch(1).await(5L, TimeUnit.SECONDS);
                        } catch (InterruptedException ignored) {
                            Thread.currentThread().interrupt();
                        }
                        return "slow-done".getBytes(StandardCharsets.UTF_8);
                    }
                    return payload;
                }
                private static void failNested(String message) {
                    throw new IllegalStateException(message);
                }
            }
            """.trimIndent(),
        )
        val outDir = Files.createDirectory(work.resolve("out"))
        val compiler = requireNotNull(ToolProvider.getSystemJavaCompiler())
        compiler.getStandardFileManager(null, null, null).use { fm ->
            val ok = compiler
                .getTask(null, fm, null, listOf("-d", outDir.toString(), "-classpath", System.getProperty("java.class.path")), null, fm.getJavaFileObjectsFromPaths(listOf(srcFile)))
                .call()
            assertTrue(ok, "raw diag handler compilation failed")
        }
        val jar = root.resolve("raw-diag-handler.jar")
        JarOutputStream(Files.newOutputStream(jar)).use { out ->
            Files.walk(outDir).use { stream ->
                stream.filter { Files.isRegularFile(it) }.sorted().forEach { file ->
                    out.putNextEntry(JarEntry(outDir.relativize(file).toString().replace(File.separatorChar, '/')))
                    Files.copy(file, out)
                    out.closeEntry()
                }
            }
        }
        Files.setPosixFilePermissions(jar, PosixFilePermissions.fromString("rw-r--r--"))
        return jar
    }

    private fun workerRuntimeClasspath(): List<Path> =
        System
            .getProperty("io.mazewall.portal.worker.classpath")
            .split(File.pathSeparatorChar)
            .filter { it.isNotBlank() }
            .map(Path::of)

    private fun isLinux(): Boolean = System.getProperty("os.name").lowercase(Locale.ROOT).contains("linux")

    private companion object {
        const val MIB = 1024L * 1024L
        const val MAX_STACK_FRAMES = 16
        const val SIGKILL_SIGNAL = 9
        const val SIGKILL_EXIT_CODE = 137
        const val SIGSYS_SIGNAL = 31
        const val SIGSYS_EXIT_CODE = 159
    }
}
