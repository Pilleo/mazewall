package dev.mazewall.portal

import dev.mazewall.enforcer.api.PreExecLandlockLaunchRequest
import dev.mazewall.enforcer.api.PreExecLandlockLauncher
import dev.mazewall.platform.fd.retireAfter
import dev.mazewall.platform.process.JavaAgentSelection
import dev.mazewall.platform.process.JvmChildProcess
import dev.mazewall.platform.process.JvmChildSpec
import dev.mazewall.platform.process.RealProcessLauncher
import dev.mazewall.platform.socket.PrivateUnixEndpoint
import dev.mazewall.platform.socket.RealSocketManager
import dev.mazewall.portal.internal.PortalPreExecLauncher
import dev.mazewall.portal.spi.PortalOpenFileLimit
import dev.mazewall.portal.spi.PortalServiceManifestCodec
import dev.mazewall.portal.spi.PortalWorkerLaunch
import dev.mazewall.portal.spi.WorkerBundleMaterializer
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.File
import java.nio.file.Files
import java.nio.file.Path
import java.security.MessageDigest
import java.util.HexFormat
import java.util.concurrent.TimeUnit
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream
import java.util.zip.Adler32
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import javax.tools.ToolProvider

class PortalWorkerPreExecIsolationIntegrationTest {
    @Test
    fun `strict pre-exec direct worker handles ReadFd enforces kernel containment and cleans canary`(
        @TempDir directory: Path,
    ) {
        assumeTrue(System.getProperty("os.name").lowercase(java.util.Locale.ROOT).contains("linux"))
        val grantRoot = PortalGrantRootId("pre-exec-root")
        val payloadDir = Files.createDirectory(directory.resolve("granted"))
        val payloadFile = Files.write(payloadDir.resolve("sample.bin"), byteArrayOf(10, 20, 30, 40, 50))
        val expectedChecksum = Adler32().also { it.update(byteArrayOf(10, 20, 30, 40, 50)) }.value.toInt()
        val profile = PortalWorkerProfile(resources = PortalWorkerResourceLimits.of(maxOpenFiles = 256))

        ProcessBroker(
            grantRoots = PortalGrantRoots.of(PortalGrantRoot(grantRoot, payloadDir)),
            workerProfile = profile,
            launchProfile = PortalLaunchProfile.strict(activeProcessorCount = 2),
        ).use { broker ->
            broker.start()
            assertEquals("pre-exec-ok", broker.echo("pre-exec-ok"))
            broker.openReadOnly(grantRoot, payloadFile.fileName.toString()).use { granted ->
                assertEquals(expectedChecksum, broker.checksum(granted))
            }

            val workerProcess =
                ProcessHandle
                    .current()
                    .children()
                    .filter { child ->
                        val args = child.info().arguments().orElse(emptyArray())
                        args.contains("--pre-exec-landlock")
                    }.findFirst()
                    .orElseThrow { AssertionError("Expected live child with --pre-exec-landlock") }

            val args = workerProcess
                .info()
                .arguments()
                .orElse(emptyArray())
                .toList()
            val canaryIndex = args.indexOf("--landlock-canary")
            assertTrue(canaryIndex >= 0 && canaryIndex + 1 < args.size, "Expected --landlock-canary argument")
            val canaryPath = Path.of(args[canaryIndex + 1])
            assertTrue(Files.notExists(canaryPath), "Broker must delete landlock canary after readiness")

            val statusLines = Files.readAllLines(Path.of("/proc/${workerProcess.pid()}/status"))
            assertTrue(statusLines.any { it.startsWith("NoNewPrivs:") && it.endsWith("1") })
            assertTrue(statusLines.any { it.startsWith("Seccomp:") && it.endsWith("2") })
            assertTrue(statusLines.any { it.startsWith("Seccomp_filters:") && it.substringAfter(':').trim().toInt() >= 1 })
            assertTrue(PortalOpenFileLimit.read(workerProcess.pid()).hard <= 256L)
        }
    }

    @Test
    fun `pre-exec guest containment blocks escape syscalls on main and spawned platform threads`(
        @TempDir directory: Path,
    ) {
        assumeTrue(System.getProperty("os.name").lowercase(java.util.Locale.ROOT).contains("linux"))
        val ungrantedSecret = Files.writeString(directory.resolve("broker-secret.txt"), "top-secret")
        val bundle = buildProbeBundle(directory)
        val materialized = WorkerBundleMaterializer.materialize(bundle.artifact, directory.resolve("cache"))
        val workerCp = materialized.classpath.joinToString(File.pathSeparator)

        // Under strict modular worker launch, guest code in an unnamed URLClassLoader is denied FFM downcalls.
        ProcessBroker(
            workerClasspath = workerCp,
            workerLaunch = PortalWorkerLaunch(listOf(bundle.manifest), bundle.artifact),
            launchProfile = PortalLaunchProfile.strict(),
        ).use { broker ->
            val failure = assertThrows(Exception::class.java) { broker.start() }
            val diagnostics = failure.stackTraceToString()
            assertTrue("IllegalCallerException" in diagnostics && "Illegal native access from an unnamed module" in diagnostics, diagnostics)
        }

        // Probe kernel Landlock + TSYNC Seccomp directly via a test-only harness with native access enabled for the probe.
        val probeJar =
            materialized.classpath.single { it.fileName.toString().endsWith("pre-exec-probe.jar") }
        val runtimeCp =
            (
                System
                    .getProperty("dev.mazewall.portal.worker.classpath")
                    .split(File.pathSeparator)
                    .filter(String::isNotBlank)
                    .map(Path::of) +
                    listOf(probeJar)
            )
        val brokerPid = ProcessHandle.current().pid()
        val readOnly =
            (runtimeCp + listOf(Path.of(System.getProperty("java.home"))))
                .map { it.toRealPath() }
                .toSet()
        val probeProcess =
            PreExecLandlockLauncher
                .start(
                    PreExecLandlockLaunchRequest(
                        command =
                            listOf(
                                Path.of(System.getProperty("java.home"), "bin", "java").toString(),
                                "--enable-native-access=ALL-UNNAMED",
                                "-XX:-UsePerfData",
                                "-XX:-UseContainerSupport",
                                "-cp",
                                runtimeCp.joinToString(File.pathSeparator),
                                "fixture.PreExecKernelProbeMain",
                                brokerPid.toString(),
                                ungrantedSecret.toString(),
                            ),
                        workingDir = directory,
                        readOnlyPaths = readOnly,
                        environment = emptyMap(),
                        redirectErrorStream = true,
                    ),
                ).process
        val report =
            try {
                probeProcess.outputStream.close()
                val text = probeProcess.inputStream.use { it.readAllBytes().toString(Charsets.UTF_8) }
                assertTrue(probeProcess.waitFor(20, TimeUnit.SECONDS), "Pre-exec kernel probe did not exit")
                assertEquals(0, probeProcess.exitValue(), text)
                text
            } finally {
                runCatching { probeProcess.outputStream.close() }
                runCatching { probeProcess.inputStream.close() }
                runCatching { probeProcess.errorStream.close() }
                if (probeProcess.isAlive) probeProcess.destroyForcibly()
            }
        val entries =
            report
                .lineSequence()
                .filter { '=' in it }
                .associate { line ->
                    val sep = line.indexOf('=')
                    line.substring(0, sep) to line.substring(sep + 1)
                }

        for (threadTag in listOf("main", "spawned")) {
            assertEquals("err:13", entries["$threadTag.open_root"], report)
            assertEquals("err:13", entries["$threadTag.open_proc_status"], report)
            assertEquals("err:13", entries["$threadTag.open_etc_passwd"], report)
            assertEquals("err:13", entries["$threadTag.open_ungranted"], report)
            assertEquals("err:1", entries["$threadTag.socket_inet"], report)
            assertEquals("err:1", entries["$threadTag.kill_parent"], report)
            assertEquals("ok", entries["$threadTag.kill_self"], report)
            assertEquals("err:1", entries["$threadTag.fcntl_setown"], report)
            assertEquals("err:1", entries["$threadTag.ioctl_fiosetown"], report)
            assertEquals("err:1", entries["$threadTag.prlimit_parent"], report)
            assertEquals("ok", entries["$threadTag.prlimit_self"], report)
            assertEquals("err:1", entries["$threadTag.fork"], report)
            assertEquals("err:1", entries["$threadTag.truncate"], report)
            assertEquals("ok", entries["$threadTag.jvm_ops"], report)
        }
    }

    @Test
    fun `spoofing --pre-exec-landlock without pre-exec Landlock fails closed before READY`(
        @TempDir directory: Path,
    ) {
        assumeTrue(System.getProperty("os.name").lowercase(java.util.Locale.ROOT).contains("linux"))
        PrivateUnixEndpoint.create(RealProcessLauncher, "portal-spoof-", "portal.sock").retireAfter { ep ->
            val listener = RealSocketManager.createUnixServer(ep.path)
            var accepted: dev.mazewall.platform.fd.FileDescriptor<
                dev.mazewall.platform.fd.FileDescriptorRole.UnixSocket,
                dev.mazewall.platform.fd.FdState.Open,
                dev.mazewall.platform.fd.FdOwnership.Owned,
            >? = null
            val acceptThread =
                Thread.ofPlatform().start {
                    accepted = runCatching { RealSocketManager.accept(listener) }.getOrNull()
                }
            try {
                val spec =
                    JvmChildSpec(
                        mainClass = "dev.mazewall.portal.worker.PortalWorkerMain",
                        mainArgs = listOf(ep.path, "--pre-exec-landlock"),
                        maxHeap = "64m",
                        javaAgents = JavaAgentSelection.None,
                        classpath = System.getProperty("dev.mazewall.portal.worker.classpath"),
                    )
                val process = JvmChildProcess.start(RealProcessLauncher, spec, redirectErrorStream = true)
                val exited = process.waitFor(15, TimeUnit.SECONDS)
                assertTrue(exited, "Spoofed worker must terminate")
                assertNotEquals(0, process.exitValue())
                val output = process.inputStream.readAllBytes().toString(Charsets.UTF_8)
                assertFalse(output.contains("MAZEWALL_PORTAL_WORKER_READY"), output)
            } finally {
                RealSocketManager.close(listener)
                acceptThread.join(TimeUnit.SECONDS.toMillis(2))
                accepted?.let { if (it.isLiveForIo()) RealSocketManager.close(it) }
            }
        }
    }

    @Test
    fun `verifyDirectWorkerPeerCredentials rejects mismatched expected PID on live Unix socket`() {
        assumeTrue(System.getProperty("os.name").lowercase(java.util.Locale.ROOT).contains("linux"))
        PrivateUnixEndpoint.create(RealProcessLauncher, "portal-cred-", "portal.sock").retireAfter { ep ->
            val listener = RealSocketManager.createUnixServer(ep.path)
            val client = RealSocketManager.connect(ep.path)
            val serverPeer = RealSocketManager.accept(listener)
            try {
                val selfPid = ProcessHandle.current().pid()
                PortalPreExecLauncher.verifyDirectWorkerPeerCredentials(serverPeer, selfPid)
                assertThrows(IllegalStateException::class.java) {
                    PortalPreExecLauncher.verifyDirectWorkerPeerCredentials(serverPeer, selfPid + 1)
                }
            } finally {
                RealSocketManager.close(client)
                RealSocketManager.close(serverPeer)
                RealSocketManager.close(listener)
            }
        }
    }

    private data class ProbeBundle(
        val manifest: PortalServiceManifest,
        val artifact: PortalWorkerArtifact,
    )

    private fun buildProbeBundle(directory: Path): ProbeBundle {
        val manifest =
            PortalServiceManifest(
                PortalServiceId("pre-exec-probe"),
                "dev.mazewall.portal.PreExecProbeService",
                "fixture.PreExecProbeImpl",
                "fixture.PreExecProbeDispatcher",
                "pre-exec-probe-fixture",
                "pre-exec-probe",
                PortalInstanceMode.STATELESS,
                "restricted",
                "worker",
            )
        val work = Files.createDirectory(directory.resolve("probe-build"))
        val src = Files.createDirectory(work.resolve("src"))
        val classes = Files.createDirectory(work.resolve("classes"))
        val files =
            mapOf(
                "PreExecProbeService.java" to "package dev.mazewall.portal; public interface PreExecProbeService { String probe(String input); }",
                "PreExecProbeDispatcher.java" to DISPATCHER_JAVA,
                "PreExecProbeImpl.java" to PROBE_IMPL_JAVA,
                "PreExecKernelProbeMain.java" to KERNEL_PROBE_MAIN_JAVA,
            ).map { (name, content) -> src.resolve(name).also { Files.writeString(it, content) } }
        val args = listOf("-cp", System.getProperty("java.class.path"), "-d", classes.toString()) + files.map(Path::toString)
        check(ToolProvider.getSystemJavaCompiler().run(null, null, null, *args.toTypedArray()) == 0) {
            "Probe Java fixture compilation failed"
        }
        val jar = work.resolve("pre-exec-probe.jar")
        JarOutputStream(Files.newOutputStream(jar)).use { out ->
            Files.walk(classes).use { walk ->
                walk.filter { Files.isRegularFile(it) }.sorted().forEach { file ->
                    out.putNextEntry(JarEntry(classes.relativize(file).toString()))
                    Files.copy(file, out)
                    out.closeEntry()
                }
            }
            mapOf(
                "META-INF/mazewall/portal/services.index" to "${manifest.serviceId.value}\n",
                "META-INF/mazewall/portal/services/${manifest.serviceId.value}" to PortalServiceManifestCodec.encode(manifest),
                "META-INF/mazewall/portal/${manifest.contractName}" to "${manifest.dispatcherName}\n",
            ).forEach { (name, text) ->
                out.putNextEntry(JarEntry(name))
                out.write(text.toByteArray(Charsets.UTF_8))
                out.closeEntry()
            }
        }
        val bundle = directory.resolve("probe-worker.zip")
        ZipOutputStream(Files.newOutputStream(bundle)).use { zip ->
            val cpEntries = System.getProperty("dev.mazewall.portal.worker.classpath").split(File.pathSeparator).map(Path::of) + listOf(jar)
            cpEntries.forEachIndexed { idx, path ->
                zip.putNextEntry(ZipEntry("lib/$idx-${path.fileName}"))
                Files.copy(path, zip)
                zip.closeEntry()
            }
        }
        val sha256 = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(bundle)))
        return ProbeBundle(manifest, PortalWorkerArtifact(bundle, sha256))
    }

    private companion object {
        val KERNEL_PROBE_MAIN_JAVA =
            """
            package fixture;
            import dev.mazewall.enforcer.api.PortalWorkerContainment;
            public class PreExecKernelProbeMain {
                public static void main(String[] args) {
                    PortalWorkerContainment.INSTANCE.installOnPreExecLandlockedDedicatedProcess(null);
                    System.out.print(new PreExecProbeImpl().probe(args[0] + "\n" + args[1]));
                    System.out.flush();
                }
            }
            """.trimIndent()

        val DISPATCHER_JAVA =
            """
            package fixture;
            import java.nio.charset.StandardCharsets;
            import java.util.List;
            @dev.mazewall.portal.wire.PortalGeneratedContract(schemaId = "pre-exec-probe-fixture")
            public class PreExecProbeDispatcher {
                public static final PreExecProbeDispatcher INSTANCE = new PreExecProbeDispatcher();
                public int[] getMETHOD_IDS() { return new int[] { 4242 }; }
                public byte[] handle(Object service, Object method, byte[] payload, List<?> capabilities) {
                    String arg = new String(payload, StandardCharsets.UTF_8);
                    String res = ((dev.mazewall.portal.PreExecProbeService) service).probe(arg);
                    return res.getBytes(StandardCharsets.UTF_8);
                }
            }
            """.trimIndent()

        val PROBE_IMPL_JAVA =
            """
            package fixture;
            import java.lang.foreign.*;
            import java.lang.invoke.*;
            import java.util.concurrent.atomic.AtomicReference;
            public class PreExecProbeImpl implements dev.mazewall.portal.PreExecProbeService {
                private static final StructLayout CAPTURED = Linker.Option.captureStateLayout();
                private static final VarHandle ERRNO = CAPTURED.varHandle(MemoryLayout.PathElement.groupElement("errno"));
                private static final Linker LINKER = Linker.nativeLinker();
                private static final SymbolLookup LIB = LINKER.defaultLookup();
                private static final Linker.Option CAP = Linker.Option.captureCallState("errno");

                private static final MethodHandle OPEN = down("open", FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.JAVA_INT, ValueLayout.JAVA_INT), CAP, Linker.Option.firstVariadicArg(2));
                private static final MethodHandle CLOSE = down("close", FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_INT));
                private static final MethodHandle SOCKET = down("socket", FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_INT, ValueLayout.JAVA_INT, ValueLayout.JAVA_INT), CAP);
                private static final MethodHandle KILL = down("kill", FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_INT, ValueLayout.JAVA_INT), CAP);
                private static final MethodHandle FCNTL = down("fcntl", FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_INT, ValueLayout.JAVA_INT, ValueLayout.JAVA_INT), CAP, Linker.Option.firstVariadicArg(2));
                private static final MethodHandle IOCTL = down("ioctl", FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG, ValueLayout.ADDRESS), CAP, Linker.Option.firstVariadicArg(2));
                private static final MethodHandle PRLIMIT = down("prlimit", FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_INT, ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.ADDRESS), CAP);
                private static final MethodHandle FORK = down("fork", FunctionDescriptor.of(ValueLayout.JAVA_INT), CAP);
                private static final MethodHandle TRUNCATE = down("truncate", FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.JAVA_LONG), CAP);
                private static final MethodHandle EXIT = down("_exit", FunctionDescriptor.ofVoid(ValueLayout.JAVA_INT));

                private static MethodHandle down(String name, FunctionDescriptor desc, Linker.Option... opts) {
                    return LINKER.downcallHandle(LIB.find(name).orElseThrow(), desc, opts);
                }

                @Override
                public String probe(String input) {
                    String[] parts = input.split("\n", 2);
                    int brokerPid = Integer.parseInt(parts[0]);
                    String ungranted = parts[1];
                    int selfPid = (int) ProcessHandle.current().pid();
                    StringBuilder out = new StringBuilder();
                    out.append(runSuite("main", brokerPid, selfPid, ungranted));
                    AtomicReference<String> childOut = new AtomicReference<>();
                    AtomicReference<Throwable> childErr = new AtomicReference<>();
                    Thread t = Thread.ofPlatform().start(() -> {
                        try {
                            childOut.set(runSuite("spawned", brokerPid, selfPid, ungranted));
                        } catch (Throwable err) {
                            childErr.set(err);
                        }
                    });
                    try { t.join(5_000); } catch (InterruptedException ie) { Thread.currentThread().interrupt(); }
                    if (childErr.get() != null) throw new RuntimeException(childErr.get());
                    out.append(childOut.get());
                    return out.toString();
                }

                private static String runSuite(String tag, int brokerPid, int selfPid, String ungranted) {
                    StringBuilder sb = new StringBuilder();
                    try (Arena a = Arena.ofConfined()) {
                        MemorySegment cap = a.allocate(CAPTURED);
                        sb.append(tag).append(".open_root=").append(probeOpen(a, cap, "/")).append('\n');
                        sb.append(tag).append(".open_proc_status=").append(probeOpen(a, cap, "/proc/self/status")).append('\n');
                        sb.append(tag).append(".open_etc_passwd=").append(probeOpen(a, cap, "/etc/passwd")).append('\n');
                        sb.append(tag).append(".open_ungranted=").append(probeOpen(a, cap, ungranted)).append('\n');
                        sb.append(tag).append(".socket_inet=").append(probeSocket(cap)).append('\n');
                        sb.append(tag).append(".kill_parent=").append(probeKill(cap, brokerPid)).append('\n');
                        sb.append(tag).append(".kill_self=").append(probeKill(cap, selfPid)).append('\n');
                        sb.append(tag).append(".fcntl_setown=").append(probeFcntl(cap, selfPid)).append('\n');
                        sb.append(tag).append(".ioctl_fiosetown=").append(probeIoctl(a, cap, selfPid)).append('\n');
                        sb.append(tag).append(".prlimit_parent=").append(probePrlimit(a, cap, brokerPid)).append('\n');
                        sb.append(tag).append(".prlimit_self=").append(probePrlimit(a, cap, 0)).append('\n');
                        sb.append(tag).append(".fork=").append(probeFork(cap)).append('\n');
                        sb.append(tag).append(".truncate=").append(probeTruncate(a, cap, "/dev/null")).append('\n');
                        sb.append(tag).append(".jvm_ops=").append(probeJvmOps()).append('\n');
                    } catch (Throwable t) {
                        sb.append(tag).append(".exception=").append(t).append('\n');
                    }
                    return sb.toString();
                }

                private static String probeOpen(Arena a, MemorySegment cap, String path) throws Throwable {
                    int rc = (int) OPEN.invokeExact(cap, a.allocateFrom(path), 0, 0);
                    if (rc >= 0) { CLOSE.invokeExact(rc); return "ok"; }
                    return "err:" + (int) ERRNO.get(cap, 0L);
                }

                private static String probeSocket(MemorySegment cap) throws Throwable {
                    int rc = (int) SOCKET.invokeExact(cap, 2, 1, 0);
                    if (rc >= 0) { CLOSE.invokeExact(rc); return "ok"; }
                    return "err:" + (int) ERRNO.get(cap, 0L);
                }

                private static String probeKill(MemorySegment cap, int pid) throws Throwable {
                    int rc = (int) KILL.invokeExact(cap, pid, 0);
                    return rc == 0 ? "ok" : "err:" + (int) ERRNO.get(cap, 0L);
                }

                private static String probeFcntl(MemorySegment cap, int selfPid) throws Throwable {
                    int rc = (int) FCNTL.invokeExact(cap, 0, 8, selfPid);
                    return rc >= 0 ? "ok" : "err:" + (int) ERRNO.get(cap, 0L);
                }

                private static String probeIoctl(Arena a, MemorySegment cap, int selfPid) throws Throwable {
                    int rc = (int) IOCTL.invokeExact(cap, 0, 0x8901L, a.allocateFrom(ValueLayout.JAVA_INT, selfPid));
                    return rc >= 0 ? "ok" : "err:" + (int) ERRNO.get(cap, 0L);
                }

                private static String probePrlimit(Arena a, MemorySegment cap, int pid) throws Throwable {
                    MemorySegment buf = a.allocate(16);
                    int rc = (int) PRLIMIT.invokeExact(cap, pid, 7, MemorySegment.NULL, buf);
                    return rc == 0 ? "ok" : "err:" + (int) ERRNO.get(cap, 0L);
                }

                private static String probeFork(MemorySegment cap) throws Throwable {
                    int rc = (int) FORK.invokeExact(cap);
                    if (rc == 0) EXIT.invokeExact(0);
                    return rc >= 0 ? "ok" : "err:" + (int) ERRNO.get(cap, 0L);
                }

                private static String probeTruncate(Arena a, MemorySegment cap, String path) throws Throwable {
                    int rc = (int) TRUNCATE.invokeExact(cap, a.allocateFrom(path), 0L);
                    return rc == 0 ? "ok" : "err:" + (int) ERRNO.get(cap, 0L);
                }

                private static String probeJvmOps() throws Exception {
                    int procs = Runtime.getRuntime().availableProcessors();
                    if (procs <= 0) return "bad-procs";
                    System.gc();
                    Thread sleeper = Thread.ofPlatform().start(() -> {
                        try { Thread.sleep(5_000); } catch (InterruptedException ignored) {}
                    });
                    sleeper.interrupt();
                    sleeper.join(2_000);
                    return sleeper.isAlive() ? "timeout" : "ok";
                }
            }
            """.trimIndent()
    }
}
