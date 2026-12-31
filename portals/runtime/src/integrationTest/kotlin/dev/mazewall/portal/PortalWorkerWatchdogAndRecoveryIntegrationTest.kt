package dev.mazewall.portal

import dev.mazewall.platform.socket.RealSocketManager
import dev.mazewall.portal.spi.PortalChannel
import dev.mazewall.portal.spi.PortalFrame
import dev.mazewall.portal.spi.PortalKind
import dev.mazewall.portal.spi.PortalPayload
import dev.mazewall.portal.spi.PortalServiceManifestCodec
import dev.mazewall.portal.spi.WorkerBundleMaterializer
import dev.mazewall.portal.wire.PortalCodec
import dev.mazewall.portal.wire.PortalMethod
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.File
import java.nio.file.Files
import java.nio.file.Path
import java.security.MessageDigest
import java.time.Duration
import java.util.Locale
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import javax.tools.ToolProvider
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class PortalWorkerWatchdogAndRecoveryIntegrationTest {
    @TempDir
    lateinit var directory: Path

    @Test
    fun `worker executing spin loop with non-daemon guest thread exits within 250ms after broker socket closes`() {
        val manifest = PortalServiceManifest(
            PortalServiceId("watchdog-worker"),
            ValidatedReplyService::class.java.name,
            "fixture.WatchdogReplyImpl",
            "fixture.WatchdogReplyPortalDispatcher",
            "validated-reply-fixture",
            "watchdog-group",
            PortalInstanceMode.STATELESS,
            "restricted",
            "worker",
        )
        val artifact = buildWatchdogWorkerBundle(directory, manifest)
        val materialized = WorkerBundleMaterializer.materialize(artifact, Files.createTempDirectory(directory, "watchdog-cache-"))
        val socketPath = directory.resolve("watchdog.sock")
        val server = RealSocketManager.createUnixServer(socketPath.toString())
        val stderrFile = directory.resolve("worker.stderr")
        val process =
            ProcessBuilder(
                Path.of(System.getProperty("java.home"), "bin", "java").toString(),
                "-cp",
                WorkerBundleMaterializer.classpath(materialized.directory),
                "dev.mazewall.portal.worker.PortalWorkerMain",
                socketPath.toString(),
            ).directory(directory.toFile()).redirectError(stderrFile.toFile()).start()
        try {
            val peer = RealSocketManager.accept(server)
            val channel = PortalChannel(peer, RealSocketManager)
            val stdout = process.inputStream.bufferedReader()
            try {
                assertEquals(
                    "MAZEWALL_PORTAL_WORKER_READY",
                    stdout.readLine(),
                    if (Files.exists(stderrFile)) Files.readString(stderrFile) else "",
                )
                channel.send(
                    PortalFrame(
                        PortalKind.Request,
                        1,
                        PortalMethod.Generated(4242),
                        PortalPayload(PortalCodec.encodeString("start-nondaemon")),
                        0,
                    ),
                )
                val (reply, _) = channel.receive(10_000L)
                assertEquals("nondaemon-started", PortalCodec.Reader(reply.payload.copyToByteArray()).string())

                channel.send(
                    PortalFrame(
                        PortalKind.Request,
                        2,
                        PortalMethod.Generated(4242),
                        PortalPayload(PortalCodec.encodeString("spin")),
                        0,
                    ),
                )
                assertEquals("SPINNING", stdout.readLine(), "worker must report entering spin loop")
                assertTrue(process.isAlive, "worker must still be alive while spinning before socket close")

                val closedAtNanos = System.nanoTime()
                channel.retire()
                val exited = process.waitFor(250L, TimeUnit.MILLISECONDS)
                val elapsedMs = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - closedAtNanos)
                assertTrue(exited, "spinning worker with non-daemon thread did not exit within 250ms (elapsed=${elapsedMs}ms)")
                assertEquals(1, process.exitValue())
            } finally {
                runCatching { channel.retire() }
            }
        } finally {
            runCatching { RealSocketManager.close(server) }
            if (process.isAlive) process.destroyForcibly()
            process.waitFor(5, TimeUnit.SECONDS)
        }
    }

    @Test
    fun `three slow-input timeouts do not permanently brick a stateless group`() {
        val manifest = PortalServiceManifest(
            PortalServiceId("validated-reply"),
            ValidatedReplyService::class.java.name,
            "fixture.WatchdogReplyImpl",
            "fixture.WatchdogReplyPortalDispatcher",
            "validated-reply-fixture",
            "validated-reply",
            PortalInstanceMode.STATELESS,
            "restricted",
            "worker",
        )
        val artifact = buildWatchdogWorkerBundle(directory, manifest)
        val config = PortalRuntimeConfig(
            manifests = listOf(manifest),
            workerArtifacts = mapOf("worker" to artifact),
            workerBundleCache = Files.createTempDirectory(directory, "runtime-cache-"),
            workerProfiles = mapOf("restricted" to PortalWorkerProfile()),
            limits = PortalRuntimeLimits(callTimeout = java.time.Duration.ofMillis(1_000L)),
        )
        PortalRuntime
            .open(
                config,
                PortalRuntimeOptions(restartBudget = PortalRestartBudget(maxRestarts = 1, window = Duration.ofSeconds(30))),
            ).use { runtime ->
            val service = runtime.get(ValidatedReplyService::class.java, manifest.serviceId)
            var currentPid = runtime
                .warmUp(listOf(manifest.serviceId.value))
                .single()
                .workerPids
                .single()

            repeat(3) { attempt ->
                assertFailsWith<PortalCallException>("slow timeout attempt $attempt must fail") {
                    service.call("slow")
                }
                val oldPid = currentPid
                val nextPid = awaitReplacementWorkerPid(runtime, oldPid)
                val oldHandle = ProcessHandle.of(oldPid)
                if (oldHandle.isPresent) {
                    oldHandle.get().onExit().get(5, TimeUnit.SECONDS)
                    assertFalse(oldHandle.get().isAlive)
                }
                currentPid = nextPid
            }

            assertEquals("fast:$currentPid", service.call("fast"))
            assertEquals(PortalServiceHealthState.AVAILABLE, runtime.health().single().state)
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

    private fun buildWatchdogWorkerBundle(
        root: Path,
        manifest: PortalServiceManifest,
    ): PortalWorkerArtifact {
        val work = Files.createTempDirectory(root, "watchdog-fixture-")
        val source = Files.createDirectory(work.resolve("src"))
        val classes = Files.createDirectory(work.resolve("classes"))
        val sources = mapOf(
            "ValidatedReplyService.java" to "package dev.mazewall.portal; public interface ValidatedReplyService { String call(String mode); }",
            "WatchdogReplyImpl.java" to """
                package fixture;
                public class WatchdogReplyImpl implements dev.mazewall.portal.ValidatedReplyService {
                    public WatchdogReplyImpl() {}
                    public String call(String mode) {
                        if ("start-nondaemon".equals(mode)) {
                            Thread sleeper = new Thread(() -> {
                                try { new java.util.concurrent.CountDownLatch(1).await(); } catch (InterruptedException ignored) {}
                            }, "guest-nondaemon");
                            sleeper.setDaemon(false);
                            sleeper.start();
                            return "nondaemon-started";
                        }
                        if ("spin".equals(mode)) {
                            System.out.println("SPINNING");
                            System.out.flush();
                            while (true) {
                                Thread.onSpinWait();
                            }
                        }
                        if ("slow".equals(mode)) {
                            try { new java.util.concurrent.CountDownLatch(1).await(5L, java.util.concurrent.TimeUnit.SECONDS); } catch (InterruptedException ignored) {}
                            return "slow-done";
                        }
                        return "fast:" + ProcessHandle.current().pid();
                    }
                }
            """.trimIndent(),
            "WatchdogReplyPortalDispatcher.java" to """
                package fixture;
                import java.nio.ByteBuffer;
                import java.nio.ByteOrder;
                import java.nio.charset.StandardCharsets;
                @dev.mazewall.portal.wire.PortalGeneratedContract(schemaId = "${manifest.schemaId}")
                public class WatchdogReplyPortalDispatcher {
                    public static final WatchdogReplyPortalDispatcher INSTANCE = new WatchdogReplyPortalDispatcher();
                    public int[] getMETHOD_IDS() { return new int[] {4242}; }
                    public byte[] handle(Object service, Object method, byte[] payload, java.util.List<?> capabilities) {
                        String mode = decodeString(payload);
                        String out = ((dev.mazewall.portal.ValidatedReplyService) service).call(mode);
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
            "watchdog fixture compilation failed"
        }
        val jar = work.resolve("watchdog-fixture.jar")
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
            System.getProperty("dev.mazewall.portal.worker.classpath").split(File.pathSeparator).forEachIndexed { index, file ->
                val path = Path.of(file)
                check(Files.isRegularFile(path) && file.endsWith(".jar")) { "integration worker classpath must contain packaged JARs" }
                zip.putNextEntry(JarEntry("lib/$index-${path.fileName}"))
                Files.copy(path, zip)
                zip.closeEntry()
            }
            zip.putNextEntry(JarEntry("lib/watchdog-fixture.jar"))
            Files.copy(jar, zip)
            zip.closeEntry()
        }
        val digest = MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(bundle)).joinToString("") { "%02x".format(Locale.ROOT, it) }
        return PortalWorkerArtifact(bundle, digest)
    }
}
