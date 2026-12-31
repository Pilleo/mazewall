package dev.mazewall.portal

import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import org.junit.jupiter.api.parallel.Execution
import org.junit.jupiter.api.parallel.ExecutionMode
import test.isolate.AdaptedParityService
import test.isolate.GrantAndLogParityService
import test.isolate.Mode
import test.isolate.StatefulParityService
import test.isolate.Summary
import test.isolate.TokenTypeAdapter
import test.isolate.TokenValue
import test.isolate.TokenWire
import test.isolate.TypedService
import test.mismatch.EchoService
import java.io.File
import java.lang.module.FindException
import java.lang.module.ModuleFinder
import java.math.BigDecimal
import java.net.StandardProtocolFamily
import java.net.UnixDomainSocketAddress
import java.nio.ByteBuffer
import java.nio.channels.ServerSocketChannel
import java.nio.channels.SocketChannel
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import java.time.Duration
import java.time.Instant
import java.util.UUID
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.locks.LockSupport
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream
import javax.tools.ToolProvider

@Execution(ExecutionMode.SAME_THREAD)
internal class PortalsIsolateIntegrationTest {
    @Test
    fun `isolates plain interface and impl jar without codegen executes typed methods never loads impl in host and retires pid on close`(
        @TempDir tempDir: Path,
    ) {
        assumeTrue(isLinux())
        val runtimeCp = workerRuntimeClasspath()
        val contractJar = compileJar(tempDir, "contract.jar", contractSources(), classpath = "")
        val implJar = compileJar(tempDir, "impl.jar", implSources(), classpath = contractJar.toString())
        val ungrantedSecret = Files.writeString(tempDir.resolve("broker-secret.txt"), "top-secret")
        val implName = "test.isolate.TypedServiceImpl"

        val isolated =
            Portals.isolate(
                contract = TypedService::class.java,
                implementationClassName = implName,
                config =
                    PortalIsolateConfig(
                        workerClasspath = runtimeCp + listOf(contractJar, implJar),
                        limits = PortalRuntimeLimits(workers = 1),
                    ),
            )

        val workerPid: Long
        isolated.use { portal ->
            val warm = portal.warmUp()
            assertEquals(1, warm.workerPids.size)
            workerPid = warm.workerPids.single()
            assertTrue(ProcessHandle.of(workerPid).map(ProcessHandle::isAlive).orElse(false))

            val health = portal.health()
            assertEquals(PortalServiceHealthState.AVAILABLE, health.state)
            assertEquals(listOf(workerPid), health.workerPids)

            // Implementation class MUST never load in the host JVM.
            assertThrows(ClassNotFoundException::class.java) {
                Class.forName(implName, false, PortalsIsolateIntegrationTest::class.java.classLoader)
            }

            val service = portal.service

            service.ping()
            assertEquals("hello Ada #42", service.greet("Ada", 42))
            assertArrayEquals(byteArrayOf(4, 3, 2, 1), service.echoBytes(byteArrayOf(1, 2, 3, 4)))

            val primitives = service.combinePrimitives(true, 7.toByte(), 123.toShort(), 1_000_000L, 1.5f, 2.25, 'Z')
            assertEquals(1_000_000L + 1L + 7L + 123L + 1L + 2L + 'Z'.code.toLong(), primitives)

            val id = UUID.fromString("123e4567-e89b-12d3-a456-426614174000")
            val at = Instant.parse("2026-12-25T10:15:30Z")
            val amount = BigDecimal("19.95")
            val summary = service.summarize(Mode.FAST, id, at, amount, listOf("alpha", "beta"), mapOf("k1" to 3, "k2" to 7))
            assertEquals(Summary(Mode.FAST, id, at, amount, listOf("alpha", "beta"), mapOf("k1" to 3, "k2" to 7)), summary)

            val batch = service.batch(listOf(summary))
            assertEquals(listOf(summary), batch)

            val report = service.probeContainment(ungrantedSecret.toString())
            val lines =
                report
                    .lineSequence()
                    .filter { it.isNotEmpty() }
                    .associate { line -> line.substringBefore('=') to line.substringAfter('=') }
            assertEquals("denied:EACCES", lines["etc_passwd"], report)
            assertEquals("denied:EACCES", lines["proc_status"], report)
            assertEquals("denied:EACCES", lines["ungranted_file"], report)
            assertTrue(lines["tcp_socket"].orEmpty().startsWith("denied:"), report)
            assertTrue(lines["fork_exec"].orEmpty().startsWith("denied:"), report)

            val remote = assertThrows(PortalRemoteCallException::class.java) { service.fail("boom") }
            assertTrue(remote.remoteMessage.contains("boom"))
            assertEquals("hello ok #1", service.greet("ok", 1))

            assertThrows(ClassNotFoundException::class.java) {
                Class.forName(implName, false, PortalsIsolateIntegrationTest::class.java.classLoader)
            }
        }

        assertFalse(
            ProcessHandle.of(workerPid).map(ProcessHandle::isAlive).orElse(false),
            "worker PID $workerPid was still alive after close()",
        )
        assertThrows(PortalRuntimeClosedException::class.java) { isolated.warmUp() }
        assertThrows(PortalRuntimeClosedException::class.java) { isolated.service.ping() }
    }

    @Test
    fun `rejects invalid contracts eagerly and rejects tampered worker contract fingerprint`(
        @TempDir tempDir: Path,
    ) {
        assumeTrue(isLinux())
        val runtimeCp = workerRuntimeClasspath()

        assertThrows(IllegalArgumentException::class.java) {
            Portals.isolate(
                contract = String::class.java,
                implementationClassName = "test.isolate.DummyImpl",
                config = PortalIsolateConfig(workerClasspath = runtimeCp),
            )
        }

        val v2ContractJar = compileJar(tempDir, "contract-v2.jar", minimalContractSources("int echo(String value);"), classpath = "")
        val v2ImplJar =
            compileJar(
                tempDir,
                "impl-v2.jar",
                mapOf(
                    "test.mismatch.EchoImpl" to
                        """
                        package test.mismatch;
                        public class EchoImpl implements EchoService {
                            @Override public int echo(String value) { return value.length(); }
                        }
                        """.trimIndent(),
                ),
                classpath = v2ContractJar.toString(),
            )

        assertThrows(Exception::class.java) {
            Portals
                .isolate(
                    contract = EchoService::class.java,
                    implementationClassName = "test.mismatch.EchoImpl",
                    config =
                        PortalIsolateConfig(
                            workerClasspath = runtimeCp + listOf(v2ContractJar, v2ImplJar),
                            limits = PortalRuntimeLimits(workers = 1),
                        ),
                ).use { it.warmUp() }
        }
    }

    @Test
    fun `auto resolves worker runtime jars when config workerClasspath contains only guest jars`(
        @TempDir tempDir: Path,
    ) {
        assumeTrue(isLinux())
        val previousTestFlag = System.getProperty("dev.mazewall.test")
        System.setProperty("dev.mazewall.test", "true")
        try {
            val contractJar = compileJar(tempDir, "auto-contract.jar", minimalContractSources("String echo(String value);"), classpath = "")
            val implJar =
                compileJar(
                    tempDir,
                    "auto-impl.jar",
                    mapOf(
                        "test.mismatch.EchoImpl" to
                            """
                            package test.mismatch;
                            public class EchoImpl implements EchoService {
                                @Override public String echo(String value) { return "auto:" + value; }
                            }
                            """.trimIndent(),
                    ),
                    classpath = contractJar.toString(),
                )
            Portals
                .isolate(
                    contract = EchoService::class.java,
                    implementationClassName = "test.mismatch.EchoImpl",
                    config =
                        PortalIsolateConfig(
                            workerClasspath = listOf(contractJar, implJar),
                            limits = PortalRuntimeLimits(workers = 1),
                        ),
                ).use { portal ->
                    assertEquals("auto:hi", portal.service.echo("hi"))
                }
        } finally {
            if (previousTestFlag == null) {
                System.clearProperty("dev.mazewall.test")
            } else {
                System.setProperty("dev.mazewall.test", previousTestFlag)
            }
        }
    }

    @Test
    fun `wires PortalTypeAdapter end to end across multi-process worker and rejects non-instantiable adapters`(
        @TempDir tempDir: Path,
    ) {
        assumeTrue(isLinux())
        val runtimeCp = workerRuntimeClasspath()
        val implJar =
            compileJar(
                tempDir,
                "adapted-impl.jar",
                mapOf(
                    "test.isolate.AdaptedParityServiceImpl" to
                        """
                        package test.isolate;
                        import java.util.List;
                        public final class AdaptedParityServiceImpl implements AdaptedParityService {
                            @Override public TokenValue transform(TokenValue input) {
                                return TokenValue.of("worker:" + input.label(), input.sequence() + 10);
                            }
                            @Override public List<TokenValue> transformAll(List<TokenValue> values) {
                                return values.stream().map(this::transform).toList();
                            }
                        }
                        """.trimIndent(),
                ),
                classpath = System.getProperty("java.class.path"),
            )

        // Anonymous adapter fails closed on the host before launching any worker.
        val anonymousAdapter =
            object : PortalTypeAdapter<TokenValue, TokenWire> {
                override val id: String = "anon-token-v1"
                override val externalType: Class<TokenValue> = TokenValue::class.java
                override val wireType: Class<TokenWire> = TokenWire::class.java

                override fun toWire(value: TokenValue): TokenWire = TokenWire(value.label(), value.sequence())

                override fun fromWire(wire: TokenWire): TokenValue = TokenValue.of(wire.label, wire.sequence)
            }
        assertThrows(IllegalArgumentException::class.java) {
            Portals.isolate(
                contract = AdaptedParityService::class.java,
                implementationClassName = "test.isolate.AdaptedParityServiceImpl",
                config =
                    PortalIsolateConfig
                        .builder()
                        .workerClasspath(runtimeCp + listOf(implJar))
                        .typeAdapters(listOf(anonymousAdapter))
                        .build(),
            )
        }

        Portals
            .isolate(
                contract = AdaptedParityService::class.java,
                implementationClassName = "test.isolate.AdaptedParityServiceImpl",
                config =
                    PortalIsolateConfig
                        .builder()
                        .workerClasspath(runtimeCp + listOf(implJar))
                        .typeAdapters(listOf(TokenTypeAdapter()))
                        .limits(PortalRuntimeLimits(workers = 1))
                        .build(),
            ).use { portal ->
                assertEquals(TokenValue.of("worker:alpha", 17), portal.service.transform(TokenValue.of("alpha", 7)))
                assertEquals(
                    listOf(TokenValue.of("worker:a", 11), TokenValue.of("worker:b", 12)),
                    portal.service.transformAll(listOf(TokenValue.of("a", 1), TokenValue.of("b", 2))),
                )
            }
    }

    @Test
    fun `wires logSink with non-empty group, capacityBudget, openReadOnly, and denial observation in Portals isolate`(
        @TempDir tempDir: Path,
    ) {
        assumeTrue(isLinux())
        val runtimeCp = workerRuntimeClasspath()
        val implJar =
            compileJar(
                tempDir,
                "grant-log-impl.jar",
                mapOf(
                    "test.isolate.GrantAndLogParityServiceImpl" to
                        """
                        package test.isolate;
                        import dev.mazewall.portal.Capability;
                        import java.io.IOException;
                        import java.io.InputStream;
                        import java.nio.charset.StandardCharsets;
                        public final class GrantAndLogParityServiceImpl implements GrantAndLogParityService {
                            @Override public String readGrantAndLog(Capability.ReadFd fd, String tag) {
                                System.err.println("worker-log-marker:" + tag);
                                System.err.flush();
                                try (InputStream in = fd.asInputStream()) {
                                    return tag + ":" + new String(in.readAllBytes(), StandardCharsets.UTF_8);
                                } catch (IOException e) {
                                    throw new IllegalStateException(e);
                                }
                            }
                        }
                        """.trimIndent(),
                ),
                classpath = System.getProperty("java.class.path"),
            )

        // capacityBudget fails closed before spawning workers when exceeded.
        assertThrows(IllegalArgumentException::class.java) {
            Portals.isolate(
                contract = GrantAndLogParityService::class.java,
                implementationClassName = "test.isolate.GrantAndLogParityServiceImpl",
                config =
                    PortalIsolateConfig
                        .builder()
                        .workerClasspath(runtimeCp + listOf(implJar))
                        .limits(PortalRuntimeLimits(workers = 2))
                        .options(PortalRuntimeOptions.builder().capacityBudget(PortalCapacityBudget(maxWorkerProcesses = 1)).build())
                        .build(),
            )
        }

        val docsDir = Files.createDirectory(tempDir.resolve("docs"))
        val grantedFile = Files.writeString(docsDir.resolve("hello.txt"), "secret-granted-content")
        val outsideFile = Files.writeString(tempDir.resolve("outside.txt"), "outside")
        val symlinkEscape = Files.createSymbolicLink(docsDir.resolve("escape.txt"), outsideFile)
        val receivedLogs = CopyOnWriteArrayList<PortalWorkerLogEntry>()

        // Mock audit collector Unix socket proving observation lifecycle + denial delivery.
        val auditDir = Files.createTempDirectory("mw-iso-audit-")
        val auditSocket = auditDir.resolve("audit.sock")
        val executor = Executors.newSingleThreadExecutor()
        val collectorDone = CountDownLatch(1)
        val server = ServerSocketChannel.open(StandardProtocolFamily.UNIX)
        try {
            server.bind(UnixDomainSocketAddress.of(auditSocket))
            executor.execute {
                try {
                    server.accept().use { client ->
                        readAuditLine(client)
                        writeAuditText(client, "WATCHING\nBOUND\nDENIED 1 1700000000000 1700000000.001:99 fs.open\n")
                        while (!collectorDone.await(200, TimeUnit.MILLISECONDS)) {
                            writeAuditText(client, "LIVE\n")
                        }
                    }
                } catch (_: Exception) {
                    // Closed during teardown.
                }
            }

            val options =
                PortalRuntimeOptions
                    .builder()
                    .capacityBudget(PortalCapacityBudget(maxWorkerProcesses = 1))
                    .logSink(PortalWorkerLogSink { entry -> receivedLogs.add(entry) })
                    .observation(PortalDenialObservation(auditSocket, collectorUser = System.getProperty("user.name"), required = true))
                    .build()

            val portal =
                Portals.isolate(
                    contract = GrantAndLogParityService::class.java,
                    implementationClassName = "test.isolate.GrantAndLogParityServiceImpl",
                    config =
                        PortalIsolateConfig
                            .builder()
                            .workerClasspath(runtimeCp + listOf(implJar))
                            .grantRoots(PortalGrantRoots.of(PortalGrantRoot(PortalGrantRootId("docs"), docsDir)))
                            .limits(PortalRuntimeLimits(workers = 1))
                            .options(options)
                            .build(),
                )
            portal.use { isolated ->
                assertTrue(isolated.denials.coverage is PortalDenialCoverage.Active, "expected Active coverage, got ${isolated.denials.coverage}")
                val cursor = isolated.denials.cursor()
                awaitUntil("denial record delivery") {
                    isolated.denials
                        .read(cursor)
                        .records
                        .filterIsInstance<PortalDenialRecord.Observed>()
                        .any { it.denial.isolationGroup == GrantAndLogParityService::class.java.name && it.denial.operation == "fs.open" }
                }

                // openReadOnly succeeds under grantRoots and round-trips Capability.ReadFd to worker.
                isolated.openReadOnly(grantedFile).use { fd ->
                    assertEquals("t1:secret-granted-content", isolated.service.readGrantAndLog(fd, "t1"))
                }
                // Outside path, traversal, and symlink escape fail closed.
                assertThrows(IllegalArgumentException::class.java) { isolated.openReadOnly(outsideFile).close() }
                assertThrows(IllegalArgumentException::class.java) { isolated.openReadOnly(docsDir.resolve("../outside.txt")).close() }
                assertThrows(Exception::class.java) { isolated.openReadOnly(symlinkEscape).close() }

                // logSink receives worker stderr with non-empty group == contract.name.
                awaitUntil("logSink delivery") {
                    receivedLogs.any { it.message.contains("worker-log-marker:t1") }
                }
                val markerEntry = receivedLogs.first { it.message.contains("worker-log-marker:t1") }
                assertEquals(GrantAndLogParityService::class.java.name, markerEntry.group)
                assertTrue(markerEntry.workerPid > 0L)
            }
            assertEquals(
                PortalDenialCoverage.Unavailable(PortalDenialCoverageFailure.CLOSED),
                portal.denials.coverage,
            )
        } finally {
            collectorDone.countDown()
            server.close()
            executor.shutdownNow()
            executor.awaitTermination(5, TimeUnit.SECONDS)
            Files.walk(auditDir).use { stream -> stream.sorted(Comparator.reverseOrder()).forEach(Files::deleteIfExists) }
        }

        // Empty grantRoots fails closed on openReadOnly.
        Portals
            .isolate(
                contract = GrantAndLogParityService::class.java,
                implementationClassName = "test.isolate.GrantAndLogParityServiceImpl",
                config = PortalIsolateConfig
                    .builder()
                    .workerClasspath(runtimeCp + listOf(implJar))
                    .limits(PortalRuntimeLimits(workers = 1))
                    .build(),
            ).use { noGrants ->
                assertThrows(IllegalArgumentException::class.java) { noGrants.openReadOnly(grantedFile).close() }
            }
    }

    @Test
    fun `supports STATEFUL_SINGLETON mode, STATE_LOST on crash, and resetStatefulGroup recovery`(
        @TempDir tempDir: Path,
    ) {
        assumeTrue(isLinux())
        val runtimeCp = workerRuntimeClasspath()
        val implJar =
            compileJar(
                tempDir,
                "stateful-impl.jar",
                mapOf(
                    "test.isolate.StatefulParityServiceImpl" to
                        """
                        package test.isolate;
                        public final class StatefulParityServiceImpl implements StatefulParityService {
                            private int count = 0;
                            @Override public int increment() { return ++count; }
                            @Override public void crashNow() { Runtime.getRuntime().halt(137); }
                        }
                        """.trimIndent(),
                ),
                classpath = System.getProperty("java.class.path"),
            )

        // Stateless portal rejects resetStatefulGroup().
        Portals
            .isolate(
                contract = StatefulParityService::class.java,
                implementationClassName = "test.isolate.StatefulParityServiceImpl",
                config = PortalIsolateConfig
                    .builder()
                    .workerClasspath(runtimeCp + listOf(implJar))
                    .limits(PortalRuntimeLimits(workers = 1))
                    .build(),
            ).use { stateless ->
                assertThrows(IllegalArgumentException::class.java) { stateless.resetStatefulGroup() }
            }

        Portals
            .isolate(
                contract = StatefulParityService::class.java,
                implementationClassName = "test.isolate.StatefulParityServiceImpl",
                config =
                    PortalIsolateConfig
                        .builder()
                        .workerClasspath(runtimeCp + listOf(implJar))
                        .instanceMode(PortalInstanceMode.STATEFUL_SINGLETON)
                        .limits(PortalRuntimeLimits(workers = 1))
                        .build(),
            ).use { portal ->
                assertEquals(PortalInstanceMode.STATEFUL_SINGLETON, portal.health().instanceMode)
                val firstPid = portal.health().workerPids.single()
                assertEquals(1, portal.service.increment())
                assertEquals(2, portal.service.increment())

                // Crash mid-call transitions to STATE_LOST without silent replay.
                assertThrows(PortalCallException::class.java) { portal.service.crashNow() }
                assertEquals(PortalServiceHealthState.STATE_LOST, portal.health().state)
                assertThrows(PortalStateLostException::class.java) { portal.service.increment() }

                // resetStatefulGroup retires old broker and recovers cleanly on next call with a fresh worker PID.
                portal.resetStatefulGroup()
                assertEquals(PortalServiceHealthState.AVAILABLE, portal.health().state)
                assertEquals(1, portal.service.increment())
                val secondPid = portal.health().workerPids.single()
                assertNotEquals(firstPid, secondPid)
                assertFalse(ProcessHandle.of(firstPid).map(ProcessHandle::isAlive).orElse(false))
            }
    }

    private fun awaitUntil(
        description: String,
        timeoutMs: Long = 10_000L,
        predicate: () -> Boolean,
    ) {
        val deadline = System.nanoTime() + Duration.ofMillis(timeoutMs).toNanos()
        while (System.nanoTime() < deadline) {
            if (predicate()) return
            LockSupport.parkNanos(Duration.ofMillis(20).toNanos())
        }
        assertTrue(predicate(), "Timed out waiting for $description")
    }

    private fun readAuditLine(channel: SocketChannel): String {
        val sb = StringBuilder()
        val one = ByteBuffer.allocate(1)
        while (true) {
            one.clear()
            if (channel.read(one) <= 0) break
            one.flip()
            val ch = one.get().toInt().toChar()
            if (ch == '\n') break
            sb.append(ch)
        }
        return sb.toString()
    }

    private fun writeAuditText(
        channel: SocketChannel,
        text: String,
    ) {
        val buf = ByteBuffer.wrap(text.toByteArray(Charsets.UTF_8))
        while (buf.hasRemaining()) {
            channel.write(buf)
        }
    }

    private fun contractSources(): Map<String, String> =
        mapOf(
            "test.isolate.Mode" to "package test.isolate; public enum Mode { FAST, SAFE }",
            "test.isolate.Summary" to
                """
                package test.isolate;
                import java.math.BigDecimal;
                import java.time.Instant;
                import java.util.List;
                import java.util.Map;
                import java.util.UUID;
                public record Summary(
                    Mode mode,
                    UUID id,
                    Instant at,
                    BigDecimal amount,
                    List<String> items,
                    Map<String, Integer> counts
                ) {}
                """.trimIndent(),
            "test.isolate.TypedService" to
                """
                package test.isolate;
                import java.math.BigDecimal;
                import java.time.Instant;
                import java.util.List;
                import java.util.Map;
                import java.util.UUID;
                public interface TypedService {
                    void ping();
                    String greet(String name, int number);
                    byte[] echoBytes(byte[] bytes);
                    long combinePrimitives(boolean flag, byte b, short s, long l, float f, double d, char c);
                    Summary summarize(
                        Mode mode,
                        UUID id,
                        Instant at,
                        BigDecimal amount,
                        List<String> items,
                        Map<String, Integer> counts
                    );
                    List<Summary> batch(List<Summary> input);
                    String probeContainment(String secretPath);
                    void fail(String message);
                }
                """.trimIndent(),
        )

    private fun implSources(): Map<String, String> =
        mapOf(
            "test.isolate.TypedServiceImpl" to
                """
                package test.isolate;
                import java.math.BigDecimal;
                import java.net.InetSocketAddress;
                import java.net.Socket;
                import java.nio.file.AccessDeniedException;
                import java.nio.file.Files;
                import java.nio.file.Path;
                import java.time.Instant;
                import java.util.List;
                import java.util.Map;
                import java.util.UUID;
                public class TypedServiceImpl implements TypedService {
                    @Override public void ping() {}
                    @Override public String greet(String name, int number) {
                        return "hello " + name + " #" + number;
                    }
                    @Override public byte[] echoBytes(byte[] bytes) {
                        byte[] out = new byte[bytes.length];
                        for (int i = 0; i < bytes.length; i++) {
                            out[i] = bytes[bytes.length - 1 - i];
                        }
                        return out;
                    }
                    @Override public long combinePrimitives(boolean flag, byte b, short s, long l, float f, double d, char c) {
                        return l + (flag ? 1L : 0L) + b + s + (long) f + (long) d + c;
                    }
                    @Override public Summary summarize(
                        Mode mode,
                        UUID id,
                        Instant at,
                        BigDecimal amount,
                        List<String> items,
                        Map<String, Integer> counts
                    ) {
                        return new Summary(mode, id, at, amount, items, counts);
                    }
                    @Override public List<Summary> batch(List<Summary> input) {
                        return List.copyOf(input);
                    }
                    @Override public String probeContainment(String secretPath) {
                        StringBuilder sb = new StringBuilder();
                        sb.append("etc_passwd=").append(probeRead(Path.of("/etc/passwd"))).append('\n');
                        sb.append("proc_status=").append(probeRead(Path.of("/proc/self/status"))).append('\n');
                        sb.append("ungranted_file=").append(probeRead(Path.of(secretPath))).append('\n');
                        sb.append("tcp_socket=").append(probeSocket()).append('\n');
                        sb.append("fork_exec=").append(probeFork()).append('\n');
                        return sb.toString();
                    }
                    @Override public void fail(String message) {
                        throw new IllegalStateException(message);
                    }
                    private static String probeRead(Path p) {
                        try {
                            Files.readString(p);
                            return "allowed";
                        } catch (AccessDeniedException e) {
                            return "denied:EACCES";
                        } catch (Throwable t) {
                            return "other:" + t.getClass().getSimpleName();
                        }
                    }
                    private static String probeSocket() {
                        try (Socket s = new Socket()) {
                            s.connect(new InetSocketAddress("127.0.0.1", 1), 200);
                            return "allowed";
                        } catch (Throwable t) {
                            return "denied:" + t.getClass().getSimpleName();
                        }
                    }
                    private static String probeFork() {
                        try {
                            new ProcessBuilder("/bin/true").start();
                            return "allowed";
                        } catch (Throwable t) {
                            return "denied:" + t.getClass().getSimpleName();
                        }
                    }
                }
                """.trimIndent(),
        )

    private fun minimalContractSources(methodDecl: String): Map<String, String> =
        mapOf(
            "test.mismatch.EchoService" to
                """
                package test.mismatch;
                public interface EchoService {
                    $methodDecl
                }
                """.trimIndent(),
        )

    private fun compileJar(
        tempDir: Path,
        jarName: String,
        sources: Map<String, String>,
        classpath: String,
    ): Path {
        val work = Files.createTempDirectory(tempDir, "isolate-compile-")
        val srcDir = Files.createDirectory(work.resolve("src"))
        val outDir = Files.createDirectory(work.resolve("out"))
        val srcFiles =
            sources.map { (fqcn, code) ->
                val file = srcDir.resolve(fqcn.replace('.', '/') + ".java")
                Files.createDirectories(file.parent)
                Files.writeString(file, code)
            }
        val compiler = requireNotNull(ToolProvider.getSystemJavaCompiler()) { "JDK javac is required" }
        compiler.getStandardFileManager(null, null, null).use { fm ->
            val units = fm.getJavaFileObjectsFromPaths(srcFiles)
            val options =
                buildList {
                    add("-d")
                    add(outDir.toString())
                    add("-parameters")
                    if (classpath.isNotEmpty()) {
                        add("-classpath")
                        add(classpath)
                    }
                }
            val ok = compiler.getTask(null, fm, null, options, null, units).call()
            assertTrue(ok, "javac failed for $jarName")
        }
        val entries = LinkedHashMap<String, ByteArray>()
        Files.walk(outDir).use { stream ->
            stream.filter { Files.isRegularFile(it) }.forEach { file ->
                val rel = outDir.relativize(file).toString().replace(File.separatorChar, '/')
                entries[rel] = Files.readAllBytes(file)
            }
        }
        val jarPath = tempDir.resolve(jarName)
        JarOutputStream(Files.newOutputStream(jarPath)).use { out ->
            for ((name, bytes) in entries) {
                out.putNextEntry(JarEntry(name))
                out.write(bytes)
                out.closeEntry()
            }
        }
        Files.setPosixFilePermissions(jarPath, PosixFilePermissions.fromString("rw-r--r--"))
        return jarPath
    }

    private fun workerRuntimeClasspath(): List<Path> =
        System
            .getProperty("dev.mazewall.portal.worker.classpath")
            .split(File.pathSeparatorChar)
            .filter { it.isNotBlank() }
            .map(Path::of)
            .filter { path ->
                val descriptor =
                    try {
                        ModuleFinder
                            .of(path)
                            .findAll()
                            .singleOrNull()
                            ?.descriptor()
                    } catch (_: FindException) {
                        null
                    }
                descriptor != null &&
                    !descriptor.isAutomatic &&
                    descriptor.name() in
                    setOf(
                        "dev.mazewall.platform",
                        "dev.mazewall.enforcer",
                        "dev.mazewall.portal.runtime",
                        "dev.mazewall.portal.worker",
                        "kotlin.stdlib",
                    )
            }

    private fun isLinux(): Boolean = System.getProperty("os.name").lowercase(java.util.Locale.ROOT).contains("linux")
}
