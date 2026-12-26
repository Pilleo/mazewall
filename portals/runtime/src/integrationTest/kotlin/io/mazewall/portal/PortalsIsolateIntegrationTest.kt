package io.mazewall.portal

import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import org.junit.jupiter.api.parallel.Execution
import org.junit.jupiter.api.parallel.ExecutionMode
import test.isolate.Mode
import test.isolate.Summary
import test.isolate.TypedService
import test.mismatch.EchoService
import java.io.File
import java.lang.module.FindException
import java.lang.module.ModuleFinder
import java.math.BigDecimal
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import java.time.Instant
import java.util.UUID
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
        val previousTestFlag = System.getProperty("io.mazewall.test")
        System.setProperty("io.mazewall.test", "true")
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
                System.clearProperty("io.mazewall.test")
            } else {
                System.setProperty("io.mazewall.test", previousTestFlag)
            }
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
            .getProperty("io.mazewall.portal.worker.classpath")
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
                        "io.mazewall.platform",
                        "io.mazewall.enforcer",
                        "io.mazewall.portal.runtime",
                        "io.mazewall.portal.worker",
                        "kotlin.stdlib",
                    )
            }

    private fun isLinux(): Boolean = System.getProperty("os.name").lowercase(java.util.Locale.ROOT).contains("linux")
}
