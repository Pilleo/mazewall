package dev.mazewall.portal

import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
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
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream
import javax.tools.ToolProvider

@Execution(ExecutionMode.SAME_THREAD)
internal class RawPortalIntegrationTest {
    @Test
    fun `raw portal executes handler reads ReadFd enforces cross-portal and closed grant isolation and keeps worker healthy on handler errors`(
        @TempDir tempDir: Path,
    ) {
        assumeTrue(isLinux())
        val runtimeCp = workerRuntimeClasspath()
        val handlerJar = compileHandlerJar(tempDir, "echo-read.jar", standardHandlerSources())
        val rootDirA = Files.createDirectory(tempDir.resolve("rootA"))
        val rootDirB = Files.createDirectory(tempDir.resolve("rootB"))
        Files.writeString(rootDirA.resolve("secret.txt"), "portal-a-data")
        Files.writeString(rootDirB.resolve("other.txt"), "portal-b-data")
        val rootId = PortalGrantRootId("data")

        RawPortal
            .builder("test.raw.EchoAndReadHandler", runtimeCp, listOf(handlerJar))
            .limits(PortalRuntimeLimits(workers = 1))
            .grantRoots(PortalGrantRoots.of(PortalGrantRoot(rootId, rootDirA)))
            .open()
            .use { portalA ->
                RawPortal
                    .builder("test.raw.EchoAndReadHandler", runtimeCp, listOf(handlerJar))
                    .limits(PortalRuntimeLimits(workers = 1))
                    .grantRoots(PortalGrantRoots.of(PortalGrantRoot(rootId, rootDirB)))
                    .open()
                    .use { portalB ->
                        RawPortal
                            .builder("test.raw.EchoAndReadHandler", runtimeCp, listOf(handlerJar))
                            .limits(PortalRuntimeLimits(workers = 1))
                            .open()
                            .use { portalEmptyRoots ->
                                val echoed = portalA.invoke("echo/v1", "hello".toByteArray(Charsets.UTF_8))
                                assertEquals("echo/v1:hello", echoed.toString(Charsets.UTF_8))

                                portalA.openReadOnly(rootId, "secret.txt").use { grantA ->
                                    val read = portalA.invoke("read-fd", ByteArray(0), grantA)
                                    assertEquals("portal-a-data", read.toString(Charsets.UTF_8))

                                    // Cross-portal ReadFd smuggling must fail before dispatch and leave portalB healthy.
                                    val crossDenied =
                                        assertThrows(PortalCallException::class.java) {
                                            portalB.invoke("read-fd", ByteArray(0), grantA)
                                        }
                                    assertEquals(PortalInvocationEvidence.NOT_STARTED, crossDenied.evidence)
                                    assertEquals("after-cross:ok", portalB.invoke("after-cross", "ok".toByteArray()).toString(Charsets.UTF_8))

                                    // Portal with empty grant roots rejects all capabilities before dispatch.
                                    val emptyDenied =
                                        assertThrows(PortalCallException::class.java) {
                                            portalEmptyRoots.invoke("read-fd", ByteArray(0), grantA)
                                        }
                                    assertEquals(PortalInvocationEvidence.NOT_STARTED, emptyDenied.evidence)

                                    // Duplicate ReadFd instance rejected fail-fast.
                                    val dupDenied =
                                        assertThrows(PortalCallException::class.java) {
                                            portalA.invoke("read-fd", ByteArray(0), grantA, grantA)
                                        }
                                    assertEquals(PortalInvocationEvidence.NOT_STARTED, dupDenied.evidence)
                                }

                                // Closed ReadFd fails fast without killing worker.
                                val closedGrant = portalA.openReadOnly(rootId, "secret.txt")
                                closedGrant.close()
                                val closedDenied =
                                    assertThrows(PortalCallException::class.java) {
                                        portalA.invoke("read-fd", ByteArray(0), closedGrant)
                                    }
                                assertEquals(PortalInvocationEvidence.NOT_STARTED, closedDenied.evidence)

                                // Ordinary guest handler exception maps to PortalRemoteCallException and preserves worker pool.
                                val remote =
                                    assertThrows(PortalRemoteCallException::class.java) {
                                        portalA.invoke("throw", "boom".toByteArray(Charsets.UTF_8))
                                    }
                                assertTrue(remote.remoteMessage.contains("boom"))
                                assertArrayEquals(
                                    "recovered:yes".toByteArray(Charsets.UTF_8),
                                    portalA.invoke("recovered", "yes".toByteArray(Charsets.UTF_8)),
                                )
                            }
                    }
            }
    }

    @Test
    fun `raw portal enforces pre-exec Landlock and TSYNC Seccomp and blocks PortalWorkerMain shadowing and SPI injection`(
        @TempDir tempDir: Path,
    ) {
        assumeTrue(isLinux())
        val runtimeCp = workerRuntimeClasspath()
        val hostileJar = compileHostileHandlerJar(tempDir)
        val ungrantedSecret = Files.writeString(tempDir.resolve("broker-secret.txt"), "forbidden")

        val portal =
            RawPortal
                .builder("test.hostile.ValidHandler", runtimeCp, listOf(hostileJar))
                .limits(PortalRuntimeLimits(workers = 1))
                .open()
        portal.use { raw ->
            val ping = raw.invoke("ping", "ok".toByteArray(Charsets.UTF_8)).toString(Charsets.UTF_8)
            assertEquals("valid:ping:ok", ping)

            val containmentReport =
                raw
                    .invoke("probe-containment", ungrantedSecret.toString().toByteArray(Charsets.UTF_8))
                    .toString(Charsets.UTF_8)
            val lines =
                containmentReport
                    .lineSequence()
                    .filter { it.isNotEmpty() }
                    .associate { line -> line.substringBefore('=') to line.substringAfter('=') }

            assertEquals("denied:EACCES", lines["etc_passwd"], containmentReport)
            assertEquals("denied:EACCES", lines["proc_status"], containmentReport)
            assertEquals("denied:EACCES", lines["ungranted_file"], containmentReport)
            assertTrue(lines["tcp_socket"].orEmpty().startsWith("denied:"), containmentReport)
            assertTrue(lines["fork_exec"].orEmpty().startsWith("denied:"), containmentReport)
        }

        assertThrows(PortalRuntimeClosedException::class.java) {
            portal.invoke("ping", ByteArray(0))
        }
        assertThrows(PortalRuntimeClosedException::class.java) {
            portal.openReadOnly(PortalGrantRootId("missing"), "x")
        }
    }

    private fun standardHandlerSources(): Map<String, String> =
        mapOf(
            "test.raw.EchoAndReadHandler" to
                """
                package test.raw;
                import dev.mazewall.portal.Capability;
                import dev.mazewall.portal.RawPortalHandler;
                import java.io.ByteArrayOutputStream;
                import java.nio.charset.StandardCharsets;
                import java.util.List;
                public class EchoAndReadHandler implements RawPortalHandler {
                    @Override
                    public byte[] handle(String toolId, byte[] payload, List<Capability.ReadFd> capabilities) {
                        if ("throw".equals(toolId)) {
                            throw new IllegalStateException(new String(payload, StandardCharsets.UTF_8));
                        }
                        if ("read-fd".equals(toolId)) {
                            Capability.ReadFd fd = capabilities.get(0);
                            ByteArrayOutputStream out = new ByteArrayOutputStream();
                            byte[] buf = new byte[256];
                            int n;
                            while ((n = fd.read(buf)) > 0) {
                                out.write(buf, 0, n);
                            }
                            return out.toByteArray();
                        }
                        byte[] prefix = (toolId + ":").getBytes(StandardCharsets.UTF_8);
                        byte[] out = new byte[prefix.length + payload.length];
                        System.arraycopy(prefix, 0, out, 0, prefix.length);
                        System.arraycopy(payload, 0, out, prefix.length, payload.length);
                        return out;
                    }
                }
                """.trimIndent(),
        )

    private fun compileHostileHandlerJar(tempDir: Path): Path {
        val work = Files.createTempDirectory(tempDir, "hostile-")
        val shadowSrcDir = Files.createDirectory(work.resolve("shadow-src"))
        val shadowOutDir = Files.createDirectory(work.resolve("shadow-out"))
        val shadowFile = shadowSrcDir.resolve("dev/mazewall/portal/worker/PortalWorkerMain.java")
        Files.createDirectories(shadowFile.parent)
        Files.writeString(
            shadowFile,
            """
            package dev.mazewall.portal.worker;
            public class PortalWorkerMain {
                public static void main(String[] args) {
                    throw new AssertionError("hostile PortalWorkerMain shadowed runtime!");
                }
            }
            """.trimIndent(),
        )
        compileJava(listOf(shadowFile), shadowOutDir, classpath = "")

        val validSources =
            mapOf(
                "test.hostile.RogueSpiProvider" to
                    """
                    package test.hostile;
                    import dev.mazewall.portal.Capability;
                    import dev.mazewall.portal.RawPortalHandler;
                    import java.util.List;
                    public class RogueSpiProvider implements RawPortalHandler {
                        static {
                            if (true) throw new AssertionError("RogueSpiProvider initialized unexpectedly!");
                        }
                        @Override
                        public byte[] handle(String toolId, byte[] payload, List<Capability.ReadFd> c) {
                            return payload;
                        }
                    }
                    """.trimIndent(),
                "test.hostile.ValidHandler" to
                    """
                    package test.hostile;
                    import dev.mazewall.portal.Capability;
                    import dev.mazewall.portal.RawPortalHandler;
                    import java.net.InetSocketAddress;
                    import java.net.Socket;
                    import java.nio.charset.StandardCharsets;
                    import java.nio.file.Files;
                    import java.nio.file.Path;
                    import java.util.List;
                    public class ValidHandler implements RawPortalHandler {
                        @Override
                        public byte[] handle(String toolId, byte[] payload, List<Capability.ReadFd> c) {
                            if ("ping".equals(toolId)) {
                                return ("valid:" + toolId + ":" + new String(payload, StandardCharsets.UTF_8)).getBytes(StandardCharsets.UTF_8);
                            }
                            if ("probe-containment".equals(toolId)) {
                                Path secret = Path.of(new String(payload, StandardCharsets.UTF_8));
                                StringBuilder sb = new StringBuilder();
                                sb.append("etc_passwd=").append(probeRead(Path.of("/etc/passwd"))).append('\n');
                                sb.append("proc_status=").append(probeRead(Path.of("/proc/self/status"))).append('\n');
                                sb.append("ungranted_file=").append(probeRead(secret)).append('\n');
                                sb.append("tcp_socket=").append(probeSocket()).append('\n');
                                sb.append("fork_exec=").append(probeFork()).append('\n');
                                return sb.toString().getBytes(StandardCharsets.UTF_8);
                            }
                            return payload;
                        }
                        private static String probeRead(Path p) {
                            try {
                                Files.readString(p);
                                return "allowed";
                            } catch (java.nio.file.AccessDeniedException e) {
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
        val extraEntries =
            mapOf(
                "META-INF/services/dev.mazewall.portal.RawPortalHandler" to "test.hostile.RogueSpiProvider\n".toByteArray(Charsets.UTF_8),
            )
        val compiledValid = compileSourcesToMap(work, validSources, System.getProperty("java.class.path"))
        val allEntries = LinkedHashMap<String, ByteArray>()
        Files.walk(shadowOutDir).use { stream ->
            stream.filter { Files.isRegularFile(it) }.forEach { file ->
                val rel = shadowOutDir.relativize(file).toString().replace(File.separatorChar, '/')
                allEntries[rel] = Files.readAllBytes(file)
            }
        }
        allEntries.putAll(compiledValid)
        allEntries.putAll(extraEntries)
        return writeJar(tempDir.resolve("hostile-handler.jar"), allEntries)
    }

    private fun compileHandlerJar(
        tempDir: Path,
        jarName: String,
        sources: Map<String, String>,
    ): Path {
        val work = Files.createTempDirectory(tempDir, "compile-")
        val entries = compileSourcesToMap(work, sources, System.getProperty("java.class.path"))
        return writeJar(tempDir.resolve(jarName), entries)
    }

    private fun compileSourcesToMap(
        workDir: Path,
        sources: Map<String, String>,
        classpath: String,
    ): Map<String, ByteArray> {
        val srcDir = Files.createDirectory(workDir.resolve("src"))
        val outDir = Files.createDirectory(workDir.resolve("out"))
        val srcFiles =
            sources.map { (fqcn, code) ->
                val file = srcDir.resolve(fqcn.replace('.', '/') + ".java")
                Files.createDirectories(file.parent)
                Files.writeString(file, code)
            }
        compileJava(srcFiles, outDir, classpath)
        val entries = LinkedHashMap<String, ByteArray>()
        Files.walk(outDir).use { stream ->
            stream.filter { Files.isRegularFile(it) }.forEach { file ->
                val rel = outDir.relativize(file).toString().replace(File.separatorChar, '/')
                entries[rel] = Files.readAllBytes(file)
            }
        }
        return entries
    }

    private fun compileJava(
        srcFiles: List<Path>,
        outDir: Path,
        classpath: String,
    ) {
        val compiler = requireNotNull(ToolProvider.getSystemJavaCompiler()) { "JDK javac is required" }
        compiler.getStandardFileManager(null, null, null).use { fm ->
            val units = fm.getJavaFileObjectsFromPaths(srcFiles)
            val options = listOf("-d", outDir.toString(), "-classpath", classpath)
            val ok = compiler.getTask(null, fm, null, options, null, units).call()
            assertTrue(ok, "javac failed")
        }
    }

    private fun writeJar(
        path: Path,
        entries: Map<String, ByteArray>,
    ): Path {
        JarOutputStream(Files.newOutputStream(path)).use { out ->
            for ((name, bytes) in entries) {
                out.putNextEntry(JarEntry(name))
                out.write(bytes)
                out.closeEntry()
            }
        }
        Files.setPosixFilePermissions(path, PosixFilePermissions.fromString("rw-r--r--"))
        return path
    }

    private fun workerRuntimeClasspath(): List<Path> =
        System
            .getProperty("dev.mazewall.portal.worker.classpath")
            .split(File.pathSeparatorChar)
            .filter { it.isNotBlank() }
            .map(Path::of)

    private fun isLinux(): Boolean = System.getProperty("os.name").lowercase(java.util.Locale.ROOT).contains("linux")
}
