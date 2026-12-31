package dev.mazewall.portal.worker

import dev.mazewall.portal.Capability
import dev.mazewall.portal.PortalMalformedPayloadException
import dev.mazewall.portal.spi.PortalFrame
import dev.mazewall.portal.spi.PortalInternalMethods
import dev.mazewall.portal.spi.PortalKind
import dev.mazewall.portal.spi.PortalPayload
import dev.mazewall.portal.spi.RawPortalProtocol
import dev.mazewall.portal.wire.PortalMethod
import dev.mazewall.portal.wire.PortalRequestWriter
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.File
import java.net.URLClassLoader
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream
import javax.tools.ToolProvider

internal class RawPortalWorkerBootstrapTest {
    @Test
    fun `parse handles absent valid and invalid raw worker flags`(
        @TempDir tempDir: Path,
    ) {
        val jarA = writeJar(tempDir.resolve("a.jar"), emptyMap())
        val jarB = writeJar(tempDir.resolve("b.jar"), emptyMap())
        assertNull(RawPortalWorkerBootstrap.parse(arrayOf("/tmp/portal.sock", "--parent-session", "abc")))

        val parsed =
            RawPortalWorkerBootstrap.parse(
                arrayOf(
                    "/tmp/portal.sock",
                    "--raw-handler",
                    "com.example.Handler",
                    "--raw-classpath",
                    listOf(jarA.toString(), jarB.toString()).joinToString(File.pathSeparator),
                ),
            )
        assertNotNull(parsed)
        assertEquals("com.example.Handler", parsed?.handlerClassName)
        assertEquals(listOf(jarA.toAbsolutePath().normalize(), jarB.toAbsolutePath().normalize()), parsed?.handlerClasspath)

        val badArgLists =
            listOf(
                arrayOf("/tmp/portal.sock", "--raw-handler", "com.example.Handler"),
                arrayOf("/tmp/portal.sock", "--raw-classpath", jarA.toString()),
                arrayOf("/tmp/portal.sock", "--raw-handler", "com.example.Handler", "--raw-handler", "com.example.Handler", "--raw-classpath", jarA.toString()),
                arrayOf("/tmp/portal.sock", "--raw-handler", "com.example.Handler", "--raw-classpath", jarA.toString(), "--worker-group", "g"),
                arrayOf("/tmp/portal.sock", "--raw-handler", "com.example.Handler", "--raw-classpath", jarA.toString(), "--worker-bundle", "/tmp/b.zip"),
                arrayOf("/tmp/portal.sock", "--raw-handler", "com.example.Handler", "--raw-classpath", jarA.toString(), "--isolated-launch-id", "id"),
                arrayOf("/tmp/portal.sock", "--raw-handler", "--flag", "--raw-classpath", jarA.toString()),
                arrayOf("/tmp/portal.sock", "--raw-handler", "com.example.Handler", "--raw-classpath", tempDir.toString()),
                arrayOf("/tmp/portal.sock", "--raw-handler", "com.example.Handler", "--raw-classpath", "${jarA}${File.pathSeparator}$jarA"),
                arrayOf("/tmp/portal.sock", "--raw-handler", "com.example.Handler", "--raw-classpath", "*"),
            )
        for (bad in badArgLists) {
            assertThrows(IllegalArgumentException::class.java) {
                RawPortalWorkerBootstrap.parse(bad)
            }
        }

        assertThrows(IllegalArgumentException::class.java) {
            RawPortalWorkerBootstrap.parse(
                arrayOf("/tmp/portal.sock", "--raw-handler", "com.example.Handler", "--raw-classpath", jarA.toString()),
                dispatchersProperty = "com.example.GeneratedDispatcher",
            )
        }
    }

    @Test
    fun `captureGeneration matches broker generation without loading manifests`(
        @TempDir tempDir: Path,
    ) {
        val runtimeJar = writeJar(tempDir.resolve("runtime.jar"), emptyMap())
        val handlerJar = writeJar(tempDir.resolve("handler.jar"), emptyMap())
        val config = RawPortalWorkerConfig("com.example.GoodHandler", listOf(handlerJar))

        val workerGen = RawPortalWorkerBootstrap.captureGeneration(runtimeJar.toString(), config, PortalWorkerMain::class.java.classLoader)
        val brokerGen = dev.mazewall.portal.spi.PortalWorkerGeneration
            .captureRaw(runtimeJar.toString(), "com.example.GoodHandler", listOf(handlerJar))
        assertEquals(brokerGen, workerGen)
    }

    @Test
    fun `createDispatcher loads valid handler dispatches RAW_INVOKE and rejects non-RAW methods and malformed frames`(
        @TempDir tempDir: Path,
    ) {
        val jar =
            compileHandlerJar(
                tempDir,
                "handlers.jar",
                mapOf(
                    "test.handlers.EchoRawHandler" to
                        """
                        package test.handlers;
                        import dev.mazewall.portal.Capability;
                        import dev.mazewall.portal.RawPortalHandler;
                        import java.nio.charset.StandardCharsets;
                        import java.util.List;
                        public class EchoRawHandler implements RawPortalHandler {
                            @Override
                            public byte[] handle(String toolId, byte[] payload, List<Capability.ReadFd> capabilities) {
                                byte[] prefix = (toolId + ":").getBytes(StandardCharsets.UTF_8);
                                byte[] out = new byte[prefix.length + payload.length];
                                System.arraycopy(prefix, 0, out, 0, prefix.length);
                                System.arraycopy(payload, 0, out, prefix.length, payload.length);
                                return out;
                            }
                        }
                        """.trimIndent(),
                    "test.handlers.OuterHost" to
                        """
                        package test.handlers;
                        import dev.mazewall.portal.Capability;
                        import dev.mazewall.portal.RawPortalHandler;
                        import java.util.List;
                        public class OuterHost {
                            public static class StaticNested implements RawPortalHandler {
                                @Override
                                public byte[] handle(String toolId, byte[] payload, List<Capability.ReadFd> capabilities) {
                                    return payload;
                                }
                            }
                            public class InstanceInner implements RawPortalHandler {
                                public InstanceInner() {}
                                @Override
                                public byte[] handle(String toolId, byte[] payload, List<Capability.ReadFd> capabilities) {
                                    return payload;
                                }
                            }
                        }
                        """.trimIndent(),
                    "test.handlers.OversizedHandler" to
                        """
                        package test.handlers;
                        import dev.mazewall.portal.Capability;
                        import dev.mazewall.portal.spi.PortalFrame;
                        import dev.mazewall.portal.RawPortalHandler;
                        import java.util.List;
                        public class OversizedHandler implements RawPortalHandler {
                            @Override
                            public byte[] handle(String toolId, byte[] payload, List<Capability.ReadFd> capabilities) {
                                return new byte[PortalFrame.MAX_PAYLOAD + 1];
                            }
                        }
                        """.trimIndent(),
                ),
            )

        val handle = RawPortalWorkerBootstrap.createDispatcher(RawPortalWorkerConfig("test.handlers.EchoRawHandler", listOf(jar)), RawPortalWorkerMainOrAppLoader())
        try {
            val req = RawPortalProtocol.encodeRequest("sum/v1", "hi".toByteArray(), 1024)
            val reply = handle.dispatcher.dispatch(PortalInternalMethods.RAW_INVOKE, req, emptyList())
            assertArrayEquals("sum/v1:hi".toByteArray(), reply)

            val wrongMethods = listOf(PortalMethod.Echo, PortalMethod.Checksum, PortalMethod.Sleep, PortalMethod.Generated(1000), PortalInternalMethods.WORKER_READY)
            for (method in wrongMethods) {
                assertThrows(PortalMalformedPayloadException::class.java) {
                    handle.dispatcher.dispatch(method, req, emptyList())
                }
            }

            assertThrows(PortalMalformedPayloadException::class.java) {
                handle.dispatcher.dispatch(PortalInternalMethods.RAW_INVOKE, req + byteArrayOf(0), emptyList())
            }
            val badTool = PortalRequestWriter(1024)
                .apply {
                string("../bad")
                bytes(ByteArray(0))
            }.toByteArray()
            assertThrows(PortalMalformedPayloadException::class.java) {
                handle.dispatcher.dispatch(PortalInternalMethods.RAW_INVOKE, badTool, emptyList())
            }
        } finally {
            handle.closeable.close()
        }

        // Static nested class succeeds; non-static inner class fails.
        RawPortalWorkerBootstrap.createDispatcher(RawPortalWorkerConfig("test.handlers.OuterHost\$StaticNested", listOf(jar)), RawPortalWorkerMainOrAppLoader()).useHandle {
            val out = it.dispatcher.dispatch(PortalInternalMethods.RAW_INVOKE, RawPortalProtocol.encodeRequest("nested", byteArrayOf(7), 1024), emptyList())
            assertArrayEquals(byteArrayOf(7), out)
        }
        assertThrows(IllegalArgumentException::class.java) {
            RawPortalWorkerBootstrap.createDispatcher(RawPortalWorkerConfig("test.handlers.OuterHost\$InstanceInner", listOf(jar)), RawPortalWorkerMainOrAppLoader())
        }

        // Oversized response fails closed with PortalMalformedPayloadException.
        RawPortalWorkerBootstrap.createDispatcher(RawPortalWorkerConfig("test.handlers.OversizedHandler", listOf(jar)), RawPortalWorkerMainOrAppLoader()).useHandle { oversized ->
            val req = RawPortalProtocol.encodeRequest("big", ByteArray(0), 1024)
            assertThrows(PortalMalformedPayloadException::class.java) {
                oversized.dispatcher.dispatch(PortalInternalMethods.RAW_INVOKE, req, emptyList())
            }
        }
        // Tighter configured maxResponseBytes rejects smaller handler responses before send.
        RawPortalWorkerBootstrap
            .createDispatcher(
            RawPortalWorkerConfig("test.handlers.EchoRawHandler", listOf(jar)),
            RawPortalWorkerMainOrAppLoader(),
            maxResponseBytes = 4,
        ).useHandle { bounded ->
            val req = RawPortalProtocol.encodeRequest("echo", byteArrayOf(1, 2, 3, 4, 5), 1024)
            assertThrows(PortalMalformedPayloadException::class.java) {
                bounded.dispatcher.dispatch(PortalInternalMethods.RAW_INVOKE, req, emptyList())
            }
        }
    }

    @Test
    fun `createDispatcher does not initialize non-handler gadgets and rejects parent-loader or non-public handlers`(
        @TempDir tempDir: Path,
    ) {
        val marker = tempDir.resolve("clinit.ran")
        val jar =
            compileHandlerJar(
                tempDir,
                "invalid-handlers.jar",
                mapOf(
                    "test.gadget.ExplodingGadget" to
                        """
                        package test.gadget;
                        import java.nio.file.*;
                        public class ExplodingGadget {
                            static {
                                try {
                                    Files.writeString(Path.of("${marker.toString().replace("\\", "\\\\")}"), "ran");
                                } catch (Exception e) { throw new RuntimeException(e); }
                            }
                        }
                        """.trimIndent(),
                    "test.bad.AbstractHandler" to
                        """
                        package test.bad;
                        import dev.mazewall.portal.RawPortalHandler;
                        public abstract class AbstractHandler implements RawPortalHandler {}
                        """.trimIndent(),
                    "test.bad.InterfaceHandler" to
                        """
                        package test.bad;
                        import dev.mazewall.portal.RawPortalHandler;
                        public interface InterfaceHandler extends RawPortalHandler {}
                        """.trimIndent(),
                    "test.bad.PackagePrivateHandler" to
                        """
                        package test.bad;
                        import dev.mazewall.portal.Capability;
                        import dev.mazewall.portal.RawPortalHandler;
                        import java.util.List;
                        class PackagePrivateHandler implements RawPortalHandler {
                            public PackagePrivateHandler() {}
                            public byte[] handle(String toolId, byte[] payload, List<Capability.ReadFd> c) { return payload; }
                        }
                        """.trimIndent(),
                    "test.bad.ArgCtorHandler" to
                        """
                        package test.bad;
                        import dev.mazewall.portal.Capability;
                        import dev.mazewall.portal.RawPortalHandler;
                        import java.util.List;
                        public class ArgCtorHandler implements RawPortalHandler {
                            public ArgCtorHandler(String required) {}
                            public byte[] handle(String toolId, byte[] payload, List<Capability.ReadFd> c) { return payload; }
                        }
                        """.trimIndent(),
                    "test.good.ParentOwnedHandler" to
                        """
                        package test.good;
                        import dev.mazewall.portal.Capability;
                        import dev.mazewall.portal.RawPortalHandler;
                        import java.util.List;
                        public class ParentOwnedHandler implements RawPortalHandler {
                            public byte[] handle(String toolId, byte[] payload, List<Capability.ReadFd> c) { return payload; }
                        }
                        """.trimIndent(),
                ),
            )

        // <clinit> on non-RawPortalHandler gadget MUST NOT execute.
        assertThrows(IllegalArgumentException::class.java) {
            RawPortalWorkerBootstrap.createDispatcher(RawPortalWorkerConfig("test.gadget.ExplodingGadget", listOf(jar)), RawPortalWorkerMainOrAppLoader())
        }
        assertTrue(Files.notExists(marker))

        assertThrows(IllegalArgumentException::class.java) {
            RawPortalWorkerBootstrap.createDispatcher(RawPortalWorkerConfig("test.bad.AbstractHandler", listOf(jar)), RawPortalWorkerMainOrAppLoader())
        }
        assertThrows(IllegalArgumentException::class.java) {
            RawPortalWorkerBootstrap.createDispatcher(RawPortalWorkerConfig("test.bad.InterfaceHandler", listOf(jar)), RawPortalWorkerMainOrAppLoader())
        }
        assertThrows(IllegalArgumentException::class.java) {
            RawPortalWorkerBootstrap.createDispatcher(RawPortalWorkerConfig("test.bad.PackagePrivateHandler", listOf(jar)), RawPortalWorkerMainOrAppLoader())
        }
        assertThrows(NoSuchMethodException::class.java) {
            RawPortalWorkerBootstrap.createDispatcher(RawPortalWorkerConfig("test.bad.ArgCtorHandler", listOf(jar)), RawPortalWorkerMainOrAppLoader())
        }

        // Class resolved via parentLoader instead of handlerClasspath must be rejected.
        val parentLoader = URLClassLoader(arrayOf(jar.toUri().toURL()), RawPortalWorkerMainOrAppLoader())
        val emptyHandlerJar = writeJar(tempDir.resolve("empty.jar"), emptyMap())
        parentLoader.use {
            assertThrows(IllegalArgumentException::class.java) {
                RawPortalWorkerBootstrap.createDispatcher(RawPortalWorkerConfig("test.good.ParentOwnedHandler", listOf(emptyHandlerJar)), parentLoader)
            }
        }
    }

    @Test
    fun `handler exception through PortalWorkerDriver produces remote Error frame cleanly`(
        @TempDir tempDir: Path,
    ) {
        val jar =
            compileHandlerJar(
                tempDir,
                "throwing.jar",
                mapOf(
                    "test.handlers.ThrowingHandler" to
                        """
                        package test.handlers;
                        import dev.mazewall.portal.Capability;
                        import dev.mazewall.portal.RawPortalHandler;
                        import java.util.List;
                        public class ThrowingHandler implements RawPortalHandler {
                            @Override
                            public byte[] handle(String toolId, byte[] payload, List<Capability.ReadFd> capabilities) {
                                throw new IllegalStateException("tool failure");
                            }
                        }
                        """.trimIndent(),
                ),
            )
        val sent = ArrayList<PortalFrame>()
        val request = PortalFrame(PortalKind.Request, 1, PortalInternalMethods.RAW_INVOKE, PortalPayload(RawPortalProtocol.encodeRequest("fail", ByteArray(0), 1024)), 0)
        var delivered = false
        val transport =
            object : PortalWorkerTransport {
                override fun receive(): PortalWorkerReceive =
                    if (!delivered) {
                        delivered = true
                        PortalWorkerReceive.Frame(request)
                    } else {
                        PortalWorkerReceive.PeerClosed
                    }

                override fun send(frame: PortalFrame) {
                    sent.add(frame)
                }

                override fun retire() = Unit
            }
        RawPortalWorkerBootstrap.createDispatcher(RawPortalWorkerConfig("test.handlers.ThrowingHandler", listOf(jar)), RawPortalWorkerMainOrAppLoader()).useHandle { handle ->
            PortalWorkerDriver(transport, handle.dispatcher).run()
        }
        assertEquals(1, sent.size)
        assertEquals(PortalKind.Error, sent.single().kind)
        assertEquals(PortalInternalMethods.RAW_INVOKE, sent.single().method)
    }

    private fun RawPortalWorkerMainOrAppLoader(): ClassLoader = PortalWorkerMain::class.java.classLoader

    private inline fun <T> RawPortalDispatcherHandle.useHandle(block: (RawPortalDispatcherHandle) -> T): T =
        try {
            block(this)
        } finally {
            closeable.close()
        }

    private fun writeJar(
        path: Path,
        entries: Map<String, ByteArray>,
    ): Path {
        val effectiveEntries = if (entries.isEmpty()) mapOf("marker.txt" to "ok".encodeToByteArray()) else entries
        JarOutputStream(Files.newOutputStream(path)).use { out ->
            for ((name, bytes) in effectiveEntries) {
                out.putNextEntry(JarEntry(name))
                out.write(bytes)
                out.closeEntry()
            }
        }
        Files.setPosixFilePermissions(path, PosixFilePermissions.fromString("rw-r--r--"))
        return path
    }

    private fun compileHandlerJar(
        tempDir: Path,
        jarName: String,
        sources: Map<String, String>,
    ): Path {
        val work = Files.createTempDirectory(tempDir, "compile-")
        val srcDir = Files.createDirectory(work.resolve("src"))
        val outDir = Files.createDirectory(work.resolve("out"))
        val srcFiles =
            sources.map { (fqcn, code) ->
                val rel = fqcn.replace('.', '/') + ".java"
                val file = srcDir.resolve(rel)
                Files.createDirectories(file.parent)
                Files.writeString(file, code)
            }
        val compiler = requireNotNull(ToolProvider.getSystemJavaCompiler()) { "JDK javac is required" }
        compiler.getStandardFileManager(null, null, null).use { fm ->
            val compilationUnits = fm.getJavaFileObjectsFromPaths(srcFiles)
            val options = listOf("-d", outDir.toString(), "-classpath", System.getProperty("java.class.path"))
            val ok = compiler.getTask(null, fm, null, options, null, compilationUnits).call()
            assertTrue(ok, "javac failed for $jarName")
        }
        val classEntries = LinkedHashMap<String, ByteArray>()
        Files.walk(outDir).use { stream ->
            stream.filter { Files.isRegularFile(it) }.forEach { file ->
                val rel = outDir.relativize(file).toString().replace(File.separatorChar, '/')
                classEntries[rel] = Files.readAllBytes(file)
            }
        }
        return writeJar(tempDir.resolve(jarName), classEntries)
    }
}
