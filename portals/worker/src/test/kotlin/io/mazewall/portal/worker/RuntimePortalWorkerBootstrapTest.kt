package io.mazewall.portal.worker

import io.mazewall.portal.PortalMalformedPayloadException
import io.mazewall.portal.spi.PortalFrame
import io.mazewall.portal.spi.PortalWorkerGeneration
import io.mazewall.portal.spi.schema.BoundaryTypes
import io.mazewall.portal.spi.schema.PortalWireMethodDescriptor
import io.mazewall.portal.spi.schema.PortalWireParameterDescriptor
import io.mazewall.portal.spi.schema.PortalWireReplyDescriptor
import io.mazewall.portal.spi.schema.PortalWireSchema
import io.mazewall.portal.spi.schema.PortalWireServiceDescriptor
import io.mazewall.portal.wire.PortalCodec
import io.mazewall.portal.wire.PortalMethod
import io.mazewall.portal.wire.PortalRequestWriter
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

internal class RuntimePortalWorkerBootstrapTest {
    private val validFingerprint = "sha256:" + "a".repeat(64)

    @Test
    fun `parse handles absent valid and invalid runtime worker flags`(
        @TempDir tempDir: Path,
    ) {
        val jar = writeJar(tempDir.resolve("guest.jar"), emptyMap())
        assertNull(RuntimePortalWorkerBootstrap.parse(arrayOf("/tmp/portal.sock", "--parent-session", "abc")))

        val validArgs =
            arrayOf(
                "/tmp/portal.sock",
                "--runtime-contract",
                "com.example.Svc",
                "--runtime-impl",
                "com.example.SvcImpl",
                "--runtime-schema-fingerprint",
                validFingerprint,
            )
        val parsed = RuntimePortalWorkerBootstrap.parse(validArgs, guestClasspath = listOf(jar))
        assertNotNull(parsed)
        assertEquals("com.example.Svc", parsed?.contractClassName)
        assertEquals("com.example.SvcImpl", parsed?.implementationClassName)
        assertEquals(validFingerprint, parsed?.schemaFingerprint)
        assertEquals(listOf(jar.toRealPath()), parsed?.guestClasspath)

        val badCases =
            listOf(
                arrayOf("/tmp/portal.sock", "--runtime-contract", "com.example.Svc") to listOf(jar),
                validArgs to emptyList(),
                (validArgs + arrayOf("--runtime-contract", "com.example.Svc")) to listOf(jar),
                (validArgs + arrayOf("--worker-group", "g")) to listOf(jar),
                (validArgs + arrayOf("--worker-bundle", "/tmp/b.zip")) to listOf(jar),
                (validArgs + arrayOf("--isolated-launch-id", "id")) to listOf(jar),
                arrayOf("/tmp/portal.sock", "--runtime-contract", "--bad", "--runtime-impl", "com.example.SvcImpl", "--runtime-schema-fingerprint", validFingerprint) to listOf(jar),
                arrayOf("/tmp/portal.sock", "--runtime-contract", "com.example.Svc", "--runtime-impl", "com.example.Svc", "--runtime-schema-fingerprint", validFingerprint) to listOf(jar),
                arrayOf("/tmp/portal.sock", "--runtime-contract", "com.example.Svc", "--runtime-impl", "com.example.SvcImpl", "--runtime-schema-fingerprint", "bad") to listOf(jar),
            )
        for ((args, cp) in badCases) {
            assertThrows(IllegalArgumentException::class.java) {
                RuntimePortalWorkerBootstrap.parse(args, guestClasspath = cp)
            }
        }

        assertThrows(IllegalArgumentException::class.java) {
            RuntimePortalWorkerBootstrap.parse(validArgs, dispatchersProperty = "com.example.Disp", guestClasspath = listOf(jar))
        }
    }

    @Test
    fun `captureGeneration and captureRequiredGeneration match broker captureRuntime`(
        @TempDir tempDir: Path,
    ) {
        val runtimeJar = writeJar(tempDir.resolve("runtime.jar"), emptyMap())
        val guestJar = writeJar(tempDir.resolve("guest.jar"), emptyMap())
        val config = RuntimePortalWorkerConfig("com.example.Svc", "com.example.SvcImpl", validFingerprint, listOf(guestJar))

        val direct = RuntimePortalWorkerBootstrap.captureGeneration(runtimeJar.toString(), config, PortalWorkerMain::class.java.classLoader)
        val required = RuntimePortalWorkerBootstrap.captureRequiredGeneration(runtimeJar.toString(), config, PortalWorkerMain::class.java.classLoader)
        val expected = PortalWorkerGeneration.captureRuntime(runtimeJar.toString(), "com.example.Svc", "com.example.SvcImpl", validFingerprint, listOf(guestJar))

        assertEquals(expected, direct)
        assertEquals(expected, required)
    }

    @Test
    fun `createDispatcher synthesizes dispatcher validates contract and rejects bad methods and oversized replies`(
        @TempDir tempDir: Path,
    ) {
        val jar =
            compileJar(
                tempDir,
                "runtime-svc.jar",
                mapOf(
                    "test.rt.Echo" to
                        """
                        package test.rt;
                        public interface Echo {
                            String echo(String input);
                        }
                        """.trimIndent(),
                    "test.rt.EchoImpl" to
                        """
                        package test.rt;
                        public class EchoImpl implements Echo {
                            @Override public String echo(String input) { return "rt:" + input; }
                        }
                        """.trimIndent(),
                    "test.rt.NotAnImpl" to
                        """
                        package test.rt;
                        public class NotAnImpl {}
                        """.trimIndent(),
                    "test.rt.AbstractImpl" to
                        """
                        package test.rt;
                        public abstract class AbstractImpl implements Echo {}
                        """.trimIndent(),
                    "test.rt.NonPublicImpl" to
                        """
                        package test.rt;
                        class NonPublicImpl implements Echo {
                            @Override public String echo(String input) { return input; }
                        }
                        """.trimIndent(),
                    "test.rt.Outer" to
                        """
                        package test.rt;
                        public class Outer {
                            public class InnerImpl implements Echo {
                                @Override public String echo(String input) { return input; }
                            }
                        }
                        """.trimIndent(),
                ),
            )

        val (fingerprint, methodId) =
            URLClassLoader(arrayOf(jar.toUri().toURL()), PortalWorkerMain::class.java.classLoader).use { loader ->
                val svc = loader.loadClass("test.rt.Echo")
                val method = svc.getMethod("echo", String::class.java)
                val id = PortalWireSchema.methodId(svc, method)
                val descriptor =
                    PortalWireServiceDescriptor(
                        service = svc,
                        methods =
                            listOf(
                                PortalWireMethodDescriptor(
                                    id = id,
                                    name = method.name,
                                    parameters = listOf(PortalWireParameterDescriptor("input", BoundaryTypes.Kind.StringT, nullable = false)),
                                    reply = PortalWireReplyDescriptor(BoundaryTypes.Kind.StringT, nullable = false),
                                    exceptionTypeNames = emptyList(),
                                ),
                            ),
                    )
                PortalWireSchema.fingerprint(descriptor) to id
            }

        val config = RuntimePortalWorkerConfig("test.rt.Echo", "test.rt.EchoImpl", fingerprint, listOf(jar))
        val handle = RuntimePortalWorkerBootstrap.createDispatcher(config, PortalWorkerMain::class.java.classLoader, maxResponseBytes = 64)
        handle.closeable.use {
            val req = PortalRequestWriter().apply { string("hi") }.toByteArray()
            val reply = handle.dispatcher.dispatch(PortalMethod.Generated(methodId), req, emptyList())
            assertEquals("rt:hi", PortalCodec.Reader(reply).string())

            assertThrows(UnknownPortalMethod::class.java) {
                handle.dispatcher.dispatch(PortalMethod.Generated(methodId + 1), req, emptyList())
            }
            for (builtin in listOf(PortalMethod.Echo, PortalMethod.Checksum, PortalMethod.Sleep)) {
                assertThrows(PortalMalformedPayloadException::class.java) {
                    handle.dispatcher.dispatch(builtin, req, emptyList())
                }
            }
        }

        val smallHandle = RuntimePortalWorkerBootstrap.createDispatcher(config, PortalWorkerMain::class.java.classLoader, maxResponseBytes = 8)
        smallHandle.closeable.use {
            val req = PortalRequestWriter().apply { string("too-long-payload") }.toByteArray()
            assertThrows(io.mazewall.portal.PortalCallException::class.java) {
                smallHandle.dispatcher.dispatch(PortalMethod.Generated(methodId), req, emptyList())
            }
        }

        assertThrows(IllegalArgumentException::class.java) {
            RuntimePortalWorkerBootstrap.createDispatcher(config, PortalWorkerMain::class.java.classLoader, maxResponseBytes = 0)
        }
        assertThrows(IllegalArgumentException::class.java) {
            RuntimePortalWorkerBootstrap.createDispatcher(config, PortalWorkerMain::class.java.classLoader, maxResponseBytes = PortalFrame.MAX_PAYLOAD + 1)
        }

        val invalidConfigs =
            listOf(
                config.copy(schemaFingerprint = validFingerprint),
                config.copy(contractClassName = "test.rt.NotAnImpl"),
                config.copy(implementationClassName = "test.rt.NotAnImpl"),
                config.copy(implementationClassName = "test.rt.AbstractImpl"),
                config.copy(implementationClassName = "test.rt.NonPublicImpl"),
                config.copy(implementationClassName = "test.rt.Outer\$InnerImpl"),
                config.copy(contractClassName = "io.mazewall.portal.RawPortalHandler"),
            )
        for (bad in invalidConfigs) {
            assertThrows(IllegalArgumentException::class.java) {
                RuntimePortalWorkerBootstrap.createDispatcher(bad, PortalWorkerMain::class.java.classLoader)
            }
        }
    }

    private fun compileJar(
        tempDir: Path,
        jarName: String,
        sources: Map<String, String>,
    ): Path {
        val work = Files.createTempDirectory(tempDir, "rt-worker-compile-")
        val srcDir = Files.createDirectory(work.resolve("src"))
        val outDir = Files.createDirectory(work.resolve("out"))
        val files =
            sources.map { (fqcn, code) ->
                val file = srcDir.resolve(fqcn.replace('.', '/') + ".java")
                Files.createDirectories(file.parent)
                Files.writeString(file, code)
            }
        val compiler = requireNotNull(ToolProvider.getSystemJavaCompiler())
        compiler.getStandardFileManager(null, null, null).use { fm ->
            val ok = compiler.getTask(null, fm, null, listOf("-d", outDir.toString(), "-parameters"), null, fm.getJavaFileObjectsFromPaths(files)).call()
            assertTrue(ok, "javac failed")
        }
        val entries = LinkedHashMap<String, ByteArray>()
        Files.walk(outDir).use { stream ->
            stream.filter { Files.isRegularFile(it) }.forEach { file ->
                entries[outDir.relativize(file).toString().replace(File.separatorChar, '/')] = Files.readAllBytes(file)
            }
        }
        return writeJar(tempDir.resolve(jarName), entries)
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
}
