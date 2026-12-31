package dev.mazewall.portal.worker

import dev.mazewall.portal.PortalMalformedPayloadException
import dev.mazewall.portal.PortalTypeAdapter
import dev.mazewall.portal.spi.PortalFrame
import dev.mazewall.portal.spi.PortalWorkerGeneration
import dev.mazewall.portal.spi.schema.BoundaryTypes
import dev.mazewall.portal.spi.schema.PortalWireMethodDescriptor
import dev.mazewall.portal.spi.schema.PortalWireParameterDescriptor
import dev.mazewall.portal.spi.schema.PortalWireReplyDescriptor
import dev.mazewall.portal.spi.schema.PortalWireSchema
import dev.mazewall.portal.spi.schema.PortalWireServiceDescriptor
import dev.mazewall.portal.spi.schema.RuntimePortalSynthesizer
import dev.mazewall.portal.wire.PortalCodec
import dev.mazewall.portal.wire.PortalMethod
import dev.mazewall.portal.wire.PortalRequestWriter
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
            assertThrows(dev.mazewall.portal.PortalCallException::class.java) {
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
                config.copy(contractClassName = "dev.mazewall.portal.RawPortalHandler"),
            )
        for (bad in invalidConfigs) {
            assertThrows(IllegalArgumentException::class.java) {
                RuntimePortalWorkerBootstrap.createDispatcher(bad, PortalWorkerMain::class.java.classLoader)
            }
        }
    }

    @Test
    fun `parses repeatable runtime type adapters and attests generation`(
        @TempDir tempDir: Path,
    ) {
        val jar = compileAdapterFixtureJar(tempDir)
        val validArgs =
            arrayOf(
                "/tmp/portal.sock",
                "--runtime-contract",
                "test.rt.AdaptedSvc",
                "--runtime-impl",
                "test.rt.AdaptedSvcImpl",
                "--runtime-schema-fingerprint",
                validFingerprint,
                "--runtime-type-adapter",
                "test.rt.CustomTokenAdapter",
                "--runtime-type-adapter",
                "test.rt.OtherAdapter",
            )
        val parsed = RuntimePortalWorkerBootstrap.parse(validArgs, guestClasspath = listOf(jar))
        assertNotNull(parsed)
        assertEquals(listOf("test.rt.CustomTokenAdapter", "test.rt.OtherAdapter"), parsed?.typeAdapterClassNames)

        val badAdapterArgCases =
            listOf(
                arrayOf("/tmp/portal.sock", "--runtime-type-adapter", "test.rt.CustomTokenAdapter"),
                validArgs + arrayOf("--runtime-type-adapter"),
                validArgs + arrayOf("--runtime-type-adapter", "--flag"),
                validArgs + arrayOf("--runtime-type-adapter", "test.rt.CustomTokenAdapter"),
                arrayOf(
                    "/tmp/portal.sock",
                    "--runtime-contract",
                    "test.rt.AdaptedSvc",
                    "--runtime-impl",
                    "test.rt.AdaptedSvcImpl",
                    "--runtime-schema-fingerprint",
                    validFingerprint,
                    "--runtime-type-adapter",
                    "bad/name",
                ),
            )
        for (badArgs in badAdapterArgCases) {
            assertThrows(IllegalArgumentException::class.java) {
                RuntimePortalWorkerBootstrap.parse(badArgs, guestClasspath = listOf(jar))
            }
        }

        // Generation attestation includes typeAdapterClassNames.
        val runtimeJar = writeJar(tempDir.resolve("rt-mod.jar"), emptyMap())
        val cfgWithAdapter = RuntimePortalWorkerConfig("test.rt.AdaptedSvc", "test.rt.AdaptedSvcImpl", validFingerprint, listOf(jar), listOf("test.rt.CustomTokenAdapter"))
        val genActual = RuntimePortalWorkerBootstrap.captureGeneration(runtimeJar.toString(), cfgWithAdapter, PortalWorkerMain::class.java.classLoader)
        val genExpected =
            PortalWorkerGeneration.captureRuntime(
                runtimeJar.toString(),
                "test.rt.AdaptedSvc",
                "test.rt.AdaptedSvcImpl",
                validFingerprint,
                listOf(jar),
                typeAdapterClassNames = listOf("test.rt.CustomTokenAdapter"),
            )
        assertEquals(genExpected, genActual)
    }

    @Test
    fun `instantiates valid runtime type adapters from guestClasspath and rejects invalid adapters`(
        @TempDir tempDir: Path,
    ) {
        val jar = compileAdapterFixtureJar(tempDir)
        val (fingerprint, methodId) =
            URLClassLoader(arrayOf(jar.toUri().toURL()), PortalWorkerMain::class.java.classLoader).use { loader ->
                val svc = loader.loadClass("test.rt.AdaptedSvc")
                val adapter = loader.loadClass("test.rt.CustomTokenAdapter").getConstructor().newInstance() as PortalTypeAdapter<*, *>
                val loopback = RuntimePortalSynthesizer.synthesizeLoopback(svc, listOf(adapter))
                loopback.fingerprint to loopback.dispatcher.methodIds.single()
            }

        val config =
            RuntimePortalWorkerConfig(
                contractClassName = "test.rt.AdaptedSvc",
                implementationClassName = "test.rt.AdaptedSvcImpl",
                schemaFingerprint = fingerprint,
                guestClasspath = listOf(jar),
                typeAdapterClassNames = listOf("test.rt.CustomTokenAdapter"),
            )
        val handle = RuntimePortalWorkerBootstrap.createDispatcher(config, PortalWorkerMain::class.java.classLoader)
        handle.closeable.use {
            val req = PortalRequestWriter().apply { string("alpha") }.toByteArray()
            val reply = handle.dispatcher.dispatch(PortalMethod.Generated(methodId), req, emptyList())
            assertEquals("worker:alpha", PortalCodec.Reader(reply).string())
        }

        // Invalid adapter classes fail closed during worker bootstrap.
        for (badAdapter in listOf("test.rt.NoDefaultCtorAdapter", "test.rt.NonPublicAdapter", "test.rt.NotAnAdapter")) {
            assertThrows(IllegalArgumentException::class.java) {
                RuntimePortalWorkerBootstrap.createDispatcher(
                    config.copy(typeAdapterClassNames = listOf(badAdapter)),
                    PortalWorkerMain::class.java.classLoader,
                )
            }
        }
    }

    @Test
    fun `sets guest ClassLoader as TCCL during construction and dispatch and restores previous TCCL in finally`(
        @TempDir tempDir: Path,
    ) {
        val jar =
            compileJarWithResources(
                tempDir,
                "runtime-tccl-svc.jar",
                mapOf(
                    "test.tccl.Plugin" to
                        """
                        package test.tccl;
                        public interface Plugin {
                            String id();
                        }
                        """.trimIndent(),
                    "test.tccl.GuestPlugin" to
                        """
                        package test.tccl;
                        public final class GuestPlugin implements Plugin {
                            public GuestPlugin() {}
                            @Override public String id() { return "guest-spi-ok"; }
                        }
                        """.trimIndent(),
                    "test.tccl.TcclService" to
                        """
                        package test.tccl;
                        public interface TcclService {
                            String discover(boolean fail);
                        }
                        """.trimIndent(),
                    "test.tccl.TcclServiceImpl" to
                        """
                        package test.tccl;
                        import java.util.ServiceLoader;
                        public final class TcclServiceImpl implements TcclService {
                            private final String ctorDiscovery;
                            public TcclServiceImpl() {
                                this.ctorDiscovery = ServiceLoader.load(Plugin.class).findFirst().map(Plugin::id).orElse("missing");
                            }
                            @Override
                            public String discover(boolean fail) {
                                if (fail) {
                                    throw new IllegalStateException("deliberate-guest-boom");
                                }
                                String callDiscovery = ServiceLoader.load(Plugin.class).findFirst().map(Plugin::id).orElse("missing");
                                return ctorDiscovery + "|" + callDiscovery;
                            }
                        }
                        """.trimIndent(),
                ),
                resources =
                    mapOf(
                        "META-INF/services/test.tccl.Plugin" to "test.tccl.GuestPlugin\n".encodeToByteArray(),
                    ),
            )
        val (fingerprint, methodId) =
            URLClassLoader(arrayOf(jar.toUri().toURL()), PortalWorkerMain::class.java.classLoader).use { loader ->
                val svc = loader.loadClass("test.tccl.TcclService")
                val loopback = RuntimePortalSynthesizer.synthesizeLoopback(svc)
                loopback.fingerprint to loopback.dispatcher.methodIds.single()
            }

        val sentinelTccl = URLClassLoader(emptyArray(), PortalWorkerMain::class.java.classLoader)
        val originalTccl = Thread.currentThread().contextClassLoader
        sentinelTccl.use {
            Thread.currentThread().contextClassLoader = sentinelTccl
            try {
                val config = RuntimePortalWorkerConfig("test.tccl.TcclService", "test.tccl.TcclServiceImpl", fingerprint, listOf(jar))
                val handle = RuntimePortalWorkerBootstrap.createDispatcher(config, PortalWorkerMain::class.java.classLoader)
                assertEquals(sentinelTccl, Thread.currentThread().contextClassLoader)
                handle.closeable.use {
                    val okReq = PortalRequestWriter().apply { writeBoolean(false) }.toByteArray()
                    val reply = handle.dispatcher.dispatch(PortalMethod.Generated(methodId), okReq, emptyList())
                    assertEquals("guest-spi-ok|guest-spi-ok", PortalCodec.Reader(reply).string())
                    assertEquals(sentinelTccl, Thread.currentThread().contextClassLoader)

                    val failReq = PortalRequestWriter().apply { writeBoolean(true) }.toByteArray()
                    assertThrows(IllegalStateException::class.java) {
                        handle.dispatcher.dispatch(PortalMethod.Generated(methodId), failReq, emptyList())
                    }
                    assertEquals(sentinelTccl, Thread.currentThread().contextClassLoader)
                }
            } finally {
                Thread.currentThread().contextClassLoader = originalTccl
            }
        }
    }

    private fun compileJarWithResources(
        tempDir: Path,
        jarName: String,
        sources: Map<String, String>,
        resources: Map<String, ByteArray>,
    ): Path {
        val work = Files.createTempDirectory(tempDir, "rt-worker-tccl-")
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
        entries.putAll(resources)
        return writeJar(tempDir.resolve(jarName), entries)
    }

    private fun compileAdapterFixtureJar(tempDir: Path): Path =
        compileJar(
            tempDir,
            "runtime-adapted.jar",
            mapOf(
                "test.rt.CustomToken" to
                    """
                    package test.rt;
                    public final class CustomToken {
                        private final String value;
                        private CustomToken(String value) { this.value = value; }
                        public static CustomToken of(String value) { return new CustomToken(value); }
                        public String value() { return value; }
                    }
                    """.trimIndent(),
                "test.rt.CustomTokenAdapter" to
                    """
                    package test.rt;
                    import dev.mazewall.portal.PortalTypeAdapter;
                    public final class CustomTokenAdapter implements PortalTypeAdapter<CustomToken, String> {
                        public CustomTokenAdapter() {}
                        @Override public String getId() { return "rt-custom-token-v1"; }
                        @Override public Class<CustomToken> getExternalType() { return CustomToken.class; }
                        @Override public Class<String> getWireType() { return String.class; }
                        @Override public String toWire(CustomToken value) { return value.value(); }
                        @Override public CustomToken fromWire(String wire) { return CustomToken.of(wire); }
                    }
                    """.trimIndent(),
                "test.rt.NoDefaultCtorAdapter" to
                    """
                    package test.rt;
                    import dev.mazewall.portal.PortalTypeAdapter;
                    public final class NoDefaultCtorAdapter implements PortalTypeAdapter<CustomToken, String> {
                        public NoDefaultCtorAdapter(String unused) {}
                        @Override public String getId() { return "no-ctor"; }
                        @Override public Class<CustomToken> getExternalType() { return CustomToken.class; }
                        @Override public Class<String> getWireType() { return String.class; }
                        @Override public String toWire(CustomToken value) { return value.value(); }
                        @Override public CustomToken fromWire(String wire) { return CustomToken.of(wire); }
                    }
                    """.trimIndent(),
                "test.rt.NonPublicAdapter" to
                    """
                    package test.rt;
                    import dev.mazewall.portal.PortalTypeAdapter;
                    class NonPublicAdapter implements PortalTypeAdapter<CustomToken, String> {
                        NonPublicAdapter() {}
                        @Override public String getId() { return "non-public"; }
                        @Override public Class<CustomToken> getExternalType() { return CustomToken.class; }
                        @Override public Class<String> getWireType() { return String.class; }
                        @Override public String toWire(CustomToken value) { return value.value(); }
                        @Override public CustomToken fromWire(String wire) { return CustomToken.of(wire); }
                    }
                    """.trimIndent(),
                "test.rt.NotAnAdapter" to
                    """
                    package test.rt;
                    public final class NotAnAdapter {
                        public NotAnAdapter() {}
                    }
                    """.trimIndent(),
                "test.rt.AdaptedSvc" to
                    """
                    package test.rt;
                    public interface AdaptedSvc {
                        CustomToken echoToken(CustomToken token);
                    }
                    """.trimIndent(),
                "test.rt.AdaptedSvcImpl" to
                    """
                    package test.rt;
                    public final class AdaptedSvcImpl implements AdaptedSvc {
                        @Override public CustomToken echoToken(CustomToken token) {
                            return CustomToken.of("worker:" + token.value());
                        }
                    }
                    """.trimIndent(),
            ),
            classpath = System.getProperty("java.class.path"),
        )

    private fun compileJar(
        tempDir: Path,
        jarName: String,
        sources: Map<String, String>,
        classpath: String = "",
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
            val ok = compiler.getTask(null, fm, null, options, null, fm.getJavaFileObjectsFromPaths(files)).call()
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
