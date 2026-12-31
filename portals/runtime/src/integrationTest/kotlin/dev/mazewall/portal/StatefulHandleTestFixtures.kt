@file:OptIn(
    dev.mazewall.enforcer.api.MazewallExperimental::class,
    dev.mazewall.platform.lifecycle.MazewallInternal::class,
)

package dev.mazewall.portal

import dev.mazewall.portal.spi.PortalServiceManifestCodec
import dev.mazewall.portal.spi.PortalWorkerLaunch
import dev.mazewall.portal.spi.WorkerBundleMaterializer
import test.statefulhandles.ArchiveEntryNotFoundException
import test.statefulhandles.ArchiveSession
import test.statefulhandles.DevHandleService
import test.statefulhandles.DevHandleSession
import test.statefulhandles.HandleTestCallback
import test.statefulhandles.ZipArchiveService
import java.io.File
import java.nio.charset.StandardCharsets
import java.nio.file.FileSystems
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import java.security.MessageDigest
import java.util.Locale
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import javax.tools.ToolProvider

internal object StatefulHandleTestFixtures {
    const val ZIP_ARCHIVE_IMPL: String = "test.statefulhandles.ZipArchiveServiceImpl"
    const val DEV_HANDLE_IMPL: String = "test.statefulhandles.DevHandleServiceImpl"
    const val HOSTILE_SLOT_METHOD_ID: Int = 5151

    fun workerRuntimeClasspath(): List<Path> =
        System
            .getProperty("dev.mazewall.portal.worker.classpath")
            .split(File.pathSeparatorChar)
            .filter { it.isNotBlank() }
            .map(Path::of)

    fun packageContractsJar(
        tempDir: Path,
        jarName: String = "stateful-handle-contracts.jar",
    ): Path {
        val classes =
            listOf(
                ArchiveEntryNotFoundException::class.java,
                HandleTestCallback::class.java,
                ArchiveSession::class.java,
                ZipArchiveService::class.java,
                DevHandleSession::class.java,
                DevHandleService::class.java,
            )
        val jarPath = tempDir.resolve(jarName)
        JarOutputStream(Files.newOutputStream(jarPath)).use { out ->
            for (cls in classes) {
                val resourcePath = cls.name.replace('.', '/') + ".class"
                val bytes =
                    requireNotNull(cls.classLoader.getResourceAsStream(resourcePath)) {
                        "missing compiled class resource $resourcePath"
                    }.use { it.readAllBytes() }
                out.putNextEntry(JarEntry(resourcePath))
                out.write(bytes)
                out.closeEntry()
            }
        }
        setReadablePermissions(jarPath)
        return jarPath
    }

    fun compileImplementationsJar(
        tempDir: Path,
        contractJar: Path,
        jarName: String = "stateful-handle-impls.jar",
    ): Path =
        compileJavaJar(
            tempDir = tempDir,
            jarName = jarName,
            sources =
                mapOf(
                    ZIP_ARCHIVE_IMPL to ZIP_ARCHIVE_IMPL_JAVA,
                    DEV_HANDLE_IMPL to DEV_HANDLE_IMPL_JAVA,
                ),
            classpath = workerRuntimeClasspath() + listOf(contractJar),
        )

    fun writeSampleZip(
        target: Path,
        entries: Map<String, String>,
    ): Path {
        ZipOutputStream(Files.newOutputStream(target)).use { zip ->
            for ((name, content) in entries) {
                zip.putNextEntry(ZipEntry(name))
                zip.write(content.toByteArray(StandardCharsets.UTF_8))
                zip.closeEntry()
            }
        }
        return target
    }

    data class HostileSlotFixture(
        val brokerClasspath: String,
        val workerLaunch: PortalWorkerLaunch,
    )

    fun buildHostileSlotFixture(directory: Path): HostileSlotFixture {
        val manifest =
            PortalServiceManifest(
                PortalServiceId("hostile-slot"),
                "fixture.HostileSlotService",
                "fixture.HostileSlotImpl",
                "fixture.HostileSlotPortalDispatcher",
                "hostile-slot-fixture",
                "hostile-slot",
                PortalInstanceMode.STATELESS,
                "restricted",
                "worker",
            )
        val work = Files.createTempDirectory(directory, "hostile-slot-")
        val source = Files.createDirectory(work.resolve("src"))
        val classes = Files.createDirectory(work.resolve("classes"))
        val sources =
            mapOf(
                "HostileSlotService.java" to "package fixture; public interface HostileSlotService { byte[] openRaw(String mode); }",
                "HostileSlotImpl.java" to
                    """
                    package fixture;
                    import java.nio.ByteBuffer;
                    import java.nio.ByteOrder;
                    public final class HostileSlotImpl implements HostileSlotService {
                        public HostileSlotImpl() {}
                        @Override
                        public byte[] openRaw(String mode) {
                            int slotId = "zero".equals(mode) ? 0 : 1;
                            return ByteBuffer.allocate(4).order(ByteOrder.BIG_ENDIAN).putInt(slotId).array();
                        }
                    }
                    """.trimIndent(),
                "HostileSlotPortalDispatcher.java" to
                    """
                    package fixture;
                    import java.nio.charset.StandardCharsets;
                    @dev.mazewall.portal.wire.PortalGeneratedContract(schemaId = "${manifest.schemaId}")
                    public final class HostileSlotPortalDispatcher {
                        public static final HostileSlotPortalDispatcher INSTANCE = new HostileSlotPortalDispatcher();
                        public int[] getMETHOD_IDS() { return new int[] {$HOSTILE_SLOT_METHOD_ID}; }
                        public byte[] handle(Object service, Object method, byte[] payload, java.util.List<?> capabilities) {
                            String mode = new dev.mazewall.portal.wire.PortalCodec.Reader(payload).string();
                            return ((HostileSlotService) service).openRaw(mode);
                        }
                    }
                    """.trimIndent(),
            )
        val sourceFiles = sources.map { (name, text) -> source.resolve(name).also { Files.writeString(it, text) } }
        val arguments = listOf("-cp", System.getProperty("java.class.path"), "-d", classes.toString()) + sourceFiles.map(Path::toString)
        check(ToolProvider.getSystemJavaCompiler().run(null, null, null, *arguments.toTypedArray()) == 0) {
            "hostile slot fixture Java compilation failed"
        }
        val jar = work.resolve("hostile-slot-fixture.jar")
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
                output.write(text.toByteArray(StandardCharsets.UTF_8))
                output.closeEntry()
            }
        }
        val bundle = work.resolve("worker.zip")
        ZipOutputStream(Files.newOutputStream(bundle)).use { zip ->
            workerRuntimeClasspath().forEachIndexed { index, path ->
                zip.putNextEntry(JarEntry("lib/$index-${path.fileName}"))
                Files.copy(path, zip)
                zip.closeEntry()
            }
            zip.putNextEntry(JarEntry("lib/hostile-slot-fixture.jar"))
            Files.copy(jar, zip)
            zip.closeEntry()
        }
        val digest = MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(bundle)).joinToString("") { "%02x".format(Locale.ROOT, it) }
        val artifact = PortalWorkerArtifact(bundle, digest)
        val materialized = WorkerBundleMaterializer.materialize(artifact, Files.createTempDirectory(directory, "portal-cache-"))
        return HostileSlotFixture(
            brokerClasspath = WorkerBundleMaterializer.classpath(materialized.directory),
            workerLaunch = PortalWorkerLaunch(listOf(manifest), artifact),
        )
    }

    private fun compileJavaJar(
        tempDir: Path,
        jarName: String,
        sources: Map<String, String>,
        classpath: List<Path>,
    ): Path {
        val work = Files.createTempDirectory(tempDir, "handle-compile-")
        val srcDir = Files.createDirectory(work.resolve("src"))
        val outDir = Files.createDirectory(work.resolve("out"))
        val srcFiles =
            sources.map { (fqn, content) ->
                val file = srcDir.resolve(fqn.replace('.', File.separatorChar) + ".java")
                Files.createDirectories(file.parent)
                Files.writeString(file, content)
                file
            }
        val compiler = requireNotNull(ToolProvider.getSystemJavaCompiler()) { "JDK javac is required" }
        compiler.getStandardFileManager(null, null, null).use { fm ->
            val options = listOf("-d", outDir.toString(), "-parameters", "-classpath", classpath.joinToString(File.pathSeparator))
            val errors = java.io.StringWriter()
            val ok = compiler.getTask(errors, fm, null, options, null, fm.getJavaFileObjectsFromPaths(srcFiles)).call()
            check(ok) { "javac failed for $jarName:\n$errors" }
        }
        val jarPath = tempDir.resolve(jarName)
        JarOutputStream(Files.newOutputStream(jarPath)).use { out ->
            Files.walk(outDir).use { stream ->
                stream.filter { Files.isRegularFile(it) }.sorted().forEach { file ->
                    val rel = outDir.relativize(file).toString().replace(File.separatorChar, '/')
                    out.putNextEntry(JarEntry(rel))
                    out.write(Files.readAllBytes(file))
                    out.closeEntry()
                }
            }
        }
        setReadablePermissions(jarPath)
        return jarPath
    }

    private fun setReadablePermissions(path: Path) {
        if (FileSystems.getDefault().supportedFileAttributeViews().contains("posix")) {
            Files.setPosixFilePermissions(path, PosixFilePermissions.fromString("rw-r--r--"))
        }
    }

    private val ZIP_ARCHIVE_IMPL_JAVA =
        """
        package test.statefulhandles;

        import dev.mazewall.portal.Capability;
        import dev.mazewall.portal.PortalBlob;
        import java.io.ByteArrayInputStream;
        import java.io.IOException;
        import java.nio.ByteBuffer;
        import java.nio.charset.StandardCharsets;
        import java.util.ArrayList;
        import java.util.Collections;
        import java.util.LinkedHashMap;
        import java.util.List;
        import java.util.Map;
        import java.util.concurrent.CountDownLatch;
        import java.util.concurrent.TimeUnit;
        import java.util.zip.ZipEntry;
        import java.util.zip.ZipInputStream;
        import kotlin.coroutines.Continuation;

        public final class ZipArchiveServiceImpl implements ZipArchiveService {
            public ZipArchiveServiceImpl() {}

            private static byte[] readAllFromZero(Capability.ReadFd fd) {
                ByteBuffer buf = fd.asReadOnlyByteBuffer();
                byte[] out = new byte[buf.remaining()];
                buf.get(out);
                return out;
            }

            @Override
            public ArchiveSession open(Capability.ReadFd archive) {
                Map<String, byte[]> entries = new LinkedHashMap<>();
                try (ZipInputStream zis = new ZipInputStream(new ByteArrayInputStream(readAllFromZero(archive)))) {
                    ZipEntry entry;
                    while ((entry = zis.getNextEntry()) != null) {
                        entries.put(entry.getName(), zis.readAllBytes());
                    }
                } catch (IOException e) {
                    throw new IllegalStateException("failed to parse zip archive", e);
                }
                return new SessionImpl(entries);
            }

            @Override
            public Object openSuspend(Capability.ReadFd archive, Continuation<? super ArchiveSession> completion) {
                return open(archive);
            }

            @Override
            public String runCallback(String tag, HandleTestCallback callback) {
                return "cb:" + callback.onEvent(tag);
            }

            @Override
            public long pingPid() {
                return ProcessHandle.current().pid();
            }

            private static final class SessionImpl implements ArchiveSession {
                private final Map<String, byte[]> entries;
                private volatile boolean closed = false;

                SessionImpl(Map<String, byte[]> entries) {
                    this.entries = entries;
                }

                @Override
                public List<String> listEntries() {
                    if (closed) throw new IllegalStateException("session already closed");
                    return new ArrayList<>(entries.keySet());
                }

                @Override
                public PortalBlob extractEntry(String name) {
                    byte[] data = entries.get(name);
                    if (data == null) throw new IllegalArgumentException("missing entry: " + name);
                    return PortalBlob.fromBytes(data);
                }

                @Override
                public Object countEntries(Continuation<? super Integer> completion) {
                    return Integer.valueOf(entries.size());
                }

                @Override
                public String readCompanion(Capability.ReadFd extra) {
                    return new String(readAllFromZero(extra), StandardCharsets.UTF_8);
                }

                @Override
                public int requireEntrySize(String name) throws ArchiveEntryNotFoundException {
                    byte[] data = entries.get(name);
                    if (data == null) {
                        throw new ArchiveEntryNotFoundException("no entry named " + name);
                    }
                    return data.length;
                }

                @Override
                public String slowRead(long delayMs, String name) {
                    try {
                        new CountDownLatch(1).await(delayMs, TimeUnit.MILLISECONDS);
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                    }
                    byte[] data = entries.get(name);
                    return data == null ? "missing" : new String(data, StandardCharsets.UTF_8);
                }

                @Override
                public long workerPid() {
                    return ProcessHandle.current().pid();
                }

                @Override
                public void haltWorker() {
                    Runtime.getRuntime().halt(42);
                }

                @Override
                public void close() {
                    closed = true;
                }
            }
        }
        """.trimIndent()

    private val DEV_HANDLE_IMPL_JAVA =
        """
        package test.statefulhandles;

        import dev.mazewall.portal.PortalBlob;
        import java.nio.charset.StandardCharsets;

        public final class DevHandleServiceImpl implements DevHandleService {
            public DevHandleServiceImpl() {}

            @Override
            public DevHandleSession open(String label) {
                return new DevSessionImpl(label);
            }

            @Override
            public long pingPid() {
                return ProcessHandle.current().pid();
            }

            private static final class DevSessionImpl implements DevHandleSession {
                private final String label;

                DevSessionImpl(String label) {
                    this.label = label;
                }

                @Override
                public String label() {
                    return label;
                }

                @Override
                public PortalBlob extractBlob(String name) {
                    return PortalBlob.fromBytes((label + ":" + name).getBytes(StandardCharsets.UTF_8));
                }

                @Override
                public long workerPid() {
                    return ProcessHandle.current().pid();
                }

                @Override
                public void haltWorker() {
                    Runtime.getRuntime().halt(42);
                }

                @Override
                public void close() {}
            }
        }
        """.trimIndent()
}
