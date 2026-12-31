@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.portal

import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.fd.retireAfter
import dev.mazewall.platform.lifecycle.Deadline
import dev.mazewall.platform.lifecycle.MmapFlags
import dev.mazewall.platform.lifecycle.MmapProt
import dev.mazewall.platform.socket.RealSocketManager
import dev.mazewall.portal.spi.PortalChannel
import dev.mazewall.portal.spi.PortalFrame
import dev.mazewall.portal.spi.PortalKind
import dev.mazewall.portal.spi.PortalPayload
import dev.mazewall.portal.wire.PortalCodec
import dev.mazewall.portal.wire.PortalMethod
import dev.mazewall.portal.wire.PortalRequestWriter
import dev.mazewall.portal.wire.blob
import dev.mazewall.portal.wire.drainAuxiliaryDescriptors
import dev.mazewall.portal.wire.portalBlob
import dev.mazewall.portal.wire.withAuxiliaryDescriptors
import dev.mazewall.portal.wire.withAuxiliaryFdBudget
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import org.junit.jupiter.api.parallel.Execution
import org.junit.jupiter.api.parallel.ExecutionMode
import java.io.ByteArrayInputStream
import java.io.File
import java.lang.module.FindException
import java.lang.module.ModuleFinder
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import java.security.MessageDigest
import java.util.Locale
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream
import javax.tools.ToolProvider
import kotlin.test.assertIs

@Execution(ExecutionMode.SAME_THREAD)
internal class PortalInboundMemfdIntegrationTest {
    private val isLinux: Boolean =
        System.getProperty("os.name").lowercase(Locale.ROOT).contains("linux")

    @Test
    fun `transfers 64 MiB PortalBlob zero-copy and auto-upgrades large InputSnapshot streams to sealed memfd`(
        @TempDir tempDir: Path,
    ) {
        assumeTrue(isLinux)
        val runtimeCp = workerRuntimeClasspath()
        val contractJar = compileJar(tempDir, "blob-contract.jar", contractSources(), runtimeCp)
        val implJar = compileJar(tempDir, "blob-impl.jar", implSources(), runtimeCp + listOf(contractJar))
        val contractLoader = java.net.URLClassLoader(arrayOf(contractJar.toUri().toURL()), PortalInboundMemfdIntegrationTest::class.java.classLoader)
        contractLoader.use { loader ->
            val contractClass = loader.loadClass("test.blob.BlobTransferService")
            val portal =
                Portals.isolate(
                    contract = contractClass,
                    implementationClassName = "test.blob.BlobTransferServiceImpl",
                    config =
                        PortalIsolateConfig(
                            workerClasspath = runtimeCp + listOf(contractJar, implJar),
                            limits = PortalRuntimeLimits(workers = 1, maxRequestBytes = PortalFrame.MAX_PAYLOAD),
                        ),
                )
            portal.use { isolated ->
                isolated.warmUp()
                val service = isolated.service

                // 64 MiB PortalBlob over default 8 MiB control payload limit.
                val blobSize = 64 * 1024 * 1024
                val blobBytes = patternedBytes(blobSize, seed = 17)
                val expectedBlobSha = sha256(blobBytes)
                val inspectBlob = contractClass.getMethod("inspectBlob", PortalBlob::class.java)
                PortalBlob.fromBytes(blobBytes).use { blob ->
                    val report = inspectBlob.invoke(service, blob) as String
                    assertEquals("len=$blobSize;ro=true;direct=true;writeBlocked=true;sha=${hex(expectedBlobSha)}", report)
                }

                // Auto-upgraded @PortalInputSnapshotAdapter > 64 KiB (10 MiB > 8 MiB control limit).
                val largeSnapshotBytes = patternedBytes(10 * 1024 * 1024, seed = 41)
                val digestSnapshot = contractClass.getMethod("digestSnapshot", java.io.InputStream::class.java)
                val largeDigest = digestSnapshot.invoke(service, ByteArrayInputStream(largeSnapshotBytes)) as ByteArray
                assertArrayEquals(sha256(largeSnapshotBytes), largeDigest)

                // Exact 64 KiB stays inline and decodes identically.
                val inlineBytes = patternedBytes(64 * 1024, seed = 7)
                val inlineDigest = digestSnapshot.invoke(service, ByteArrayInputStream(inlineBytes)) as ByteArray
                assertArrayEquals(sha256(inlineBytes), inlineDigest)
            }
        }
    }

    @Test
    fun `coalesced SCM_RIGHTS sealed memfd blocks worker write and PROT_WRITE mmap with EPERM`(
        @TempDir tempDir: Path,
    ) {
        assumeTrue(isLinux)
        val payload = patternedBytes(256 * 1024 + 1, seed = 99)
        val sockPath = tempDir.resolve("memfd-scm.sock").toString()
        val server = RealSocketManager.createUnixServer(sockPath)
        try {
            val clientFd = RealSocketManager.connect(sockPath)
            val serverFd = RealSocketManager.accept(server)
            PortalChannel(clientFd, RealSocketManager).retireAfter { sender ->
                PortalChannel(serverFd, RealSocketManager).retireAfter { receiver ->
                    PortalBlob.fromBytes(payload).use { blob ->
                        val writer = PortalRequestWriter().withAuxiliaryFdBudget(1)
                        writer.blob(blob)
                        val aux = writer.drainAuxiliaryDescriptors()
                        val wire = writer.toByteArray()
                        val frame = PortalFrame(PortalKind.Request, 1, PortalMethod.Echo, PortalPayload.wrapOwned(wire), aux.size)
                        sender.sendFrameWithAuxiliary(frame, emptyList(), aux.map { it.blob }, Deadline.afterMillis(5_000))

                        val (receivedFrame, adopted) = receiver.receive(5_000)
                        try {
                            assertEquals(1, adopted.size)
                            val reader = PortalCodec.Reader(receivedFrame.payload.unsafeBytes()).withAuxiliaryDescriptors(adopted, 0)
                            val workerBlob = reader.portalBlob()
                            reader.requireExhausted()
                            try {
                                val buf = workerBlob.asReadOnlyByteBuffer()
                                assertTrue(buf.isReadOnly)
                                assertTrue(buf.isDirect)
                                val actual = ByteArray(payload.size)
                                buf.get(actual)
                                assertArrayEquals(payload, actual)

                                val receivedCap = adopted.single()
                                val writeErrno =
                                    receivedCap.borrow { fd ->
                                        NativeArena.ofConfined().use { arena ->
                                            val scratch = arena.allocate(4L)
                                            assertIs<LinuxNative.SyscallResult.Error<*>>(LinuxNative.memory.write(fd, scratch, 4L)).errno
                                        }
                                    }
                                assertEquals(NativeConstants.EPERM, writeErrno)

                                val mmapWriteErrno =
                                    receivedCap.borrow { fd ->
                                        val result =
                                            LinuxNative.fileSystem.mmap(
                                                addr = 0L,
                                                length = 4096L,
                                                prot = MmapProt(NativeConstants.PROT_READ or NativeConstants.PROT_WRITE),
                                                flags = MmapFlags(MAP_SHARED),
                                                fd = fd,
                                                offset = 0L,
                                            )
                                        assertIs<LinuxNative.SyscallResult.Error<*>>(result).errno
                                    }
                                assertEquals(NativeConstants.EPERM, mmapWriteErrno)
                            } finally {
                                workerBlob.close()
                            }
                            assertTrue(workerBlob.isClosed)
                            assertFalse(blob.isClosed)
                            assertEquals(payload.size.toLong(), adopted.single().sizeBytes())
                        } finally {
                            Capability.closeAll(adopted)
                        }
                    }
                }
            }
        } finally {
            RealSocketManager.close(server)
            Files.deleteIfExists(Path.of(sockPath))
        }
    }

    private fun contractSources(): Map<String, String> =
        mapOf(
            "test.blob.BlobTransferService" to
                """
                package test.blob;
                import dev.mazewall.portal.PortalBlob;
                import dev.mazewall.portal.PortalInputSnapshotAdapter;
                import java.io.InputStream;
                public interface BlobTransferService {
                    String inspectBlob(PortalBlob blob);
                    byte[] digestSnapshot(@PortalInputSnapshotAdapter(maximumBytes = 16 * 1024 * 1024) InputStream stream);
                }
                """.trimIndent(),
        )

    private fun implSources(): Map<String, String> =
        mapOf(
            "test.blob.BlobTransferServiceImpl" to
                """
                package test.blob;
                import dev.mazewall.portal.PortalBlob;
                import java.io.IOException;
                import java.io.InputStream;
                import java.nio.ByteBuffer;
                import java.nio.ReadOnlyBufferException;
                import java.security.MessageDigest;
                import java.util.HexFormat;
                public class BlobTransferServiceImpl implements BlobTransferService {
                    @Override public String inspectBlob(PortalBlob blob) {
                        ByteBuffer buf = blob.asReadOnlyByteBuffer();
                        boolean writeBlocked = false;
                        try {
                            buf.put(0, (byte) 0);
                        } catch (ReadOnlyBufferException expected) {
                            writeBlocked = true;
                        }
                        byte[] digest = sha256(buf.duplicate());
                        return "len=" + blob.getSizeBytes()
                            + ";ro=" + buf.isReadOnly()
                            + ";direct=" + buf.isDirect()
                            + ";writeBlocked=" + writeBlocked
                            + ";sha=" + HexFormat.of().formatHex(digest);
                    }
                    @Override public byte[] digestSnapshot(InputStream stream) {
                        try {
                            MessageDigest md = MessageDigest.getInstance("SHA-256");
                            byte[] chunk = new byte[64 * 1024];
                            int read;
                            while ((read = stream.read(chunk)) >= 0) {
                                if (read > 0) md.update(chunk, 0, read);
                            }
                            return md.digest();
                        } catch (Exception e) {
                            throw new RuntimeException(e);
                        } finally {
                            try { stream.close(); } catch (IOException ignored) {}
                        }
                    }
                    private static byte[] sha256(ByteBuffer buf) {
                        try {
                            MessageDigest md = MessageDigest.getInstance("SHA-256");
                            byte[] chunk = new byte[256 * 1024];
                            while (buf.hasRemaining()) {
                                int n = Math.min(chunk.length, buf.remaining());
                                buf.get(chunk, 0, n);
                                md.update(chunk, 0, n);
                            }
                            return md.digest();
                        } catch (Exception e) {
                            throw new RuntimeException(e);
                        }
                    }
                }
                """.trimIndent(),
        )

    private fun patternedBytes(
        size: Int,
        seed: Int,
    ): ByteArray {
        val out = ByteArray(size)
        var i = 0
        while (i < size) {
            out[i] = ((i * 31 + seed) xor (i ushr 12)).toByte()
            i++
        }
        return out
    }

    private fun sha256(bytes: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(bytes)

    private fun hex(bytes: ByteArray): String =
        java.util.HexFormat
            .of()
            .formatHex(bytes)

    private fun compileJar(
        tempDir: Path,
        jarName: String,
        sources: Map<String, String>,
        classpath: List<Path>,
    ): Path {
        val work = Files.createTempDirectory(tempDir, "blob-compile-")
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
            val options =
                listOf(
                    "-d",
                    outDir.toString(),
                    "-parameters",
                    "-classpath",
                    classpath.joinToString(File.pathSeparator),
                )
            val errors = java.io.StringWriter()
            val ok = compiler.getTask(errors, fm, null, options, null, fm.getJavaFileObjectsFromPaths(srcFiles)).call()
            assertTrue(ok, "javac failed for $jarName:\n$errors")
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

    private companion object {
        const val MAP_SHARED = 1
    }
}
