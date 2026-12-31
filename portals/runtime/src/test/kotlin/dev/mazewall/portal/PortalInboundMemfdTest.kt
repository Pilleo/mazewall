@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.portal

import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.getFdOrThrow
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.fd.use
import dev.mazewall.platform.lifecycle.MmapFlags
import dev.mazewall.platform.lifecycle.MmapProt
import dev.mazewall.platform.lifecycle.OpenFlags
import dev.mazewall.portal.spi.schema.BoundaryTypes
import dev.mazewall.portal.spi.schema.PortalWireSchema
import dev.mazewall.portal.spi.schema.RuntimeSchemaCompiler
import dev.mazewall.portal.wire.PortalAuxiliaryDescriptors
import dev.mazewall.portal.wire.PortalAuxiliaryEntry
import dev.mazewall.portal.wire.PortalCodec
import dev.mazewall.portal.wire.PortalRequestWriter
import dev.mazewall.portal.wire.blob
import dev.mazewall.portal.wire.closeAuxiliaryBlobs
import dev.mazewall.portal.wire.drainAuxiliaryDescriptors
import dev.mazewall.portal.wire.inputSnapshot
import dev.mazewall.portal.wire.portalBlob
import dev.mazewall.portal.wire.reserveBlobSlots
import dev.mazewall.portal.wire.withAuxiliaryDescriptors
import dev.mazewall.portal.wire.withAuxiliaryFdBudget
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.ByteArrayInputStream
import java.nio.file.Files
import java.nio.file.Path
import java.util.Locale
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertTrue

class PortalInboundMemfdTest {
    private val isLinux: Boolean =
        System.getProperty("os.name").lowercase(Locale.ROOT).contains("linux")

    @Test
    fun `writer auto-upgrades streams above 64 KiB to sealed memfd and keeps 64 KiB inline`() {
        assumeTrue(isLinux)
        val exactInline = ByteArray(PortalRequestWriter.INLINE_SNAPSHOT_THRESHOLD_BYTES) { (it * 7 + 3).toByte() }
        val inlineWriter = PortalRequestWriter().withAuxiliaryFdBudget(2)
        inlineWriter.inputSnapshot(ByteArrayInputStream(exactInline), exactInline.size + 1024)
        val inlineAux = inlineWriter.drainAuxiliaryDescriptors()
        assertTrue(inlineAux.isEmpty())
        val inlinePayload = inlineWriter.toByteArray()
        assertEquals(PortalRequestWriter.SNAPSHOT_MODE_INLINE, inlinePayload[0])
        val inlineReader = PortalCodec.Reader(inlinePayload)
        assertContentEquals(exactInline, inlineReader.inputSnapshot(exactInline.size + 1024).use { it.readBytes() })
        inlineReader.requireExhausted()

        val upgraded = ByteArray(PortalRequestWriter.INLINE_SNAPSHOT_THRESHOLD_BYTES + 1) { (it * 13 + 5).toByte() }
        val upgradedWriter = PortalRequestWriter(maxBytes = 256).withAuxiliaryFdBudget(2)
        upgradedWriter.inputSnapshot(ByteArrayInputStream(upgraded), upgraded.size + 1024)
        val upgradedAux = upgradedWriter.drainAuxiliaryDescriptors()
        try {
            assertEquals(1, upgradedAux.size)
            assertTrue(upgradedAux.single().owned)
            assertEquals(upgraded.size.toLong(), upgradedAux.single().blob.sizeBytes)
            val wire = upgradedWriter.toByteArray()
            assertEquals(PortalRequestWriter.SNAPSHOT_MODE_MEMFD, wire[0])
            assertTrue(wire.size <= 16, "expected tiny memfd reference payload, got ${wire.size} bytes")
        } finally {
            PortalAuxiliaryDescriptors.closeTemporary(upgradedAux)
        }
        assertTrue(upgradedAux.single().blob.isClosed)
    }

    @Test
    fun `reserving mandatory PortalBlob slots prevents preceding large snapshot from starving blob`() {
        assumeTrue(isLinux)
        val largeStreamBytes = ByteArray(PortalRequestWriter.INLINE_SNAPSHOT_THRESHOLD_BYTES + 128) { (it * 5 + 1).toByte() }
        val blobBytes = ByteArray(PortalBlob.INLINE_THRESHOLD_BYTES + 16) { (it + 10).toByte() }
        PortalBlob.fromBytes(blobBytes).use { blob ->
            // With budget = 1 and 1 reserved mandatory Blob slot, the preceding > 64 KiB snapshot stays inline.
            val tightWriter = PortalRequestWriter().withAuxiliaryFdBudget(1).reserveBlobSlots(1)
            tightWriter.inputSnapshot(ByteArrayInputStream(largeStreamBytes), largeStreamBytes.size + 1024)
            tightWriter.blob(blob)
            val tightAux = tightWriter.drainAuxiliaryDescriptors()
            try {
                assertEquals(1, tightAux.size)
                assertFalse(tightAux.single().owned)
                val tightPayload = tightWriter.toByteArray()
                assertEquals(PortalRequestWriter.SNAPSHOT_MODE_INLINE, tightPayload[0])
                val cap = openSealedCap(blobBytes)
                cap.use {
                    val reader = PortalCodec.Reader(tightPayload).withAuxiliaryDescriptors(listOf(it), 0)
                    assertContentEquals(largeStreamBytes, reader.inputSnapshot(largeStreamBytes.size + 1024).use { s -> s.readBytes() })
                    val decodedBlob = reader.portalBlob()
                    assertContentEquals(blobBytes, decodedBlob.asInputStream().use { s -> s.readBytes() })
                    reader.requireExhausted()
                    reader.closeAuxiliaryBlobs()
                }
            } finally {
                PortalAuxiliaryDescriptors.closeTemporary(tightAux)
            }

            // With budget = 2 and 1 reserved mandatory Blob slot, the preceding > 64 KiB snapshot upgrades to memfd too.
            val roomyWriter = PortalRequestWriter().withAuxiliaryFdBudget(2).reserveBlobSlots(1)
            roomyWriter.inputSnapshot(ByteArrayInputStream(largeStreamBytes), largeStreamBytes.size + 1024)
            roomyWriter.blob(blob)
            val roomyAux = roomyWriter.drainAuxiliaryDescriptors()
            try {
                assertEquals(2, roomyAux.size)
                assertTrue(roomyAux[0].owned)
                assertFalse(roomyAux[1].owned)
                val roomyPayload = roomyWriter.toByteArray()
                assertEquals(PortalRequestWriter.SNAPSHOT_MODE_MEMFD, roomyPayload[0])
            } finally {
                PortalAuxiliaryDescriptors.closeTemporary(roomyAux)
            }
        }
    }

    @Test
    fun `writer rejects closed blob and exhausted auxiliary budget while closing temp memfds`() {
        assumeTrue(isLinux)
        val closedBlob = PortalBlob.fromBytes(byteArrayOf(1, 2, 3))
        closedBlob.close()
        val closedWriter = PortalRequestWriter().withAuxiliaryFdBudget(1)
        val closedFailure = assertFailsWith<PortalCallException> { closedWriter.blob(closedBlob) }
        assertEquals(PortalInvocationEvidence.NOT_STARTED, closedFailure.evidence)

        val oversizedBlob = PortalBlob.fromBytes(ByteArray(PortalCodec.MAX_PAYLOAD_BYTES + 1) { 4 })
        try {
            val noBudget = PortalRequestWriter().withAuxiliaryFdBudget(0)
            val budgetFailure = assertFailsWith<PortalCallException> { noBudget.blob(oversizedBlob) }
            assertEquals(PortalInvocationEvidence.NOT_STARTED, budgetFailure.evidence)
        } finally {
            oversizedBlob.close()
        }

        val ownedTemp = PortalBlob.fromBytes(ByteArray(PortalBlob.INLINE_THRESHOLD_BYTES + 1) { 9 })
        val primary = IllegalStateException("primary")
        PortalAuxiliaryDescriptors.closeTemporarySafely(listOf(PortalAuxiliaryEntry(ownedTemp, owned = true)), primary)
        assertTrue(ownedTemp.isClosed)
    }

    @Test
    fun `fromAdoptedReadFd rejects unsealed memfd, non-memfd file, and size mismatch`(
        @TempDir tempDir: Path,
    ) {
        assumeTrue(isLinux)
        // Unsealed memfd
        LinuxNative.fileSystem
            .memfdCreate("mazewall-unsealed-test", NativeConstants.MFD_CLOEXEC or NativeConstants.MFD_ALLOW_SEALING)
            .getFdOrThrow("memfd_create", FileDescriptorRole.Memfd)
            .use(LinuxNative.fileSystem) { memfd ->
                val dup = LinuxNative.raw.fcntl(memfd, NativeConstants.F_DUPFD_CLOEXEC, 0).getFdOrThrow("dup", FileDescriptorRole.Granted)
                Capability.readFd(dup).use { cap ->
                    assertFailsWith<PortalMalformedPayloadException> {
                        PortalBlob.fromAdoptedReadFd(cap, 0L)
                    }
                }
            }

        // Regular file (not a memfd -> F_GET_SEALS returns EINVAL)
        val file = Files.write(tempDir.resolve("regular.bin"), byteArrayOf(1, 2, 3))
        NativeArena.ofConfined().use { arena ->
            val fd = LinuxNative.fileSystem
                .open(arena.allocateFrom(file.toAbsolutePath().toString()), OpenFlags(NativeConstants.O_RDONLY or NativeConstants.O_CLOEXEC))
                .getFdOrThrow("open regular", FileDescriptorRole.Granted)
            Capability.readFd(fd).use { cap ->
                assertFailsWith<PortalMalformedPayloadException> {
                    PortalBlob.fromAdoptedReadFd(cap, 3L)
                }
            }
        }

        // Sealed memfd with wrong expected size
        val sealed = LinuxNative.fileSystem
            .memfdCreate("mazewall-size-test", NativeConstants.MFD_CLOEXEC or NativeConstants.MFD_ALLOW_SEALING)
            .getFdOrThrow("memfd_create", FileDescriptorRole.Memfd)
        sealed.use(LinuxNative.fileSystem) { memfd ->
            val requiredSeals =
                NativeConstants.F_SEAL_SEAL or
                    NativeConstants.F_SEAL_SHRINK or
                    NativeConstants.F_SEAL_GROW or
                    NativeConstants.F_SEAL_WRITE
            LinuxNative.fileSystem.fcntlAddSeals(memfd, requiredSeals).getOrThrow("seal")
            val dup = LinuxNative.raw.fcntl(memfd, NativeConstants.F_DUPFD_CLOEXEC, 0).getFdOrThrow("dup", FileDescriptorRole.Granted)
            Capability.readFd(dup).use { cap ->
                assertFailsWith<PortalMalformedPayloadException> {
                    PortalBlob.fromAdoptedReadFd(cap, 42L)
                }
                val adopted = PortalBlob.fromAdoptedReadFd(cap, 0L)
                assertEquals(0L, adopted.sizeBytes)
                adopted.close()
                // Closing borrowed PortalBlob must NOT close the owning Capability.ReadFd.
                assertEquals(0L, cap.sizeBytes())
            }
        }
    }

    @Test
    fun `reader validates auxiliary index, trailing descriptors, mode tags, and snapshot maxBytes`() {
        assumeTrue(isLinux)
        val sealedCap = openSealedCap(byteArrayOf(7, 8, 9))
        sealedCap.use { cap ->
            // Invalid mode tag
            assertFailsWith<PortalMalformedPayloadException> {
                PortalCodec.Reader(byteArrayOf(2)).inputSnapshot(16)
            }
            // Mode 0 exceeding maximumBytes
            val oversizedInline =
                PortalRequestWriter()
                    .apply {
                        byte(0)
                        bytes(ByteArray(17))
                    }.toByteArray()
            assertFailsWith<PortalMalformedPayloadException> {
                PortalCodec.Reader(oversizedInline).inputSnapshot(16)
            }
            // Noncanonical auxiliary index (expects 0, gets 1)
            val badIndex =
                PortalRequestWriter()
                    .apply {
                        byte(1)
                        varint(1)
                        long(3L)
                    }.toByteArray()
            assertFailsWith<PortalMalformedPayloadException> {
                PortalCodec.Reader(badIndex).withAuxiliaryDescriptors(listOf(cap), 0).portalBlob()
            }
            // Invalid PortalBlob mode tag
            assertFailsWith<PortalMalformedPayloadException> {
                PortalCodec.Reader(byteArrayOf(2)).portalBlob()
            }
            // Trailing unconsumed auxiliary descriptor
            assertFailsWith<PortalMalformedPayloadException> {
                PortalCodec.Reader(ByteArray(0)).withAuxiliaryDescriptors(listOf(cap), 0).requireExhausted()
            }
            // Mode 1 exceeding maximumBytes
            val oversizedMemfd =
                PortalRequestWriter()
                    .apply {
                        byte(1)
                        varint(0)
                        long(3L)
                    }.toByteArray()
            assertFailsWith<PortalMalformedPayloadException> {
                PortalCodec.Reader(oversizedMemfd).withAuxiliaryDescriptors(listOf(cap), 0).inputSnapshot(2)
            }
            // Valid decode + closeAuxiliaryBlobs does not double-close cap
            val validBlobPayload =
                PortalRequestWriter()
                    .apply {
                        byte(1)
                        varint(0)
                        long(3L)
                    }.toByteArray()
            val reader = PortalCodec.Reader(validBlobPayload).withAuxiliaryDescriptors(listOf(cap), 0)
            val decoded = reader.portalBlob()
            assertFalse(decoded.isClosed)
            assertContentEquals(byteArrayOf(7, 8, 9), decoded.asInputStream().use { it.readBytes() })
            reader.requireExhausted()
            reader.closeAuxiliaryBlobs()
            assertTrue(decoded.isClosed)
            assertEquals(3L, cap.sizeBytes())
            // Verify PROT_WRITE mmap on sealed cap fails with EPERM
            val mmapWrite =
                LinuxNative.fileSystem.mmap(
                    addr = 0L,
                    length = 4096L,
                    prot = MmapProt(NativeConstants.PROT_READ or NativeConstants.PROT_WRITE),
                    flags = MmapFlags(1),
                    fd = cap.borrow { it },
                    offset = 0L,
                )
            assertEquals(NativeConstants.EPERM, assertIs<LinuxNative.SyscallResult.Error<*>>(mmapWrite).errno)
        }
    }

    @Test
    fun `schema compiler rejects nullable PortalBlob and too many FD parameters`(
        @TempDir tempDir: Path,
    ) {
        val sources =
            mapOf(
                "org.jspecify.annotations.Nullable" to
                    """
                    package org.jspecify.annotations;
                    import java.lang.annotation.ElementType;
                    import java.lang.annotation.Retention;
                    import java.lang.annotation.RetentionPolicy;
                    import java.lang.annotation.Target;
                    @Retention(RetentionPolicy.RUNTIME)
                    @Target({ElementType.PARAMETER, ElementType.TYPE_USE})
                    public @interface Nullable {}
                    """.trimIndent(),
                "test.blob.ValidBlobContract" to
                    """
                    package test.blob;
                    import dev.mazewall.portal.PortalBlob;
                    public interface ValidBlobContract { long accept(PortalBlob blob); }
                    """.trimIndent(),
                "test.blob.NullableBlobContract" to
                    """
                    package test.blob;
                    import dev.mazewall.portal.PortalBlob;
                    import org.jspecify.annotations.Nullable;
                    public interface NullableBlobContract { long accept(@Nullable PortalBlob blob); }
                    """.trimIndent(),
                "test.blob.TooManyFdsContract" to
                    """
                    package test.blob;
                    import dev.mazewall.portal.Capability;
                    import dev.mazewall.portal.PortalBlob;
                    public interface TooManyFdsContract {
                        int tooMany(
                            PortalBlob a, PortalBlob b, PortalBlob c, PortalBlob d, PortalBlob e,
                            Capability.ReadFd f, Capability.ReadFd g, Capability.ReadFd h, Capability.ReadFd i
                        );
                    }
                    """.trimIndent(),
            )
        val outDir = Files.createDirectory(tempDir.resolve("classes"))
        val srcFiles =
            sources.map { (fqcn, code) ->
                val file = tempDir.resolve("src/${fqcn.replace('.', '/')}.java")
                Files.createDirectories(file.parent)
                Files.writeString(file, code)
            }
        val compiler =
            requireNotNull(
                javax.tools.ToolProvider
                    .getSystemJavaCompiler(),
            )
        compiler.getStandardFileManager(null, null, null).use { fm ->
            val ok =
                compiler
                    .getTask(
                        null,
                        fm,
                        null,
                        listOf("-d", outDir.toString(), "-parameters", "-classpath", System.getProperty("java.class.path")),
                        null,
                        fm.getJavaFileObjectsFromPaths(srcFiles),
                    ).call()
            assertTrue(ok, "javac failed for blob schema test contracts")
        }
        java.net.URLClassLoader(arrayOf(outDir.toUri().toURL()), PortalInboundMemfdTest::class.java.classLoader).use { loader ->
            val valid = loader.loadClass("test.blob.ValidBlobContract")
            val schema = RuntimeSchemaCompiler.compile(valid)
            assertTrue(PortalWireSchema.describe(schema.descriptor, workerEnabled = true).contains("shape=Blob"))
            assertEquals(
                BoundaryTypes.Kind.Blob,
                schema.methods
                    .single()
                    .parameters
                    .single()
                    .kind,
            )
            assertFailsWith<IllegalArgumentException> {
                RuntimeSchemaCompiler.compile(loader.loadClass("test.blob.TooManyFdsContract"))
            }
            assertFailsWith<IllegalArgumentException> {
                RuntimeSchemaCompiler.compile(loader.loadClass("test.blob.NullableBlobContract"))
            }
        }
    }

    private fun openSealedCap(bytes: ByteArray): Capability.ReadFd {
        val fd =
            LinuxNative.fileSystem
                .memfdCreate("mazewall-test-cap", NativeConstants.MFD_CLOEXEC or NativeConstants.MFD_ALLOW_SEALING)
                .getFdOrThrow("memfd_create", FileDescriptorRole.Memfd)
        return fd.use(LinuxNative.fileSystem) { memfd ->
            NativeArena.ofConfined().use { arena ->
                val seg = arena.allocate(maxOf(bytes.size, 1).toLong())
                if (bytes.isNotEmpty()) {
                    dev.mazewall.ffi.memory.ManagedSegment
                        .copy(bytes, 0, seg, 0L, bytes.size)
                    LinuxNative.memory.write(memfd, seg, bytes.size.toLong()).getOrThrow("write test memfd")
                }
            }
            val requiredSeals =
                NativeConstants.F_SEAL_SEAL or
                    NativeConstants.F_SEAL_SHRINK or
                    NativeConstants.F_SEAL_GROW or
                    NativeConstants.F_SEAL_WRITE
            LinuxNative.fileSystem.fcntlAddSeals(memfd, requiredSeals).getOrThrow("seal test memfd")
            val dup = LinuxNative.raw.fcntl(memfd, NativeConstants.F_DUPFD_CLOEXEC, 0).getFdOrThrow("dup", FileDescriptorRole.Granted)
            Capability.readFd(dup)
        }
    }

    @Test
    fun `BigBuffer PortalBlob stays inline at or below 256 KiB and non-Linux, spills above threshold on Linux`() {
        val inlinePayload = ByteArray(PortalBlob.INLINE_THRESHOLD_BYTES) { (it * 31 + 7).toByte() }
        PortalBlob.fromBytes(inlinePayload).use { blob ->
            assertTrue(blob.isInline)
            assertEquals(inlinePayload.size.toLong(), blob.sizeBytes)
            assertContentEquals(inlinePayload, blob.asInputStream().use { it.readBytes() })
            val buf = blob.asReadOnlyByteBuffer()
            assertTrue(buf.isReadOnly)
            val copy = ByteArray(buf.remaining())
            buf.get(copy)
            assertContentEquals(inlinePayload, copy)

            val writer = PortalRequestWriter().withAuxiliaryFdBudget(1).reserveBlobSlots(1)
            writer.blob(blob)
            assertTrue(writer.drainAuxiliaryDescriptors().isEmpty())
            val wire = writer.toByteArray()
            assertEquals(PortalRequestWriter.BLOB_MODE_INLINE, wire[0])
            val reader = PortalCodec.Reader(wire)
            reader.portalBlob().use { decoded ->
                assertTrue(decoded.isInline)
                assertContentEquals(inlinePayload, decoded.asInputStream().use { it.readBytes() })
            }
            reader.requireExhausted()
        }

        // CrossPlatformDevOnly (non-Linux): even > 256 KiB stays inline with zero memfd syscalls.
        val largeNonLinux = ByteArray(PortalBlob.INLINE_THRESHOLD_BYTES + 1024) { (it * 3 + 1).toByte() }
        PortalBlob.fromBytes(largeNonLinux, LinuxNative, isLinux = false).use { blob ->
            assertTrue(blob.isInline)
            assertEquals(largeNonLinux.size.toLong(), blob.sizeBytes)
            assertContentEquals(largeNonLinux, blob.asInputStream().use { it.readBytes() })
        }

        // Stream probing stays inline within threshold and on non-Linux.
        PortalBlob.fromStream(ByteArrayInputStream(inlinePayload), (inlinePayload.size + 64).toLong(), LinuxNative, isLinux = false).use { blob ->
            assertTrue(blob.isInline)
            assertContentEquals(inlinePayload, blob.asInputStream().use { it.readBytes() })
        }

        if (isLinux) {
            val largeLinux = ByteArray(PortalBlob.INLINE_THRESHOLD_BYTES + 1) { (it * 17 + 9).toByte() }
            PortalBlob.fromBytes(largeLinux).use { blob ->
                // Lazy on host construction (zero eager FFM under --illegal-native-access=deny);
                // materializes to a sealed memfd on LinuxFfm dispatch.
                assertTrue(blob.isInline)
                assertEquals(largeLinux.size.toLong(), blob.sizeBytes)
                assertContentEquals(largeLinux, blob.asInputStream().use { it.readBytes() })
                val writer = PortalRequestWriter().withAuxiliaryFdBudget(1)
                writer.blob(blob)
                val aux = writer.drainAuxiliaryDescriptors()
                assertFalse(blob.isInline)
                assertEquals(1, aux.size)
                assertContentEquals(largeLinux, blob.asInputStream().use { it.readBytes() })
            }
            PortalBlob.fromStream(ByteArrayInputStream(largeLinux), (largeLinux.size + 64).toLong()).use { blob ->
                assertFalse(blob.isInline)
                assertEquals(largeLinux.size.toLong(), blob.sizeBytes)
                assertContentEquals(largeLinux, blob.asInputStream().use { it.readBytes() })
            }
        }
    }
}
