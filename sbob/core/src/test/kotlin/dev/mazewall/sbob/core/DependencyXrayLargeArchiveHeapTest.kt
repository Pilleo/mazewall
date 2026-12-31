package dev.mazewall.sbob.core

import dev.mazewall.sbob.core.internal.DiskBackedClassByteMap
import dev.mazewall.sbob.core.internal.DiskZipHygieneStreamer
import dev.mazewall.sbob.core.internal.NativeLibraryClassifier
import dev.mazewall.sbob.core.internal.XrayArtifactLoader
import dev.mazewall.sbob.core.internal.XrayZipFallbackReader
import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.JvmEffect
import dev.mazewall.sbob.schema.SbobFailureException
import dev.mazewall.sbob.schema.Sha256
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.ByteArrayOutputStream
import java.lang.classfile.ClassFile
import java.lang.classfile.constantpool.ConstantPoolBuilder
import java.lang.constant.ClassDesc
import java.lang.constant.MethodTypeDesc
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.security.DigestOutputStream
import java.security.MessageDigest
import java.util.TreeMap
import java.util.zip.CRC32
import java.util.zip.Deflater
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

class DependencyXrayLargeArchiveHeapTest {
    @TempDir
    lateinit var tempDir: Path

    @Test
    fun `scans 160MB uncompressed native library JAR with bounded heap delta and exact hashes`() {
        val jarPath = tempDir.resolve("large-native.jar")
        val perLibBytes = 54 * 1024 * 1024
        val chunk = buildDeterministicChunk(64 * 1024)
        val elfHeader = buildElf64DynHeader()
        val machoHeader = buildMachO64LeDylibHeader()
        val peHeader = buildPeDllHeader(eLfanew = 128)
        val nativeHashes = linkedMapOf<String, String>()

        val jarSha256 =
            writeLargeNativeJar(
                jarPath = jarPath,
                perLibBytes = perLibBytes,
                chunk = chunk,
                libs =
                    listOf(
                        Triple("libmock_a.so", elfHeader, ZipEntry.STORED),
                        Triple("libmock_b.dylib", machoHeader, ZipEntry.DEFLATED),
                        Triple("mock_c.dll", peHeader, ZipEntry.STORED),
                    ),
                outNativeHashes = nativeHashes,
            )

        val beforeUsed = settledUsedHeapBytes()
        val loaded = XrayArtifactLoader.loadFromJar(jarPath, Runtime.version().feature())
        val unit = loaded.units.single()
        val report = DependencyXrayScanner.scanJar(jarPath)
        val afterUsed = settledUsedHeapBytes()
        val heapDelta = (afterUsed - beforeUsed).coerceAtLeast(0L)

        assertEquals(XrayCompleteness.COMPLETE_WITH_STATIC_LIMITATIONS, report.completeness)
        val artifact = report.artifacts.single()
        assertEquals(jarSha256, artifact.sha256)
        assertEquals(listOf("libmock_a.so", "libmock_b.dylib", "mock_c.dll"), artifact.bundledNativeLibraries)
        assertTrue(XrayRiskFlag.NATIVE_OR_FFI_CODE in artifact.riskFlags)
        assertEquals(nativeHashes, unit.universe.nativeLibraryEntries.associate { it.entryPath to it.sha256 })
        assertNotNull(unit.universe.readResource("META-INF/maven/com.mock/native/pom.properties"))
        assertNotNull(unit.universe.readResource("logback.xml"))
        assertNull(unit.universe.readResource("data/model.onnx"))
        assertTrue(
            heapDelta < 64L * 1024L * 1024L,
            "Expected retained heap delta < 64 MiB for 160+ MiB native JAR, actual delta=${heapDelta / (1024 * 1024)} MiB",
        )
    }

    @Test
    fun `spills large class JAR over 32 MiB to DiskBackedClassByteMap and detects exec sink across LRU eviction`() {
        val jarPath = tempDir.resolve("large-classes.jar")
        val classCount = 2_250
        val pad = "X".repeat(16_000)
        val execClassBytes = buildProcessExecClass("com/big/ExecTarget")
        val entryClassBytes = buildCallerClass("com/big/zzz/Entry", "com/big/ExecTarget", "run")

        ZipOutputStream(Files.newOutputStream(jarPath)).use { zos ->
            zos.setLevel(Deflater.BEST_SPEED)
            zos.putNextEntry(ZipEntry("META-INF/MANIFEST.MF"))
            zos.write("Manifest-Version: 1.0\nMulti-Release: true\n".toByteArray(StandardCharsets.UTF_8))
            zos.closeEntry()
            zos.putNextEntry(ZipEntry("META-INF/maven/com.big/sdk/pom.properties"))
            zos.write("groupId=com.big\nartifactId=sdk\nversion=1.0.0\n".toByteArray(StandardCharsets.UTF_8))
            zos.closeEntry()
            zos.putNextEntry(ZipEntry("com/big/ExecTarget.class"))
            zos.write(execClassBytes)
            zos.closeEntry()
            for (i in 0 until classCount) {
                val internal = "com/big/m/Model%04d".format(i)
                zos.putNextEntry(ZipEntry("$internal.class"))
                zos.write(buildPaddedClass(internal, pad))
                zos.closeEntry()
            }
            zos.putNextEntry(ZipEntry("com/big/zzz/Entry.class"))
            zos.write(entryClassBytes)
            zos.closeEntry()
            zos.putNextEntry(ZipEntry("META-INF/versions/17/com/big/m/Model0000.class"))
            zos.write(buildPaddedClass("com/big/m/Model0000", "Y".repeat(64)))
            zos.closeEntry()
            zos.putNextEntry(ZipEntry("META-INF/versions/17/com/big/m/OverlayOnly.class"))
            zos.write(buildPaddedClass("com/big/m/OverlayOnly", "Z".repeat(32)))
            zos.closeEntry()
        }

        val report = DependencyXrayScanner.scanJar(jarPath)
        assertEquals(XrayCompleteness.COMPLETE_WITH_STATIC_LIMITATIONS, report.completeness)
        val artifact = report.artifacts.single()
        assertEquals("com.big:sdk", artifact.id)
        assertTrue(JvmEffect.JVM_EFFECT_PROCESS_EXEC in artifact.effects)
        assertTrue(
            artifact.witnesses.any {
                it.category == JvmEffect.JVM_EFFECT_PROCESS_EXEC.name &&
                    it.caller.startsWith("com/big/ExecTarget#run()V")
            },
        )

        // Verify lazy MR overlay over DiskBackedClassByteMap preserves base, override, and overlay-only entries.
        val loaded = XrayArtifactLoader.loadFromJar(jarPath, Runtime.version().feature())
        val unit = loaded.units.single()
        val mrSlice = unit.universe.withMultiReleaseTarget(17)
        assertArrayEquals(execClassBytes, mrSlice.findClassBytes("com/big/ExecTarget"))
        val overlaid = mrSlice.findClassBytes("com/big/m/Model0000")
        assertNotNull(overlaid)
        assertTrue(overlaid!!.size < 1_000)
        assertTrue("com/big/m/OverlayOnly" in mrSlice.allClassNames)
        assertNotNull(mrSlice.findClassBytes("com/big/m/OverlayOnly"))

        // Mutating the archive on disk post-load proves unit.universe spilled to DiskBackedClassByteMap.
        Files.write(jarPath, ByteArray(16))
        val spillErr =
            assertThrows(SbobFailureException::class.java) {
                unit.universe.findClassBytes("com/big/ExecTarget")
            }
        assertEquals(ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED, spillErr.exitCode)
    }

    @Test
    fun `DiskBackedClassByteMap re-verifies CRC-32 and fails closed on disk TOCTOU mutations`() {
        val jarPath = tempDir.resolve("toctou.jar")
        val payload = "hello-disk-backed-class".toByteArray(StandardCharsets.UTF_8)
        val raw = buildManualZip(listOf(ManualZipEntry("com/test/A.class", payload, method = 0)))
        Files.write(jarPath, raw)

        val slices = TreeMap<String, DiskZipHygieneStreamer.VerifiedZipSlice>()
        DiskZipHygieneStreamer.streamVerifiedEntries(jarPath) { verified ->
            slices["com/test/A"] = verified.slice
        }
        val map = DiskBackedClassByteMap(jarPath, slices, jarPath.toString())
        assertEquals(1, map.size)
        assertEquals(setOf("com/test/A"), map.keys)
        assertTrue(map.containsKey("com/test/A"))
        assertFalse(map.containsKey("com/test/Missing"))
        assertNull(map["com/test/Missing"])
        assertArrayEquals(payload, map["com/test/A"])
        assertEquals(1, map.entries.size)
        assertArrayEquals(payload, map.entries.single().value)

        // Mutate one payload byte on disk -> CRC-32 mismatch fails closed.
        val mutated = raw.clone()
        val payloadIdx = indexOfBytes(mutated, payload)
        mutated[payloadIdx] = (mutated[payloadIdx].toInt() xor 0xFF).toByte()
        Files.write(jarPath, mutated)
        val crcErr = assertThrows(SbobFailureException::class.java) { map["com/test/A"] }
        assertEquals(ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED, crcErr.exitCode)

        // Truncate archive -> out-of-bounds fails closed.
        Files.write(jarPath, raw.copyOf(payloadIdx + 2))
        val truncErr = assertThrows(SbobFailureException::class.java) { map["com/test/A"] }
        assertEquals(ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED, truncErr.exitCode)

        // Delete archive -> IOException wrapped fail closed.
        Files.delete(jarPath)
        val delErr = assertThrows(SbobFailureException::class.java) { map["com/test/A"] }
        assertEquals(ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED, delErr.exitCode)
    }

    @Test
    fun `DiskZipHygieneStreamer accepts valid Ant ZIP64 LFH and data descriptors and fails closed on corruption`() {
        // Valid: Ant/Tomcat 16-byte ZIP64 LFH block matching CD sizes + signatured DD + raw DD.
        val antZip = tempDir.resolve("ant-dd.jar")
        val contentA = "stored-with-zip64-lfh".toByteArray(StandardCharsets.UTF_8)
        val contentB = "deflated-with-sig-dd".toByteArray(StandardCharsets.UTF_8)
        val contentC = "deflated-with-raw-dd".toByteArray(StandardCharsets.UTF_8)
        val zipBytes =
            buildManualZip(
                listOf(
                    ManualZipEntry("a.txt", contentA, method = 0, includeZip64LfhBlock = true),
                    ManualZipEntry("b.txt", contentB, method = 8, useDataDescriptor = true, sigDataDescriptor = true),
                    ManualZipEntry("c.txt", contentC, method = 8, useDataDescriptor = true, sigDataDescriptor = false),
                ),
            )
        Files.write(antZip, zipBytes)

        val collected = linkedMapOf<String, ByteArray>()
        val scan =
            DiskZipHygieneStreamer.streamVerifiedEntries(antZip) { verified ->
                collected[verified.entry.name] = verified.readAllBytes()
            }
        assertEquals(listOf("a.txt", "b.txt", "c.txt"), scan.entryNames)
        assertArrayEquals(contentA, collected["a.txt"])
        assertArrayEquals(contentB, collected["b.txt"])
        assertArrayEquals(contentC, collected["c.txt"])

        // Unconsumed callback entries are automatically drained and CRC-32 verified.
        val badCrcUnconsumed = tempDir.resolve("bad-crc-auto.jar")
        val badCrcBytes = buildManualZip(listOf(ManualZipEntry("x.txt", contentA, method = 0)))
        val idx = indexOfBytes(badCrcBytes, contentA)
        badCrcBytes[idx] = (badCrcBytes[idx].toInt() xor 1).toByte()
        Files.write(badCrcUnconsumed, badCrcBytes)
        val crcFail =
            assertThrows(SbobFailureException::class.java) {
                DiskZipHygieneStreamer.streamVerifiedEntries(badCrcUnconsumed) { _ -> }
            }
        assertEquals(ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED, crcFail.exitCode)

        // Pre-CD trailing unreferenced bytes.
        val preCdGap = tempDir.resolve("pre-cd-gap.jar")
        val gapBytes = buildManualZip(listOf(ManualZipEntry("g.txt", contentA, method = 0)), preCdPadding = byteArrayOf(0x41, 0x42))
        Files.write(preCdGap, gapBytes)
        val gapFail =
            assertThrows(SbobFailureException::class.java) {
                DiskZipHygieneStreamer.streamVerifiedEntries(preCdGap) { _ -> }
            }
        assertEquals(ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED, gapFail.exitCode)
        assertTrue(gapFail.message.orEmpty().contains("trailing bytes"))

        // Non-contiguous LFH gap.
        val lfhGap = tempDir.resolve("lfh-gap.jar")
        val lfhGapBytes = buildManualZip(listOf(ManualZipEntry("g.txt", contentA, method = 0)), leadingPadding = byteArrayOf(0x99.toByte()))
        Files.write(lfhGap, lfhGapBytes)
        val lfhGapFail =
            assertThrows(SbobFailureException::class.java) {
                DiskZipHygieneStreamer.streamVerifiedEntries(lfhGap) { _ -> }
            }
        assertEquals(ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED, lfhGapFail.exitCode)
        assertTrue(lfhGapFail.message.orEmpty().contains("Non-contiguous"))

        // Bad Info-ZIP Unicode Path extra field (0x7075).
        val badExtra = tempDir.resolve("bad-extra.jar")
        val badExtraBytes = buildManualZip(listOf(ManualZipEntry("e.txt", contentA, method = 0, extraTag = 0x7075)))
        Files.write(badExtra, badExtraBytes)
        val extraFail =
            assertThrows(SbobFailureException::class.java) {
                DiskZipHygieneStreamer.streamVerifiedEntries(badExtra) { _ -> }
            }
        assertEquals(ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED, extraFail.exitCode)

        // Archive exceeding maxArchiveBytes and negative budget checks.
        val sizeFail =
            assertThrows(SbobFailureException::class.java) {
                DiskZipHygieneStreamer.streamVerifiedEntries(antZip, maxArchiveBytes = 10L) { _ -> }
            }
        assertEquals(ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED, sizeFail.exitCode)
        assertThrows(SbobFailureException::class.java) {
            DiskZipHygieneStreamer.streamVerifiedEntries(antZip, maxArchiveBytes = -1L) { _ -> }
        }
        assertThrows(SbobFailureException::class.java) {
            DiskZipHygieneStreamer.streamVerifiedEntries(antZip, maxTotalUncompressedBytes = -1L) { _ -> }
        }
    }

    @Test
    fun `NativeLibraryClassifier isXrayNativeLibraryHeader matches isXrayNativeLibraryEntry across binary formats`() {
        val elfDyn = buildElf64DynHeader()
        val elfExec = buildElf64DynHeader().also { it[16] = 2 }
        val peDll = buildPeDllHeader(eLfanew = 128)
        val peLateDll = buildPeDllHeader(eLfanew = 65_600)
        val machoDylib = buildMachO64LeDylibHeader()
        val fatMachO = buildFatMachO32(machoDylib, sliceOffset = 64)
        val javaClass = byteArrayOf(0xCA.toByte(), 0xFE.toByte(), 0xBA.toByte(), 0xBE.toByte(), 0, 0, 0, 69).copyOf(128)
        val shortBuf = byteArrayOf(0x7F, 'E'.code.toByte(), 'L'.code.toByte(), 'F'.code.toByte())

        val cases =
            listOf(
                "lib/elf.bin" to elfDyn,
                "lib/exe.bin" to elfExec,
                "lib/win.bin" to peDll,
                "lib/mac.bin" to machoDylib,
                "lib/fat.bin" to fatMachO,
                "com/example/Foo.class" to fatMachO,
                "com/example/Bar.class" to javaClass,
                "lib/short.bin" to shortBuf,
                "lib/foo.so" to ByteArray(0),
            )
        for ((path, bytes) in cases) {
            assertEquals(
                NativeLibraryClassifier.isXrayNativeLibraryEntry(path, bytes),
                NativeLibraryClassifier.isXrayNativeLibraryHeader(path, bytes),
                "Parity mismatch for $path",
            )
        }
        assertTrue(NativeLibraryClassifier.isXrayNativeLibraryHeader("lib/elf.bin", elfDyn, totalSize = 10_000_000L))
        assertFalse(NativeLibraryClassifier.isXrayNativeLibraryHeader("lib/elf.bin", elfDyn, totalSize = 32L))
        assertTrue(NativeLibraryClassifier.isXrayNativeLibraryHeader("lib/win.bin", peDll, totalSize = 10_000_000L))
        assertFalse(NativeLibraryClassifier.isXrayNativeLibraryHeader("lib/late-pe.bin", peLateDll.copyOf(NativeLibraryClassifier.HEADER_PROBE_BYTES), peLateDll.size.toLong()))
        assertTrue(NativeLibraryClassifier.isXrayNativeLibraryHeader("lib/fat.bin", fatMachO, totalSize = 10_000_000L))
        assertFalse(NativeLibraryClassifier.isXrayNativeLibraryHeader("lib/fat.bin", fatMachO, totalSize = 40L))
    }

    @Test
    fun `streaming fallback retains metadata handles late MR manifest and custom Spring-Boot-Lib`() {
        val hostFeature = Runtime.version().feature()
        val depJar =
            buildManualZip(
                listOf(
                    ManualZipEntry("META-INF/maven/com.fb/dep/pom.properties", "groupId=com.fb\nartifactId=dep\nversion=1.0\n".toByteArray(), 0),
                    ManualZipEntry("com/fb/Dep.class", buildProcessExecClass("com/fb/Dep"), 8),
                ),
            )
        val fallbackJar = tempDir.resolve("late-manifest-fallback.jar")
        val raw =
            buildManualZip(
                listOf(
                    ManualZipEntry("mylib/dep.jar", depJar, 0),
                    ManualZipEntry("META-INF/versions/17/com/app/V17.class", buildPaddedClass("com/app/V17", "A"), 8),
                    ManualZipEntry("custom/com/app/App.class", buildPaddedClass("com/app/App", "B"), 8),
                    ManualZipEntry("native/libx.bin", buildElf64DynHeader(), 0),
                    ManualZipEntry("data/blob.bin", ByteArray(2048) { 7 }, 8),
                    ManualZipEntry(
                        "META-INF/MANIFEST.MF",
                        "Manifest-Version: 1.0\nMulti-Release: true\nSpring-Boot-Lib: mylib/\nSpring-Boot-Classes: custom/\n".toByteArray(),
                        0,
                    ),
                ),
            ) + "TRAILING-BYTES".toByteArray(StandardCharsets.UTF_8)
        Files.write(fallbackJar, raw)

        val loaded = XrayArtifactLoader.loadFromJar(fallbackJar, hostFeature)
        assertTrue(loaded.units.any { it.id == "com.fb:dep" })
        val outer = loaded.units.first { it.location.endsWith("!/custom") }
        assertTrue(outer.isMultiRelease)
        assertTrue(17 in outer.applicableMrVersions)
        assertTrue("com/app/App" in outer.universe.allClassNames)
        assertEquals(listOf("native/libx.bin"), outer.universe.nativeLibraryEntries.map { it.entryPath })
        assertNull(outer.universe.readResource("data/blob.bin"))
        assertTrue(outer.initialGaps.any { it.code == XrayGuaranteeGapCode.ZIP_HYGIENE_FALLBACK })

        // Verify streaming fallback rejects oversized entries and returns false cleanly.
        val tinyBudgets = XrayArtifactLoader.LoaderBudgets(maxEntryBytes = 32L, maxFallbackArchiveBytes = 64L, maxFallbackEntries = 10)
        assertFalse(
            XrayZipFallbackReader.streamBoundedZipFallback(fallbackJar, "fb.jar", tinyBudgets) { _, stream, _ ->
                stream.readAllBytes().size.toLong()
            },
        )
    }

    @Suppress("ExplicitGarbageCollectionCall")
    private fun settledUsedHeapBytes(): Long {
        val rt = Runtime.getRuntime()
        repeat(3) {
            System.gc()
            Thread.yield()
        }
        return rt.totalMemory() - rt.freeMemory()
    }

    private fun buildDeterministicChunk(size: Int): ByteArray {
        val out = ByteArray(size)
        var x = 0x1234_5678
        for (i in out.indices) {
            x = x xor (x shl 13)
            x = x xor (x ushr 17)
            x = x xor (x shl 5)
            out[i] = ((x and 0x7F) or 1).toByte()
        }
        return out
    }

    private fun writeLargeNativeJar(
        jarPath: Path,
        perLibBytes: Int,
        chunk: ByteArray,
        libs: List<Triple<String, ByteArray, Int>>,
        outNativeHashes: MutableMap<String, String>,
    ): String {
        val jarDigest = MessageDigest.getInstance("SHA-256")
        DigestOutputStream(Files.newOutputStream(jarPath), jarDigest).use { dos ->
            ZipOutputStream(dos).use { zos ->
                zos.setLevel(Deflater.BEST_SPEED)
                writeTextEntry(zos, "META-INF/MANIFEST.MF", "Manifest-Version: 1.0\n")
                writeTextEntry(zos, "META-INF/maven/com.mock/native/pom.properties", "groupId=com.mock\nartifactId=native\nversion=1.0\n")
                writeTextEntry(zos, "logback.xml", "<configuration/>")
                writeStreamedPayloadEntry(zos, "data/model.onnx", ByteArray(0), 2 * 1024 * 1024, chunk, ZipEntry.STORED)
                for ((name, header, method) in libs) {
                    val digest = writeStreamedPayloadEntry(zos, name, header, perLibBytes, chunk, method)
                    outNativeHashes[name] = digest
                }
            }
        }
        return Sha256.encodeHex(jarDigest.digest())
    }

    private fun writeTextEntry(
        zos: ZipOutputStream,
        name: String,
        text: String,
    ) {
        val bytes = text.toByteArray(StandardCharsets.UTF_8)
        zos.putNextEntry(ZipEntry(name))
        zos.write(bytes)
        zos.closeEntry()
    }

    private fun writeStreamedPayloadEntry(
        zos: ZipOutputStream,
        name: String,
        header: ByteArray,
        totalBytes: Int,
        chunk: ByteArray,
        method: Int,
    ): String {
        val digest = MessageDigest.getInstance("SHA-256")
        val crc = CRC32()
        digest.update(header)
        crc.update(header)
        var remaining = totalBytes - header.size
        while (remaining > 0) {
            val len = minOf(remaining, chunk.size)
            digest.update(chunk, 0, len)
            crc.update(chunk, 0, len)
            remaining -= len
        }
        val entry = ZipEntry(name)
        entry.method = method
        if (method == ZipEntry.STORED) {
            entry.size = totalBytes.toLong()
            entry.compressedSize = totalBytes.toLong()
            entry.crc = crc.value
        }
        zos.putNextEntry(entry)
        zos.write(header)
        var toWrite = totalBytes - header.size
        while (toWrite > 0) {
            val len = minOf(toWrite, chunk.size)
            zos.write(chunk, 0, len)
            toWrite -= len
        }
        zos.closeEntry()
        return Sha256.encodeHex(digest.digest())
    }

    private fun buildElf64DynHeader(): ByteArray =
        ByteArray(64).also {
            it[0] = 0x7F
            it[1] = 'E'.code.toByte()
            it[2] = 'L'.code.toByte()
            it[3] = 'F'.code.toByte()
            it[4] = 2
            it[5] = 1
            it[6] = 1
            it[16] = 3
        }

    private fun buildMachO64LeDylibHeader(): ByteArray =
        ByteArray(32).also { b ->
            val buf = ByteBuffer.wrap(b).order(ByteOrder.LITTLE_ENDIAN)
            buf.putInt(0, 0xFEED_FACF.toInt())
            buf.putInt(12, 6)
        }

    private fun buildPeDllHeader(eLfanew: Int): ByteArray =
        ByteArray(eLfanew + 24).also { b ->
            b[0] = 'M'.code.toByte()
            b[1] = 'Z'.code.toByte()
            val buf = ByteBuffer.wrap(b).order(ByteOrder.LITTLE_ENDIAN)
            buf.putInt(60, eLfanew)
            b[eLfanew] = 'P'.code.toByte()
            b[eLfanew + 1] = 'E'.code.toByte()
            buf.putShort(eLfanew + 22, 0x2000.toShort())
        }

    private fun buildFatMachO32(
        sliceHeader: ByteArray,
        sliceOffset: Int,
    ): ByteArray {
        val out = ByteArray(sliceOffset + sliceHeader.size)
        val buf = ByteBuffer.wrap(out).order(ByteOrder.BIG_ENDIAN)
        buf.putInt(0, 0xCAFE_BABE.toInt())
        buf.putInt(4, 1)
        buf.putInt(16, sliceOffset)
        buf.putInt(20, sliceHeader.size)
        sliceHeader.copyInto(out, sliceOffset)
        return out
    }

    private fun buildPaddedClass(
        internalName: String,
        pad: String,
    ): ByteArray =
        ClassFile.of().build(ClassDesc.ofInternalName(internalName)) { cb ->
            cb.withFlags(ClassFile.ACC_PUBLIC)
            cb.withMethodBody("<init>", MethodTypeDesc.ofDescriptor("()V"), ClassFile.ACC_PUBLIC) { code ->
                code.aload(0)
                code.invokespecial(ClassDesc.ofInternalName("java/lang/Object"), "<init>", MethodTypeDesc.ofDescriptor("()V"))
                code.return_()
            }
            cb.withMethodBody("data", MethodTypeDesc.ofDescriptor("()Ljava/lang/String;"), ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC) { code ->
                code.ldc(code.constantPool().stringEntry(pad))
                code.areturn()
            }
        }

    private fun buildProcessExecClass(internalName: String): ByteArray =
        ClassFile.of().build(ClassDesc.ofInternalName(internalName)) { cb ->
            cb.withFlags(ClassFile.ACC_PUBLIC)
            cb.withMethodBody("run", MethodTypeDesc.ofDescriptor("()V"), ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC) { code ->
                val pb = ClassDesc.ofInternalName("java/lang/ProcessBuilder")
                code.new_(pb)
                code.dup()
                code.iconst_1()
                code.anewarray(ClassDesc.ofInternalName("java/lang/String"))
                code.dup()
                code.iconst_0()
                code.ldc(code.constantPool().stringEntry("/bin/true"))
                code.aastore()
                code.invokespecial(pb, "<init>", MethodTypeDesc.ofDescriptor("([Ljava/lang/String;)V"))
                code.invokevirtual(pb, "start", MethodTypeDesc.ofDescriptor("()Ljava/lang/Process;"))
                code.pop()
                code.return_()
            }
        }

    private fun buildCallerClass(
        internalName: String,
        targetOwner: String,
        targetMethod: String,
    ): ByteArray {
        val cp = ConstantPoolBuilder.of()
        return ClassFile.of().build(cp.classEntry(ClassDesc.ofInternalName(internalName)), cp) { cb ->
            cb.withFlags(ClassFile.ACC_PUBLIC)
            cb.withMethodBody("main", MethodTypeDesc.ofDescriptor("()V"), ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC) { code ->
                code.invokestatic(ClassDesc.ofInternalName(targetOwner), targetMethod, MethodTypeDesc.ofDescriptor("()V"))
                code.return_()
            }
        }
    }

    private data class ManualZipEntry(
        val name: String,
        val payload: ByteArray,
        val method: Int,
        val includeZip64LfhBlock: Boolean = false,
        val useDataDescriptor: Boolean = false,
        val sigDataDescriptor: Boolean = false,
        val extraTag: Int? = null,
    )

    private fun buildManualZip(
        entries: List<ManualZipEntry>,
        leadingPadding: ByteArray = ByteArray(0),
        preCdPadding: ByteArray = ByteArray(0),
    ): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(leadingPadding)
        val cd = ByteArrayOutputStream()
        entries.forEach { writeManualZipEntry(out, cd, it) }
        out.write(preCdPadding)
        val cdOffset = out.size()
        val cdBytes = cd.toByteArray()
        out.write(cdBytes)
        val eocd = ByteBuffer.allocate(22).order(ByteOrder.LITTLE_ENDIAN)
        eocd.putInt(0x06054b50)
        eocd.putShort(0)
        eocd.putShort(0)
        eocd.putShort(entries.size.toShort())
        eocd.putShort(entries.size.toShort())
        eocd.putInt(cdBytes.size)
        eocd.putInt(cdOffset)
        eocd.putShort(0)
        out.write(eocd.array())
        return out.toByteArray()
    }

    private fun writeManualZipEntry(
        out: ByteArrayOutputStream,
        cd: ByteArrayOutputStream,
        entry: ManualZipEntry,
    ) {
        val lfhOffset = out.size()
        val nameBytes = entry.name.toByteArray(StandardCharsets.UTF_8)
        val crc = CRC32().apply { update(entry.payload) }.value.toInt()
        val compressed = if (entry.method == 8) deflateRaw(entry.payload) else entry.payload
        val flags = if (entry.useDataDescriptor) 0x0008 else 0
        val lfhExtra = buildLfhExtra(entry, compressed.size.toLong(), entry.payload.size.toLong())
        val cdExtra = if (entry.extraTag != null) byteArrayOf(entry.extraTag.toByte(), (entry.extraTag ushr 8).toByte(), 0, 0) else ByteArray(0)

        val lfh = ByteBuffer.allocate(30).order(ByteOrder.LITTLE_ENDIAN)
        lfh.putInt(0x04034b50)
        lfh.putShort(20)
        lfh.putShort(flags.toShort())
        lfh.putShort(entry.method.toShort())
        lfh.putShort(0)
        lfh.putShort(0)
        lfh.putInt(if (entry.useDataDescriptor) 0 else crc)
        lfh.putInt(if (entry.useDataDescriptor) 0 else compressed.size)
        lfh.putInt(if (entry.useDataDescriptor) 0 else entry.payload.size)
        lfh.putShort(nameBytes.size.toShort())
        lfh.putShort(lfhExtra.size.toShort())
        out.write(lfh.array())
        out.write(nameBytes)
        out.write(lfhExtra)
        out.write(compressed)
        if (entry.useDataDescriptor) {
            val dd = ByteBuffer.allocate(if (entry.sigDataDescriptor) 16 else 12).order(ByteOrder.LITTLE_ENDIAN)
            if (entry.sigDataDescriptor) dd.putInt(0x08074b50)
            dd.putInt(crc)
            dd.putInt(compressed.size)
            dd.putInt(entry.payload.size)
            out.write(dd.array())
        }

        val cdh = ByteBuffer.allocate(46).order(ByteOrder.LITTLE_ENDIAN)
        cdh.putInt(0x02014b50)
        cdh.putShort(20)
        cdh.putShort(20)
        cdh.putShort(flags.toShort())
        cdh.putShort(entry.method.toShort())
        cdh.putShort(0)
        cdh.putShort(0)
        cdh.putInt(crc)
        cdh.putInt(compressed.size)
        cdh.putInt(entry.payload.size)
        cdh.putShort(nameBytes.size.toShort())
        cdh.putShort(cdExtra.size.toShort())
        cdh.putShort(0)
        cdh.putShort(0)
        cdh.putShort(0)
        cdh.putInt(0)
        cdh.putInt(lfhOffset)
        cd.write(cdh.array())
        cd.write(nameBytes)
        cd.write(cdExtra)
    }

    private fun buildLfhExtra(
        entry: ManualZipEntry,
        csize: Long,
        usize: Long,
    ): ByteArray =
        when {
            entry.includeZip64LfhBlock ->
                ByteBuffer
                    .allocate(20)
                    .order(ByteOrder.LITTLE_ENDIAN)
                    .putShort(0x0001)
                    .putShort(16)
                    .putLong(usize)
                    .putLong(csize)
                    .array()
            entry.extraTag != null -> byteArrayOf(entry.extraTag.toByte(), (entry.extraTag ushr 8).toByte(), 0, 0)
            else -> ByteArray(0)
        }

    private fun deflateRaw(data: ByteArray): ByteArray {
        val deflater = Deflater(Deflater.DEFAULT_COMPRESSION, true)
        return try {
            deflater.setInput(data)
            deflater.finish()
            val out = ByteArrayOutputStream()
            val buf = ByteArray(1024)
            while (!deflater.finished()) {
                val n = deflater.deflate(buf)
                if (n > 0) out.write(buf, 0, n)
            }
            out.toByteArray()
        } finally {
            deflater.end()
        }
    }

    private fun indexOfBytes(
        haystack: ByteArray,
        needle: ByteArray,
    ): Int {
        for (i in 0..(haystack.size - needle.size)) {
            var matched = true
            for (j in needle.indices) {
                if (haystack[i + j] != needle[j]) {
                    matched = false
                    break
                }
            }
            if (matched) return i
        }
        error("Needle not found in haystack")
    }
}
