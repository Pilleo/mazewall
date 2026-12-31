package dev.mazewall.sbob.core

import dev.mazewall.sbob.core.internal.NativeLibraryClassifier
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.ValueSource
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.file.Files
import java.nio.file.Path
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

class NativeLibraryClassifierTest {
    @ParameterizedTest
    @ValueSource(
        strings = [
            "libduckdb_java.so_linux_amd64",
            "libduckdb_java.so_linux_arm64",
            "LIBDUCKDB_JAVA.SO_LINUX_AMD64",
            "libfoo.so_linux_musl_aarch64",
            "libfoo.so-linux-x86_64",
            "libfoo.so.linux_aarch64",
            "libfoo.so.1_linux_amd64",
            "libfoo.so.1.linux",
            "linux/x86_64/glibc/libaws-crt-jni.so",
            "META-INF/native/libconscrypt_openjdk_jni-linux-x86_64.so",
            "org/sqlite/native/Linux-Musl/aarch64/libsqlitejdbc.so",
            "linux/amd64/libzstd-jni-1.6.0-3.so",
            "META-INF/native/libnetty_transport_native_epoll_x86_64.so",
            "libfoo.so.1",
            "libfoo.so.1.2.3",
            "LIB/LIBX.SO",
        ],
    )
    fun `accepts Linux shared library names in both cross-platform and Linux classifiers`(path: String) {
        assertTrue(NativeLibraryClassifier.isCrossPlatformNativeLibraryName(path), "cross-platform should accept $path")
        assertTrue(NativeLibraryClassifier.isLinuxSharedLibraryName(path), "linux should accept $path")
        assertTrue(NativeLibraryClassifier.isXrayNativeLibraryEntry(path, byteArrayOf(1, 2, 3)), "xray should accept $path")
    }

    @ParameterizedTest
    @ValueSource(
        strings = [
            "libduckdb_java.so_macos_arm64",
            "libduckdb_java.so_macos_universal",
            "libduckdb_java.so_windows_amd64",
            "LIBDUCKDB_JAVA.SO_MACOS_ARM64",
            "libfoo.so_freebsd_amd64",
            "libfoo.so_linux_android_arm64",
            "META-INF/native/libnetty_transport_native_kqueue_aarch_64.jnilib",
            "librocksdbjni-osx-arm64.jnilib",
            "org/fusesource/jansi/internal/native/Mac/arm64/libjansi.jnilib",
            "com/sun/jna/darwin-aarch64/libjnidispatch.jnilib",
            "libfoo.1.dylib",
            "libfoo.dylib",
            "sqlitejdbc.dll",
            "foo.dll_windows_amd64",
            "libfoo.so_x86_64",
            "libfoo.so-x86_64",
            "libfoo.so_arm64",
        ],
    )
    fun `accepts non-Linux native library names for X-Ray only and rejects them for Linux sealing`(path: String) {
        assertTrue(NativeLibraryClassifier.isCrossPlatformNativeLibraryName(path), "cross-platform should accept $path")
        assertFalse(NativeLibraryClassifier.isLinuxSharedLibraryName(path), "linux must reject $path")
        assertTrue(NativeLibraryClassifier.isXrayNativeLibraryEntry(path, byteArrayOf(0x01, 0xF7.toByte())), "xray should accept $path")
    }

    @Test
    fun `accepts AIX XCOFF so via filename even though header is not ELF`() {
        val path = "aix/ppc64/libzstd-jni-1.6.0-3.so"
        val xcoffBytes = ByteArray(64)
        xcoffBytes[0] = 0x01
        xcoffBytes[1] = 0xF7.toByte()
        assertFalse(NativeLibraryClassifier.hasSharedLibraryBinaryMagic(path, xcoffBytes))
        assertTrue(NativeLibraryClassifier.isCrossPlatformNativeLibraryName(path))
        assertTrue(NativeLibraryClassifier.isXrayNativeLibraryEntry(path, xcoffBytes))
        // Name predicates intentionally inspect the basename only (avoiding false rejections on unrelated dir names).
        assertTrue(NativeLibraryClassifier.isLinuxSharedLibraryName(path))
    }

    @ParameterizedTest
    @ValueSource(
        strings = [
            "",
            "dir/libfoo.so/",
            ".so",
            "libfoo.so_",
            "libfoo.so__linux",
            "libfoo.so.sha256",
            "libfoo.so.md5",
            "libfoo.so.asc",
            "libfoo.so.sig",
            "libfoo.so.txt",
            "libfoo.so.md",
            "libfoo.so.license",
            "libfoo.so.json",
            "libfoo.so.properties",
            "libfoo.so.bak",
            "libfoo.so.debug",
            "libfoo.so.1.sha256",
            "libduckdb_java.so_linux_amd64.sha256",
            "libduckdb_java.so_linux_amd64.asc",
            "foo.dll.config",
            "foo.dll.pdb",
            "foo.dll.xml",
            "libfoo.dylib.dSYM",
            "libfoo.dylib.dSYM/Contents/Info.plist",
            "libfoo.dylib.dSYM/Contents/Resources/DWARF/libfoo",
            "libfoo.so.dSYM/libfoo.so",
            "foo.solution",
            "foo.source",
            "foo.sox",
            "foo.so_readme",
            "foo.so.arm",
            "org/example/libfoo.so/readme.txt",
            "META-INF/gradle-plugins/info.solidsoft.pitest.properties",
            "META-INF/services/net.sourceforge.pmd.lang.Language",
            "META-INF/org.jetbrains.kotlin_js.sourcemap.kotlin_module",
            "META-INF/versions/17/com/ex/Foo.class",
            "messages.sl",
            "libstatic.a",
        ],
    )
    fun `rejects false-positive names across all classifiers`(path: String) {
        assertFalse(NativeLibraryClassifier.isCrossPlatformNativeLibraryName(path), "cross-platform must reject $path")
        assertFalse(NativeLibraryClassifier.isLinuxSharedLibraryName(path), "linux must reject $path")
        assertFalse(NativeLibraryClassifier.isXrayNativeLibraryEntry(path, byteArrayOf(1, 2, 3)), "xray must reject $path")
    }

    @Test
    fun `rejects dSYM bundles empty paths and directories even with valid Mach-O or ELF headers`() {
        val elf64 = buildElf(is64Bit = true, littleEndian = true, eType = 3)
        val macho = buildMachO(is64Bit = true, bigEndian = false, fileType = 6)
        assertFalse(NativeLibraryClassifier.isXrayNativeLibraryEntry("", elf64))
        assertFalse(NativeLibraryClassifier.isXrayNativeLibraryEntry("dir/libfoo.so/", elf64))
        assertFalse(NativeLibraryClassifier.isXrayNativeLibraryEntry("libfoo.dylib.dSYM/Contents/Resources/DWARF/libfoo", macho))
        assertFalse(NativeLibraryClassifier.isXrayNativeLibraryEntry("libfoo.dsym/Contents/libfoo.so", elf64))
        assertFalse(NativeLibraryClassifier.isXrayNativeLibraryEntry("libfoo.dylib.dSYM", macho))
        assertFalse(NativeLibraryClassifier.hasSharedLibraryBinaryMagic("tiny.dat", ByteArray(27)))
        assertFalse(NativeLibraryClassifier.isXrayNativeLibraryEntry("libstatic.a", "!<arch>\n".toByteArray().copyOf(64)))
    }

    @Test
    fun `detects ELF32 and ELF64 LE and BE ET_DYN headers and rejects invalid or non-shared ELFs`() {
        val path = "org/acme/payload.dat"
        assertTrue(NativeLibraryClassifier.hasSharedLibraryBinaryMagic(path, buildElf(is64Bit = false, littleEndian = true, eType = 3)))
        assertTrue(NativeLibraryClassifier.hasSharedLibraryBinaryMagic(path, buildElf(is64Bit = false, littleEndian = false, eType = 3)))
        assertTrue(NativeLibraryClassifier.hasSharedLibraryBinaryMagic(path, buildElf(is64Bit = true, littleEndian = true, eType = 3)))
        assertTrue(NativeLibraryClassifier.hasSharedLibraryBinaryMagic(path, buildElf(is64Bit = true, littleEndian = false, eType = 3)))
        assertTrue(NativeLibraryClassifier.isXrayNativeLibraryEntry(path, buildElf(is64Bit = true, littleEndian = true, eType = 3)))

        // Non-ET_DYN types.
        for (badType in listOf(0, 1, 2, 4)) {
            assertFalse(NativeLibraryClassifier.hasSharedLibraryBinaryMagic(path, buildElf(is64Bit = true, littleEndian = true, eType = badType)))
        }
        // Invalid class, data, version, magic.
        assertFalse(NativeLibraryClassifier.hasSharedLibraryBinaryMagic(path, buildElf(is64Bit = true, littleEndian = true, eType = 3, elfClass = 0)))
        assertFalse(NativeLibraryClassifier.hasSharedLibraryBinaryMagic(path, buildElf(is64Bit = true, littleEndian = true, eType = 3, elfClass = 3)))
        assertFalse(NativeLibraryClassifier.hasSharedLibraryBinaryMagic(path, buildElf(is64Bit = true, littleEndian = true, eType = 3, elfData = 0)))
        assertFalse(NativeLibraryClassifier.hasSharedLibraryBinaryMagic(path, buildElf(is64Bit = true, littleEndian = true, eType = 3, elfData = 3)))
        assertFalse(NativeLibraryClassifier.hasSharedLibraryBinaryMagic(path, buildElf(is64Bit = true, littleEndian = true, eType = 3, elfVersion = 0)))
        assertFalse(NativeLibraryClassifier.hasSharedLibraryBinaryMagic(path, buildElf(is64Bit = true, littleEndian = true, eType = 3, elfVersion = 2)))
        for (idx in 0..3) {
            val badMagic = buildElf(is64Bit = true, littleEndian = true, eType = 3)
            badMagic[idx] = 'X'.code.toByte()
            assertFalse(NativeLibraryClassifier.hasSharedLibraryBinaryMagic(path, badMagic))
        }
        // Exact truncation boundaries.
        assertFalse(NativeLibraryClassifier.hasSharedLibraryBinaryMagic(path, buildElf(is64Bit = false, littleEndian = true, eType = 3).copyOf(51)))
        assertFalse(NativeLibraryClassifier.hasSharedLibraryBinaryMagic(path, buildElf(is64Bit = true, littleEndian = true, eType = 3).copyOf(63)))
    }

    @Test
    fun `detects PE DLLs with full e_lfanew bounds and rejects plain MZ text exes and overflows`() {
        val path = "org/acme/payload.dat"
        assertTrue(NativeLibraryClassifier.hasSharedLibraryBinaryMagic(path, buildPe(eLfanew = 64, characteristics = 0x2000)))
        assertTrue(NativeLibraryClassifier.hasSharedLibraryBinaryMagic(path, buildPe(eLfanew = 272, characteristics = 0x2022)))

        assertFalse(NativeLibraryClassifier.hasSharedLibraryBinaryMagic(path, "MZhello plain text".toByteArray().copyOf(128)))
        assertFalse(NativeLibraryClassifier.hasSharedLibraryBinaryMagic(path, "M".toByteArray().copyOf(128)))
        assertFalse(NativeLibraryClassifier.hasSharedLibraryBinaryMagic(path, "XZ".toByteArray().copyOf(128)))
        assertFalse(NativeLibraryClassifier.hasSharedLibraryBinaryMagic(path, buildPe(eLfanew = 64, characteristics = 0x0022)))
        assertFalse(NativeLibraryClassifier.hasSharedLibraryBinaryMagic(path, buildPe(eLfanew = 64, characteristics = 0x2000).copyOf(63)))
        assertFalse(NativeLibraryClassifier.hasSharedLibraryBinaryMagic(path, buildPe(eLfanew = 64, characteristics = 0x2000).copyOf(87)))
        assertFalse(NativeLibraryClassifier.hasSharedLibraryBinaryMagic(path, buildPeWithRawLfanew(4L, 128)))
        assertFalse(NativeLibraryClassifier.hasSharedLibraryBinaryMagic(path, buildPeWithRawLfanew(63L, 128)))
        assertFalse(NativeLibraryClassifier.hasSharedLibraryBinaryMagic(path, buildPeWithRawLfanew(0xFFFF_FFFFL, 128)))
        assertFalse(NativeLibraryClassifier.hasSharedLibraryBinaryMagic(path, buildPeWithRawLfanew(0x8000_0000L, 128)))

        for (sigIdx in 0..3) {
            val badSig = buildPe(eLfanew = 64, characteristics = 0x2000)
            badSig[64 + sigIdx] = 'X'.code.toByte()
            assertFalse(NativeLibraryClassifier.hasSharedLibraryBinaryMagic(path, badSig))
        }
    }

    @Test
    fun `detects single-arch Mach-O 32 and 64 LE and BE dylib and bundle headers and rejects others`() {
        val path = "cocoapods/dynamic/dummy.framework/dummy"
        for (is64 in listOf(false, true)) {
            for (be in listOf(false, true)) {
                assertTrue(NativeLibraryClassifier.hasSharedLibraryBinaryMagic(path, buildMachO(is64, be, fileType = 6)))
                assertTrue(NativeLibraryClassifier.hasSharedLibraryBinaryMagic(path, buildMachO(is64, be, fileType = 8)))
                for (badType in listOf(1, 2, 10)) {
                    assertFalse(NativeLibraryClassifier.hasSharedLibraryBinaryMagic(path, buildMachO(is64, be, fileType = badType)))
                }
            }
        }
        assertFalse(NativeLibraryClassifier.hasSharedLibraryBinaryMagic(path, buildMachO(is64Bit = false, bigEndian = true, fileType = 6).copyOf(27)))
        assertFalse(NativeLibraryClassifier.hasSharedLibraryBinaryMagic(path, buildMachO(is64Bit = true, bigEndian = true, fileType = 6).copyOf(31)))
        assertFalse(NativeLibraryClassifier.hasSharedLibraryBinaryMagic(path, buildMachO(is64Bit = true, bigEndian = false, fileType = 6).copyOf(31)))
    }

    @Test
    fun `detects Fat Mach-O 32 and 64 slices and blocks Java class magic and overflow attacks`() {
        val path = "org/acme/universal.dat"
        val dylib64Le = buildMachO(is64Bit = true, bigEndian = false, fileType = 6)
        val bundle32Be = buildMachO(is64Bit = false, bigEndian = true, fileType = 8)
        val obj64Le = buildMachO(is64Bit = true, bigEndian = false, fileType = 1)

        // Single-slice FAT32 and FAT64.
        assertTrue(NativeLibraryClassifier.hasSharedLibraryBinaryMagic(path, buildFat32(listOf(dylib64Le))))
        assertTrue(NativeLibraryClassifier.hasSharedLibraryBinaryMagic(path, buildFat64(listOf(dylib64Le))))

        // Multi-slice where 2nd slice matches after an MH_OBJECT 1st slice.
        assertTrue(NativeLibraryClassifier.hasSharedLibraryBinaryMagic(path, buildFat32(listOf(obj64Le, bundle32Be))))
        assertTrue(NativeLibraryClassifier.hasSharedLibraryBinaryMagic(path, buildFat64(listOf(obj64Le, bundle32Be))))

        // Upper boundary nfat_arch == 20 succeeds when the 20th slice is valid.
        val twentySlices = List(19) { obj64Le } + dylib64Le
        assertTrue(NativeLibraryClassifier.hasSharedLibraryBinaryMagic(path, buildFat32(twentySlices)))

        // Invalid nfat_arch counts including Java class major versions 45, 52, 69, preview 0xFFFF0045.
        for (badCount in listOf(0L, 21L, 45L, 52L, 69L, 0xFFFF_0045L)) {
            val buf = ByteArray(128)
            putU32Be(buf, 0, 0xCAFE_BABEL)
            putU32Be(buf, 4, badCount)
            assertFalse(NativeLibraryClassifier.hasSharedLibraryBinaryMagic(path, buf))
        }

        // .class suffix guard blocks even a structurally valid Fat Mach-O payload.
        val validFat = buildFat32(listOf(dylib64Le))
        assertFalse(NativeLibraryClassifier.hasSharedLibraryBinaryMagic("META-INF/versions/17/com/ex/Foo.class", validFat))
        assertFalse(NativeLibraryClassifier.isXrayNativeLibraryEntry("META-INF/versions/17/com/ex/Foo.CLASS", validFat))

        // Header table truncation.
        assertFalse(NativeLibraryClassifier.hasSharedLibraryBinaryMagic(path, buildFat32(listOf(dylib64Le)).copyOf(27)))
        assertFalse(NativeLibraryClassifier.hasSharedLibraryBinaryMagic(path, buildFat64(listOf(dylib64Le)).copyOf(39)))

        // Reject invalid slice bounds (before headerEnd, tiny sliceSize, out-of-bounds, negative FAT64, Long.MAX_VALUE).
        assertFalse(NativeLibraryClassifier.hasSharedLibraryBinaryMagic(path, buildFat32Raw(offset = 27L, size = 32L, payload = dylib64Le)))
        assertFalse(NativeLibraryClassifier.hasSharedLibraryBinaryMagic(path, buildFat32Raw(offset = 28L, size = 27L, payload = dylib64Le)))
        assertFalse(NativeLibraryClassifier.hasSharedLibraryBinaryMagic(path, buildFat32Raw(offset = 60L, size = 32L, payload = dylib64Le)))
        assertFalse(NativeLibraryClassifier.hasSharedLibraryBinaryMagic(path, buildFat32Raw(offset = 28L, size = 33L, payload = dylib64Le)))
        assertFalse(NativeLibraryClassifier.hasSharedLibraryBinaryMagic(path, buildFat32(listOf(obj64Le))))

        assertFalse(NativeLibraryClassifier.hasSharedLibraryBinaryMagic(path, buildFat64Raw(offset = -1L, size = 32L, payload = dylib64Le)))
        assertFalse(
            NativeLibraryClassifier.hasSharedLibraryBinaryMagic(path, buildFat64Raw(offset = Long.MIN_VALUE, size = 32L, payload = dylib64Le)),
        )
        assertFalse(
            NativeLibraryClassifier.hasSharedLibraryBinaryMagic(path, buildFat64Raw(offset = Long.MAX_VALUE, size = 32L, payload = dylib64Le)),
        )
        assertFalse(NativeLibraryClassifier.hasSharedLibraryBinaryMagic(path, buildFat64Raw(offset = 40L, size = -1L, payload = dylib64Le)))
        assertFalse(NativeLibraryClassifier.hasSharedLibraryBinaryMagic(path, buildFat64Raw(offset = 40L, size = 33L, payload = dylib64Le)))
    }

    private fun buildElf(
        is64Bit: Boolean,
        littleEndian: Boolean,
        eType: Int,
        elfClass: Int = if (is64Bit) 2 else 1,
        elfData: Int = if (littleEndian) 1 else 2,
        elfVersion: Int = 1,
    ): ByteArray {
        val bytes = ByteArray(if (is64Bit) 64 else 52)
        bytes[0] = 0x7F
        bytes[1] = 'E'.code.toByte()
        bytes[2] = 'L'.code.toByte()
        bytes[3] = 'F'.code.toByte()
        bytes[4] = elfClass.toByte()
        bytes[5] = elfData.toByte()
        bytes[6] = elfVersion.toByte()
        val order = if (littleEndian) ByteOrder.LITTLE_ENDIAN else ByteOrder.BIG_ENDIAN
        ByteBuffer.wrap(bytes).order(order).putShort(16, eType.toShort())
        return bytes
    }

    private fun buildPe(
        eLfanew: Int,
        characteristics: Int,
    ): ByteArray {
        val bytes = ByteArray(eLfanew + 24)
        bytes[0] = 'M'.code.toByte()
        bytes[1] = 'Z'.code.toByte()
        val buf = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
        buf.putInt(60, eLfanew)
        bytes[eLfanew] = 'P'.code.toByte()
        bytes[eLfanew + 1] = 'E'.code.toByte()
        buf.putShort(eLfanew + 22, characteristics.toShort())
        return bytes
    }

    private fun buildPeWithRawLfanew(
        eLfanew: Long,
        totalSize: Int,
    ): ByteArray {
        val bytes = ByteArray(totalSize)
        bytes[0] = 'M'.code.toByte()
        bytes[1] = 'Z'.code.toByte()
        ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN).putInt(60, eLfanew.toInt())
        return bytes
    }

    private fun buildMachO(
        is64Bit: Boolean,
        bigEndian: Boolean,
        fileType: Int,
    ): ByteArray {
        val bytes = ByteArray(if (is64Bit) 32 else 28)
        val magic =
            when {
                is64Bit && bigEndian -> 0xFEED_FACFL
                is64Bit -> 0xCFFA_EDFEL
                bigEndian -> 0xFEED_FACEL
                else -> 0xCEFA_EDFEL
            }
        putU32Be(bytes, 0, magic)
        val order = if (bigEndian) ByteOrder.BIG_ENDIAN else ByteOrder.LITTLE_ENDIAN
        ByteBuffer.wrap(bytes).order(order).putInt(12, fileType)
        return bytes
    }

    private fun buildFat32(slices: List<ByteArray>): ByteArray {
        val headerEnd = 8 + slices.size * 20
        val total = headerEnd + slices.sumOf { it.size }
        val bytes = ByteArray(total)
        putU32Be(bytes, 0, 0xCAFE_BABEL)
        putU32Be(bytes, 4, slices.size.toLong())
        var cursor = headerEnd
        slices.forEachIndexed { idx, slice ->
            val entryOff = 8 + idx * 20
            putU32Be(bytes, entryOff + 8, cursor.toLong())
            putU32Be(bytes, entryOff + 12, slice.size.toLong())
            slice.copyInto(bytes, cursor)
            cursor += slice.size
        }
        return bytes
    }

    private fun buildFat64(slices: List<ByteArray>): ByteArray {
        val headerEnd = 8 + slices.size * 32
        val total = headerEnd + slices.sumOf { it.size }
        val bytes = ByteArray(total)
        putU32Be(bytes, 0, 0xCAFE_BABFL)
        putU32Be(bytes, 4, slices.size.toLong())
        val buf = ByteBuffer.wrap(bytes).order(ByteOrder.BIG_ENDIAN)
        var cursor = headerEnd
        slices.forEachIndexed { idx, slice ->
            val entryOff = 8 + idx * 32
            buf.putLong(entryOff + 8, cursor.toLong())
            buf.putLong(entryOff + 16, slice.size.toLong())
            slice.copyInto(bytes, cursor)
            cursor += slice.size
        }
        return bytes
    }

    private fun buildFat32Raw(
        offset: Long,
        size: Long,
        payload: ByteArray,
    ): ByteArray {
        val bytes = ByteArray(28 + payload.size)
        putU32Be(bytes, 0, 0xCAFE_BABEL)
        putU32Be(bytes, 4, 1L)
        putU32Be(bytes, 8 + 8, offset)
        putU32Be(bytes, 8 + 12, size)
        payload.copyInto(bytes, 28)
        return bytes
    }

    private fun buildFat64Raw(
        offset: Long,
        size: Long,
        payload: ByteArray,
    ): ByteArray {
        val bytes = ByteArray(40 + payload.size)
        putU32Be(bytes, 0, 0xCAFE_BABFL)
        putU32Be(bytes, 4, 1L)
        val buf = ByteBuffer.wrap(bytes).order(ByteOrder.BIG_ENDIAN)
        buf.putLong(8 + 8, offset)
        buf.putLong(8 + 16, size)
        payload.copyInto(bytes, 40)
        return bytes
    }

    @Test
    fun `scans DuckDB-style native JAR end to end and excludes sidecars and dSYM bundles`(
        @TempDir tempDir: Path,
    ) {
        val elf64 = buildElf(is64Bit = true, littleEndian = true, eType = 3)
        val macho64Le = buildMachO(is64Bit = true, bigEndian = false, fileType = 6)
        val peDll = buildPe(eLfanew = 272, characteristics = 0x2022)
        val duckdbJar = tempDir.resolve("duckdb_jdbc-2.0.1.0.jar")
        writeJar(
            duckdbJar,
            mapOf(
                "META-INF/maven/org.duckdb/duckdb_jdbc/pom.properties" to
                    "groupId=org.duckdb\nartifactId=duckdb_jdbc\nversion=2.0.1.0\n".toByteArray(),
                "libduckdb_java.so_linux_amd64" to elf64,
                "libduckdb_java.so_linux_arm64" to elf64,
                "libduckdb_java.so_macos_arm64" to macho64Le,
                "libduckdb_java.so_windows_amd64" to peDll,
                "libduckdb_java.so_linux_amd64.sha256" to "deadbeef\n".toByteArray(),
                "libduckdb_java.dylib.dSYM/Contents/Info.plist" to "<plist/>".toByteArray(),
                "libduckdb_java.dylib.dSYM/Contents/Resources/DWARF/libduckdb_java" to macho64Le,
            ),
        )
        val report = DependencyXrayScanner.scanJar(duckdbJar)
        assertEquals(XrayCompleteness.COMPLETE_WITH_STATIC_LIMITATIONS, report.completeness)
        val art = report.artifacts.single()
        assertEquals(
            listOf(
                "libduckdb_java.so_linux_amd64",
                "libduckdb_java.so_linux_arm64",
                "libduckdb_java.so_macos_arm64",
                "libduckdb_java.so_windows_amd64",
            ),
            art.bundledNativeLibraries,
        )
        assertTrue(XrayRiskFlag.NATIVE_OR_FFI_CODE in art.riskFlags)
        assertTrue(XrayGuaranteeGapCode.NATIVE_CODE_OPAQUE in art.guaranteeGapCodes)
        val nativeStatus = report.enforcementReadiness().statusFor(EnforcementControl.NO_NATIVE_FFI)
        assertEquals(ControlReadinessTier.LIBRARY_ONLY_BLOCKED, nativeStatus.tier)
        assertEquals(listOf("org.duckdb:duckdb_jdbc"), nativeStatus.blockingArtifacts)
    }

    private fun writeJar(
        path: Path,
        entries: Map<String, ByteArray>,
    ) {
        ZipOutputStream(Files.newOutputStream(path)).use { zos ->
            entries.forEach { (name, bytes) ->
                zos.putNextEntry(ZipEntry(name))
                zos.write(bytes)
                zos.closeEntry()
            }
        }
    }

    private fun putU32Be(
        bytes: ByteArray,
        offset: Int,
        value: Long,
    ) {
        ByteBuffer.wrap(bytes).order(ByteOrder.BIG_ENDIAN).putInt(offset, value.toInt())
    }
}
