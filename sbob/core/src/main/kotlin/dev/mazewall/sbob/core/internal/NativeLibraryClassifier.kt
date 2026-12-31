package dev.mazewall.sbob.core.internal

// @ref: docs/architecture/proposal-sbob-dependency-xray.md

/**
 * Classifies bundled native shared library entries for Dependency X-Ray (cross-platform name +
 * binary header magic) and SBoB sealing / syscall reconciliation (strict Linux shared-object names).
 */
internal object NativeLibraryClassifier {
    private const val LINUX_OS = "linux64|linux32|linux"
    private const val OTHER_OS =
        "macos|osx64|osx32|osx|darwin|windows|win64|win32|win|" +
            "freebsd|openbsd|netbsd|dragonflybsd|dragonfly|sunos|solaris|aix|hpux|android|ios"
    private const val OS_TOKENS = "$LINUX_OS|$OTHER_OS"
    private const val ABI_ARCH =
        "musl|glibc|gnu|eabihf|eabi|cruntime|amd64|x86[_-](?:64|32)|x86|x64|" +
            "i[3456]86|ia(?:32|64)|arm64|arm32|aarch64|aarch[_-]64|armv[678]l?|arm(?:el|hf)?|" +
            "ppc64le|ppc64|ppc32|ppc|powerpc64le|powerpc64|powerpc|s390x|s390|" +
            "riscv64|riscv32|riscv|loongarch64|mips64el|mips64|mipsel|mips|sparcv9|sparc64|sparc|universal"
    private const val PLATFORM = "(?:$OS_TOKENS|$ABI_ARCH)"

    private const val GROUP_SEPARATOR = 1
    private const val GROUP_TAIL = 2

    private const val BYTE_MASK = 0xFF
    private const val BYTE_MASK_LONG = 0xFFL
    private const val SHIFT_8 = 8
    private const val SHIFT_16 = 16
    private const val SHIFT_24 = 24
    private const val SHIFT_32 = 32
    private const val OFFSET_2 = 2
    private const val OFFSET_3 = 3
    private const val OFFSET_4 = 4

    private const val ELF_MAGIC_0 = 0x7F.toByte()
    private const val ELF_MAGIC_1 = 'E'.code.toByte()
    private const val ELF_MAGIC_2 = 'L'.code.toByte()
    private const val ELF_MAGIC_3 = 'F'.code.toByte()
    private const val ELF_CLASS_OFFSET = 4
    private const val ELF_DATA_OFFSET = 5
    private const val ELF_VERSION_OFFSET = 6
    private const val ELF_E_TYPE_OFFSET = 16
    private const val ELFCLASS32 = 1
    private const val ELFCLASS64 = 2
    private const val ELFDATA2LSB = 1
    private const val ELFDATA2MSB = 2
    private const val EV_CURRENT = 1
    private const val ET_DYN = 3
    private const val ELF32_HEADER_SIZE = 52
    private const val ELF64_HEADER_SIZE = 64

    private const val PE_MZ_0 = 'M'.code.toByte()
    private const val PE_MZ_1 = 'Z'.code.toByte()
    private const val PE_SIG_0 = 'P'.code.toByte()
    private const val PE_SIG_1 = 'E'.code.toByte()
    private const val PE_ZERO = 0.toByte()
    private const val PE_DOS_HEADER_MIN_SIZE = 64
    private const val PE_E_LFANEW_OFFSET = 60
    private const val PE_COFF_HEADER_SIZE = 24
    private const val PE_CHARACTERISTICS_OFFSET = 22
    private const val IMAGE_FILE_DLL = 0x2000

    private const val MACHO32_HEADER_SIZE = 28
    private const val MACHO64_HEADER_SIZE = 32
    private const val MACHO_FILETYPE_OFFSET = 12
    private const val MH_MAGIC_BE = 0xFEED_FACEL
    private const val MH_CIGAM_LE = 0xCEFA_EDFEL
    private const val MH_MAGIC_64_BE = 0xFEED_FACFL
    private const val MH_CIGAM_64_LE = 0xCFFA_EDFEL
    private const val MH_DYLIB = 6L
    private const val MH_BUNDLE = 8L

    private const val FAT_MAGIC = 0xCAFE_BABEL
    private const val FAT_MAGIC_64 = 0xCAFE_BABFL
    private const val FAT_HEADER_SIZE = 8
    private const val FAT_NFAT_ARCH_OFFSET = 4
    private const val FAT32_ARCH_SIZE = 20
    private const val FAT64_ARCH_SIZE = 32
    private const val FAT_ARCH_OFFSET_FIELD = 8
    private const val FAT32_ARCH_SIZE_FIELD = 12
    private const val FAT64_ARCH_SIZE_FIELD = 16
    private const val MAX_FAT_ARCH_COUNT = 20L

    private val standardCrossPlatformRegex =
        Regex("""^.+\.(?:so(?:\.\d+)*|dll|dylib|jnilib)$""", RegexOption.IGNORE_CASE)
    private val standardLinuxSoRegex =
        Regex("""^.+\.so(?:\.\d+)*$""", RegexOption.IGNORE_CASE)
    private val suffixedCrossPlatformRegex =
        Regex(
            """^.+\.(?:so(?:\.\d+)*|dll|dylib|jnilib)([_.-])($PLATFORM(?:[_.-]$PLATFORM)*)$""",
            RegexOption.IGNORE_CASE,
        )
    private val suffixedLinuxSoRegex =
        Regex(
            """^.+\.so(?:\.\d+)*([_.-])($PLATFORM(?:[_.-]$PLATFORM)*)$""",
            RegexOption.IGNORE_CASE,
        )
    private val osTokenPresentRegex = Regex("""(?:^|[_.-])(?:$OS_TOKENS)(?:$|[_.-])""", RegexOption.IGNORE_CASE)
    private val linuxTokenPresentRegex = Regex("""(?:^|[_.-])(?:$LINUX_OS)(?:$|[_.-])""", RegexOption.IGNORE_CASE)
    private val otherOsTokenPresentRegex = Regex("""(?:^|[_.-])(?:$OTHER_OS)(?:$|[_.-])""", RegexOption.IGNORE_CASE)

    internal const val HEADER_PROBE_BYTES = 64 * 1024

    /**
     * Returns true if [entryPath] should be classified as a bundled native library by Dependency X-Ray:
     * rejects directories and `.dSYM` bundle paths, then matches cross-platform library filenames OR
     * strict shared-library binary headers (ELF `ET_DYN`, PE `IMAGE_FILE_DLL`, Mach-O `MH_DYLIB`/`MH_BUNDLE`,
     * and Fat Mach-O 32/64 guarded against Java `.class` magic collisions).
     */
    fun isXrayNativeLibraryEntry(
        entryPath: String,
        bytes: ByteArray,
    ): Boolean = isXrayNativeLibraryHeader(entryPath, bytes, bytes.size.toLong())

    /**
     * Streaming variant of [isXrayNativeLibraryEntry] inspecting up to [headerBytes] against full
     * entry length [totalSize] so large shared libraries do not require full-entry heap buffering.
     */
    fun isXrayNativeLibraryHeader(
        entryPath: String,
        headerBytes: ByteArray,
        totalSize: Long? = headerBytes.size.toLong(),
    ): Boolean =
        !isRejectedPath(entryPath) &&
            (matchesCrossPlatformName(entryPath.substringAfterLast('/')) || hasSharedLibraryBinaryMagic(entryPath, headerBytes, totalSize))

    /**
     * Returns true for cross-platform native shared library filenames (`.so`, `.so.<ver>`, `.dll`,
     * `.dylib`, `.jnilib`, and platform-suffixed variants such as `libduckdb_java.so_linux_amd64`).
     */
    fun isCrossPlatformNativeLibraryName(path: String): Boolean = !isRejectedPath(path) && matchesCrossPlatformName(path.substringAfterLast('/'))

    /**
     * Returns true only for Linux shared-object filenames (`libx.so`, `libx.so.1.2`,
     * `libduckdb_java.so_linux_amd64`, `libfoo.so_linux_musl_aarch64`), rejecting non-Linux
     * OS qualifiers such as `macos`, `windows`, `freebsd`, or `android`.
     */
    fun isLinuxSharedLibraryName(path: String): Boolean = !isRejectedPath(path) && matchesLinuxSoName(path.substringAfterLast('/'))

    /**
     * Inspects raw header bytes (overflow-safe, zero heap allocations) for ELF32/64 LE+BE `ET_DYN`,
     * PE `IMAGE_FILE_DLL`, Mach-O 32/64 LE+BE `MH_DYLIB`/`MH_BUNDLE`, or Fat Mach-O 32/64 slices.
     * When [totalSize] is `null` (sequential stream with unknown entry length), upper-bound length
     * checks are deferred to the probed [bytes] window so Fat Mach-O slices extending past the probe
     * remain detectable without misclassifying Java `.class` files.
     */
    internal fun hasSharedLibraryBinaryMagic(
        entryPath: String,
        bytes: ByteArray,
        totalSize: Long? = bytes.size.toLong(),
    ): Boolean =
        bytes.size >= MACHO32_HEADER_SIZE &&
            (totalSize == null || totalSize >= MACHO32_HEADER_SIZE.toLong()) &&
            (isElfSharedObject(bytes, totalSize) || isPeDll(bytes, totalSize) || isMachOSharedLibrary(bytes, totalSize, entryPath))

    private fun isRejectedPath(path: String): Boolean = path.isEmpty() || path.endsWith('/') || isDsymBundlePath(path)

    private fun isDsymBundlePath(path: String): Boolean = path.split('/').any { it.endsWith(".dsym", ignoreCase = true) }

    private fun matchesCrossPlatformName(fileName: String): Boolean {
        if (standardCrossPlatformRegex.matches(fileName)) return true
        val match = suffixedCrossPlatformRegex.matchEntire(fileName) ?: return false
        val sep = match.groupValues[GROUP_SEPARATOR]
        val tail = match.groupValues[GROUP_TAIL]
        return sep != "." || osTokenPresentRegex.containsMatchIn(tail)
    }

    private fun matchesLinuxSoName(fileName: String): Boolean {
        if (standardLinuxSoRegex.matches(fileName)) return true
        val match = suffixedLinuxSoRegex.matchEntire(fileName) ?: return false
        val tail = match.groupValues[GROUP_TAIL]
        return linuxTokenPresentRegex.containsMatchIn(tail) && !otherOsTokenPresentRegex.containsMatchIn(tail)
    }

    private fun isElfSharedObject(
        bytes: ByteArray,
        totalSize: Long?,
    ): Boolean {
        val fits32 = totalSize == null || totalSize >= ELF32_HEADER_SIZE.toLong()
        if (bytes.size < ELF32_HEADER_SIZE || !fits32 || !hasElfMagic(bytes)) return false
        val elfClass = bytes[ELF_CLASS_OFFSET].toInt() and BYTE_MASK
        val elfData = bytes[ELF_DATA_OFFSET].toInt() and BYTE_MASK
        val elfVersion = bytes[ELF_VERSION_OFFSET].toInt() and BYTE_MASK
        val fits64 = totalSize == null || totalSize >= ELF64_HEADER_SIZE.toLong()
        val validClass = elfClass == ELFCLASS32 || (elfClass == ELFCLASS64 && bytes.size >= ELF64_HEADER_SIZE && fits64)
        val validData = elfData == ELFDATA2LSB || elfData == ELFDATA2MSB
        val validHeader = validClass && validData && elfVersion == EV_CURRENT
        return validHeader && readElfType(bytes, elfData) == ET_DYN
    }

    private fun hasElfMagic(bytes: ByteArray): Boolean =
        bytes[0] == ELF_MAGIC_0 &&
            bytes[1] == ELF_MAGIC_1 &&
            bytes[OFFSET_2] == ELF_MAGIC_2 &&
            bytes[OFFSET_3] == ELF_MAGIC_3

    private fun readElfType(
        bytes: ByteArray,
        elfData: Int,
    ): Int = if (elfData == ELFDATA2LSB) readU16Le(bytes, ELF_E_TYPE_OFFSET) else readU16Be(bytes, ELF_E_TYPE_OFFSET)

    private fun isPeDll(
        bytes: ByteArray,
        totalSize: Long?,
    ): Boolean {
        if (bytes.size < PE_DOS_HEADER_MIN_SIZE || bytes[0] != PE_MZ_0 || bytes[1] != PE_MZ_1) return false
        val peOffset = readU32Le(bytes, PE_E_LFANEW_OFFSET)
        val effectiveLimit = if (totalSize != null) minOf(totalSize, bytes.size.toLong()) else bytes.size.toLong()
        val inBounds =
            peOffset >= PE_DOS_HEADER_MIN_SIZE.toLong() &&
                peOffset <= effectiveLimit - PE_COFF_HEADER_SIZE.toLong()
        if (!inBounds) return false
        val off = peOffset.toInt()
        val hasPeSig =
            bytes[off] == PE_SIG_0 &&
                bytes[off + 1] == PE_SIG_1 &&
                bytes[off + OFFSET_2] == PE_ZERO &&
                bytes[off + OFFSET_3] == PE_ZERO
        return hasPeSig && (readU16Le(bytes, off + PE_CHARACTERISTICS_OFFSET) and IMAGE_FILE_DLL) != 0
    }

    private fun isMachOSharedLibrary(
        bytes: ByteArray,
        totalSize: Long?,
        entryPath: String,
    ): Boolean = isSingleArchMachO(bytes, 0, totalSize) || isFatMachO(bytes, totalSize, entryPath)

    private fun isSingleArchMachO(
        bytes: ByteArray,
        offset: Int,
        sliceLen: Long?,
    ): Boolean {
        val available = bytes.size - offset
        if (available < MACHO32_HEADER_SIZE || (sliceLen != null && sliceLen < MACHO32_HEADER_SIZE.toLong())) return false
        return when (readU32Be(bytes, offset)) {
            MH_MAGIC_BE -> isMachOFiletype(bytes, offset, bigEndian = true)
            MH_CIGAM_LE -> isMachOFiletype(bytes, offset, bigEndian = false)
            MH_MAGIC_64_BE ->
                available >= MACHO64_HEADER_SIZE &&
                    (sliceLen == null || sliceLen >= MACHO64_HEADER_SIZE.toLong()) &&
                    isMachOFiletype(bytes, offset, bigEndian = true)
            MH_CIGAM_64_LE ->
                available >= MACHO64_HEADER_SIZE &&
                    (sliceLen == null || sliceLen >= MACHO64_HEADER_SIZE.toLong()) &&
                    isMachOFiletype(bytes, offset, bigEndian = false)
            else -> false
        }
    }

    private fun isMachOFiletype(
        bytes: ByteArray,
        offset: Int,
        bigEndian: Boolean,
    ): Boolean {
        val filetypeOffset = offset + MACHO_FILETYPE_OFFSET
        val filetype = if (bigEndian) readU32Be(bytes, filetypeOffset) else readU32Le(bytes, filetypeOffset)
        return filetype == MH_DYLIB || filetype == MH_BUNDLE
    }

    private fun isFatMachO(
        bytes: ByteArray,
        totalSize: Long?,
        entryPath: String,
    ): Boolean {
        if (entryPath.endsWith(".class", ignoreCase = true)) return false
        val magic = readU32Be(bytes, 0)
        val isFatMagic = magic == FAT_MAGIC || magic == FAT_MAGIC_64
        val nfatArch = if (isFatMagic) readU32Be(bytes, FAT_NFAT_ARCH_OFFSET) else 0L
        if (nfatArch !in 1L..MAX_FAT_ARCH_COUNT) return false
        val isFat64 = magic == FAT_MAGIC_64
        val entrySize = if (isFat64) FAT64_ARCH_SIZE else FAT32_ARCH_SIZE
        val headerEnd = FAT_HEADER_SIZE.toLong() + nfatArch * entrySize.toLong()
        return headerEnd <= bytes.size.toLong() &&
            (totalSize == null || headerEnd <= totalSize) &&
            hasMatchingFatSlice(bytes, totalSize, nfatArch.toInt(), entrySize, headerEnd, isFat64)
    }

    private fun hasMatchingFatSlice(
        bytes: ByteArray,
        totalSize: Long?,
        archCount: Int,
        entrySize: Int,
        headerEnd: Long,
        isFat64: Boolean,
    ): Boolean {
        for (i in 0 until archCount) {
            val entryOff = FAT_HEADER_SIZE + i * entrySize
            val sliceOffset =
                if (isFat64) readI64Be(bytes, entryOff + FAT_ARCH_OFFSET_FIELD) else readU32Be(bytes, entryOff + FAT_ARCH_OFFSET_FIELD)
            val sliceSize =
                if (isFat64) readI64Be(bytes, entryOff + FAT64_ARCH_SIZE_FIELD) else readU32Be(bytes, entryOff + FAT32_ARCH_SIZE_FIELD)
            if (isValidSliceRange(sliceOffset, sliceSize, headerEnd, totalSize) &&
                sliceOffset <= bytes.size.toLong() - MACHO32_HEADER_SIZE.toLong() &&
                isSingleArchMachO(bytes, sliceOffset.toInt(), sliceSize)
            ) {
                return true
            }
        }
        return false
    }

    private fun isValidSliceRange(
        sliceOffset: Long,
        sliceSize: Long,
        headerEnd: Long,
        totalSize: Long?,
    ): Boolean =
        sliceOffset >= headerEnd &&
            sliceSize >= MACHO32_HEADER_SIZE.toLong() &&
            (totalSize == null || (sliceOffset <= totalSize && sliceSize <= totalSize - sliceOffset))

    private fun readU16Le(
        bytes: ByteArray,
        offset: Int,
    ): Int = (bytes[offset].toInt() and BYTE_MASK) or ((bytes[offset + 1].toInt() and BYTE_MASK) shl SHIFT_8)

    private fun readU16Be(
        bytes: ByteArray,
        offset: Int,
    ): Int = ((bytes[offset].toInt() and BYTE_MASK) shl SHIFT_8) or (bytes[offset + 1].toInt() and BYTE_MASK)

    private fun readU32Le(
        bytes: ByteArray,
        offset: Int,
    ): Long =
        (bytes[offset].toLong() and BYTE_MASK_LONG) or
            ((bytes[offset + 1].toLong() and BYTE_MASK_LONG) shl SHIFT_8) or
            ((bytes[offset + OFFSET_2].toLong() and BYTE_MASK_LONG) shl SHIFT_16) or
            ((bytes[offset + OFFSET_3].toLong() and BYTE_MASK_LONG) shl SHIFT_24)

    private fun readU32Be(
        bytes: ByteArray,
        offset: Int,
    ): Long =
        ((bytes[offset].toLong() and BYTE_MASK_LONG) shl SHIFT_24) or
            ((bytes[offset + 1].toLong() and BYTE_MASK_LONG) shl SHIFT_16) or
            ((bytes[offset + OFFSET_2].toLong() and BYTE_MASK_LONG) shl SHIFT_8) or
            (bytes[offset + OFFSET_3].toLong() and BYTE_MASK_LONG)

    private fun readI64Be(
        bytes: ByteArray,
        offset: Int,
    ): Long = (readU32Be(bytes, offset) shl SHIFT_32) or readU32Be(bytes, offset + OFFSET_4)
}
