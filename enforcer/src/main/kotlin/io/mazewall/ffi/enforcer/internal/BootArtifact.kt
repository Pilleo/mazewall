package io.mazewall.ffi.enforcer.internal

import java.io.ByteArrayInputStream
import java.net.URLClassLoader
import java.util.jar.JarFile
import java.util.zip.ZipInputStream

/** Supported modern Boot 4.1.1 loader bytes, bound to the same reviewed outer artifact. */
internal object BootArtifact {
    private val loaderHashes = linkedMapOf(
        "org.springframework.boot.loader.launch.LaunchedClassLoader" to "3cffc7389dbaf45efbbd3561bcdf637522821725f18c7f4ff34e27fcf02896d1",
        "org.springframework.boot.loader.net.protocol.jar.JarUrlClassLoader" to "c65afe195106c323225e4b4971802bbfc1e36750344c769a0b9856d464f541ea",
    )

    fun validateLoader(
        loader: ClassLoader,
        origin: DeploymentOrigin,
        path: PreparedPath,
    ) {
        var type: Class<*> = loader.javaClass
        loaderHashes.forEach { (name, hash) ->
            require(type.name == name) { "Unsupported Boot loader hierarchy" }
            val defining = checkNotNull(type.classLoader) { "Boot loader has no ordinary defining loader" }
            DeploymentOrigin.requireOrdinaryLoader(defining)
            require(DeploymentOrigin.of(type) == DeploymentOrigin(origin.requested, null)) { "Boot loader is not defined by the selected finished outer artifact" }
            DeploymentOrigin(origin.requested, null).validate(type, path)
            val pinned = DeploymentOrigin.ordinaryBytes(type, path)
            require(ArtifactBytes.hash(pinned) == hash && pinned.contentEquals(DeploymentOrigin.selectedBytes(type))) { "Unsupported Boot loader implementation bytes" }
            type = type.superclass
        }
        require(type == URLClassLoader::class.java && loader is URLClassLoader) { "Unsupported Boot loader superclass" }
        val inputs = loader.urLs.map { DeploymentOrigin.parseBoot(it.toExternalForm(), "") }
        require(inputs.isNotEmpty() && inputs.distinct().size == inputs.size && origin in inputs && inputs.all { it.requested == origin.requested }) {
            "Boot loader inputs escape selected finished artifact"
        }
        JarFile(path.descriptorPath().toFile()).use { jar ->
            validateEntries(jar, path)
            inputs.forEach { input -> requireNotNull(jar.getJarEntry(input.nestedEntry)) { "Boot loader input is absent from pinned outer artifact" } }
        }
    }

    fun selectedBytes(
        type: Class<*>,
        origin: DeploymentOrigin,
        path: PreparedPath,
    ): ByteArray =
        JarFile(path.descriptorPath().toFile()).use { jar ->
        val name = type.name.replace('.', '/') + ".class"
        val root = checkNotNull(origin.nestedEntry)
        if (root == "BOOT-INF/classes/") {
            val entry = checkNotNull(jar.getJarEntry(root + name)) { "Selected Boot application class is absent" }
            jar.getInputStream(entry).use { ArtifactBytes.read(it) }
        } else {
            val inner = checkNotNull(jar.getJarEntry(root)) { "Selected Boot library is absent" }
            require(inner.method == java.util.zip.ZipEntry.STORED) { "Boot library must be an uncompressed nested JAR" }
            val bytes = jar.getInputStream(inner).use { ArtifactBytes.read(it, ArtifactBytes.MAX_ARTIFACT_BYTES.toInt()) }
            nestedClass(bytes, name)
        }
    }

    private fun nestedClass(
        bytes: ByteArray,
        name: String,
    ): ByteArray =
        ZipInputStream(ByteArrayInputStream(bytes)).use { input ->
        val central = NestedZipTable(bytes).validate()
        val names = mutableSetOf<String>()
        var selected: ByteArray? = null
        var entry = input.nextEntry
        while (entry != null) {
            ArtifactBytes.requireEntryName(entry.name)
            require(names.size < ArtifactBytes.MAX_ENTRIES && names.add(entry.name)) { "Ambiguous or oversized nested JAR entry table" }
            val record = requireNotNull(central[entry.name]) { "Nested ZIP local entry is absent from central table" }
            val content = ArtifactBytes.read(input, record.size)
            require(content.size == record.size && entry.crc == record.crc && entry.compressedSize == record.compressed.toLong()) { "Nested ZIP streamed content disagrees with central record" }
            if (entry.name == name) {
                require(content.size <= ArtifactBytes.MAX_CLASS_BYTES) { "Selected nested class exceeds bounded identity budget" }
                selected = content
            }
            entry = input.nextEntry
        }
        require(names == central.keys) { "Nested ZIP streamed entry set disagrees with central table" }
        checkNotNull(selected) { "Selected class is absent from pinned nested library" }
    }

    private fun validateEntries(
        jar: JarFile,
        path: PreparedPath,
    ) {
        validateOuterZipStructure(path.descriptorPath())
        val names = mutableSetOf<String>()
        val entries = jar.entries()
        while (entries.hasMoreElements()) {
            val entry = entries.nextElement()
            ArtifactBytes.requireEntryName(entry.name)
            require(names.size < ArtifactBytes.MAX_ENTRIES && names.add(entry.name)) { "Ambiguous or oversized Boot JAR entry table" }
        }
    }

    private fun validateOuterZipStructure(path: java.nio.file.Path) {
        java.nio.channels.FileChannel
            .open(path, java.nio.file.StandardOpenOption.READ)
            .use { ch ->
            val fileSize = ch.size()
            require(fileSize >= OUTER_EOCD_MIN_SIZE) { "Truncated outer Boot JAR end record" }
            val tailLen = minOf(fileSize, (OUTER_EOCD_MIN_SIZE + OUTER_MAX_COMMENT).toLong()).toInt()
            val tailStart = fileSize - tailLen
            val tailBuf = java.nio.ByteBuffer
                .allocate(tailLen)
                .order(java.nio.ByteOrder.LITTLE_ENDIAN)
            readChannelFully(ch, tailStart, tailBuf)
            val eocdRel = findStrictEocd(tailBuf, tailStart, fileSize)
            val totalEntries = tailBuf.getShort(eocdRel + OUTER_EOCD_ENTRIES_OFF).toInt() and OUTER_U16_MASK
            val cdSize = tailBuf.getInt(eocdRel + OUTER_EOCD_CD_SIZE_OFF).toLong() and OUTER_U32_MASK
            val cdOffset = tailBuf.getInt(eocdRel + OUTER_EOCD_CD_OFF_OFF).toLong() and OUTER_U32_MASK
            val eocdAbs = tailStart + eocdRel
            require(
                totalEntries in 1..ArtifactBytes.MAX_ENTRIES &&
                    cdSize != OUTER_U32_MASK &&
                    cdOffset != OUTER_U32_MASK &&
                    cdOffset + cdSize <= eocdAbs,
            ) { "Outer Boot JAR central directory bounds are invalid or ZIP64" }
            val cdBuf = java.nio.ByteBuffer
                .allocate(cdSize.toInt())
                .order(java.nio.ByteOrder.LITTLE_ENDIAN)
            readChannelFully(ch, cdOffset, cdBuf)
            val seen = HashSet<String>(totalEntries)
            var cursor = 0
            val lfhHeader = java.nio.ByteBuffer
                .allocate(OUTER_LFH_FIXED_SIZE)
                .order(java.nio.ByteOrder.LITTLE_ENDIAN)
            repeat(totalEntries) {
                require(cursor + OUTER_CD_FIXED_SIZE <= cdBuf.capacity() && cdBuf.getInt(cursor) == OUTER_CD_SIG) {
                    "Corrupt outer Boot JAR central directory header"
                }
                val flags = cdBuf.getShort(cursor + OUTER_CD_FLAGS_OFF).toInt() and OUTER_U16_MASK
                val nameLen = cdBuf.getShort(cursor + OUTER_CD_NAME_LEN_OFF).toInt() and OUTER_U16_MASK
                val extraLen = cdBuf.getShort(cursor + OUTER_CD_EXTRA_LEN_OFF).toInt() and OUTER_U16_MASK
                val commentLen = cdBuf.getShort(cursor + OUTER_CD_COMMENT_LEN_OFF).toInt() and OUTER_U16_MASK
                val lfhOffset = cdBuf.getInt(cursor + OUTER_CD_LFH_OFF).toLong() and OUTER_U32_MASK
                val nameStart = cursor + OUTER_CD_FIXED_SIZE
                val next = nameStart + nameLen + extraLen + commentLen
                require(next <= cdBuf.capacity()) { "Truncated outer Boot JAR central directory entry" }
                val cdNameBytes = ByteArray(nameLen)
                cdBuf.position(nameStart)
                cdBuf.get(cdNameBytes)
                val charset = if ((flags and OUTER_UTF8_FLAG) != 0) Charsets.UTF_8 else Charsets.ISO_8859_1
                val name = String(cdNameBytes, charset)
                require(seen.add(name)) { "Duplicate outer Boot JAR central directory entry: $name" }
                verifyOuterLocalHeader(ch, lfhHeader, lfhOffset, cdNameBytes, cdOffset)
                cursor = next
            }
            require(cursor == cdBuf.capacity()) { "Outer Boot JAR central directory length mismatch" }
        }
    }

    private fun verifyOuterLocalHeader(
        ch: java.nio.channels.FileChannel,
        lfhHeader: java.nio.ByteBuffer,
        lfhOffset: Long,
        cdNameBytes: ByteArray,
        cdOffset: Long,
    ) {
        require(lfhOffset + OUTER_LFH_FIXED_SIZE <= cdOffset) { "Outer Boot JAR local file header out of bounds" }
        lfhHeader.clear()
        readChannelFully(ch, lfhOffset, lfhHeader)
        require(lfhHeader.getInt(0) == OUTER_LFH_SIG) { "Invalid outer Boot JAR local file header signature" }
        val lfhNameLen = lfhHeader.getShort(OUTER_LFH_NAME_LEN_OFF).toInt() and OUTER_U16_MASK
        require(lfhNameLen == cdNameBytes.size && lfhOffset + OUTER_LFH_FIXED_SIZE + lfhNameLen <= cdOffset) {
            "Outer Boot JAR local/central filename length mismatch"
        }
        val lfhNameBuf = java.nio.ByteBuffer.allocate(lfhNameLen)
        readChannelFully(ch, lfhOffset + OUTER_LFH_FIXED_SIZE, lfhNameBuf)
        require(lfhNameBuf.array().contentEquals(cdNameBytes)) { "Outer Boot JAR local/central filename mismatch" }
    }

    private fun findStrictEocd(
        tailBuf: java.nio.ByteBuffer,
        tailStart: Long,
        fileSize: Long,
    ): Int {
        for (idx in (tailBuf.capacity() - OUTER_EOCD_MIN_SIZE) downTo 0) {
            if (tailBuf.getInt(idx) == OUTER_EOCD_SIG) {
                val commentLen = tailBuf.getShort(idx + OUTER_EOCD_COMMENT_LEN_OFF).toInt() and OUTER_U16_MASK
                if (tailStart + idx + OUTER_EOCD_MIN_SIZE + commentLen == fileSize) {
                    return idx
                }
            }
        }
        throw IllegalArgumentException("Outer Boot JAR end record is missing or inconsistent")
    }

    private fun readChannelFully(
        ch: java.nio.channels.FileChannel,
        position: Long,
        dest: java.nio.ByteBuffer,
    ) {
        dest.clear()
        var pos = position
        while (dest.hasRemaining()) {
            val n = ch.read(dest, pos)
            require(n > 0) { "Unexpected EOF reading outer Boot JAR" }
            pos += n
        }
        dest.flip()
    }

    private const val OUTER_EOCD_SIG = 0x06054b50
    private const val OUTER_CD_SIG = 0x02014b50
    private const val OUTER_LFH_SIG = 0x04034b50
    private const val OUTER_EOCD_MIN_SIZE = 22
    private const val OUTER_MAX_COMMENT = 65_535
    private const val OUTER_EOCD_ENTRIES_OFF = 10
    private const val OUTER_EOCD_CD_SIZE_OFF = 12
    private const val OUTER_EOCD_CD_OFF_OFF = 16
    private const val OUTER_EOCD_COMMENT_LEN_OFF = 20
    private const val OUTER_CD_FIXED_SIZE = 46
    private const val OUTER_CD_FLAGS_OFF = 8
    private const val OUTER_CD_NAME_LEN_OFF = 28
    private const val OUTER_CD_EXTRA_LEN_OFF = 30
    private const val OUTER_CD_COMMENT_LEN_OFF = 32
    private const val OUTER_CD_LFH_OFF = 42
    private const val OUTER_LFH_FIXED_SIZE = 30
    private const val OUTER_LFH_NAME_LEN_OFF = 26
    private const val OUTER_UTF8_FLAG = 0x0800
    private const val OUTER_U16_MASK = 0xFFFF
    private const val OUTER_U32_MASK = 0xFFFFFFFFL
}
