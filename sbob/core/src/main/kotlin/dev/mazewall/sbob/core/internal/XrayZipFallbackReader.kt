package dev.mazewall.sbob.core.internal

import dev.mazewall.sbob.schema.SbobFailureException
import dev.mazewall.sbob.schema.Sha256
import java.io.BufferedInputStream
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.lang.classfile.Attributes
import java.lang.classfile.ClassFile
import java.lang.classfile.ClassModel
import java.lang.classfile.CodeElement
import java.lang.classfile.instruction.ConstantInstruction
import java.lang.classfile.instruction.FieldInstruction
import java.lang.classfile.instruction.InvokeDynamicInstruction
import java.lang.classfile.instruction.InvokeInstruction
import java.nio.file.Files
import java.nio.file.Path
import java.security.DigestInputStream
import java.security.MessageDigest
import java.util.TreeMap
import java.util.jar.Manifest
import java.util.zip.ZipException
import java.util.zip.ZipInputStream

// @ref: docs/architecture/proposal-sbob-dependency-xray.md

/** Validates classfile magic/major versions and parses JPMS module-info and JAR manifest metadata. */
internal object XrayClassfileValidator {
    private const val CLASSFILE_MAGIC_0: Byte = 0xCA.toByte()
    private const val CLASSFILE_MAGIC_1: Byte = 0xFE.toByte()
    private const val CLASSFILE_MAGIC_2: Byte = 0xBA.toByte()
    private const val CLASSFILE_MAGIC_3: Byte = 0xBE.toByte()
    private const val MAGIC_IDX_3 = 3
    private const val MIN_CLASS_HEADER_BYTES = 8
    private const val MAJOR_HI_IDX = 6
    private const val MAJOR_LO_IDX = 7
    private const val BYTE_SHIFT = 8
    private const val BYTE_MASK = 0xFF
    private const val CLASSFILE_MAJOR_BASE = 44

    fun validateClassfile(
        bytes: ByteArray,
        internalName: String,
        hostJdkFeature: Int,
        badWitnesses: MutableList<String>,
        label: String,
    ): Boolean = parseClassBytesOrNull(bytes, ClassFile.of(), hostJdkFeature, "$label ($internalName)", badWitnesses) != null

    // SUPPRESSION-RATIONALE: [resilience] JDK java.lang.classfile lazy parsing throws IndexOutOfBoundsException on corrupt classfile constant-pool or attribute offsets.
    @Suppress("TooGenericExceptionCaught")
    fun parseClassBytesOrNull(
        bytes: ByteArray,
        cf: ClassFile,
        hostJdkFeature: Int,
        label: String,
        badWitnesses: MutableList<String>,
    ): ClassModel? {
        if (!hasValidClassMagicAndMajor(bytes, hostJdkFeature)) {
            badWitnesses.add("$label (invalid magic or classfile major > ${CLASSFILE_MAJOR_BASE + hostJdkFeature})")
            return null
        }
        return try {
            cf.parse(bytes).also(::forceMaterializeModel)
        } catch (ex: IllegalArgumentException) {
            badWitnesses.add("$label (${ex.message.orEmpty()})")
            null
        } catch (ex: IllegalStateException) {
            badWitnesses.add("$label (${ex.message.orEmpty()})")
            null
        } catch (ex: IndexOutOfBoundsException) {
            badWitnesses.add("$label (${ex.message.orEmpty()})")
            null
        }
    }

    private fun forceMaterializeModel(model: ClassModel) {
        model.thisClass().asInternalName()
        model.superclass().ifPresent { it.asInternalName() }
        model.interfaces().forEach { it.asInternalName() }
        model.constantPool().forEach { _ -> }
        model.fields().forEach { it.fieldTypeSymbol() }
        model.methods().forEach { m ->
            m.methodTypeSymbol()
            m.code().ifPresent { c -> c.elementList().forEach(::touchCodeElement) }
        }
        ClassStructureTypeExtractor.extractDefineTimeTypes(model).forEach { _ -> }
        ClassStructureTypeExtractor.extractLinkTimeTypes(model).forEach { _ -> }
    }

    private fun touchCodeElement(el: CodeElement) {
        when (el) {
            is InvokeDynamicInstruction -> {
                el.typeSymbol()
                el.bootstrapMethod()
                el.bootstrapArgs()
            }
            is ConstantInstruction -> el.constantValue()
            is InvokeInstruction -> el.typeSymbol()
            is FieldInstruction -> el.typeSymbol()
            else -> Unit
        }
    }

    private fun hasValidClassMagicAndMajor(
        bytes: ByteArray,
        hostJdkFeature: Int,
    ): Boolean {
        if (bytes.size < MIN_CLASS_HEADER_BYTES) return false
        val validMagic =
            bytes[0] == CLASSFILE_MAGIC_0 &&
                bytes[1] == CLASSFILE_MAGIC_1 &&
                bytes[2] == CLASSFILE_MAGIC_2 &&
                bytes[MAGIC_IDX_3] == CLASSFILE_MAGIC_3
        if (!validMagic) return false
        val major = ((bytes[MAJOR_HI_IDX].toInt() and BYTE_MASK) shl BYTE_SHIFT) or (bytes[MAJOR_LO_IDX].toInt() and BYTE_MASK)
        return major <= CLASSFILE_MAJOR_BASE + hostJdkFeature
    }

    fun parseModuleInfo(bytes: ByteArray): Pair<String?, String?> =
        try {
            val attr =
                ClassFile
                    .of()
                    .parse(bytes)
                    .findAttribute(Attributes.module())
                    .orElse(null)
            val name = attr?.moduleName()?.name()?.stringValue()
            val version = attr?.moduleVersion()?.map { it.stringValue() }?.orElse(null)
            name to version
        } catch (_: IllegalArgumentException) {
            null to null
        } catch (_: IllegalStateException) {
            null to null
        }

    fun parseModuleInfoName(bytes: ByteArray): String? = parseModuleInfo(bytes).first

    fun parseManifestAttrs(bytes: ByteArray?): Map<String, String> {
        if (bytes == null) return emptyMap()
        return try {
            Manifest(ByteArrayInputStream(bytes)).mainAttributes.entries.associate { (k, v) -> k.toString() to v.toString() }
        } catch (_: IOException) {
            emptyMap()
        }
    }
}

/** Bounded `ZipInputStream` fallback used when strict Central Directory hygiene rejects an archive. */
internal object XrayZipFallbackReader {
    private const val STREAM_BUFFER_BYTES = 8192

    fun readBoundedZipFallback(
        rawBytes: ByteArray,
        location: String,
        budgets: XrayArtifactLoader.LoaderBudgets,
        maxRemainingAggregateBytes: Long = budgets.maxTotalUnpackedBytes,
    ): TreeMap<String, ByteArray>? =
        try {
            ZipInputStream(ByteArrayInputStream(rawBytes)).use { zis ->
                readFallbackEntries(zis, location, budgets, maxRemainingAggregateBytes)
            }
        } catch (_: ZipException) {
            null
        } catch (_: IOException) {
            null
        } catch (_: IllegalArgumentException) {
            null
        } catch (_: SbobFailureException) {
            null
        }

    fun streamBoundedZipFallback(
        path: Path,
        location: String,
        budgets: XrayArtifactLoader.LoaderBudgets,
        maxRemainingAggregateBytes: Long = budgets.maxTotalUnpackedBytes,
        onArchiveSha256: ((String) -> Unit)? = null,
        onEntry: (safeName: String, stream: InputStream, maxBytes: Long) -> Long?,
    ): Boolean =
        try {
            val digest = if (onArchiveSha256 != null) MessageDigest.getInstance("SHA-256") else null
            Files.newInputStream(path).use { fileStream ->
                if (digest != null) {
                    DigestInputStream(fileStream, digest).use { trackedStream ->
                        readFallbackWithOptionalDigest(trackedStream, digest, location, budgets, maxRemainingAggregateBytes, onArchiveSha256, onEntry)
                    }
                } else {
                    readFallbackWithOptionalDigest(fileStream, null, location, budgets, maxRemainingAggregateBytes, null, onEntry)
                }
            }
        } catch (_: ZipException) {
            false
        } catch (_: IOException) {
            false
        } catch (_: IllegalArgumentException) {
            false
        } catch (_: SbobFailureException) {
            false
        }

    private fun readFallbackWithOptionalDigest(
        trackedStream: InputStream,
        digest: MessageDigest?,
        location: String,
        budgets: XrayArtifactLoader.LoaderBudgets,
        maxRemainingAggregateBytes: Long,
        onArchiveSha256: ((String) -> Unit)?,
        onEntry: (safeName: String, stream: InputStream, maxBytes: Long) -> Long?,
    ): Boolean =
        ZipInputStream(BufferedInputStream(trackedStream)).use { zis ->
            val ok = streamFallbackEntries(zis, location, budgets, maxRemainingAggregateBytes, onEntry)
            if (ok && digest != null) {
                drainRemainingDigest(trackedStream)
                onArchiveSha256?.invoke(Sha256.encodeHex(digest.digest()))
            }
            ok
        }

    private fun drainRemainingDigest(stream: InputStream) {
        val buf = ByteArray(STREAM_BUFFER_BYTES)
        while (stream.read(buf) >= 0) {
            // Drain unread tail bytes (e.g. trailing polyglot data past EOCD) through DigestInputStream.
        }
    }

    private fun streamFallbackEntries(
        zis: ZipInputStream,
        location: String,
        budgets: XrayArtifactLoader.LoaderBudgets,
        maxRemainingAggregateBytes: Long,
        onEntry: (safeName: String, stream: InputStream, maxBytes: Long) -> Long?,
    ): Boolean {
        val seen = HashSet<String>()
        var sawEntry = false
        var entryCount = 0
        var totalBytes = 0L
        var ok = true
        var entry = zis.nextEntry
        while (entry != null && ok) {
            sawEntry = true
            entryCount++
            val readBytes =
                if (isDisallowedFallbackEntry(entry.name, entryCount, budgets.maxFallbackEntries)) {
                    null
                } else {
                    processStreamFallbackEntry(zis, entry, location, budgets, maxRemainingAggregateBytes, totalBytes, seen, onEntry)
                }
            if (readBytes == null) {
                ok = false
            } else {
                totalBytes += readBytes
                zis.closeEntry()
                entry = zis.nextEntry
            }
        }
        return ok && sawEntry
    }

    private fun processStreamFallbackEntry(
        zis: ZipInputStream,
        entry: java.util.zip.ZipEntry,
        location: String,
        budgets: XrayArtifactLoader.LoaderBudgets,
        maxRemainingAggregateBytes: Long,
        totalBytes: Long,
        seen: MutableSet<String>,
        onEntry: (safeName: String, stream: InputStream, maxBytes: Long) -> Long?,
    ): Long? {
        if (entry.isDirectory) return 0L
        val safeName = PosixTarReader.normalizeVirtualPath(entry.name, location)
        val duplicate = safeName.isNotEmpty() && !seen.add(safeName)
        val remaining = minOf(budgets.maxEntryBytes, budgets.maxFallbackArchiveBytes - totalBytes, maxRemainingAggregateBytes - totalBytes)
        return when {
            duplicate || remaining < 0L -> null
            safeName.isEmpty() -> drainBoundedOnly(zis, remaining)
            else -> BoundedNonClosingStream(zis, remaining).use { stream -> onEntry(safeName, stream, remaining) }
        }
    }

    private fun drainBoundedOnly(
        zis: ZipInputStream,
        maxBytes: Long,
    ): Long? {
        val buf = ByteArray(STREAM_BUFFER_BYTES)
        var total = 0L
        while (true) {
            val n = zis.read(buf)
            if (n < 0) return total
            total += n
            if (total > maxBytes) return null
        }
    }

    private fun readFallbackEntries(
        zis: ZipInputStream,
        location: String,
        budgets: XrayArtifactLoader.LoaderBudgets,
        maxRemainingAggregateBytes: Long,
    ): TreeMap<String, ByteArray>? {
        val out = TreeMap<String, ByteArray>()
        var sawEntry = false
        var entryCount = 0
        var totalBytes = 0L
        var ok = true
        var entry = zis.nextEntry
        while (entry != null && ok) {
            sawEntry = true
            entryCount++
            if (isDisallowedFallbackEntry(entry.name, entryCount, budgets.maxFallbackEntries)) {
                ok = false
            } else {
                val readBytes =
                    readSingleFallbackEntry(zis, entry.name, entry.isDirectory, location, budgets, maxRemainingAggregateBytes, totalBytes, out)
                if (readBytes == null) ok = false else totalBytes += readBytes
            }
            if (ok) {
                zis.closeEntry()
                entry = zis.nextEntry
            }
        }
        return if (ok && sawEntry) out else null
    }

    private fun isDisallowedFallbackEntry(
        name: String,
        entryCount: Int,
        maxEntries: Int,
    ): Boolean = entryCount > maxEntries || name.startsWith('/') || name.startsWith('\\')

    private fun readSingleFallbackEntry(
        zis: ZipInputStream,
        entryName: String,
        isDirectory: Boolean,
        location: String,
        budgets: XrayArtifactLoader.LoaderBudgets,
        maxRemainingAggregateBytes: Long,
        totalBytes: Long,
        out: MutableMap<String, ByteArray>,
    ): Long? =
        if (isDirectory) {
            0L
        } else {
            val safeName = PosixTarReader.normalizeVirtualPath(entryName, location)
            // Fail closed on duplicate non-directory entries so parser differentials cannot mask an earlier payload.
            if (safeName.isNotEmpty() && safeName in out) {
                null
            } else {
                val remaining = minOf(budgets.maxEntryBytes, budgets.maxFallbackArchiveBytes - totalBytes, maxRemainingAggregateBytes - totalBytes)
                readBoundedStream(zis, remaining)?.let { content ->
                    if (safeName.isNotEmpty()) out[safeName] = content
                    content.size.toLong()
                }
            }
        }

    private fun readBoundedStream(
        zis: ZipInputStream,
        maxBytes: Long,
    ): ByteArray? {
        if (maxBytes < 0L) return null
        val baos = ByteArrayOutputStream()
        val buf = ByteArray(STREAM_BUFFER_BYTES)
        var total = 0L
        while (true) {
            val n = zis.read(buf)
            if (n < 0) break
            total += n
            if (total > maxBytes) return null
            baos.write(buf, 0, n)
        }
        return baos.toByteArray()
    }

    private class BoundedNonClosingStream(
        private val delegate: InputStream,
        private val maxBytes: Long,
    ) : InputStream() {
        private var bytesRead = 0L
        private val singleByte = ByteArray(1)

        override fun read(): Int {
            val n = read(singleByte, 0, 1)
            return if (n < 0) -1 else singleByte[0].toInt() and BYTE_MASK
        }

        override fun read(
            b: ByteArray,
            off: Int,
            len: Int,
        ): Int {
            val n = delegate.read(b, off, len)
            if (n > 0) {
                bytesRead += n
                if (bytesRead > maxBytes) {
                    throw IOException("ZIP fallback entry exceeded budget ($maxBytes bytes)")
                }
            }
            return n
        }

        override fun close() = Unit

        private companion object {
            const val BYTE_MASK = 0xFF
        }
    }
}
