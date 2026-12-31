package io.mazewall.sbob.core.internal

import io.mazewall.sbob.schema.SbobFailureException
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.lang.classfile.Attributes
import java.lang.classfile.ClassFile
import java.lang.classfile.ClassModel
import java.lang.classfile.CodeElement
import java.lang.classfile.instruction.ConstantInstruction
import java.lang.classfile.instruction.FieldInstruction
import java.lang.classfile.instruction.InvokeDynamicInstruction
import java.lang.classfile.instruction.InvokeInstruction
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
}
