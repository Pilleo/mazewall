package io.mazewall.sbob.cli.internal

import io.mazewall.sbob.core.SealVerifier
import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.SbobFailureException
import io.mazewall.sbob.schema.SbobSealManifest
import kotlinx.serialization.SerializationException
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import java.nio.charset.StandardCharsets
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.time.LocalDateTime
import java.util.TreeMap
import java.util.TreeSet
import java.util.zip.CRC32
import java.util.zip.ZipEntry
import java.util.zip.ZipFile
import java.util.zip.ZipOutputStream

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Deterministic Sigstore bundle attacher writing `META-INF/sbob/sbob-seal.yaml.sigstore.json`
 * into an already-sealed SBoB Fat JAR using single-read verification, bounded reads, JSON
 * bundle validation, duplicate/overwrite refusal, and atomic sibling temp-file replacement.
 */
internal object SignatureAttacher {
    private const val META_INF_DIR = "META-INF/"
    private const val MANIFEST_PATH = "META-INF/MANIFEST.MF"
    private const val FIXED_YEAR = 2020
    private const val MAX_TOTAL_UNCOMPRESSED_BYTES: Long = 512L * 1024L * 1024L
    private val fixedZipTime: LocalDateTime = LocalDateTime.of(FIXED_YEAR, 1, 1, 0, 0, 0)
    private val emptyBytes: ByteArray = ByteArray(0)

    private class EntryData(
        val bytes: ByteArray,
        val comment: String? = null,
    )

    fun attachSignature(
        inputJar: Path,
        bundlePath: Path,
        outputJar: Path,
    ): SbobSealManifest {
        val rawJarBytes = CliFileIoSupport.readRegularBytesBounded(inputJar, "input JAR", CliFileIoSupport.MAX_JAR_BYTES)
        val tempIn = Files.createTempFile("sbob-attach-in-", ".jar")
        try {
            Files.write(tempIn, rawJarBytes)
            // Delegates ZIP hygiene, outer-signature rejection, and digest verification to :sbob:core on the single read copy.
            val _ = SealVerifier.verifyFatJar(tempIn)
            val signatureBytes = readAndValidateBundle(bundlePath)
            val entries = TreeMap<String, EntryData>()
            val directories = TreeSet<String>()
            readZipEntriesBounded(tempIn, entries, directories)
            if (SbobSealManifest.PATH_SEAL_SIGNATURE in entries) {
                failIntegrity("Refusing to overwrite existing signature entry '${SbobSealManifest.PATH_SEAL_SIGNATURE}' in $inputJar")
            }
            entries[SbobSealManifest.PATH_SEAL_SIGNATURE] = EntryData(signatureBytes, comment = null)
            addAncestorDirectories(entries.keys, directories)
            return writeAndVerifyAtomically(outputJar, entries, directories)
        } finally {
            Files.deleteIfExists(tempIn)
        }
    }

    private fun readAndValidateBundle(bundlePath: Path): ByteArray {
        val signatureBytes = CliFileIoSupport.readRegularBytesBounded(bundlePath, "signature bundle file", CliFileIoSupport.MAX_BUNDLE_BYTES)
        if (signatureBytes.isEmpty()) {
            failIntegrity("Refusing empty Sigstore bundle file: $bundlePath")
        }
        val text = String(signatureBytes, StandardCharsets.UTF_8)
        val parsed =
            try {
                Json.parseToJsonElement(text)
            } catch (ex: SerializationException) {
                failIntegrity("Invalid JSON in Sigstore bundle '$bundlePath': ${ex.message.orEmpty()}", ex)
            } catch (ex: IllegalArgumentException) {
                failIntegrity("Invalid JSON in Sigstore bundle '$bundlePath': ${ex.message.orEmpty()}", ex)
            }
        if (parsed !is JsonObject || parsed.isEmpty()) {
            failIntegrity("Sigstore bundle '$bundlePath' must be a non-empty JSON object")
        }
        return signatureBytes
    }

    private fun readZipEntriesBounded(
        jarFile: Path,
        entries: MutableMap<String, EntryData>,
        directories: MutableSet<String>,
    ) {
        var totalUncompressed = 0L
        ZipFile(jarFile.toFile()).use { zf ->
            val enum = zf.entries()
            while (enum.hasMoreElements()) {
                val entry = enum.nextElement()
                totalUncompressed = recordZipEntry(zf, entry, totalUncompressed, entries, directories)
            }
        }
    }

    private fun recordZipEntry(
        zf: ZipFile,
        entry: ZipEntry,
        totalUncompressed: Long,
        entries: MutableMap<String, EntryData>,
        directories: MutableSet<String>,
    ): Long {
        val name = entry.name
        if (entry.isDirectory) {
            directories.add(if (name.endsWith('/')) name else "$name/")
            return totalUncompressed
        }
        val remaining = MAX_TOTAL_UNCOMPRESSED_BYTES - totalUncompressed
        val readLimit = if (remaining >= Int.MAX_VALUE.toLong()) Int.MAX_VALUE else (remaining + 1).toInt()
        val bytes = zf.getInputStream(entry).use { it.readNBytes(readLimit) }
        if (bytes.size.toLong() > remaining) {
            failIntegrity("ZIP uncompressed payload exceeds limit ($MAX_TOTAL_UNCOMPRESSED_BYTES bytes) at '$name'")
        }
        if (entries.putIfAbsent(name, EntryData(bytes, entry.comment)) != null) {
            failIntegrity("Duplicate ZIP entry encountered while attaching signature: '$name'")
        }
        return totalUncompressed + bytes.size.toLong()
    }

    private fun writeAndVerifyAtomically(
        outputJar: Path,
        entries: Map<String, EntryData>,
        directories: Set<String>,
    ): SbobSealManifest {
        if (Files.isSymbolicLink(outputJar)) {
            CliFileIoSupport.failConfig("Refusing to write signed JAR through symlink: $outputJar")
        }
        val outAbs = outputJar.toAbsolutePath().normalize()
        val parent = outAbs.parent ?: CliFileIoSupport.failConfig("Output JAR path has no parent directory: $outputJar")
        if (Files.isSymbolicLink(parent)) {
            CliFileIoSupport.failConfig("Refusing to write signed JAR inside symlinked directory: $parent")
        }
        Files.createDirectories(parent)
        val tempOut = Files.createTempFile(parent, ".sbob-signed-", ".tmp")
        try {
            writeZipEntries(tempOut, entries, directories)
            val verified = SealVerifier.verifyFatJar(tempOut)
            try {
                Files.move(tempOut, outAbs, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE)
            } catch (_: AtomicMoveNotSupportedException) {
                Files.move(tempOut, outAbs, StandardCopyOption.REPLACE_EXISTING)
            }
            return verified
        } finally {
            Files.deleteIfExists(tempOut)
        }
    }

    private fun addAncestorDirectories(
        filePaths: Iterable<String>,
        directories: MutableSet<String>,
    ) {
        for (path in filePaths) {
            var slash = path.indexOf('/')
            while (slash >= 0) {
                val dir = path.substring(0, slash + 1)
                if (dir != "/") {
                    directories.add(dir)
                }
                slash = path.indexOf('/', slash + 1)
            }
        }
    }

    private fun writeZipEntries(
        targetJar: Path,
        entries: Map<String, EntryData>,
        directories: Set<String>,
    ) {
        val orderedNames = buildList {
            if (META_INF_DIR in directories) {
                add(META_INF_DIR)
            }
            if (MANIFEST_PATH in entries) {
                add(MANIFEST_PATH)
            }
            val rest = sortedSetOf<String>()
            rest.addAll(directories)
            rest.addAll(entries.keys)
            rest.remove(META_INF_DIR)
            rest.remove(MANIFEST_PATH)
            addAll(rest)
        }
        ZipOutputStream(Files.newOutputStream(targetJar)).use { zos ->
            for (name in orderedNames) {
                val entryData = entries[name]
                val bytes = entryData?.bytes ?: emptyBytes
                zos.putNextEntry(buildZipEntry(name, bytes, entryData?.comment))
                if (bytes.isNotEmpty()) {
                    zos.write(bytes)
                }
                zos.closeEntry()
            }
        }
    }

    private fun buildZipEntry(
        name: String,
        bytes: ByteArray,
        comment: String?,
    ): ZipEntry =
        ZipEntry(name).apply {
            timeLocal = fixedZipTime
            if (comment != null) {
                this.comment = comment
            }
            if (name.endsWith('/') || name.endsWith(".jar")) {
                method = ZipEntry.STORED
                size = bytes.size.toLong()
                compressedSize = bytes.size.toLong()
                crc = CRC32().apply { update(bytes) }.value
            }
        }

    private fun failIntegrity(
        message: String,
        cause: Throwable? = null,
    ): Nothing = throw SbobFailureException(ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED, message, cause = cause)
}
