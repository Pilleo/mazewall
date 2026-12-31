package dev.mazewall.sbob.cli.internal

import dev.mazewall.sbob.core.SealVerifier
import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.SbobFailureException
import dev.mazewall.sbob.schema.SbobSealManifest
import kotlinx.serialization.SerializationException
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import java.io.IOException
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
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
 * into an already-sealed SBoB Fat JAR using streaming bounded I/O, JSON bundle validation,
 * entry-count/size caps, duplicate/overwrite refusal, `0644` permissions, and atomic replacement.
 */
internal object SignatureAttacher {
    private const val META_INF_DIR = "META-INF/"
    private const val MANIFEST_PATH = "META-INF/MANIFEST.MF"
    private const val FIXED_YEAR = 2020
    private const val MAX_ZIP_ENTRIES = 200_000
    private const val STREAM_BUFFER_BYTES = 8192
    private const val MAX_TOTAL_UNCOMPRESSED_BYTES: Long = 512L * 1024L * 1024L
    private val fixedZipTime: LocalDateTime = LocalDateTime.of(FIXED_YEAR, 1, 1, 0, 0, 0)

    fun attachSignature(
        inputJar: Path,
        bundlePath: Path,
        outputJar: Path,
    ): SbobSealManifest {
        val tempIn = Files.createTempFile("sbob-attach-in-", ".jar")
        try {
            CliFileIoSupport.copyRegularFileBoundedTo(inputJar, tempIn, "input JAR", CliFileIoSupport.MAX_JAR_BYTES)
            // Delegates ZIP hygiene, outer-signature rejection, and digest verification to :sbob:core on the single copied input.
            val _ = SealVerifier.verifyFatJar(tempIn)
            val signatureBytes = readAndValidateBundle(bundlePath)
            val fileComments = TreeMap<String, String?>()
            val directories = TreeSet<String>()
            scanZipEntriesBounded(tempIn, inputJar, signatureBytes.size.toLong(), fileComments, directories)
            fileComments[SbobSealManifest.PATH_SEAL_SIGNATURE] = null
            addAncestorDirectories(fileComments.keys, directories)
            return writeAndVerifyAtomically(tempIn, outputJar, fileComments, directories, signatureBytes)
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

    private fun scanZipEntriesBounded(
        jarFile: Path,
        displayPath: Path,
        signatureSize: Long,
        fileComments: MutableMap<String, String?>,
        directories: MutableSet<String>,
    ) {
        var totalUncompressed = 0L
        var entryCount = 0
        val buffer = ByteArray(STREAM_BUFFER_BYTES)
        ZipFile(jarFile.toFile()).use { zf ->
            val enum = zf.entries()
            while (enum.hasMoreElements()) {
                val entry = enum.nextElement()
                entryCount++
                if (entryCount > MAX_ZIP_ENTRIES) {
                    failIntegrity("ZIP entry count exceeds limit ($MAX_ZIP_ENTRIES) in $displayPath")
                }
                totalUncompressed = recordEntryMetadataBounded(zf, entry, displayPath, totalUncompressed, buffer, fileComments, directories)
            }
        }
        if (signatureSize > MAX_TOTAL_UNCOMPRESSED_BYTES - totalUncompressed) {
            failIntegrity("ZIP uncompressed payload exceeds limit ($MAX_TOTAL_UNCOMPRESSED_BYTES bytes) adding '${SbobSealManifest.PATH_SEAL_SIGNATURE}'")
        }
    }

    private fun recordEntryMetadataBounded(
        zf: ZipFile,
        entry: ZipEntry,
        displayPath: Path,
        totalUncompressed: Long,
        buffer: ByteArray,
        fileComments: MutableMap<String, String?>,
        directories: MutableSet<String>,
    ): Long {
        val name = entry.name
        if (entry.isDirectory) {
            directories.add(if (name.endsWith('/')) name else "$name/")
            return totalUncompressed
        }
        if (name == SbobSealManifest.PATH_SEAL_SIGNATURE) {
            failIntegrity("Refusing to overwrite existing signature entry '${SbobSealManifest.PATH_SEAL_SIGNATURE}' in $displayPath")
        }
        if (fileComments.containsKey(name)) {
            failIntegrity("Duplicate ZIP entry encountered while attaching signature: '$name'")
        }
        fileComments[name] = entry.comment
        val remaining = MAX_TOTAL_UNCOMPRESSED_BYTES - totalUncompressed
        val consumed = countEntryBytesBounded(zf, entry, remaining, buffer)
        return totalUncompressed + consumed
    }

    private fun countEntryBytesBounded(
        zf: ZipFile,
        entry: ZipEntry,
        remaining: Long,
        buffer: ByteArray,
    ): Long {
        var count = 0L
        zf.getInputStream(entry).use { input ->
            while (true) {
                val read = input.read(buffer)
                if (read < 0) break
                count += read.toLong()
                if (count > remaining) {
                    failIntegrity("ZIP uncompressed payload exceeds limit ($MAX_TOTAL_UNCOMPRESSED_BYTES bytes) at '${entry.name}'")
                }
            }
        }
        return count
    }

    private fun writeAndVerifyAtomically(
        tempIn: Path,
        outputJar: Path,
        fileComments: Map<String, String?>,
        directories: Set<String>,
        signatureBytes: ByteArray,
    ): SbobSealManifest {
        try {
            val outAbs = CliFileIoSupport.validateAtomicOutputTarget(outputJar, "signed JAR")
            val parent = checkNotNull(outAbs.parent)
            Files.createDirectories(parent)
            val tempOut = Files.createTempFile(parent, ".sbob-signed-", ".tmp")
            try {
                streamZipEntries(tempIn, tempOut, fileComments, directories, signatureBytes)
                CliFileIoSupport.applyDefaultFilePermissions(tempOut)
                val verified = SealVerifier.verifyFatJar(tempOut)
                CliFileIoSupport.moveReplacingAtomically(tempOut, outAbs)
                return verified
            } finally {
                Files.deleteIfExists(tempOut)
            }
        } catch (ex: IOException) {
            throw SbobFailureException(
                ExitCode.ERR_INVALID_CONFIGURATION,
                "Failed to write signed JAR to '$outputJar': ${ex.message.orEmpty()}",
                cause = ex,
            )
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

    private fun streamZipEntries(
        sourceJar: Path,
        targetJar: Path,
        fileComments: Map<String, String?>,
        directories: Set<String>,
        signatureBytes: ByteArray,
    ) {
        val orderedNames = buildOrderedEntryNames(fileComments.keys, directories)
        val buffer = ByteArray(STREAM_BUFFER_BYTES)
        ZipFile(sourceJar.toFile()).use { zf ->
            ZipOutputStream(Files.newOutputStream(targetJar)).use { zos ->
                for (name in orderedNames) {
                    when {
                        name == SbobSealManifest.PATH_SEAL_SIGNATURE -> writeInMemoryEntry(zos, name, signatureBytes, comment = null)
                        name.endsWith('/') -> writeDirectoryEntry(zos, name)
                        else -> {
                            val srcEntry = checkNotNull(zf.getEntry(name)) { "Missing source ZIP entry '$name'" }
                            copyZipEntryStreaming(zf, srcEntry, name, fileComments[name], zos, buffer)
                        }
                    }
                }
            }
        }
    }

    private fun buildOrderedEntryNames(
        fileNames: Set<String>,
        directories: Set<String>,
    ): List<String> =
        buildList {
            if (META_INF_DIR in directories) {
                add(META_INF_DIR)
            }
            if (MANIFEST_PATH in fileNames) {
                add(MANIFEST_PATH)
            }
            val rest = sortedSetOf<String>()
            rest.addAll(directories)
            rest.addAll(fileNames)
            rest.remove(META_INF_DIR)
            rest.remove(MANIFEST_PATH)
            addAll(rest)
        }

    private fun writeDirectoryEntry(
        zos: ZipOutputStream,
        name: String,
    ) {
        val dirEntry =
            ZipEntry(name).apply {
                timeLocal = fixedZipTime
                method = ZipEntry.STORED
                size = 0L
                compressedSize = 0L
                crc = 0L
            }
        zos.putNextEntry(dirEntry)
        zos.closeEntry()
    }

    private fun writeInMemoryEntry(
        zos: ZipOutputStream,
        name: String,
        bytes: ByteArray,
        comment: String?,
    ) {
        val entry =
            ZipEntry(name).apply {
                timeLocal = fixedZipTime
                if (comment != null) {
                    this.comment = comment
                }
            }
        zos.putNextEntry(entry)
        if (bytes.isNotEmpty()) {
            zos.write(bytes)
        }
        zos.closeEntry()
    }

    private fun copyZipEntryStreaming(
        zf: ZipFile,
        srcEntry: ZipEntry,
        name: String,
        comment: String?,
        zos: ZipOutputStream,
        buffer: ByteArray,
    ) {
        val outEntry =
            ZipEntry(name).apply {
                timeLocal = fixedZipTime
                if (comment != null) {
                    this.comment = comment
                }
                if (name.endsWith(".jar")) {
                    val (entrySize, entryCrc) = computeSizeAndCrcStreaming(zf, srcEntry, buffer)
                    method = ZipEntry.STORED
                    size = entrySize
                    compressedSize = entrySize
                    crc = entryCrc
                }
            }
        zos.putNextEntry(outEntry)
        zf.getInputStream(srcEntry).use { input ->
            while (true) {
                val read = input.read(buffer)
                if (read < 0) break
                zos.write(buffer, 0, read)
            }
        }
        zos.closeEntry()
    }

    private fun computeSizeAndCrcStreaming(
        zf: ZipFile,
        entry: ZipEntry,
        buffer: ByteArray,
    ): Pair<Long, Long> {
        val crc = CRC32()
        var total = 0L
        zf.getInputStream(entry).use { input ->
            while (true) {
                val read = input.read(buffer)
                if (read < 0) break
                total += read.toLong()
                crc.update(buffer, 0, read)
            }
        }
        return total to crc.value
    }

    private fun failIntegrity(
        message: String,
        cause: Throwable? = null,
    ): Nothing = throw SbobFailureException(ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED, message, cause = cause)
}
