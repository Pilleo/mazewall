package io.mazewall.sbob.cli.internal

import io.mazewall.sbob.core.SealVerifier
import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.SbobFailureException
import io.mazewall.sbob.schema.SbobSealManifest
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
 * into an already-sealed SBoB Fat JAR and re-verifying archive integrity afterward.
 */
internal object SignatureAttacher {
    private const val META_INF_DIR = "META-INF/"
    private const val MANIFEST_PATH = "META-INF/MANIFEST.MF"
    private const val FIXED_YEAR = 2020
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
        val _ = SealVerifier.verifyFatJar(inputJar)
        if (!Files.isRegularFile(bundlePath)) {
            throw SbobFailureException(ExitCode.ERR_INVALID_INPUT, "Missing signature bundle file: $bundlePath")
        }
        val signatureBytes = Files.readAllBytes(bundlePath)
        if (signatureBytes.isEmpty()) {
            throw SbobFailureException(
                ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED,
                "Refusing empty Sigstore bundle file: $bundlePath",
            )
        }

        val entries = TreeMap<String, EntryData>()
        val directories = TreeSet<String>()
        readZipEntries(inputJar, entries, directories)
        entries[SbobSealManifest.PATH_SEAL_SIGNATURE] = EntryData(signatureBytes, comment = null)
        addAncestorDirectories(entries.keys, directories)
        writeZipEntries(outputJar, entries, directories)
        return SealVerifier.verifyFatJar(outputJar)
    }

    private fun readZipEntries(
        inputJar: Path,
        entries: MutableMap<String, EntryData>,
        directories: MutableSet<String>,
    ) {
        ZipFile(inputJar.toFile()).use { zf ->
            val enum = zf.entries()
            while (enum.hasMoreElements()) {
                val entry = enum.nextElement()
                val name = entry.name
                if (entry.isDirectory) {
                    directories.add(if (name.endsWith('/')) name else "$name/")
                } else {
                    val bytes = zf.getInputStream(entry).use { it.readAllBytes() }
                    entries[name] = EntryData(bytes, entry.comment)
                }
            }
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
        outputJar: Path,
        entries: Map<String, EntryData>,
        directories: Set<String>,
    ) {
        outputJar.parent?.let { Files.createDirectories(it) }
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
        ZipOutputStream(Files.newOutputStream(outputJar)).use { zos ->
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
}
