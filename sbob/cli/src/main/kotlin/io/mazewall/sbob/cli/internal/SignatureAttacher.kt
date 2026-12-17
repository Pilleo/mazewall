package io.mazewall.sbob.cli.internal

import io.mazewall.sbob.core.SealVerifier
import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.SbobFailureException
import io.mazewall.sbob.schema.SbobSealManifest
import java.nio.file.Files
import java.nio.file.Path
import java.time.LocalDateTime
import java.util.TreeMap
import java.util.zip.ZipEntry
import java.util.zip.ZipInputStream
import java.util.zip.ZipOutputStream

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Deterministic Sigstore bundle attacher writing `META-INF/sbob/sbob-seal.yaml.sigstore.json`
 * into an already-sealed SBoB Fat JAR and re-verifying archive integrity afterward.
 */
internal object SignatureAttacher {
    private const val FIXED_YEAR = 2020
    private val fixedZipTime: LocalDateTime = LocalDateTime.of(FIXED_YEAR, 1, 1, 0, 0, 0)

    fun attachSignature(
        inputJar: Path,
        bundlePath: Path,
        outputJar: Path,
    ): SbobSealManifest {
        SealVerifier.verifyFatJar(inputJar)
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

        val entries = readZipEntries(inputJar)
        entries[SbobSealManifest.PATH_SEAL_SIGNATURE] = signatureBytes
        writeZipEntries(outputJar, entries)
        return SealVerifier.verifyFatJar(outputJar)
    }

    private fun readZipEntries(inputJar: Path): TreeMap<String, ByteArray> {
        val entries = TreeMap<String, ByteArray>()
        ZipInputStream(Files.newInputStream(inputJar)).use { zis ->
            var entry = zis.nextEntry
            while (entry != null) {
                if (!entry.isDirectory) {
                    entries[entry.name] = zis.readAllBytes()
                }
                zis.closeEntry()
                entry = zis.nextEntry
            }
        }
        return entries
    }

    private fun writeZipEntries(
        outputJar: Path,
        entries: Map<String, ByteArray>,
    ) {
        outputJar.parent?.let { Files.createDirectories(it) }
        ZipOutputStream(Files.newOutputStream(outputJar)).use { zos ->
            for ((name, bytes) in entries) {
                zos.putNextEntry(buildZipEntry(name, bytes))
                zos.write(bytes)
                zos.closeEntry()
            }
        }
    }

    private fun buildZipEntry(
        name: String,
        bytes: ByteArray,
    ): ZipEntry =
        ZipEntry(name).apply {
            timeLocal = fixedZipTime
            if (name.endsWith(".jar")) {
                method = ZipEntry.STORED
                size = bytes.size.toLong()
                compressedSize = bytes.size.toLong()
                crc = java.util.zip
                    .CRC32()
                    .apply { update(bytes) }
                    .value
            }
        }
}
