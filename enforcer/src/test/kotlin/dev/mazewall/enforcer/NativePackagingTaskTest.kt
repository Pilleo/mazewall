package dev.mazewall.enforcer

import org.junit.jupiter.api.Assumptions
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.ByteArrayOutputStream
import java.io.RandomAccessFile
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.security.MessageDigest
import java.util.HexFormat
import java.util.zip.GZIPInputStream
import java.util.zip.GZIPOutputStream
import kotlin.test.assertEquals
import kotlin.test.assertTrue

internal class NativePackagingTaskTest {
    @Test
    fun `gzip header normalization zeroes mtime and pins os byte`(
        @TempDir tempDir: Path,
    ) {
        val archive = tempDir.resolve("synthetic.tar.gz")
        val tarBytes =
            buildSyntheticTar(
                listOf(
                    TarEntry("libmazewall_live_stack.so", 0x1ED, "live".encodeToByteArray()),
                    TarEntry("libmazewall_manifest_probe.so", 0x1ED, "probe".encodeToByteArray()),
                    TarEntry(
                        "SHA256SUMS",
                        0x1A4,
                        buildString {
                            append(sha256Hex("live".encodeToByteArray()))
                            append("  libmazewall_live_stack.so\n")
                            append(sha256Hex("probe".encodeToByteArray()))
                            append("  libmazewall_manifest_probe.so\n")
                        }.encodeToByteArray(),
                    ),
                ),
            )
        Files.write(archive, gzipBytes(tarBytes))
        normalizeGzipHeader(archive)

        assertNormalizedGzipHeader(archive)
        val entries = readTarEntries(archive)
        assertEquals(
            setOf("libmazewall_live_stack.so", "libmazewall_manifest_probe.so", "SHA256SUMS"),
            entries.keys,
        )
        assertEquals(0x1ED, entries.getValue("libmazewall_live_stack.so").mode)
        assertEquals(0x1ED, entries.getValue("libmazewall_manifest_probe.so").mode)
        assertEquals(0x1A4, entries.getValue("SHA256SUMS").mode)
        assertChecksumsMatch(entries)
    }

    @Test
    fun `live corridor native tarball has expected entries modes checksums and header`() {
        val archivePath = System.getProperty(ENFORCER_ARCHIVE_PROP)
        Assumptions.assumeTrue(
            !archivePath.isNullOrBlank(),
            "Set -D$ENFORCER_ARCHIVE_PROP=<path> to verify packaged Live Corridor native tarball",
        )
        val archive = Path.of(archivePath)
        assertTrue(Files.isRegularFile(archive), "Expected archive at $archive")

        assertNormalizedGzipHeader(archive)
        val entries = readTarEntries(archive)
        assertEquals(
            setOf("libmazewall_live_stack.so", "libmazewall_manifest_probe.so", "SHA256SUMS"),
            entries.keys,
        )
        assertEquals(0x1ED, entries.getValue("libmazewall_live_stack.so").mode)
        assertEquals(0x1ED, entries.getValue("libmazewall_manifest_probe.so").mode)
        assertEquals(0x1A4, entries.getValue("SHA256SUMS").mode)
        assertChecksumsMatch(entries)
    }

    @Test
    fun `repeated live corridor native tarballs are byte identical`() {
        val firstPath = System.getProperty(ENFORCER_ARCHIVE_PROP)
        val secondPath = System.getProperty(ENFORCER_ARCHIVE_SECOND_PROP)
        Assumptions.assumeTrue(
            !firstPath.isNullOrBlank() && !secondPath.isNullOrBlank(),
            "Set -D$ENFORCER_ARCHIVE_PROP and -D$ENFORCER_ARCHIVE_SECOND_PROP to verify reproducibility",
        )
        assertEquals(
            sha256Hex(Files.readAllBytes(Path.of(firstPath))),
            sha256Hex(Files.readAllBytes(Path.of(secondPath))),
        )
    }

    private data class TarEntry(
        val name: String,
        val mode: Int,
        val bytes: ByteArray,
    )

    private companion object {
        const val ENFORCER_ARCHIVE_PROP = "mazewall.enforcer.nativeArchive"
        const val ENFORCER_ARCHIVE_SECOND_PROP = "mazewall.enforcer.nativeArchiveSecond"
        const val TAR_BLOCK_SIZE = 512

        fun gzipBytes(raw: ByteArray): ByteArray =
            ByteArrayOutputStream().use { out ->
                GZIPOutputStream(out).use { gzip -> gzip.write(raw) }
                out.toByteArray()
            }

        fun normalizeGzipHeader(archive: Path) {
            RandomAccessFile(archive.toFile(), "rw").use { raf ->
                check(raf.length() >= 10L)
                raf.seek(4L)
                raf.write(byteArrayOf(0, 0, 0, 0))
                raf.seek(9L)
                raf.writeByte(0xFF)
            }
        }

        fun assertNormalizedGzipHeader(archive: Path) {
            val header = ByteArray(10)
            Files.newInputStream(archive).use { input ->
                assertEquals(10, input.read(header))
            }
            assertEquals(0x1F, header[0].toInt() and 0xFF)
            assertEquals(0x8B, header[1].toInt() and 0xFF)
            for (i in 4..7) {
                assertEquals(0, header[i].toInt() and 0xFF, "Expected zeroed GZIP MTIME byte $i")
            }
            assertEquals(0xFF, header[9].toInt() and 0xFF, "Expected normalized GZIP OS byte 0xFF")
        }

        fun readTarEntries(archive: Path): Map<String, TarEntry> {
            val entries = linkedMapOf<String, TarEntry>()
            Files.newInputStream(archive).use { raw ->
                GZIPInputStream(raw).use { gzip ->
                    val header = ByteArray(TAR_BLOCK_SIZE)
                    while (true) {
                        val read = readFully(gzip, header)
                        if (read == 0 || header.all { it == 0.toByte() }) {
                            break
                        }
                        assertEquals(TAR_BLOCK_SIZE, read, "Truncated tar header")
                        val name = readNullTerminated(header, 0, 100)
                        val mode = readOctal(header, 100, 8)
                        val size = readOctal(header, 124, 12)
                        val payload = ByteArray(size)
                        assertEquals(size, readFully(gzip, payload), "Truncated tar payload for $name")
                        val padding = (TAR_BLOCK_SIZE - (size % TAR_BLOCK_SIZE)) % TAR_BLOCK_SIZE
                        if (padding > 0) {
                            assertEquals(padding, readFully(gzip, ByteArray(padding)), "Truncated tar padding for $name")
                        }
                        val normalizedName = name.removePrefix("./")
                        entries[normalizedName] = TarEntry(normalizedName, mode and 0x1FF, payload)
                    }
                }
            }
            return entries
        }

        fun assertChecksumsMatch(entries: Map<String, TarEntry>) {
            val checksumLines =
                entries
                    .getValue("SHA256SUMS")
                    .bytes
                    .toString(StandardCharsets.UTF_8)
                    .lines()
                    .filter { it.isNotBlank() }
            val actualFiles = entries.keys - "SHA256SUMS"
            assertEquals(actualFiles.size, checksumLines.size, "SHA256SUMS line count mismatch")
            val seen = mutableSetOf<String>()
            for (line in checksumLines) {
                val parts = line.split("  ", limit = 2)
                assertEquals(2, parts.size, "Invalid SHA256SUMS line: $line")
                val (expectedDigest, fileName) = parts
                seen.add(fileName)
                val entry = entries.getValue(fileName)
                assertEquals(expectedDigest, sha256Hex(entry.bytes), "Digest mismatch for $fileName")
            }
            assertEquals(actualFiles, seen)
        }

        fun buildSyntheticTar(entries: List<TarEntry>): ByteArray =
            ByteArrayOutputStream().use { out ->
                for (entry in entries) {
                    val header = ByteArray(TAR_BLOCK_SIZE)
                    val nameBytes = entry.name.toByteArray(StandardCharsets.UTF_8)
                    nameBytes.copyInto(header, destinationOffset = 0)
                    writeOctal(header, 100, 8, entry.mode)
                    writeOctal(header, 124, 12, entry.bytes.size)
                    header[156] = '0'.code.toByte()
                    "ustar\u0000".toByteArray(StandardCharsets.US_ASCII).copyInto(header, destinationOffset = 257)
                    "00".toByteArray(StandardCharsets.US_ASCII).copyInto(header, destinationOffset = 263)
                    out.write(header)
                    out.write(entry.bytes)
                    val padding = (TAR_BLOCK_SIZE - (entry.bytes.size % TAR_BLOCK_SIZE)) % TAR_BLOCK_SIZE
                    if (padding > 0) {
                        out.write(ByteArray(padding))
                    }
                }
                out.write(ByteArray(TAR_BLOCK_SIZE * 2))
                out.toByteArray()
            }

        fun readFully(
            input: GZIPInputStream,
            target: ByteArray,
        ): Int {
            var offset = 0
            while (offset < target.size) {
                val read = input.read(target, offset, target.size - offset)
                if (read < 0) {
                    return offset
                }
                offset += read
            }
            return offset
        }

        fun readNullTerminated(
            bytes: ByteArray,
            offset: Int,
            length: Int,
        ): String {
            var end = offset
            val limit = offset + length
            while (end < limit && bytes[end] != 0.toByte()) {
                end++
            }
            return String(bytes, offset, end - offset, StandardCharsets.UTF_8)
        }

        fun readOctal(
            bytes: ByteArray,
            offset: Int,
            length: Int,
        ): Int {
            val text = readNullTerminated(bytes, offset, length).trim()
            return if (text.isEmpty()) 0 else text.toInt(8)
        }

        fun writeOctal(
            bytes: ByteArray,
            offset: Int,
            length: Int,
            value: Int,
        ) {
            val formatted = value.toString(8).padStart(length - 1, '0')
            formatted.toByteArray(StandardCharsets.US_ASCII).copyInto(bytes, destinationOffset = offset)
            bytes[offset + length - 1] = 0
        }

        fun sha256Hex(bytes: ByteArray): String = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes))
    }
}
