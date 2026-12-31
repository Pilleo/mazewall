package dev.mazewall.profiler

import org.junit.jupiter.api.Assumptions
import org.junit.jupiter.api.Test
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.security.MessageDigest
import java.util.HexFormat
import java.util.zip.GZIPInputStream
import kotlin.test.assertEquals
import kotlin.test.assertTrue

internal class NativePackagingTaskTest {
    @Test
    fun `stack slot native tarball has expected entries modes checksums and header`() {
        val archivePath = System.getProperty(PROFILER_ARCHIVE_PROP)
        Assumptions.assumeTrue(
            !archivePath.isNullOrBlank(),
            "Set -D$PROFILER_ARCHIVE_PROP=<path> to verify packaged Stack Slot native tarball",
        )
        val archive = Path.of(archivePath)
        assertTrue(Files.isRegularFile(archive), "Expected archive at $archive")

        assertNormalizedGzipHeader(archive)
        val entries = readTarEntries(archive)
        assertEquals(setOf("libmazewall_stack_slot.so", "SHA256SUMS"), entries.keys)
        assertEquals(0x1ED, entries.getValue("libmazewall_stack_slot.so").mode)
        assertEquals(0x1A4, entries.getValue("SHA256SUMS").mode)
        assertChecksumsMatch(entries)
    }

    @Test
    fun `repeated stack slot native tarballs are byte identical`() {
        val firstPath = System.getProperty(PROFILER_ARCHIVE_PROP)
        val secondPath = System.getProperty(PROFILER_ARCHIVE_SECOND_PROP)
        Assumptions.assumeTrue(
            !firstPath.isNullOrBlank() && !secondPath.isNullOrBlank(),
            "Set -D$PROFILER_ARCHIVE_PROP and -D$PROFILER_ARCHIVE_SECOND_PROP to verify reproducibility",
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
        const val PROFILER_ARCHIVE_PROP = "mazewall.profiler.nativeArchive"
        const val PROFILER_ARCHIVE_SECOND_PROP = "mazewall.profiler.nativeArchiveSecond"
        const val TAR_BLOCK_SIZE = 512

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

        fun sha256Hex(bytes: ByteArray): String = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes))
    }
}
