package dev.mazewall.sbob.core

import dev.mazewall.sbob.core.internal.OciManifestSelector
import dev.mazewall.sbob.core.internal.PosixTarReader
import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.SbobFailureException
import dev.mazewall.sbob.schema.Sha256
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.io.ByteArrayInputStream
import java.io.IOException
import java.io.InputStream
import java.nio.charset.StandardCharsets

class OciLayerDecompressorSpiTest {
    @Test
    fun `rejects zstd and zstd chunked magic fail closed when no provider is registered`() {
        val standardZstd = byteArrayOf(0x28, 0xB5.toByte(), 0x2F, 0xFD.toByte(), 0, 0, 0, 0)
        val skippableZstd = byteArrayOf(0x50, 0x2A, 0x4D, 0x18, 0x04, 0, 0, 0, 1, 2, 3, 4)
        for ((label, payload) in listOf("layer.tar.zst" to standardZstd, "chunked.tar.zst" to skippableZstd)) {
            val ex =
                assertThrows(SbobFailureException::class.java) {
                    PosixTarReader.openTarStream(ByteArrayInputStream(payload), label) { null }
                }
            assertEquals(ExitCode.ERR_UNSUPPORTED_PACKAGING_LAYOUT, ex.exitCode)
            assertTrue(ex.message.orEmpty().contains("skopeo copy"), ex.message)
            assertTrue(ex.message.orEmpty().contains("docker save"), ex.message)
        }
    }

    @Test
    fun `delegates zstd and skippable streams to OciLayerDecompressor and translates failures to exit 23`() {
        val innerTar =
            PosixTarAndOciImageReaderTest.buildTarBytes {
                addEntry("app/from-zstd.txt", "ok".toByteArray(StandardCharsets.UTF_8))
            }
        val zstdHeader = byteArrayOf(0x28, 0xB5.toByte(), 0x2F, 0xFD.toByte())
        val skippableHeader = byteArrayOf(0x5F, 0x2A, 0x4D, 0x18)

        for (magic in listOf(zstdHeader, skippableHeader)) {
            var observedHeader: ByteArray? = null
            val provider =
                object : OciLayerDecompressor {
                    override val encoding: String = "zstd"

                    override fun decompress(
                        raw: InputStream,
                        sourceLabel: String,
                    ): InputStream {
                        observedHeader = raw.readNBytes(4)
                        return ByteArrayInputStream(raw.readAllBytes())
                    }
                }
            val paths = mutableListOf<String>()
            PosixTarReader.openTarStream(ByteArrayInputStream(magic + innerTar), "spi.tar.zst") { provider }.use { stream ->
                PosixTarReader.readEntries(stream, "spi.tar.zst", maxEntryBytes = 1024L) { h, body ->
                    body.readAllBytes()
                    paths.add(h.path)
                }
            }
            assertTrue(magic.contentEquals(observedHeader))
            assertEquals(listOf("app/from-zstd.txt"), paths)
        }

        val failingOpen =
            object : OciLayerDecompressor {
                override val encoding: String = "zstd"

                override fun decompress(
                    raw: InputStream,
                    sourceLabel: String,
                ): InputStream = throw IOException("bad frame header")
            }
        val openIoEx =
            assertThrows(SbobFailureException::class.java) {
                PosixTarReader.openTarStream(ByteArrayInputStream(zstdHeader), "open-io.tar.zst") { failingOpen }
            }
        assertEquals(ExitCode.ERR_UNSUPPORTED_PACKAGING_LAYOUT, openIoEx.exitCode)
        assertTrue(openIoEx.message.orEmpty().contains("bad frame header"))

        val failingOpenRuntime =
            object : OciLayerDecompressor {
                override val encoding: String = "zstd"

                override fun decompress(
                    raw: InputStream,
                    sourceLabel: String,
                ): InputStream = throw IllegalStateException("corrupt dict")
            }
        val openRtEx =
            assertThrows(SbobFailureException::class.java) {
                PosixTarReader.openTarStream(ByteArrayInputStream(zstdHeader), "open-rt.tar.zst") { failingOpenRuntime }
            }
        assertEquals(ExitCode.ERR_UNSUPPORTED_PACKAGING_LAYOUT, openRtEx.exitCode)
        assertTrue(openRtEx.message.orEmpty().contains("corrupt dict"))

        val failingReadClose =
            object : OciLayerDecompressor {
                override val encoding: String = "zstd"

                override fun decompress(
                    raw: InputStream,
                    sourceLabel: String,
                ): InputStream =
                    object : InputStream() {
                        override fun read(): Int = throw IOException("truncated frame")

                        override fun read(
                            b: ByteArray,
                            off: Int,
                            len: Int,
                        ): Int = throw IllegalStateException("corrupt block")

                        override fun skip(n: Long): Long = throw IOException("skip error")

                        override fun available(): Int = throw IllegalStateException("available error")

                        override fun close() {
                            throw IOException("close error")
                        }
                    }
            }
        val stream = PosixTarReader.openTarStream(ByteArrayInputStream(zstdHeader), "rc.tar.zst") { failingReadClose }
        assertEquals(ExitCode.ERR_UNSUPPORTED_PACKAGING_LAYOUT, assertThrows(SbobFailureException::class.java) { stream.read() }.exitCode)
        assertEquals(
            ExitCode.ERR_UNSUPPORTED_PACKAGING_LAYOUT,
            assertThrows(SbobFailureException::class.java) { stream.read(ByteArray(8), 0, 8) }.exitCode,
        )
        assertEquals(ExitCode.ERR_UNSUPPORTED_PACKAGING_LAYOUT, assertThrows(SbobFailureException::class.java) { stream.skip(4L) }.exitCode)
        assertEquals(ExitCode.ERR_UNSUPPORTED_PACKAGING_LAYOUT, assertThrows(SbobFailureException::class.java) { stream.available() }.exitCode)
        assertEquals(ExitCode.ERR_UNSUPPORTED_PACKAGING_LAYOUT, assertThrows(SbobFailureException::class.java) { stream.close() }.exitCode)
    }

    @Test
    fun `manifest selector accepts tar plus zstd and rejects squashfs layer media types`() {
        val cfg = """{"os":"linux","architecture":"amd64","config":{}}""".toByteArray(StandardCharsets.UTF_8)
        val cfgHex = Sha256.hex(cfg)
        val layerBytes = byteArrayOf(0x28, 0xB5.toByte(), 0x2F, 0xFD.toByte())
        val layerHex = Sha256.hex(layerBytes)

        fun runSelect(layerMediaType: String): OciManifestSelector.SelectedManifest {
            val manifest =
                """{"schemaVersion":2,"config":{"digest":"sha256:$cfgHex"},"layers":[{"mediaType":"$layerMediaType","digest":"sha256:$layerHex"}]}"""
                    .toByteArray(StandardCharsets.UTF_8)
            val manHex = Sha256.hex(manifest)
            val blobs =
                mapOf(
                    "oci-layout" to """{"imageLayoutVersion":"1.0.0"}""".toByteArray(StandardCharsets.UTF_8),
                    "index.json" to """{"schemaVersion":2,"manifests":[{"digest":"sha256:$manHex"}]}""".toByteArray(StandardCharsets.UTF_8),
                    "blobs/sha256/$cfgHex" to cfg,
                    "blobs/sha256/$manHex" to manifest,
                    "blobs/sha256/$layerHex" to layerBytes,
                )
            val src =
                object : OciManifestSelector.ArchiveBlobSource {
                    override fun exists(normalizedPath: String): Boolean = normalizedPath in blobs

                    override fun readText(
                        normalizedPath: String,
                        maxBytes: Long,
                    ): String? = blobs[normalizedPath]?.let { String(it, StandardCharsets.UTF_8) }

                    override fun openStream(normalizedPath: String): InputStream = ByteArrayInputStream(blobs.getValue(normalizedPath))

                    override fun deleteIfStaged(normalizedPath: String) {}
                }
            return OciManifestSelector.selectManifest(src, platform = "linux/amd64", imageTag = null, maxMetadataBytes = 65_536L, label = "zstd-mem")
        }

        val accepted = runSelect("application/vnd.oci.image.layer.v1.tar+zstd")
        assertEquals(listOf("application/vnd.oci.image.layer.v1.tar+zstd"), accepted.layerMediaTypes)
        val rejected =
            assertThrows(SbobFailureException::class.java) {
                runSelect("application/vnd.squashfs")
            }
        assertEquals(ExitCode.ERR_UNSUPPORTED_PACKAGING_LAYOUT, rejected.exitCode)
        assertTrue(rejected.message.orEmpty().contains("squashfs"))
    }
}
