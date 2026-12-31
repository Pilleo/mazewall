package dev.mazewall.sbob.cli

import com.github.luben.zstd.ZstdOutputStreamNoFinalizer
import dev.mazewall.sbob.schema.ExitCode
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.ByteArrayOutputStream
import java.io.PrintWriter
import java.io.StringWriter
import java.lang.classfile.ClassFile
import java.lang.constant.ClassDesc
import java.lang.constant.ConstantDescs
import java.lang.constant.MethodTypeDesc
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.security.MessageDigest
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

class SbobCliXrayTest {
    @TempDir
    lateinit var tempDir: Path

    @Test
    fun `xray supports jar dir rootfs all formats and concise html stdout summary`() {
        val jar = tempDir.resolve("sample.jar")
        writeJar(
            jar,
            mapOf(
                "META-INF/maven/com.demo/sample/pom.properties" to "groupId=com.demo\nartifactId=sample\nversion=1.0\n".toByteArray(),
                "com/demo/Sample.class" to execClass("com/demo/Sample"),
            ),
        )
        val htmlOut = tempDir.resolve("report.html")
        val (codeHtml, outHtml, errHtml) = runCli("xray", "--jar", jar.toString(), "--format", "html", "--output", htmlOut.toString())
        assertEquals(0, codeHtml, errHtml)
        assertTrue(outHtml.contains("completeness=COMPLETE_WITH_STATIC_LIMITATIONS"))
        assertTrue(outHtml.contains("html=$htmlOut"))
        assertTrue(Files.readString(htmlOut).contains("<!DOCTYPE html>"))

        val (codeJson, outJson, _) = runCli("xray", "--jar", jar.toString(), "--format", "json")
        assertEquals(0, codeJson)
        assertTrue(outJson.contains("\"com.demo:sample\""))
        assertTrue(outJson.contains("\"JVM_EFFECT_PROCESS_EXEC\""))

        val (codeMd, outMd, _) = runCli("xray", "--jar", jar.toString(), "--format", "markdown")
        assertEquals(0, codeMd)
        assertTrue(outMd.contains("WHAT THIS X-RAY CANNOT GUARANTEE"))

        val rootfs = Files.createDirectories(tempDir.resolve("rootfs/app"))
        Files.copy(jar, rootfs.resolve("sample.jar"))
        val (codeRootfs, outRootfs, _) = runCli("xray", "--rootfs-dir", tempDir.resolve("rootfs").toString(), "--format", "text")
        assertEquals(0, codeRootfs)
        assertTrue(outRootfs.contains("NON_JVM_IMAGE_CONTENT_UNSCANNED"))

        val (codeDir, outDir, _) = runCli("xray", "--dir", rootfs.toString())
        assertEquals(0, codeDir)
        assertTrue(outDir.contains("com.demo:sample"))
    }

    @Test
    fun `xray fails closed on partial scans unless allow-partial and always rejects zstd and bad flags`() {
        val dir = Files.createDirectories(tempDir.resolve("partial"))
        Files.write(dir.resolve("corrupt.jar"), "bad".toByteArray(StandardCharsets.UTF_8))
        val outFile = tempDir.resolve("partial.json")

        val (failCode, _, errText) = runCli("xray", "--dir", dir.toString(), "--format", "json", "--output", outFile.toString())
        assertEquals(ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED.code, failCode)
        assertTrue(errText.contains("PARTIAL_UNVERIFIED"))
        assertTrue(Files.isRegularFile(outFile))
        assertTrue(Files.readString(outFile).contains("UNANALYZED_ARTIFACT"))

        val (allowCode, allowOut, _) = runCli("xray", "--dir", dir.toString(), "--format", "json", "--allow-partial")
        assertEquals(0, allowCode)
        assertTrue(allowOut.contains("PARTIAL_UNVERIFIED"))

        val zstd = tempDir.resolve("image.tar.zst")
        Files.write(zstd, byteArrayOf(0x28.toByte(), 0xB5.toByte(), 0x2F.toByte(), 0xFD.toByte(), 0, 0, 0, 0))
        val (zstdCode, _, zstdErr) = runCli("xray", "--image", zstd.toString(), "--allow-partial")
        assertEquals(ExitCode.ERR_UNSUPPORTED_PACKAGING_LAYOUT.code, zstdCode)
        assertTrue(zstdErr.contains("zstd"))

        val (badFlagCode, _, _) = runCli("xray", "--jar", "a.jar", "--dir", "b")
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION.code, badFlagCode)
        val (missingFlagCode, _, _) = runCli("xray")
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION.code, missingFlagCode)
    }

    @Test
    fun `xray covers md alias html stdout nested output max-witnesses target-jdk-home and valid oci image`() {
        val jar = tempDir.resolve("extra.jar")
        writeJar(
            jar,
            mapOf(
                "META-INF/maven/com.demo/extra/pom.properties" to "groupId=com.demo\nartifactId=extra\nversion=1.0\n".toByteArray(),
                "com/demo/Extra.class" to execClass("com/demo/Extra"),
            ),
        )
        val nestedOut = tempDir.resolve("nested/dir/out.md")
        val (mdCode, mdOut, mdErr) =
            runCli(
                "xray",
                "--jar",
                jar.toString(),
                "--format",
                "md",
                "--output",
                nestedOut.toString(),
                "--max-witnesses",
                "2",
                "--target-jdk-home",
                System.getProperty("java.home"),
            )
        assertEquals(0, mdCode, mdErr)
        assertTrue(Files.isRegularFile(nestedOut))
        assertTrue(mdOut.contains("WHAT THIS X-RAY CANNOT GUARANTEE"))

        val (htmlStdoutCode, htmlStdout, htmlStdoutErr) = runCli("xray", "--jar", jar.toString(), "--format", "html")
        assertEquals(0, htmlStdoutCode, htmlStdoutErr)
        assertTrue(htmlStdout.contains("<!DOCTYPE html>"))

        val htmlOutFlag = tempDir.resolve("flag-report.html")
        val (htmlFlagCode, htmlFlagOut, htmlFlagErr) =
            runCli("xray", "--jar", jar.toString(), "--format", "html", "--html-out", htmlOutFlag.toString())
        assertEquals(0, htmlFlagCode, htmlFlagErr)
        assertTrue(htmlFlagOut.contains("html=$htmlOutFlag"))
        assertTrue(!htmlFlagOut.contains("<!DOCTYPE html>"))
        assertTrue(Files.readString(htmlOutFlag).contains("<!DOCTYPE html>"))

        val (badFormatCode, _, badFormatErr) = runCli("xray", "--jar", jar.toString(), "--format", "yaml")
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION.code, badFormatCode)
        assertTrue(badFormatErr.contains("Unsupported --format 'yaml'"))

        val (zeroWitnessCode, _, zeroWitnessErr) = runCli("xray", "--jar", jar.toString(), "--max-witnesses", "0")
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION.code, zeroWitnessCode)
        assertTrue(zeroWitnessErr.contains("Invalid --max-witnesses '0'"))

        val (nonNumWitnessCode, _, nonNumWitnessErr) = runCli("xray", "--jar", jar.toString(), "--max-witnesses", "abc")
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION.code, nonNumWitnessCode)
        assertTrue(nonNumWitnessErr.contains("Invalid --max-witnesses 'abc'"))

        val ociDir = writeEmptyOciLayoutDir(tempDir.resolve("oci-empty"))
        val (imgCode, imgOut, imgErr) = runCli("xray", "--image", ociDir.toString(), "--format", "json")
        assertEquals(0, imgCode, imgErr)
        assertTrue(imgOut.contains("\"oci-layout\""))

        val (unwritableCode, _, unwritableErr) = runCli("xray", "--jar", jar.toString(), "--output", ociDir.toString())
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION.code, unwritableCode)
        assertTrue(unwritableErr.contains("Failed to write X-Ray output"))
    }

    @Test
    fun `xray writes multi-output files atomically before partial gate and rejects conflicts`() {
        val jar = tempDir.resolve("multi.jar")
        writeJar(
            jar,
            mapOf(
                "META-INF/maven/com.demo/multi/pom.properties" to "groupId=com.demo\nartifactId=multi\nversion=1.0\n".toByteArray(),
                "com/demo/Multi.class" to execClass("com/demo/Multi"),
            ),
        )
        val outDir = tempDir.resolve("multi-out")
        val jsonOut = outDir.resolve("report.json")
        val mdOut = outDir.resolve("report.md")
        val htmlOut = outDir.resolve("report.html")
        val textOut = outDir.resolve("report.txt")
        val (okCode, okOut, okErr) =
            runCli(
                "xray",
                "--jar",
                jar.toString(),
                "--format",
                "json",
                "--json-out",
                jsonOut.toString(),
                "--markdown-out",
                mdOut.toString(),
                "--html-out",
                htmlOut.toString(),
                "--text-out",
                textOut.toString(),
            )
        assertEquals(0, okCode, okErr)
        assertTrue(okOut.contains("\"com.demo:multi\""))
        assertTrue(Files.readString(jsonOut).contains("\"JVM_EFFECT_PROCESS_EXEC\""))
        assertTrue(Files.readString(mdOut).contains("WHAT THIS X-RAY CANNOT GUARANTEE"))
        assertTrue(Files.readString(htmlOut).contains("<!DOCTYPE html>"))
        assertTrue(Files.readString(textOut).contains("com.demo:multi"))

        val (dupCode, _, dupErr) =
            runCli(
                "xray",
                "--jar",
                jar.toString(),
                "--output",
                jsonOut.toString(),
                "--json-out",
                outDir.resolve("./report.json").toString(),
            )
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION.code, dupCode)
        assertTrue(dupErr.contains("Conflicting output paths"))

        val symOut = Files.createSymbolicLink(tempDir.resolve("sym.json"), jsonOut)
        val (symCode, _, symErr) = runCli("xray", "--jar", jar.toString(), "--json-out", symOut.toString())
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION.code, symCode)
        assertTrue(symErr.contains("symlink"))

        val (dirCode, _, _) = runCli("xray", "--jar", jar.toString(), "--markdown-out", outDir.toString())
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION.code, dirCode)

        val partialDir = Files.createDirectories(tempDir.resolve("partial-multi"))
        Files.write(partialDir.resolve("corrupt.jar"), "bad".toByteArray(StandardCharsets.UTF_8))
        val pJson = tempDir.resolve("p/report.json")
        val pMd = tempDir.resolve("p/report.md")
        val pHtml = tempDir.resolve("p/report.html")
        val pText = tempDir.resolve("p/report.txt")
        val (partialCode, _, partialErr) =
            runCli(
                "xray",
                "--dir",
                partialDir.toString(),
                "--json-out",
                pJson.toString(),
                "--markdown-out",
                pMd.toString(),
                "--html-out",
                pHtml.toString(),
                "--text-out",
                pText.toString(),
            )
        assertEquals(ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED.code, partialCode)
        assertTrue(partialErr.contains("PARTIAL_UNVERIFIED"))
        assertTrue(Files.readString(pJson).contains("UNANALYZED_ARTIFACT"))
        assertTrue(Files.readString(pMd).contains("PARTIAL_UNVERIFIED"))
        assertTrue(Files.readString(pHtml).contains("<!DOCTYPE html>"))
        assertTrue(Files.readString(pText).contains("PARTIAL_UNVERIFIED"))

        val (helpCode, helpOut, _) = runCli("--help")
        assertEquals(0, helpCode)
        for (flag in listOf("--json-out", "--markdown-out", "--html-out", "--sarif-out", "--text-out", "--github-summary", "--update-baseline")) {
            assertTrue(helpOut.contains(flag), "Missing $flag in --help")
        }
    }

    @Test
    fun `xray extracts jars and capabilities from real zstd and zstd chunked oci image tar`() {
        val sampleJar = tempDir.resolve("zstd-sample.jar")
        writeJar(
            sampleJar,
            mapOf(
                "META-INF/maven/com.demo/zstd-sample/pom.properties" to "groupId=com.demo\nartifactId=zstd-sample\nversion=1.0\n".toByteArray(),
                "com/demo/ZstdSample.class" to execClass("com/demo/ZstdSample"),
            ),
        )
        val chunkedJar = tempDir.resolve("chunked-sample.jar")
        writeJar(
            chunkedJar,
            mapOf(
                "META-INF/maven/com.demo/chunked-sample/pom.properties" to "groupId=com.demo\nartifactId=chunked-sample\nversion=2.0\n".toByteArray(),
                "com/demo/ChunkedSample.class" to execClass("com/demo/ChunkedSample"),
            ),
        )
        val layer0Bytes = zstdBytes(tarBytesOf("app/zstd-sample.jar" to Files.readAllBytes(sampleJar)))
        val skippablePrefix = byteArrayOf(0x50, 0x2A, 0x4D, 0x18, 0x04, 0x00, 0x00, 0x00, 0x01, 0x02, 0x03, 0x04)
        val layer1Bytes = skippablePrefix + zstdBytes(tarBytesOf("app/chunked-sample.jar" to Files.readAllBytes(chunkedJar)))

        val layer0Hex = sha256Hex(layer0Bytes)
        val layer1Hex = sha256Hex(layer1Bytes)
        val configBytes = """{"architecture":"amd64","os":"linux","config":{}}""".toByteArray(StandardCharsets.UTF_8)
        val configHex = sha256Hex(configBytes)
        val manifestBytes =
            """
            {"schemaVersion":2,"config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"sha256:$configHex","size":${configBytes.size}},
             "layers":[
               {"mediaType":"application/vnd.oci.image.layer.v1.tar+zstd","digest":"sha256:$layer0Hex","size":${layer0Bytes.size}},
               {"mediaType":"application/vnd.oci.image.layer.v1.tar+zstd","digest":"sha256:$layer1Hex","size":${layer1Bytes.size}}
             ]}
            """.trimIndent().toByteArray(StandardCharsets.UTF_8)
        val manifestHex = sha256Hex(manifestBytes)
        val indexBytes =
            """{"schemaVersion":2,"manifests":[{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"sha256:$manifestHex","size":${manifestBytes.size},"platform":{"os":"linux","architecture":"amd64"}}]}"""
                .toByteArray(StandardCharsets.UTF_8)

        val imageTar = tempDir.resolve("oci-zstd.tar")
        Files.write(
            imageTar,
            tarBytesOf(
                "oci-layout" to """{"imageLayoutVersion":"1.0.0"}""".toByteArray(StandardCharsets.UTF_8),
                "index.json" to indexBytes,
                "blobs/sha256/$configHex" to configBytes,
                "blobs/sha256/$manifestHex" to manifestBytes,
                "blobs/sha256/$layer0Hex" to layer0Bytes,
                "blobs/sha256/$layer1Hex" to layer1Bytes,
            ),
        )

        val (exitCode, outJson, errText) = runCli("xray", "--image", imageTar.toString(), "--format", "json")
        assertEquals(0, exitCode, errText)
        assertTrue(outJson.contains("\"com.demo:zstd-sample\""), outJson)
        assertTrue(outJson.contains("\"com.demo:chunked-sample\""), outJson)
        assertTrue(outJson.contains("\"JVM_EFFECT_PROCESS_EXEC\""), outJson)
    }

    private fun zstdBytes(raw: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        ZstdOutputStreamNoFinalizer(out).use { it.write(raw) }
        return out.toByteArray()
    }

    private fun tarBytesOf(vararg entries: Pair<String, ByteArray>): ByteArray {
        val out = ByteArrayOutputStream()
        for ((name, data) in entries) {
            val header = ByteArray(TAR_BLOCK_SIZE)
            writeTarAscii(header, 0, TAR_NAME_LEN, name)
            writeTarAscii(header, TAR_MODE_OFF, TAR_FIELD_LEN, "0000644")
            writeTarAscii(header, TAR_UID_OFF, TAR_FIELD_LEN, "0000000")
            writeTarAscii(header, TAR_GID_OFF, TAR_FIELD_LEN, "0000000")
            writeTarAscii(header, TAR_SIZE_OFF, TAR_SIZE_LEN, data.size.toString(TAR_OCTAL_RADIX).padStart(TAR_SIZE_LEN - 1, '0'))
            writeTarAscii(header, TAR_MTIME_OFF, TAR_SIZE_LEN, "00000000000")
            header[TAR_TYPE_OFF] = '0'.code.toByte()
            writeTarAscii(header, TAR_MAGIC_OFF, TAR_MAGIC_LEN, "ustar")
            for (i in TAR_CHKSUM_OFF until TAR_CHKSUM_OFF + TAR_FIELD_LEN) {
                header[i] = ' '.code.toByte()
            }
            val sum = header.sumOf { it.toInt() and BYTE_MASK }
            writeTarAscii(header, TAR_CHKSUM_OFF, TAR_FIELD_LEN, sum.toString(TAR_OCTAL_RADIX).padStart(TAR_MAGIC_LEN, '0') + "\u0000 ")
            out.write(header)
            out.write(data)
            val rem = data.size % TAR_BLOCK_SIZE
            if (rem != 0) {
                out.write(ByteArray(TAR_BLOCK_SIZE - rem))
            }
        }
        out.write(ByteArray(TAR_BLOCK_SIZE * 2))
        return out.toByteArray()
    }

    private fun writeTarAscii(
        buf: ByteArray,
        offset: Int,
        maxLen: Int,
        text: String,
    ) {
        val bytes = text.toByteArray(StandardCharsets.UTF_8)
        bytes.copyInto(buf, offset, 0, minOf(bytes.size, maxLen))
    }

    private fun writeEmptyOciLayoutDir(root: Path): Path {
        val blobsDir = Files.createDirectories(root.resolve("blobs/sha256"))
        val configBytes = """{"architecture":"amd64","os":"linux","config":{}}""".toByteArray(StandardCharsets.UTF_8)
        val configHex = sha256Hex(configBytes)
        Files.write(blobsDir.resolve(configHex), configBytes)
        val manifestBytes =
            """{"schemaVersion":2,"config":{"digest":"sha256:$configHex","size":${configBytes.size}},"layers":[]}"""
                .toByteArray(StandardCharsets.UTF_8)
        val manifestHex = sha256Hex(manifestBytes)
        Files.write(blobsDir.resolve(manifestHex), manifestBytes)
        Files.writeString(root.resolve("oci-layout"), """{"imageLayoutVersion":"1.0.0"}""")
        Files.writeString(
            root.resolve("index.json"),
            """{"schemaVersion":2,"manifests":[{"digest":"sha256:$manifestHex","platform":{"os":"linux","architecture":"amd64"}}]}""",
        )
        return root
    }

    private fun sha256Hex(bytes: ByteArray): String =
        MessageDigest
            .getInstance("SHA-256")
            .digest(bytes)
            .joinToString("") { "%02x".format(it) }

    private fun runCli(vararg args: String): Triple<Int, String, String> {
        val out = StringWriter()
        val err = StringWriter()
        val code = SbobCli.execute(args.toList(), PrintWriter(out, true), PrintWriter(err, true))
        return Triple(code, out.toString(), err.toString())
    }

    private fun execClass(internalName: String): ByteArray =
        ClassFile.of().build(ClassDesc.ofInternalName(internalName)) { cb ->
            cb.withFlags(ClassFile.ACC_PUBLIC)
            cb.withMethodBody("go", ConstantDescs.MTD_void, ClassFile.ACC_PUBLIC) { code ->
                code.new_(ClassDesc.ofInternalName("java/lang/ProcessBuilder"))
                code.dup()
                code.iconst_0()
                code.anewarray(ConstantDescs.CD_String)
                code.invokespecial(
                    ClassDesc.ofInternalName("java/lang/ProcessBuilder"),
                    "<init>",
                    MethodTypeDesc.ofDescriptor("([Ljava/lang/String;)V"),
                )
                code.invokevirtual(
                    ClassDesc.ofInternalName("java/lang/ProcessBuilder"),
                    "start",
                    MethodTypeDesc.ofDescriptor("()Ljava/lang/Process;"),
                )
                code.pop()
                code.return_()
            }
        }

    private fun writeJar(
        dest: Path,
        entries: Map<String, ByteArray>,
    ) {
        val out = ByteArrayOutputStream()
        ZipOutputStream(out).use { zos ->
            for ((name, bytes) in entries.toSortedMap()) {
                zos.putNextEntry(ZipEntry(name))
                zos.write(bytes)
                zos.closeEntry()
            }
        }
        Files.write(dest, out.toByteArray())
    }

    private companion object {
        const val TAR_BLOCK_SIZE = 512
        const val TAR_NAME_LEN = 100
        const val TAR_MODE_OFF = 100
        const val TAR_UID_OFF = 108
        const val TAR_GID_OFF = 116
        const val TAR_FIELD_LEN = 8
        const val TAR_SIZE_OFF = 124
        const val TAR_SIZE_LEN = 12
        const val TAR_MTIME_OFF = 136
        const val TAR_CHKSUM_OFF = 148
        const val TAR_TYPE_OFF = 156
        const val TAR_MAGIC_OFF = 257
        const val TAR_MAGIC_LEN = 6
        const val TAR_OCTAL_RADIX = 8
        const val BYTE_MASK = 0xFF
    }
}
