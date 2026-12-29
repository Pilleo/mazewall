package io.mazewall.sbob.cli

import io.mazewall.sbob.schema.ExitCode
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

class SbobCliXrayDiffTest {
    @TempDir
    lateinit var tempDir: Path

    @Test
    fun `xray-diff supports candidate json live inputs all formats write-candidate and fail-on-escalation`() {
        val v1Jar = tempDir.resolve("app-1.0.jar")
        val v2Jar = tempDir.resolve("app-2.0.jar")
        writeJar(
            v1Jar,
            mapOf(
                "META-INF/maven/com.demo/app/pom.properties" to "groupId=com.demo\nartifactId=app\nversion=1.0\n".toByteArray(),
                "com/demo/App.class" to benignClass("com/demo/App"),
            ),
        )
        writeJar(
            v2Jar,
            mapOf(
                "META-INF/maven/com.demo/app/pom.properties" to "groupId=com.demo\nartifactId=app\nversion=2.0\n".toByteArray(),
                "com/demo/App.class" to execClass("com/demo/App"),
            ),
        )
        val baseJson = tempDir.resolve("base.json")
        val candJson = tempDir.resolve("cand.json")
        assertEquals(0, runCli("xray", "--jar", v1Jar.toString(), "--format", "json", "--output", baseJson.toString()).first)

        val (escCode, escOut, escErr) =
            runCli(
                "xray-diff",
                "--baseline",
                baseJson.toString(),
                "--jar",
                v2Jar.toString(),
                "--write-candidate",
                candJson.toString(),
                "--format",
                "md",
                "--output",
                tempDir.resolve("nested/diff.md").toString(),
                "--fail-on-escalation",
            )
        assertEquals(ExitCode.ERR_UNBOUND_REFLECTION_OR_ESCAPE.code, escCode, escErr)
        assertTrue(escOut.contains("ESCALATION DETECTED"))
        assertTrue(Files.isRegularFile(candJson))
        assertTrue(Files.isRegularFile(tempDir.resolve("nested/diff.md")))

        val (sarifCode, sarifOut, _) = runCli("xray-diff", "--baseline", baseJson.toString(), "--candidate", candJson.toString(), "--format", "sarif")
        assertEquals(0, sarifCode)
        assertTrue(sarifOut.contains("SBOB_XRAY_NEW_OS_EFFECT"))
        assertTrue(sarifOut.contains("SBOB_XRAY_READINESS_REGRESSION"))

        val (jsonCode, jsonOut, _) = runCli("xray-diff", "--baseline", baseJson.toString(), "--candidate", candJson.toString(), "--format", "json")
        assertEquals(0, jsonCode)
        assertTrue(jsonOut.contains("\"hasEscalation\":true"))
        assertTrue(jsonOut.contains("\"hasReadinessRegression\":true"))
        assertTrue(jsonOut.contains("\"readinessDiffs\""))

        val (cleanCode, cleanOut, _) =
            runCli(
                "xray-diff",
                "--baseline",
                baseJson.toString(),
                "--jar",
                v1Jar.toString(),
                "--max-witnesses",
                "2",
                "--target-jdk-home",
                System.getProperty("java.home"),
                "--fail-on-escalation",
            )
        assertEquals(0, cleanCode)
        assertTrue(cleanOut.contains("NO ESCALATION DETECTED"))

        val depsDir = Files.createDirectories(tempDir.resolve("deps"))
        Files.copy(v1Jar, depsDir.resolve("app-1.0.jar"))
        val dirBase = tempDir.resolve("dir-base.json")
        assertEquals(0, runCli("xray", "--dir", depsDir.toString(), "--format", "json", "--output", dirBase.toString()).first)
        assertEquals(0, runCli("xray-diff", "--baseline", dirBase.toString(), "--dir", depsDir.toString()).first)

        val rootfs = Files.createDirectories(tempDir.resolve("rootfs/app"))
        Files.copy(v1Jar, rootfs.resolve("app-1.0.jar"))
        val rootfsBase = tempDir.resolve("rootfs-base.json")
        assertEquals(0, runCli("xray", "--rootfs-dir", tempDir.resolve("rootfs").toString(), "--format", "json", "--output", rootfsBase.toString()).first)
        assertEquals(0, runCli("xray-diff", "--baseline", rootfsBase.toString(), "--rootfs-dir", tempDir.resolve("rootfs").toString()).first)

        val ociDir = writeEmptyOciLayoutDir(tempDir.resolve("oci"))
        val ociBase = tempDir.resolve("oci-base.json")
        assertEquals(0, runCli("xray", "--image", ociDir.toString(), "--format", "json", "--output", ociBase.toString()).first)
        assertEquals(0, runCli("xray-diff", "--baseline", ociBase.toString(), "--image", ociDir.toString()).first)
    }

    @Test
    fun `xray-diff enforces partial fail-closed and rejects invalid flags and formats`() {
        val cleanJar = tempDir.resolve("clean.jar")
        writeJar(cleanJar, mapOf("com/demo/Clean.class" to benignClass("com/demo/Clean")))
        val baseJson = tempDir.resolve("base.json")
        assertEquals(0, runCli("xray", "--jar", cleanJar.toString(), "--format", "json", "--output", baseJson.toString()).first)

        val partialDir = Files.createDirectories(tempDir.resolve("partial"))
        Files.write(partialDir.resolve("bad.jar"), "corrupt".toByteArray(StandardCharsets.UTF_8))
        val (partialCode, partialOut, partialErr) = runCli("xray-diff", "--baseline", baseJson.toString(), "--dir", partialDir.toString())
        assertEquals(ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED.code, partialCode)
        assertTrue(partialOut.contains("ESCALATION DETECTED"))
        assertTrue(partialErr.contains("PARTIAL_UNVERIFIED"))
        assertTrue(partialErr.contains("incomplete gap(s)"))

        val (allowCode, _, _) = runCli("xray-diff", "--baseline", baseJson.toString(), "--dir", partialDir.toString(), "--allow-partial")
        assertEquals(0, allowCode)

        val (allowEscCode, _, allowEscErr) =
            runCli("xray-diff", "--baseline", baseJson.toString(), "--dir", partialDir.toString(), "--allow-partial", "--fail-on-escalation")
        assertEquals(ExitCode.ERR_UNBOUND_REFLECTION_OR_ESCAPE.code, allowEscCode)
        assertTrue(allowEscErr.contains("unanalyzedIncreased=true"))
        assertTrue(allowEscErr.contains("postureEscalated=false"))
        assertTrue(allowEscErr.contains("escalatingGlobalGaps="))

        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION.code, runCli("xray-diff", "--baseline", baseJson.toString()).first)
        assertEquals(
            ExitCode.ERR_INVALID_CONFIGURATION.code,
            runCli("xray-diff", "--baseline", baseJson.toString(), "--candidate", baseJson.toString(), "--jar", cleanJar.toString()).first,
        )
        assertEquals(
            ExitCode.ERR_INVALID_CONFIGURATION.code,
            runCli("xray-diff", "--baseline", baseJson.toString(), "--candidate", baseJson.toString(), "--format", "yaml").first,
        )
        assertEquals(
            ExitCode.ERR_INVALID_CONFIGURATION.code,
            runCli("xray-diff", "--baseline", baseJson.toString(), "--candidate", baseJson.toString(), "--max-witnesses", "0").first,
        )
        assertEquals(
            ExitCode.ERR_INVALID_CONFIGURATION.code,
            runCli("xray-diff", "--baseline", baseJson.toString(), "--candidate", baseJson.toString(), "--output", partialDir.toString()).first,
        )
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

    private fun benignClass(internalName: String): ByteArray =
        ClassFile.of().build(ClassDesc.ofInternalName(internalName)) { cb ->
            cb.withFlags(ClassFile.ACC_PUBLIC)
            cb.withMethodBody("ping", ConstantDescs.MTD_void, ClassFile.ACC_PUBLIC) { it.return_() }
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
}
