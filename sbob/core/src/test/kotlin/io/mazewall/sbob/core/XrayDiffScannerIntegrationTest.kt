package io.mazewall.sbob.core

import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.JvmEffect
import io.mazewall.sbob.schema.SbobFailureException
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.ByteArrayOutputStream
import java.lang.classfile.ClassFile
import java.lang.constant.ClassDesc
import java.lang.constant.ConstantDescs
import java.lang.constant.MethodTypeDesc
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

class XrayDiffScannerIntegrationTest {
    @TempDir
    lateinit var tempDir: Path

    @Test
    fun `diffAgainstDirectory jar and rootfsDir detect newly introduced exec clinit and env escalations`() {
        val v1Dir = Files.createDirectories(tempDir.resolve("deps-v1"))
        val v2Dir = Files.createDirectories(tempDir.resolve("deps-v2"))
        val v1Jar = v1Dir.resolve("util-1.0.jar")
        val v2Jar = v2Dir.resolve("util-2.0.jar")
        writeJar(
            v1Jar,
            mapOf(
                "META-INF/maven/com.acme/util/pom.properties" to "groupId=com.acme\nartifactId=util\nversion=1.0\n".toByteArray(),
                "com/acme/Util.class" to buildBenignClass("com/acme/Util"),
            ),
        )
        writeJar(
            v2Jar,
            mapOf(
                "META-INF/maven/com.acme/util/pom.properties" to "groupId=com.acme\nartifactId=util\nversion=2.0\n".toByteArray(),
                "com/acme/Util.class" to buildClinitExecAndEnvClass("com/acme/Util"),
            ),
        )

        val baseline = DependencyXrayScanner.scanDirectory(v1Dir)
        val baselineFile = tempDir.resolve("baseline.json")
        Files.writeString(baselineFile, baseline.toJson(), StandardCharsets.UTF_8)

        val (candReport, dirDiff) = XrayReportDiffer.diffAgainstDirectory(baselineFile, v2Dir)
        assertEquals(XrayCompleteness.COMPLETE_WITH_STATIC_LIMITATIONS, candReport.completeness)
        assertTrue(dirDiff.hasEscalation)
        val utilDiff = dirDiff.artifactDiffs.single { it.id == "com.acme:util" }
        assertTrue(utilDiff.isEscalated)
        assertTrue(JvmEffect.JVM_EFFECT_PROCESS_EXEC in utilDiff.addedEffects)
        assertTrue(JvmEffect.JVM_EFFECT_PROCESS_EXEC in utilDiff.addedClinitEffects)
        assertTrue(XrayRiskFlag.CLINIT_OS_SINK in utilDiff.addedRiskFlags)
        assertTrue("SECRET_TOKEN" in utilDiff.addedEnvVars)
        assertTrue(utilDiff.newWitnesses.any { it.category == XrayRiskFlag.CLINIT_OS_SINK.name })

        val jarBaseFile = tempDir.resolve("jar-base.json")
        Files.writeString(jarBaseFile, DependencyXrayScanner.scanJar(v1Jar).toJson(), StandardCharsets.UTF_8)
        val (_, jarDiff) = XrayReportDiffer.diffAgainstJar(jarBaseFile, v2Jar)
        assertTrue(jarDiff.hasEscalation)

        val rootfs = Files.createDirectories(tempDir.resolve("rootfs/app"))
        Files.copy(v1Jar, rootfs.resolve("util-1.0.jar"))
        val rootfsBaseFile = tempDir.resolve("rootfs-base.json")
        Files.writeString(rootfsBaseFile, DependencyXrayScanner.scanRootfsDir(tempDir.resolve("rootfs")).toJson(), StandardCharsets.UTF_8)
        val (_, sameRootfsDiff) = XrayReportDiffer.diffAgainstRootfsDir(rootfsBaseFile, tempDir.resolve("rootfs"))
        assertFalse(sameRootfsDiff.hasEscalation)
    }

    @Test
    fun `diffAgainstImage detects container posture escalations on OCI layout directories`() {
        val baseOci = writeOciLayoutDir(tempDir.resolve("oci-base"), user = "app", entrypoint = listOf("java", "-jar", "/app.jar"))
        val candOci = writeOciLayoutDir(tempDir.resolve("oci-cand"), user = "root", entrypoint = listOf("/bin/sh", "-c", "java -javaagent:/x.jar -jar /app.jar"))
        val baseJson = tempDir.resolve("oci-base.json")
        Files.writeString(baseJson, DependencyXrayScanner.scanImage(baseOci).toJson(), StandardCharsets.UTF_8)

        val (_, sameDiff) = XrayReportDiffer.diffAgainstImage(baseJson, baseOci)
        assertFalse(sameDiff.hasEscalation)

        val (_, escDiff) = XrayReportDiffer.diffAgainstImage(baseJson, candOci)
        assertTrue(escDiff.hasEscalation)
        val posture = requireNotNull(escDiff.imagePostureDiff)
        assertTrue(posture.runsAsRootEscalated)
        assertTrue(posture.shellWrappedEntrypointEscalated)
        assertTrue(posture.addedJvmFlags.any { it.contains("-javaagent:/x.jar") })
    }

    @Test
    fun `XrayReport codec rejects real 33 MiB files ASCII payloads and multi-byte UTF-8 payloads`() {
        val bigFile = tempDir.resolve("huge.json")
        Files.write(bigFile, ByteArray(33 * 1024 * 1024) { ' '.code.toByte() })
        val fileEx = assertThrows(SbobFailureException::class.java) { XrayReport.readJson(bigFile) }
        assertEquals(ExitCode.ERR_INVALID_INPUT, fileEx.exitCode)
        val asciiEx = assertThrows(SbobFailureException::class.java) { XrayReport.fromJson(" ".repeat(33 * 1024 * 1024)) }
        assertEquals(ExitCode.ERR_INVALID_INPUT, asciiEx.exitCode)
        val utf8Ex = assertThrows(SbobFailureException::class.java) { XrayReport.fromJson("\uD83D\uDE00".repeat(8_500_000)) }
        assertEquals(ExitCode.ERR_INVALID_INPUT, utf8Ex.exitCode)
    }

    private fun writeOciLayoutDir(
        root: Path,
        user: String,
        entrypoint: List<String>,
    ): Path {
        val blobsDir = Files.createDirectories(root.resolve("blobs/sha256"))
        val epJson = entrypoint.joinToString(",") { "\"$it\"" }
        val configBytes = """{"architecture":"amd64","os":"linux","config":{"User":"$user","Entrypoint":[$epJson]}}""".toByteArray(StandardCharsets.UTF_8)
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
        java.security.MessageDigest
            .getInstance("SHA-256")
            .digest(bytes)
            .joinToString("") { "%02x".format(it) }

    private fun buildBenignClass(internalName: String): ByteArray =
        ClassFile.of().build(ClassDesc.ofInternalName(internalName)) { cb ->
            cb.withFlags(ClassFile.ACC_PUBLIC)
            cb.withMethodBody("ping", ConstantDescs.MTD_void, ClassFile.ACC_PUBLIC) { it.return_() }
        }

    private fun buildClinitExecAndEnvClass(internalName: String): ByteArray =
        ClassFile.of().build(ClassDesc.ofInternalName(internalName)) { cb ->
            cb.withFlags(ClassFile.ACC_PUBLIC)
            cb.withMethodBody("<clinit>", ConstantDescs.MTD_void, ClassFile.ACC_STATIC) { code ->
                code.ldc(code.constantPool().stringEntry("SECRET_TOKEN"))
                code.invokestatic(
                    ClassDesc.ofInternalName("java/lang/System"),
                    "getenv",
                    MethodTypeDesc.ofDescriptor("(Ljava/lang/String;)Ljava/lang/String;"),
                )
                code.pop()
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
