package dev.mazewall.sbob.core

import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.JvmEffect
import dev.mazewall.sbob.schema.SbobFailureException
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

    @Test
    fun `diffAgainstFiles handles jars class dirs dedup missing paths divergence escalation and provenance drift`() {
        val jar1 = tempDir.resolve("a-1.0.jar")
        val jar2 = tempDir.resolve("b-1.0.jar")
        writeJar(
            jar1,
            mapOf(
                "META-INF/maven/com.f/a/pom.properties" to "groupId=com.f\nartifactId=a\nversion=1.0\n".toByteArray(),
                "com/f/Shared.class" to buildBenignClass("com/f/Shared"),
            ),
        )
        writeJar(
            jar2,
            mapOf(
                "META-INF/maven/com.f/b/pom.properties" to "groupId=com.f\nartifactId=b\nversion=1.0\n".toByteArray(),
                "com/f/Shared.class" to buildClinitExecAndEnvClass("com/f/Shared"),
            ),
        )
        val classesDir = Files.createDirectories(tempDir.resolve("cls/com/c"))
        Files.write(classesDir.resolve("Extra.class"), buildBenignClass("com/c/Extra"))

        val baseReport = DependencyXrayScanner.scanFiles(listOf(jar1, tempDir.resolve("cls")), "files-base")
        assertFalse(baseReport.analyzerVersion.isNullOrBlank())
        assertEquals(64, baseReport.catalogSha256?.length)
        val baseFile = tempDir.resolve("files-base.json")
        Files.writeString(baseFile, baseReport.toJson(), StandardCharsets.UTF_8)

        val (sameCand, sameDiff) = XrayReportDiffer.diffAgainstFiles(baseFile, listOf(jar1, jar1, tempDir.resolve("cls")), "files-base")
        assertFalse(sameDiff.hasEscalation)
        assertEquals(2, sameCand.artifacts.size)

        val driftBaseFile = tempDir.resolve("drift-base.json")
        Files.writeString(driftBaseFile, baseReport.copy(analyzerVersion = "0.0.1-old").toJson(), StandardCharsets.UTF_8)
        val (_, driftDiff) = XrayReportDiffer.diffAgainstFiles(driftBaseFile, listOf(jar1, tempDir.resolve("cls")), "files-base")
        assertFalse(driftDiff.hasEscalation)
        assertTrue(driftDiff.provenanceDiff?.hasDrift == true)

        val (divCand, divDiff) = XrayReportDiffer.diffAgainstFiles(baseFile, listOf(jar1, jar2, tempDir.resolve("cls")), "files-div")
        assertTrue(divCand.guaranteeGaps.any { it.code == XrayGuaranteeGapCode.DUPLICATE_CLASS_BYTECODE_DIVERGENCE })
        assertTrue(divDiff.hasEscalation)
        assertTrue(divDiff.addedGlobalGaps.any { it.code == XrayGuaranteeGapCode.DUPLICATE_CLASS_BYTECODE_DIVERGENCE })

        val (missingCand, missingDiff) = XrayReportDiffer.diffAgainstFiles(baseFile, listOf(jar1, tempDir.resolve("missing.jar")), "files-miss")
        assertEquals(XrayCompleteness.PARTIAL_UNVERIFIED, missingCand.completeness)
        assertTrue(missingDiff.hasEscalation)
    }
}
