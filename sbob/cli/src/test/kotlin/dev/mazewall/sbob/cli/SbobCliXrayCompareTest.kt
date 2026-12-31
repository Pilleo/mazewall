package dev.mazewall.sbob.cli

import dev.mazewall.sbob.core.XrayCompleteness
import dev.mazewall.sbob.core.XrayReport
import dev.mazewall.sbob.schema.ExitCode
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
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
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

class SbobCliXrayCompareTest {
    @TempDir
    lateinit var tempDir: Path

    @Test
    fun `xray-compare supports jars reports mixed inputs extra-sinks and multi-outputs`() {
        val benignJar = tempDir.resolve("benign.jar")
        val execJar = tempDir.resolve("exec.jar")
        val customJar = tempDir.resolve("custom.jar")
        writeJar(
            benignJar,
            mapOf(
                "META-INF/maven/com.demo/benign/pom.properties" to "groupId=com.demo\nartifactId=benign\nversion=1.0\n".toByteArray(),
                "com/demo/Benign.class" to benignClass("com/demo/Benign"),
            ),
        )
        writeJar(
            execJar,
            mapOf(
                "META-INF/maven/com.demo/exec/pom.properties" to "groupId=com.demo\nartifactId=exec\nversion=1.0\n".toByteArray(),
                "com/demo/Exec.class" to execClass("com/demo/Exec"),
            ),
        )
        writeJar(
            customJar,
            mapOf(
                "META-INF/maven/com.demo/custom/pom.properties" to "groupId=com.demo\nartifactId=custom\nversion=1.0\n".toByteArray(),
                "com/vendor/CustomSink.class" to benignClass("com/vendor/CustomSink"),
                "com/demo/Caller.class" to callerClass("com/demo/Caller", "com/vendor/CustomSink", "ping"),
            ),
        )
        val extraSinks =
            Files.writeString(
                tempDir.resolve("extra-sinks.tsv"),
                "EXACT\tcom/vendor/CustomSink#ping()V\tNET_CONNECT_TCP\n",
            )

        val (jarCode, jarOut, jarErr) =
            runCli(
                "xray-compare",
                "--jar",
                benignJar.toString(),
                "--jar",
                execJar.toString(),
                "--jar",
                customJar.toString(),
                "--extra-sinks",
                extraSinks.toString(),
                "--format",
                "json",
                "--max-witnesses",
                "2",
                "--target-jdk-home",
                System.getProperty("java.home"),
            )
        assertEquals(0, jarCode, jarErr)
        assertTrue(jarOut.contains("\"JVM_EFFECT_PROCESS_EXEC\""))
        assertTrue(jarOut.contains("\"JVM_EFFECT_NET_CONNECT_TCP\""))
        assertTrue(jarOut.contains("\"uniqueToCandidateIndex\":1"))
        assertTrue(jarOut.contains("\"uniqueToCandidateIndex\":2"))

        val reportA = tempDir.resolve("a.json")
        val reportB = tempDir.resolve("b.json")
        assertEquals(0, runCli("xray", "--jar", benignJar.toString(), "--format", "json", "--output", reportA.toString()).first)
        assertEquals(0, runCli("xray", "--jar", execJar.toString(), "--format", "json", "--output", reportB.toString()).first)

        val (repCode, repOut, repErr) =
            runCli("xray-compare", "--report", reportA.toString(), "--report", reportB.toString(), "--format", "md")
        assertEquals(0, repCode, repErr)
        assertTrue(repOut.contains("# SBoB X-Ray Comparison"))
        assertTrue(repOut.contains("JVM_EFFECT_PROCESS_EXEC"))

        val outDir = tempDir.resolve("cmp-out")
        val primaryOut = outDir.resolve("primary.txt")
        val jsonOut = outDir.resolve("cmp.json")
        val mdOut = outDir.resolve("cmp.md")
        val textOut = outDir.resolve("cmp.txt")
        val (mixCode, mixOut, mixErr) =
            runCli(
                "xray-compare",
                "--jar",
                execJar.toString(),
                "--report",
                reportA.toString(),
                "--output",
                primaryOut.toString(),
                "--json-out",
                jsonOut.toString(),
                "--markdown-out",
                mdOut.toString(),
                "--text-out",
                textOut.toString(),
            )
        assertEquals(0, mixCode, mixErr)
        assertTrue(mixOut.contains("SBoB X-Ray Comparison (2 candidates)"))
        assertTrue(Files.readString(primaryOut).contains("CAPABILITY MATRIX"))
        assertTrue(Files.readString(jsonOut).contains("\"JVM_EFFECT_PROCESS_EXEC\""))
        assertTrue(Files.readString(mdOut).contains("## Capability Matrix"))
        assertTrue(Files.readString(textOut).contains("JVM_EFFECT_PROCESS_EXEC"))
    }

    @Test
    fun `xray-compare enforces minimum inputs symlink checks output conflicts and single-jar limits`() {
        val jar = tempDir.resolve("one.jar")
        writeJar(jar, mapOf("com/demo/One.class" to benignClass("com/demo/One")))
        val report = tempDir.resolve("one.json")
        assertEquals(0, runCli("xray", "--jar", jar.toString(), "--format", "json", "--output", report.toString()).first)

        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION.code, runCli("xray-compare").first)
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION.code, runCli("xray-compare", "--jar", jar.toString()).first)
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION.code, runCli("xray-compare", "--report", report.toString()).first)
        assertEquals(
            0,
            runCli("xray-compare", "--report", report.toString(), "--report", report.toString(), "--format", "html").first,
        )
        assertEquals(
            ExitCode.ERR_INVALID_CONFIGURATION.code,
            runCli("xray-compare", "--report", report.toString(), "--report", report.toString(), "--format", "sarif").first,
        )

        val dupOut = tempDir.resolve("dup.json")
        assertEquals(
            ExitCode.ERR_INVALID_CONFIGURATION.code,
            runCli(
                "xray-compare",
                "--report",
                report.toString(),
                "--report",
                report.toString(),
                "--output",
                dupOut.toString(),
                "--json-out",
                dupOut.toString(),
            ).first,
        )
        assertEquals(
            ExitCode.ERR_INVALID_CONFIGURATION.code,
            runCli("xray-compare", "--report", report.toString(), "--jar", jar.toString(), "--output", report.toString()).first,
        )
        assertEquals(
            ExitCode.ERR_INVALID_CONFIGURATION.code,
            runCli("xray-compare", "--report", report.toString(), "--jar", jar.toString(), "--output", jar.toString()).first,
        )

        val symReport = Files.createSymbolicLink(tempDir.resolve("sym-report.json"), report)
        val dirAsReport = Files.createDirectories(tempDir.resolve("dir-report"))
        val symDir = Files.createSymbolicLink(tempDir.resolve("sym-dir"), dirAsReport)
        for (bad in listOf(symReport, dirAsReport, symDir.resolve("r.json"))) {
            assertEquals(
                ExitCode.ERR_INVALID_CONFIGURATION.code,
                runCli("xray-compare", "--report", bad.toString(), "--report", report.toString()).first,
                "Expected exit 18 for --report $bad",
            )
        }
        val symOut = Files.createSymbolicLink(tempDir.resolve("sym-out.json"), report)
        assertEquals(
            ExitCode.ERR_INVALID_CONFIGURATION.code,
            runCli("xray-compare", "--report", report.toString(), "--report", report.toString(), "--json-out", symOut.toString()).first,
        )

        val badUtf8 = tempDir.resolve("bad-utf8.json")
        Files.write(badUtf8, byteArrayOf(0xFF.toByte(), 0xFE.toByte()))
        assertEquals(
            ExitCode.ERR_INVALID_INPUT.code,
            runCli("xray-compare", "--report", badUtf8.toString(), "--report", report.toString()).first,
        )
        assertEquals(
            ExitCode.ERR_INVALID_INPUT.code,
            runCli("xray-compare", "--report", tempDir.resolve("missing.json").toString(), "--report", report.toString()).first,
        )

        val realSinks = Files.writeString(tempDir.resolve("sinks.tsv"), "")
        val symSinks = Files.createSymbolicLink(tempDir.resolve("sym-sinks.tsv"), realSinks)
        assertEquals(
            ExitCode.ERR_INVALID_CONFIGURATION.code,
            runCli("xray-compare", "--jar", jar.toString(), "--jar", jar.toString(), "--extra-sinks", symSinks.toString()).first,
        )

        val (xrayDupJarCode, _, xrayDupJarErr) = runCli("xray", "--jar", jar.toString(), "--jar", jar.toString())
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION.code, xrayDupJarCode)
        assertTrue(xrayDupJarErr.contains("Duplicate flag '--jar'"))

        val (diffDupJarCode, _, _) = runCli("xray-diff", "--baseline", report.toString(), "--jar", jar.toString(), "--jar", jar.toString())
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION.code, diffDupJarCode)

        val (helpCode, helpOut, _) = runCli("--help")
        assertEquals(0, helpCode)
        for (token in listOf("xray-compare", "--entry-class", "--app-package", "--extra-sinks", "--policy", "--report")) {
            assertTrue(helpOut.contains(token), "Missing $token in --help")
        }
    }

    @Test
    fun `xray-compare gates partial scanned jars after writing multi-outputs but allows partial json reports`() {
        val cleanJar = tempDir.resolve("clean.jar")
        val partialJar = tempDir.resolve("partial.jar")
        writeJar(cleanJar, mapOf("com/demo/Clean.class" to benignClass("com/demo/Clean")))
        writeJar(
            partialJar,
            mapOf(
                "com/demo/Good.class" to benignClass("com/demo/Good"),
                "com/demo/Broken.class" to byteArrayOf(0xCA.toByte(), 0xFE.toByte(), 0xBA.toByte(), 0xBE.toByte(), 0x00),
            ),
        )
        val outDir = tempDir.resolve("partial-out")
        val jsonOut = outDir.resolve("cmp.json")
        val mdOut = outDir.resolve("cmp.md")
        val textOut = outDir.resolve("cmp.txt")
        val (partialCode, _, partialErr) =
            runCli(
                "xray-compare",
                "--jar",
                cleanJar.toString(),
                "--jar",
                partialJar.toString(),
                "--json-out",
                jsonOut.toString(),
                "--markdown-out",
                mdOut.toString(),
                "--text-out",
                textOut.toString(),
            )
        assertEquals(ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED.code, partialCode)
        assertTrue(partialErr.contains("PARTIAL_UNVERIFIED"))
        assertTrue(Files.readString(jsonOut).contains("PARTIAL_UNVERIFIED"))
        assertTrue(Files.readString(mdOut).contains("PARTIAL_UNVERIFIED"))
        assertTrue(Files.readString(textOut).contains("PARTIAL_UNVERIFIED"))

        val (allowCode, allowOut, allowErr) =
            runCli("xray-compare", "--jar", cleanJar.toString(), "--jar", partialJar.toString(), "--allow-partial")
        assertEquals(0, allowCode, allowErr)
        assertTrue(allowOut.contains("PARTIAL_UNVERIFIED"))

        val partialReport = tempDir.resolve("partial-report.json")
        val cleanReport = tempDir.resolve("clean-report.json")
        val loadedPartial =
            XrayReport(
                subjectName = "partial-snapshot",
                completeness = XrayCompleteness.PARTIAL_UNVERIFIED,
            )
        Files.writeString(partialReport, loadedPartial.toJson(), StandardCharsets.UTF_8)
        assertEquals(0, runCli("xray", "--jar", cleanJar.toString(), "--format", "json", "--output", cleanReport.toString()).first)
        val (repCode, repOut, repErr) =
            runCli("xray-compare", "--report", cleanReport.toString(), "--report", partialReport.toString())
        assertEquals(0, repCode, repErr)
        assertTrue(repOut.contains("PARTIAL_UNVERIFIED"))

        val sinksContent = "# extra sinks\n"
        val sinksFile = Files.writeString(tempDir.resolve("cmp-sinks.tsv"), sinksContent)
        for (outFlag in listOf("--output", "--json-out", "--markdown-out", "--text-out")) {
            val (colCode, _, colErr) =
                runCli(
                    "xray-compare",
                    "--jar",
                    cleanJar.toString(),
                    "--jar",
                    cleanJar.toString(),
                    "--extra-sinks",
                    sinksFile.toString(),
                    outFlag,
                    sinksFile.toString(),
                )
            assertEquals(
                ExitCode.ERR_INVALID_CONFIGURATION.code,
                colCode,
                "Expected exit 18 for xray-compare $outFlag colliding with --extra-sinks: $colErr",
            )
            assertEquals(sinksContent, Files.readString(sinksFile))
        }

        val ansiPartialJar = tempDir.resolve("bad\u001B[31m\u202E.jar")
        writeJar(
            ansiPartialJar,
            mapOf(
                "com/demo/Good.class" to benignClass("com/demo/Good"),
                "com/demo/Broken.class" to byteArrayOf(0xCA.toByte(), 0xFE.toByte(), 0xBA.toByte(), 0xBE.toByte(), 0x00),
            ),
        )
        val (ansiCode, _, ansiErr) =
            runCli("xray-compare", "--jar", cleanJar.toString(), "--jar", ansiPartialJar.toString())
        assertEquals(ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED.code, ansiCode)
        assertFalse(ansiErr.contains("\u001B"))
        assertFalse(ansiErr.contains('\u202E'))
    }

    private fun runCli(vararg args: String): Triple<Int, String, String> {
        val out = StringWriter()
        val err = StringWriter()
        val code = SbobCli.execute(args.toList(), PrintWriter(out, true), PrintWriter(err, true))
        return Triple(code, out.toString(), err.toString())
    }

    private fun benignClass(internalName: String): ByteArray =
        ClassFile.of().build(ClassDesc.ofInternalName(internalName)) { cb ->
            cb.withFlags(ClassFile.ACC_PUBLIC)
            cb.withMethodBody("<init>", ConstantDescs.MTD_void, ClassFile.ACC_PUBLIC) { code ->
                code.aload(0)
                code.invokespecial(ConstantDescs.CD_Object, "<init>", ConstantDescs.MTD_void)
                code.return_()
            }
            cb.withMethodBody("ping", ConstantDescs.MTD_void, ClassFile.ACC_PUBLIC) { it.return_() }
        }

    private fun callerClass(
        internalName: String,
        targetOwner: String,
        targetMethod: String,
    ): ByteArray =
        ClassFile.of().build(ClassDesc.ofInternalName(internalName)) { cb ->
            cb.withFlags(ClassFile.ACC_PUBLIC)
            cb.withMethodBody("call", ConstantDescs.MTD_void, ClassFile.ACC_PUBLIC) { code ->
                code.new_(ClassDesc.ofInternalName(targetOwner))
                code.dup()
                code.invokespecial(ClassDesc.ofInternalName(targetOwner), "<init>", ConstantDescs.MTD_void)
                code.invokevirtual(ClassDesc.ofInternalName(targetOwner), targetMethod, ConstantDescs.MTD_void)
                code.return_()
            }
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
