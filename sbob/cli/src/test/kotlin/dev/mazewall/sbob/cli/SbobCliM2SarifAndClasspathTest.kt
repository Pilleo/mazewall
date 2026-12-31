package dev.mazewall.sbob.cli

import dev.mazewall.sbob.cli.internal.CliXrayTargetSupport
import dev.mazewall.sbob.schema.ExitCode
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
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

class SbobCliM2SarifAndClasspathTest {
    @TempDir
    lateinit var tempDir: Path

    @Test
    fun `xray supports format sarif sarif-out and documents new flags in help`() {
        val execJar =
            writeJar(
                tempDir.resolve("exec.jar"),
                mapOf(
                    "META-INF/maven/com.demo/exec/pom.properties" to "groupId=com.demo\nartifactId=exec\nversion=1.0\n".toByteArray(),
                    "com/demo/Exec.class" to processClass("com/demo/Exec"),
                ),
            )
        val sarifFile = tempDir.resolve("xray.sarif")
        val (code, out, err) = runCli("xray", "--jar", execJar.toString(), "--format", "sarif", "--sarif-out", sarifFile.toString())
        assertEquals(0, code, err)
        assertEquals(out.trim(), Files.readString(sarifFile, StandardCharsets.UTF_8).trim())

        val run =
            Json
                .parseToJsonElement(out)
                .jsonObject["runs"]!!
                .jsonArray[0]
                .jsonObject
        assertEquals(
            "mazewall-sbob-xray",
            run["tool"]!!
                .jsonObject["driver"]!!
                .jsonObject["name"]!!
                .jsonPrimitive.content,
        )
        val ruleIds = run["results"]!!.jsonArray.map { it.jsonObject["ruleId"]!!.jsonPrimitive.content }
        assertTrue("SBOB_XRAY_OS_EFFECT" in ruleIds, "Expected SBOB_XRAY_OS_EFFECT in $ruleIds")
        val notifIds =
            run["invocations"]!!
                .jsonArray[0]
                .jsonObject["toolExecutionNotifications"]!!
                .jsonArray
                .map {
                    it.jsonObject["descriptor"]!!
                        .jsonObject["id"]!!
                        .jsonPrimitive.content
                }
        assertTrue("SBOB_XRAY_STATIC_LIMITATIONS" in notifIds)

        val (_, _, badFmtErr) = runCli("xray", "--jar", execJar.toString(), "--format", "yaml")
        assertTrue(badFmtErr.contains("sarif"), "Expected sarif in format error: $badFmtErr")

        val (helpCode, helpOut, _) = runCli("xray", "--help")
        assertEquals(0, helpCode)
        assertTrue(helpOut.contains("--sarif-out") && helpOut.contains("--classpath-file") && helpOut.contains("sarif"))

        val (diffHelpCode, diffHelpOut, _) = runCli("xray-diff", "--help")
        assertEquals(0, diffHelpCode)
        assertTrue(diffHelpOut.contains("--classpath-file"))
    }

    @Test
    fun `xray classpath-file scans entries honors first subject comment and falls back to filename`() {
        val cleanJar = writeJar(tempDir.resolve("clean.jar"), mapOf("com/acme/Clean.class" to plainClass("com/acme/Clean")))
        val classesDir = Files.createDirectories(tempDir.resolve("classes/com/acme"))
        Files.write(classesDir.resolve("Runner.class"), processClass("com/acme/Runner"))
        val cpWithSubject =
            tempDir.resolve("runtime.cp").also {
                Files.writeString(
                    it,
                    "# comment\n# subject=my-app\u202E\n# subject=ignored-second\n\n$cleanJar\n${tempDir.resolve("classes")}\n",
                    StandardCharsets.UTF_8,
                )
            }
        val (code, out, err) = runCli("xray", "--classpath-file", cpWithSubject.toString(), "--format", "json")
        assertEquals(0, code, err)
        val json = Json.parseToJsonElement(out).jsonObject
        assertEquals("my-app", json["subjectName"]!!.jsonPrimitive.content)
        assertTrue(out.contains("JVM_EFFECT_PROCESS_EXEC"), "Expected exec effect from classes dir: $out")

        val cpFallback =
            tempDir.resolve("fallback.cp").also {
                Files.writeString(it, "# subject=   \n$cleanJar\n", StandardCharsets.UTF_8)
            }
        val (fbCode, fbOut, fbErr) = runCli("xray", "--classpath-file", cpFallback.toString(), "--format", "json")
        assertEquals(0, fbCode, fbErr)
        assertEquals(
            "fallback.cp",
            Json
                .parseToJsonElement(fbOut)
                .jsonObject["subjectName"]!!
                .jsonPrimitive.content,
        )
        assertFalse(fbOut.contains("JVM_EFFECT_PROCESS_EXEC"))
    }

    @Test
    fun `xray classpath-file fails closed on invalid inputs and collisions`() {
        val cleanJar = writeJar(tempDir.resolve("ok.jar"), mapOf("com/acme/Ok.class" to plainClass("com/acme/Ok")))
        val validCp = tempDir.resolve("valid.cp").also { Files.writeString(it, "$cleanJar\n", StandardCharsets.UTF_8) }
        val originalBytes = Files.readAllBytes(validCp)
        val symCp = Files.createSymbolicLink(tempDir.resolve("sym.cp"), validCp)
        val emptyCp = tempDir.resolve("empty.cp").also { Files.writeString(it, "# only comment\n\n", StandardCharsets.UTF_8) }
        val missingEntryCp = tempDir.resolve("missing-entry.cp").also { Files.writeString(it, "${tempDir.resolve("nope.jar")}\n", StandardCharsets.UTF_8) }
        val ctrlCp = tempDir.resolve("ctrl.cp").also { Files.writeString(it, "${cleanJar}\u0000bad\n", StandardCharsets.UTF_8) }
        val badUtf8Cp = tempDir.resolve("bad-utf8.cp").also { Files.write(it, byteArrayOf(0xC3.toByte(), 0x28)) }
        val oversizedCp =
            tempDir.resolve("big.cp").also {
                val content = "# " + "x".repeat(CliXrayTargetSupport.MAX_CLASSPATH_FILE_BYTES.toInt() + 1) + "\n$cleanJar\n"
                Files.writeString(it, content, StandardCharsets.UTF_8)
            }
        val tooManyEntriesCp =
            tempDir.resolve("many.cp").also {
                val lines = List(CliXrayTargetSupport.MAX_CLASSPATH_ENTRIES + 1) { cleanJar.toString() }.joinToString("\n")
                Files.writeString(it, lines, StandardCharsets.UTF_8)
            }

        val failingCases =
            listOf(
                listOf("xray", "--classpath-file", tempDir.resolve("missing.cp").toString()),
                listOf("xray", "--classpath-file", symCp.toString()),
                listOf("xray", "--classpath-file", emptyCp.toString()),
                listOf("xray", "--classpath-file", missingEntryCp.toString()),
                listOf("xray", "--classpath-file", ctrlCp.toString()),
                listOf("xray", "--classpath-file", badUtf8Cp.toString()),
                listOf("xray", "--classpath-file", oversizedCp.toString()),
                listOf("xray", "--classpath-file", tooManyEntriesCp.toString()),
                listOf("xray", "--classpath-file", validCp.toString(), "--output", validCp.toString()),
                listOf("xray", "--classpath-file", validCp.toString(), "--sarif-out", validCp.toString()),
            )
        for (args in failingCases) {
            assertEquals(ExitCode.ERR_INVALID_CONFIGURATION.code, runCli(args).first, "Expected exit 18 for $args")
        }
        assertTrue(originalBytes.contentEquals(Files.readAllBytes(validCp)))
    }

    @Test
    fun `xray-diff accepts classpath-file candidate and rejects collisions`() {
        val cleanJar = writeJar(tempDir.resolve("base-clean.jar"), mapOf("com/acme/Clean.class" to plainClass("com/acme/Clean")))
        val execJar = writeJar(tempDir.resolve("cand-exec.jar"), mapOf("com/acme/Exec.class" to processClass("com/acme/Exec")))
        val baseJson = tempDir.resolve("base.json")
        assertEquals(0, runCli("xray", "--jar", cleanJar.toString(), "--format", "json", "--output", baseJson.toString()).first)

        val candCp =
            tempDir.resolve("cand.cp").also {
                Files.writeString(it, "# subject=cand-cp\n$execJar\n", StandardCharsets.UTF_8)
            }
        val sarifOut = tempDir.resolve("diff.sarif")
        val (diffCode, _, diffErr) =
            runCli(
                "xray-diff",
                "--baseline",
                baseJson.toString(),
                "--classpath-file",
                candCp.toString(),
                "--sarif-out",
                sarifOut.toString(),
                "--fail-on-escalation",
            )
        assertEquals(ExitCode.ERR_UNBOUND_REFLECTION_OR_ESCAPE.code, diffCode, diffErr)
        assertTrue(Files.readString(sarifOut, StandardCharsets.UTF_8).contains("mazewall-sbob-xray-diff"))

        val (colCode, _, _) =
            runCli(
                "xray-diff",
                "--baseline",
                baseJson.toString(),
                "--classpath-file",
                candCp.toString(),
                "--output",
                candCp.toString(),
            )
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION.code, colCode)

        val execBytes = Files.readAllBytes(execJar)
        val (entryColCode, _, _) =
            runCli(
                "xray-diff",
                "--baseline",
                baseJson.toString(),
                "--classpath-file",
                candCp.toString(),
                "--sarif-out",
                execJar.toString(),
            )
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION.code, entryColCode)
        assertTrue(execBytes.contentEquals(Files.readAllBytes(execJar)))
    }

    @Test
    fun `xray classpath-file handles UTF-8 BOM rejects BiDi LS PS entry collisions dir and FIFO`() {
        val cleanJar = writeJar(tempDir.resolve("bom.jar"), mapOf("com/acme/Bom.class" to plainClass("com/acme/Bom")))
        val jarBytes = Files.readAllBytes(cleanJar)

        val bomCp =
            tempDir.resolve("bom.cp").also {
                val content = "\uFEFF# subject=bom-app\n$cleanJar\n"
                Files.writeString(it, content, StandardCharsets.UTF_8)
            }
        val (bomCode, bomOut, bomErr) = runCli("xray", "--classpath-file", bomCp.toString(), "--format", "json")
        assertEquals(0, bomCode, bomErr)
        assertEquals(
            "bom-app",
            Json
                .parseToJsonElement(bomOut)
                .jsonObject["subjectName"]!!
                .jsonPrimitive.content,
        )

        val (helpCode, helpOut, _) = runCli("xray", "--help")
        assertEquals(0, helpCode)
        assertTrue(helpOut.contains("relative to CWD"))

        val (entryColCode, _, _) = runCli("xray", "--classpath-file", bomCp.toString(), "--sarif-out", cleanJar.toString())
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION.code, entryColCode)
        assertTrue(jarBytes.contentEquals(Files.readAllBytes(cleanJar)))

        val bidiCp = tempDir.resolve("bidi.cp").also { Files.writeString(it, "$cleanJar\u202E\n", StandardCharsets.UTF_8) }
        val lsCp = tempDir.resolve("ls.cp").also { Files.writeString(it, "$cleanJar\u2028\n", StandardCharsets.UTF_8) }
        val psCp = tempDir.resolve("ps.cp").also { Files.writeString(it, "\u2029$cleanJar\n", StandardCharsets.UTF_8) }
        val dirCp = Files.createDirectories(tempDir.resolve("dir.cp"))
        for (bad in listOf(bidiCp, lsCp, psCp, dirCp)) {
            assertEquals(ExitCode.ERR_INVALID_CONFIGURATION.code, runCli("xray", "--classpath-file", bad.toString()).first, "Expected exit 18 for $bad")
        }

        val fifoPath = tempDir.resolve("fifo.cp")
        val mkfifoCreated =
            try {
                ProcessBuilder("mkfifo", fifoPath.toString()).start().waitFor() == 0 && Files.exists(fifoPath)
            } catch (_: Exception) {
                false
            }
        if (mkfifoCreated) {
            assertEquals(ExitCode.ERR_INVALID_CONFIGURATION.code, runCli("xray", "--classpath-file", fifoPath.toString()).first)
        }
    }

    private fun runCli(vararg args: String): Triple<Int, String, String> = runCli(args.toList())

    private fun runCli(args: List<String>): Triple<Int, String, String> {
        val outBuf = StringWriter()
        val errBuf = StringWriter()
        val code = SbobCli.execute(args, PrintWriter(outBuf, true), PrintWriter(errBuf, true))
        return Triple(code, outBuf.toString(), errBuf.toString())
    }

    private fun plainClass(internalName: String): ByteArray =
        ClassFile.of().build(ClassDesc.ofInternalName(internalName)) { cb ->
            cb.withFlags(ClassFile.ACC_PUBLIC)
            cb.withMethodBody("ok", ConstantDescs.MTD_void, ClassFile.ACC_PUBLIC) { it.return_() }
        }

    private fun processClass(internalName: String): ByteArray =
        ClassFile.of().build(ClassDesc.ofInternalName(internalName)) { cb ->
            cb.withFlags(ClassFile.ACC_PUBLIC)
            cb.withMethodBody("exec", ConstantDescs.MTD_void, ClassFile.ACC_PUBLIC) { code ->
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
    ): Path {
        val out = ByteArrayOutputStream()
        ZipOutputStream(out).use { zos ->
            for ((name, data) in entries.toSortedMap()) {
                zos.putNextEntry(ZipEntry(name))
                zos.write(data)
                zos.closeEntry()
            }
        }
        Files.write(dest, out.toByteArray())
        return dest
    }
}
