package dev.mazewall.sbob.cli

import dev.mazewall.sbob.cli.internal.CliFileIoSupport
import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.SbobFailureException
import dev.mazewall.sbob.schema.SbobSealManifest
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.PrintWriter
import java.io.StringWriter
import java.lang.classfile.ClassFile
import java.lang.constant.ClassDesc
import java.lang.constant.ConstantDescs
import java.lang.constant.MethodTypeDesc
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream

class SbobCliHardeningTest {
    @Test
    fun `CliArgsParser rejects unknown inapplicable duplicate empty flag-swallowing and invalid switch values`() {
        val (leadHelpCode, leadHelpOut, _) = runCli(listOf("--help"))
        assertEquals(0, leadHelpCode)
        assertTrue(leadHelpOut.contains("Usage: sbob"))
        assertTrue(leadHelpOut.contains("--dependency-jar"))
        assertTrue(leadHelpOut.contains("--reference-date"))
        assertTrue(leadHelpOut.contains("--embed-framework-properties"))

        val (shortHelpCode, shortHelpOut, _) = runCli(listOf("-h"))
        assertEquals(0, shortHelpCode)
        assertTrue(shortHelpOut.contains("Usage: sbob"))

        val badInvocations =
            listOf(
                listOf("diff", "--baseline", "a", "--candidate", "b", "--fail-on-escaltion"),
                listOf("reconcile", "--sink-sites", "a", "--trace", "b", "--fail-on-escap"),
                listOf("seal-jar", "--input-jar", "a", "--output-jar", "b", "--assert-vendr"),
                listOf("verify-digest", "--classpath-dir", "d", "--require-readonly-munt"),
                listOf("generate", "--jar", "a", "--output-dir", "b", "--waiver", "w.yaml"),
                listOf("generate", "--jar", "a", "--output-dir", "b", "--min-coverage", "50"),
                listOf("reconcile", "--sink-sites", "a", "--trace", "b", "--min-coverage", "90", "--min-coverage", "0"),
                listOf("diff", "--baseline", "a", "--candidate", "b", "--fail-on-escalation", "--fail-on-escalation=false"),
                listOf("diff", "--baseline", "a", "--candidate", "b", "--fail-on-escalation=yes"),
                listOf("diff", "--baseline", "a", "--candidate", "b", "--fail-on-escalation=1"),
                listOf("diff", "--baseline", "a", "--candidate", "b", "--fail-on-escalation=tru"),
                listOf("generate", "--jar=", "--output-dir", "b"),
                listOf("seal-native", "--input-binary", "b", "--sbob-dir=", "--output-binary", "o"),
                listOf("generate", "--=foo", "--output-dir", "b"),
                listOf("generate", "--jar", "--fail-on-escalation", "--output-dir", "b"),
            )
        for (args in badInvocations) {
            val (code, _, err) = runCli(args)
            assertEquals(ExitCode.ERR_INVALID_CONFIGURATION.code, code, "Expected exit 18 for $args, got err=$err")
        }
    }

    @Test
    fun `SignatureAttacher validates Sigstore JSON refuses overwrite protects in-place JAR and rejects symlinks`(
        @TempDir tmp: Path,
    ) {
        val rawJar = buildPlainJar(tmp.resolve("sig-app.jar"))
        val sealedJar = tmp.resolve("sig-sealed.jar")
        assertEquals(0, runCli(listOf("seal-jar", "--input-jar", rawJar.toString(), "--output-jar", sealedJar.toString())).first)

        val garbageBundle = Files.writeString(tmp.resolve("garbage.sig"), "not-json-at-all", StandardCharsets.UTF_8)
        val outJar = tmp.resolve("signed.jar")
        val (garbageCode, _, _) =
            runCli(
                listOf("attach-signature", "--input-jar", sealedJar.toString(), "--sigstore-bundle", garbageBundle.toString(), "--output-jar", outJar.toString()),
            )
        assertEquals(ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED.code, garbageCode)
        assertFalse(Files.exists(outJar))

        val arrayBundle = Files.writeString(tmp.resolve("arr.sig"), "[]", StandardCharsets.UTF_8)
        val (arrCode, _, _) =
            runCli(
                listOf("attach-signature", "--input-jar", sealedJar.toString(), "--sigstore-bundle", arrayBundle.toString(), "--output-jar", outJar.toString()),
            )
        assertEquals(ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED.code, arrCode)

        val inPlaceCopy = tmp.resolve("inplace.jar")
        Files.copy(sealedJar, inPlaceCopy)
        val beforeBytes = Files.readAllBytes(inPlaceCopy)
        val (failInPlace, _, _) =
            runCli(
                listOf("attach-signature", "--input-jar", inPlaceCopy.toString(), "--sigstore-bundle", garbageBundle.toString(), "--output-jar", inPlaceCopy.toString()),
            )
        assertEquals(ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED.code, failInPlace)
        assertEquals(beforeBytes.toList(), Files.readAllBytes(inPlaceCopy).toList())

        val validBundle = Files.writeString(tmp.resolve("valid.sigstore.json"), """{"mediaType":"sigstore"}""", StandardCharsets.UTF_8)
        val (okCode, _, okErr) =
            runCli(
                listOf("attach-signature", "--input-jar", inPlaceCopy.toString(), "--sigstore-bundle", validBundle.toString(), "--output-jar", inPlaceCopy.toString()),
            )
        assertEquals(0, okCode, okErr)

        val (overwriteCode, _, _) =
            runCli(
                listOf("attach-signature", "--input-jar", inPlaceCopy.toString(), "--sigstore-bundle", validBundle.toString(), "--output-jar", outJar.toString()),
            )
        assertEquals(ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED.code, overwriteCode)

        val symBundle = Files.createSymbolicLink(tmp.resolve("sym.sig"), validBundle)
        val (symCode, _, _) =
            runCli(
                listOf("attach-signature", "--input-jar", sealedJar.toString(), "--sigstore-bundle", symBundle.toString(), "--output-jar", outJar.toString()),
            )
        assertEquals(ExitCode.ERR_INVALID_INPUT.code, symCode)
    }

    @Test
    fun `enforces mutual exclusion quotes jlink maps IO errors and rejects silent coercions`(
        @TempDir tmp: Path,
    ) {
        val rawJar = buildPlainJar(tmp.resolve("plain.jar"))
        val sealedJar = tmp.resolve("plain-sealed.jar")
        assertEquals(0, runCli(listOf("seal-jar", "--input-jar", rawJar.toString(), "--output-jar", sealedJar.toString())).first)

        val (quotedCode, quotedOut, quotedErr) =
            runCli(listOf("print-jlink", "--jar", sealedJar.toString(), "--jlink-output", "/opt/my'jre \$(id)"))
        assertEquals(0, quotedCode, quotedErr)
        assertTrue(quotedOut.contains("--output '/opt/my'\\''jre \$(id)'"), "Unexpected jlink output: $quotedOut")

        val badYaml =
            Files.writeString(
                tmp.resolve("bad-mod.yaml"),
                Files.readString(extractSbobJvm(sealedJar), StandardCharsets.UTF_8).replace("java.base", "java.base;id"),
                StandardCharsets.UTF_8,
            )
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION.code, runCli(listOf("print-jlink", "--sbob-jvm", badYaml.toString())).first)

        val conflictingCalls =
            listOf(
                listOf("generate", "--jar", rawJar.toString(), "--classpath-dir", tmp.toString(), "--output-dir", tmp.resolve("o").toString()),
                listOf("generate", "--jar", rawJar.toString(), "--dependency-jar", rawJar.toString(), "--output-dir", tmp.resolve("o").toString()),
                listOf("generate", "--jar", rawJar.toString(), "--entry-class", "a.A", "--start-class", "b.B", "--output-dir", tmp.resolve("o").toString()),
                listOf("print-jlink", "--jar", sealedJar.toString(), "--sbob-jvm", badYaml.toString()),
                listOf("print-jlink", "--sbob-jvm", badYaml.toString(), "--adapter-jar", rawJar.toString()),
                listOf("reconcile", "--sink-sites", badYaml.toString(), "--jar", rawJar.toString(), "--trace", badYaml.toString()),
                listOf("reconcile", "--sink-sites", badYaml.toString(), "--trace", badYaml.toString(), "--profile-doc", badYaml.toString()),
                listOf("verify-digest", "--jar", sealedJar.toString(), "--require-readonly-mount"),
                listOf("verify-digest", "--jar", sealedJar.toString(), "--detached-seal", badYaml.toString()),
                listOf("seal-native", "--input-binary", rawJar.toString(), "--sbob-dir", tmp.toString(), "--dependency-jar", rawJar.toString(), "--output-binary", tmp.resolve("x").toString()),
                listOf("generate", "--jar", rawJar.toString(), "--embed-framework-properties=flase", "--output-dir", tmp.resolve("o").toString()),
                listOf("generate", "--jar", rawJar.toString(), "--embed-framework-properties=0", "--output-dir", tmp.resolve("o").toString()),
            )
        for (args in conflictingCalls) {
            assertEquals(ExitCode.ERR_INVALID_CONFIGURATION.code, runCli(args).first, "Expected exit 18 for $args")
        }

        val corruptZip = Files.writeString(tmp.resolve("corrupt.jar"), "not-a-zip", StandardCharsets.UTF_8)
        val (zipCode, _, zipErr) = runCli(listOf("print-jlink", "--jar", corruptZip.toString()))
        assertTrue(zipCode == ExitCode.ERR_INVALID_INPUT.code || zipCode == ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED.code, "zipCode=$zipCode err=$zipErr")

        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, assertThrows(SbobFailureException::class.java) { CliFileIoSupport.parseSourceDateEpoch("abc") }.exitCode)
        assertEquals(
            ExitCode.ERR_INVALID_CONFIGURATION,
            assertThrows(SbobFailureException::class.java) { CliFileIoSupport.parseSourceDateEpoch("9999999999999999999") }.exitCode,
        )

        val (benchCode, benchOut, benchErr) = runCli(listOf("benchmark-graalvm", "--jar", rawJar.toString()))
        assertEquals(0, benchCode, benchErr)
        assertTrue(benchOut.trimStart().startsWith("{"))
        assertTrue(benchErr.contains("self-benchmark"))
    }

    private fun extractSbobJvm(sealedJar: Path): Path {
        val out = sealedJar.resolveSibling("extracted-sbob-jvm.yaml")
        java.util.zip.ZipFile(sealedJar.toFile()).use { zf ->
            val entry = checkNotNull(zf.getEntry(SbobSealManifest.PATH_JVM_YAML))
            Files.write(out, zf.getInputStream(entry).use { it.readAllBytes() })
        }
        return out
    }

    private fun runCli(args: List<String>): Triple<Int, String, String> {
        val outBuf = StringWriter()
        val errBuf = StringWriter()
        val code = SbobCli.execute(args, PrintWriter(outBuf, true), PrintWriter(errBuf, true))
        return Triple(code, outBuf.toString(), errBuf.toString())
    }

    private fun buildPlainJar(dest: Path): Path {
        val bytes =
            ClassFile.of().build(ClassDesc.of("com.acme.harden.App")) { cb ->
                cb.withVersion(69, 0)
                cb.withFlags(ClassFile.ACC_PUBLIC)
                cb.withSuperclass(ConstantDescs.CD_Object)
                cb.withMethodBody("main", MethodTypeDesc.ofDescriptor("([Ljava/lang/String;)V"), ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC) { code ->
                    code.return_()
                }
            }
        val manifest = "Manifest-Version: 1.0\r\nMain-Class: com.acme.harden.App\r\n\r\n".toByteArray(StandardCharsets.UTF_8)
        JarOutputStream(Files.newOutputStream(dest)).use { jos ->
            jos.putNextEntry(JarEntry("META-INF/MANIFEST.MF"))
            jos.write(manifest)
            jos.closeEntry()
            jos.putNextEntry(JarEntry("com/acme/harden/App.class"))
            jos.write(bytes)
            jos.closeEntry()
        }
        return dest
    }
}
