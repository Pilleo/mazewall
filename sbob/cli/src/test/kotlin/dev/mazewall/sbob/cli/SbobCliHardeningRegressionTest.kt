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
import java.nio.file.attribute.PosixFilePermissions
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream
import java.util.zip.CRC32
import java.util.zip.ZipEntry
import java.util.zip.ZipFile

class SbobCliHardeningRegressionTest {
    @Test
    fun `atomic writers produce 0644 permissions even when replacing 0600 files`(
        @TempDir tmp: Path,
    ) {
        val textTarget = tmp.resolve("report.txt")
        Files.writeString(textTarget, "old", StandardCharsets.UTF_8)
        Files.setPosixFilePermissions(textTarget, PosixFilePermissions.fromString("rw-------"))
        CliFileIoSupport.writeTextAtomicallyNoSymlink(textTarget, "new", "test report")
        assertEquals("rw-r--r--", PosixFilePermissions.toString(Files.getPosixFilePermissions(textTarget)))
        assertEquals("new", Files.readString(textTarget, StandardCharsets.UTF_8))

        val rawJar = buildJarWithNestedStoredJar(tmp.resolve("nested-app.jar"))
        val sealedJar = tmp.resolve("nested-sealed.jar")
        assertEquals(0, runCli(listOf("seal-jar", "--input-jar", rawJar.toString(), "--output-jar", sealedJar.toString())).first)

        val bundle = Files.writeString(tmp.resolve("bundle.sigstore.json"), """{"mediaType":"sigstore"}""", StandardCharsets.UTF_8)
        val signedJar = tmp.resolve("signed.jar")
        Files.writeString(signedJar, "placeholder", StandardCharsets.UTF_8)
        Files.setPosixFilePermissions(signedJar, PosixFilePermissions.fromString("rw-------"))
        val (attachCode, _, attachErr) =
            runCli(
                listOf("attach-signature", "--input-jar", sealedJar.toString(), "--sigstore-bundle", bundle.toString(), "--output-jar", signedJar.toString()),
            )
        assertEquals(0, attachCode, attachErr)
        assertEquals("rw-r--r--", PosixFilePermissions.toString(Files.getPosixFilePermissions(signedJar)))

        ZipFile(signedJar.toFile()).use { zf ->
            val nested = checkNotNull(zf.getEntry("BOOT-INF/lib/dep.jar"))
            assertEquals(ZipEntry.STORED, nested.method)
            assertTrue(zf.getEntry(SbobSealManifest.PATH_SEAL_SIGNATURE) != null)
        }
        assertEquals(0, runCli(listOf("verify-digest", "--jar", signedJar.toString())).first)

        val outDir = Files.createDirectories(tmp.resolve("dir-target"))
        val (dirCode, _, _) =
            runCli(
                listOf("attach-signature", "--input-jar", sealedJar.toString(), "--sigstore-bundle", bundle.toString(), "--output-jar", outDir.toString()),
            )
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION.code, dirCode)
    }

    @Test
    fun `rejects unused generator flags layout mismatches signed epoch and write-before-validate`(
        @TempDir tmp: Path,
    ) {
        val (helpCode, helpOut, _) = runCli(listOf("--help"))
        assertEquals(0, helpCode)
        assertTrue(helpOut.contains("Shared generator options") && helpOut.contains("print-jlink"))

        assertEquals(
            ExitCode.ERR_INVALID_CONFIGURATION,
            assertThrows(SbobFailureException::class.java) { CliFileIoSupport.parseSourceDateEpoch("-1") }.exitCode,
        )
        assertEquals(
            ExitCode.ERR_INVALID_CONFIGURATION,
            assertThrows(SbobFailureException::class.java) { CliFileIoSupport.parseSourceDateEpoch("+100") }.exitCode,
        )

        val rawJar = buildJarWithNestedStoredJar(tmp.resolve("flags.jar"))
        val waivers = Files.writeString(tmp.resolve("w.yaml"), "waivers: []\n", StandardCharsets.UTF_8)
        val classesDir = Files.createDirectories(tmp.resolve("classes"))
        val badCalls =
            listOf(
                listOf(
                    "seal-native",
                    "--input-binary",
                    rawJar.toString(),
                    "--sbob-dir",
                    tmp.toString(),
                    "--waivers",
                    waivers.toString(),
                    "--output-binary",
                    tmp.resolve("out").toString(),
                ),
                listOf(
                    "seal-native",
                    "--input-binary",
                    rawJar.toString(),
                    "--classes-dir",
                    classesDir.toString(),
                    "--entry-class",
                    "a.A",
                    "--packaging-layout",
                    "fat-jar",
                    "--output-binary",
                    tmp.resolve("out").toString(),
                ),
                listOf(
                    "seal-jar",
                    "--input-jar",
                    rawJar.toString(),
                    "--output-jar",
                    tmp.resolve("s.jar").toString(),
                    "--packaging-layout",
                    "native-binary",
                ),
            )
        for (args in badCalls) {
            val (code, _, err) = runCli(args)
            assertEquals(ExitCode.ERR_INVALID_CONFIGURATION.code, code, "Expected exit 18 for $args, err=$err")
        }

        val sinkSitesPath = tmp.resolve("sink-sites.json")
        val (_, _, explainErr) =
            runCli(listOf("explain", "--jar", rawJar.toString(), "--sink-sites-out", sinkSitesPath.toString()))
        assertTrue(Files.isRegularFile(sinkSitesPath), "Failed to create sink-sites.json: $explainErr")

        val badTrace = Files.writeString(tmp.resolve("bad-trace.json"), "{not-valid-json", StandardCharsets.UTF_8)
        val (sinkFlagCode, _, sinkFlagErr) =
            runCli(
                listOf("reconcile", "--sink-sites", sinkSitesPath.toString(), "--trace", badTrace.toString(), "--waivers", waivers.toString()),
            )
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION.code, sinkFlagCode, sinkFlagErr)

        val sitesOut = tmp.resolve("should-not-exist-sites.json")
        val reportOut = tmp.resolve("should-not-exist-report.txt")
        val draftOut = tmp.resolve("should-not-exist-draft.yaml")
        val (badTraceCode, _, _) =
            runCli(
                listOf(
                    "reconcile",
                    "--sink-sites",
                    sinkSitesPath.toString(),
                    "--trace",
                    badTrace.toString(),
                    "--profile-name",
                    "orders-app",
                    "--sink-sites-out",
                    sitesOut.toString(),
                    "--admission-draft-out",
                    draftOut.toString(),
                    "--output",
                    reportOut.toString(),
                ),
            )
        assertTrue(badTraceCode != 0)
        assertFalse(Files.exists(sitesOut))
        assertFalse(Files.exists(draftOut))
        assertFalse(Files.exists(reportOut))
    }

    @Test
    fun `enforces jar layout rules rejects false disallowed switches and validates each popped dot-dot segment`(
        @TempDir tmp: Path,
    ) {
        val rawJar = buildJarWithNestedStoredJar(tmp.resolve("layout-app.jar"))
        val extractedSealedJar = tmp.resolve("extracted-sealed.jar")
        val (extCode, _, extErr) =
            runCli(
                listOf(
                    "seal-jar",
                    "--input-jar",
                    rawJar.toString(),
                    "--output-jar",
                    extractedSealedJar.toString(),
                    "--packaging-layout",
                    "extracted-launcher",
                ),
            )
        assertEquals(0, extCode, extErr)
        assertTrue(Files.isRegularFile(extractedSealedJar))

        val sbobJvmYaml = tmp.resolve("sbob-jvm.yaml")
        ZipFile(extractedSealedJar.toFile()).use { zf ->
            val entry = checkNotNull(zf.getEntry(SbobSealManifest.PATH_JVM_YAML))
            zf.getInputStream(entry).use { input ->
                Files.copy(input, sbobJvmYaml)
            }
        }

        val badCalls =
            listOf(
                listOf(
                    "seal-jar",
                    "--input-jar",
                    rawJar.toString(),
                    "--output-jar",
                    tmp.resolve("bad-cp.jar").toString(),
                    "--packaging-layout",
                    "classpath-dir",
                ),
                listOf(
                    "generate",
                    "--jar",
                    rawJar.toString(),
                    "--output-dir",
                    tmp.resolve("gen-out").toString(),
                    "--packaging-layout",
                    "native-binary",
                ),
                listOf("print-jlink", "--sbob-jvm", sbobJvmYaml.toString(), "--assert-vendor=false"),
                listOf("print-jlink", "--sbob-jvm", sbobJvmYaml.toString(), "--no-builtin-library-summaries=false"),
                listOf("print-jlink", "--jar", extractedSealedJar.toString(), "--profile", "prod"),
                listOf("verify-digest", "--jar", extractedSealedJar.toString(), "--require-readonly-mount=false"),
            )
        for (args in badCalls) {
            val (code, _, err) = runCli(args)
            assertEquals(ExitCode.ERR_INVALID_CONFIGURATION.code, code, "Expected exit 18 for $args, err=$err")
        }

        val realA = Files.createDirectories(tmp.resolve("real-a"))
        val symTarget = Files.createDirectories(tmp.resolve("sym-target"))
        Files.createSymbolicLink(tmp.resolve("sym"), symTarget)
        val traversalOut = realA
            .resolve("..")
            .resolve("sym")
            .resolve("..")
            .resolve("bad-out.txt")
        val traversalEx =
            assertThrows(SbobFailureException::class.java) {
                CliFileIoSupport.writeTextAtomicallyNoSymlink(traversalOut, "boom", "traversal report")
            }
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, traversalEx.exitCode)
        assertFalse(Files.exists(tmp.resolve("bad-out.txt")))

        val parentLink = Files.createSymbolicLink(tmp.resolve("parent-link"), symTarget)
        Files.createDirectories(symTarget.resolve("sub-real"))
        val validOut = parentLink
            .resolve("sub-real")
            .resolve("..")
            .resolve("out-dir")
            .resolve("ok.txt")
        CliFileIoSupport.writeTextAtomicallyNoSymlink(validOut, "ok", "valid report")
        assertEquals("ok", Files.readString(symTarget.resolve("out-dir/ok.txt"), StandardCharsets.UTF_8))

        val outsideTarget = tmp.resolve("never-created-dangling.json")
        val danglingLeaf = Files.createSymbolicLink(realA.resolve("dangle.json"), outsideTarget)
        val danglingWriteEx =
            assertThrows(SbobFailureException::class.java) {
                CliFileIoSupport.writeTextAtomicallyNoSymlink(danglingLeaf, "escape", "dangling write")
            }
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, danglingWriteEx.exitCode)
        assertFalse(Files.exists(outsideTarget))
        val danglingReadEx =
            assertThrows(SbobFailureException::class.java) {
                CliFileIoSupport.validateReadableNoSymlink(danglingLeaf, "dangling read")
            }
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, danglingReadEx.exitCode)
    }

    private fun runCli(args: List<String>): Triple<Int, String, String> {
        val outBuf = StringWriter()
        val errBuf = StringWriter()
        val code = SbobCli.execute(args, PrintWriter(outBuf, true), PrintWriter(errBuf, true))
        return Triple(code, outBuf.toString(), errBuf.toString())
    }

    private fun buildJarWithNestedStoredJar(dest: Path): Path {
        val appBytes =
            ClassFile.of().build(ClassDesc.of("com.acme.cli.App")) { cb ->
                cb.withVersion(69, 0)
                cb.withFlags(ClassFile.ACC_PUBLIC)
                cb.withSuperclass(ConstantDescs.CD_Object)
                cb.withMethodBody("main", MethodTypeDesc.ofDescriptor("([Ljava/lang/String;)V"), ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC) { code ->
                    code.return_()
                }
            }
        val nestedJarBytes = buildTinyEmptyDepJar()
        val manifest = "Manifest-Version: 1.0\r\nMain-Class: com.acme.cli.App\r\n\r\n".toByteArray(StandardCharsets.UTF_8)
        JarOutputStream(Files.newOutputStream(dest)).use { jos ->
            jos.putNextEntry(JarEntry("META-INF/MANIFEST.MF"))
            jos.write(manifest)
            jos.closeEntry()
            jos.putNextEntry(JarEntry("com/acme/cli/App.class"))
            jos.write(appBytes)
            jos.closeEntry()
            val nestedEntry =
                JarEntry("BOOT-INF/lib/dep.jar").apply {
                    method = ZipEntry.STORED
                    size = nestedJarBytes.size.toLong()
                    compressedSize = nestedJarBytes.size.toLong()
                    crc = CRC32().apply { update(nestedJarBytes) }.value
                }
            jos.putNextEntry(nestedEntry)
            jos.write(nestedJarBytes)
            jos.closeEntry()
        }
        return dest
    }

    private fun buildTinyEmptyDepJar(): ByteArray {
        val out = java.io.ByteArrayOutputStream()
        JarOutputStream(out).use { jos ->
            jos.putNextEntry(JarEntry("META-INF/MANIFEST.MF"))
            jos.write("Manifest-Version: 1.0\r\n\r\n".toByteArray(StandardCharsets.UTF_8))
            jos.closeEntry()
        }
        return out.toByteArray()
    }
}
