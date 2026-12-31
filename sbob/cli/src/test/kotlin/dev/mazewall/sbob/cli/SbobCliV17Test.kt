package dev.mazewall.sbob.cli

import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.SbobSealManifest
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.PrintWriter
import java.io.StringWriter
import java.lang.classfile.ClassFile
import java.lang.constant.ClassDesc
import java.lang.constant.MethodTypeDesc
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream
import java.util.zip.ZipFile

class SbobCliV17Test {
    @Test
    fun `executes generate-library seal-library escalation diff seal-classpath-dir verify-digest and observe-report`(
        @TempDir tmp: Path,
    ) {
        val libV1 = buildLibJar(tmp.resolve("lib-1.0.0.jar"), readEnv = false)
        val libV2 = buildLibJar(tmp.resolve("lib-1.1.0.jar"), readEnv = true)
        val baseYaml = tmp.resolve("lib-base.yaml")
        val nextYaml = tmp.resolve("lib-next.yaml")
        val sealedLib = tmp.resolve("lib-sealed.jar")

        val (genCode, genOut, genErr) =
            runCli(
                listOf(
                    "generate-library",
                    "--input-jar",
                    libV1.toString(),
                    "--output",
                    baseYaml.toString(),
                    "--module",
                    "com.acme:cli-lib",
                    "--version",
                    "1.0.0",
                ),
            )
        assertEquals(0, genCode, genErr)
        assertTrue(genOut.contains("Generated library SBoB"))
        assertTrue(Files.isRegularFile(baseYaml))

        val (escCode, _, _) =
            runCli(
                listOf(
                    "generate-library",
                    "--input-jar",
                    libV2.toString(),
                    "--output",
                    nextYaml.toString(),
                    "--module",
                    "com.acme:cli-lib",
                    "--version",
                    "1.1.0",
                    "--baseline",
                    baseYaml.toString(),
                    "--fail-on-escalation",
                ),
            )
        assertEquals(ExitCode.ERR_UNBOUND_REFLECTION_OR_ESCAPE.code, escCode)

        val (sealLibCode, _, sealLibErr) =
            runCli(
                listOf(
                    "seal-library",
                    "--input-jar",
                    libV1.toString(),
                    "--output-jar",
                    sealedLib.toString(),
                    "--module",
                    "com.acme:cli-lib",
                    "--version",
                    "1.0.0",
                ),
            )
        assertEquals(0, sealLibCode, sealLibErr)
        ZipFile(sealedLib.toFile()).use { zf ->
            assertTrue(zf.getEntry(SbobSealManifest.PATH_LIBRARY_YAML) != null)
        }

        val dist = tmp.resolve("dist")
        val clsDir = Files.createDirectories(dist.resolve("classes/com/acme/cli"))
        Files.createDirectories(dist.resolve("classes/META-INF"))
        Files.writeString(
            dist.resolve("classes/META-INF/MANIFEST.MF"),
            "Manifest-Version: 1.0\nMain-Class: com.acme.cli.App\n\n",
            StandardCharsets.UTF_8,
        )
        Files.write(clsDir.resolve("App.class"), buildAppClass())
        Files.write(clsDir.resolve("Extra.class"), buildEmptyClass("com.acme.cli.Extra"))
        val observe = tmp.resolve("observe.json")
        Files.writeString(observe, """{"mode":"observe","missingClasses":["com.acme.cli.Extra"]}""", StandardCharsets.UTF_8)
        val sealedDist = tmp.resolve("dist-sealed")

        val (sealDirCode, _, sealDirErr) =
            runCli(
                listOf(
                    "seal-classpath-dir",
                    "--input-dir",
                    dist.toString(),
                    "--output-dir",
                    sealedDist.toString(),
                    "--observe-report",
                    observe.toString(),
                ),
            )
        assertEquals(0, sealDirCode, sealDirErr)
        assertTrue(Files.readString(sealedDist.resolve(SbobSealManifest.PATH_CLASSES_ALLOW)).contains("com/acme/cli/Extra"))

        val (verifyCode, verifyOut, verifyErr) =
            runCli(listOf("verify-digest", "--classpath-dir", sealedDist.toString()))
        assertEquals(0, verifyCode, verifyErr)
        assertTrue(verifyOut.contains("VERIFIED"))

        val baseProfileYaml = sealedDist.resolve(SbobSealManifest.PATH_JVM_YAML)
        val escalatedProfileYaml = tmp.resolve("escalated-jvm.yaml")
        val mutatedYaml =
            Files
                .readString(baseProfileYaml, StandardCharsets.UTF_8)
                .replace("appEnvVars: []", "appEnvVars:\n  - ESCALATED_TOKEN")
        val escalatedContent =
            if (mutatedYaml.contains("ESCALATED_TOKEN")) {
                mutatedYaml
            } else {
                Files.readString(baseProfileYaml, StandardCharsets.UTF_8) + "\nenvironmentContract:\n  appEnvVars:\n    - ESCALATED_TOKEN\n"
            }
        Files.writeString(escalatedProfileYaml, escalatedContent, StandardCharsets.UTF_8)
        val sarifOut = tmp.resolve("diff.sarif")
        val (diffEscCode, diffEscOut, _) =
            runCli(
                listOf(
                    "diff",
                    "--baseline",
                    baseProfileYaml.toString(),
                    "--candidate",
                    escalatedProfileYaml.toString(),
                    "--format",
                    "sarif",
                    "--output",
                    sarifOut.toString(),
                    "--fail-on-escalation",
                ),
            )
        assertEquals(ExitCode.ERR_UNBOUND_REFLECTION_OR_ESCAPE.code, diffEscCode)
        assertTrue(diffEscOut.contains("SBOB-DIFF-ENV-VAR"))
        assertTrue(Files.readString(sarifOut, StandardCharsets.UTF_8).contains("\"2.1.0\""))

        val (diffOkCode, diffOkOut, diffOkErr) =
            runCli(
                listOf(
                    "diff",
                    "--baseline",
                    baseProfileYaml.toString(),
                    "--candidate",
                    baseProfileYaml.toString(),
                    "--format",
                    "markdown",
                    "--fail-on-escalation",
                ),
            )
        assertEquals(0, diffOkCode, diffOkErr)
        assertTrue(diffOkOut.contains("NO ESCALATION"))
    }

    private fun runCli(args: List<String>): Triple<Int, String, String> {
        val outBuf = StringWriter()
        val errBuf = StringWriter()
        val code = SbobCli.execute(args, PrintWriter(outBuf, true), PrintWriter(errBuf, true))
        return Triple(code, outBuf.toString(), errBuf.toString())
    }

    private fun buildLibJar(
        target: Path,
        readEnv: Boolean,
    ): Path {
        val bytes =
            ClassFile.of().build(ClassDesc.of("com.acme.clilib.Util")) { cb ->
                cb.withVersion(69, 0)
                cb.withFlags(ClassFile.ACC_PUBLIC)
                cb.withMethodBody("run", MethodTypeDesc.ofDescriptor("()V"), ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC) { code ->
                    if (readEnv) {
                        code
                            .ldc(code.constantPool().stringEntry("CLI_LIB_TOKEN"))
                            .invokestatic(
                                ClassDesc.of("java.lang.System"),
                                "getenv",
                                MethodTypeDesc.ofDescriptor("(Ljava/lang/String;)Ljava/lang/String;"),
                            ).pop()
                    }
                    code.return_()
                }
            }
        JarOutputStream(Files.newOutputStream(target)).use { jos ->
            jos.putNextEntry(JarEntry("com/acme/clilib/Util.class"))
            jos.write(bytes)
            jos.closeEntry()
        }
        return target
    }

    private fun buildAppClass(): ByteArray =
        ClassFile.of().build(ClassDesc.of("com.acme.cli.App")) { cb ->
            cb.withVersion(69, 0)
            cb.withFlags(ClassFile.ACC_PUBLIC)
            cb.withMethodBody("main", MethodTypeDesc.ofDescriptor("([Ljava/lang/String;)V"), ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC) { code ->
                code.return_()
            }
        }

    private fun buildEmptyClass(name: String): ByteArray =
        ClassFile.of().build(ClassDesc.of(name)) { cb ->
            cb.withVersion(69, 0)
            cb.withFlags(ClassFile.ACC_PUBLIC)
            cb.withMethodBody("<init>", MethodTypeDesc.ofDescriptor("()V"), ClassFile.ACC_PUBLIC) { code ->
                code.aload(0).invokespecial(ClassDesc.of("java.lang.Object"), "<init>", MethodTypeDesc.ofDescriptor("()V")).return_()
            }
        }
}
