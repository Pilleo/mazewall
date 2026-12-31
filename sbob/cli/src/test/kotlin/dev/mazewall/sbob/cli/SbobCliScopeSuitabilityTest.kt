package dev.mazewall.sbob.cli

import dev.mazewall.sbob.schema.ExitCode
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.PrintWriter
import java.io.StringWriter
import java.lang.classfile.Annotation
import java.lang.classfile.ClassFile
import java.lang.classfile.attribute.RuntimeInvisibleAnnotationsAttribute
import java.lang.constant.ClassDesc
import java.lang.constant.ConstantDescs
import java.lang.constant.MethodTypeDesc
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream

class SbobCliScopeSuitabilityTest {
    @Test
    fun `explain supports repeatable --target in text and json and exits 0 on broken SbobScope while generate exits 15`(
        @TempDir tmp: Path,
    ) {
        val jar = buildFixtureJar(tmp.resolve("scope-cli.jar"))

        val (helpCode, helpOut, helpErr) = runCli(listOf("explain", "--help"))
        assertEquals(0, helpCode, helpErr)
        assertTrue(helpOut.contains("[--target <selector>]"))

        val (genCode, _, genErr) =
            runCli(listOf("generate", "--jar", jar.toString(), "--output-dir", tmp.resolve("out").toString()))
        assertEquals(ExitCode.ERR_UNBOUND_REFLECTION_OR_ESCAPE.code, genCode)
        assertTrue(genErr.contains("sbob explain --target"))

        val (explainCode, explainOut, explainErr) =
            runCli(
                listOf(
                    "explain",
                    "--jar",
                    jar.toString(),
                    "--target",
                    "com.acme.cli.Parser#clean",
                    "--target",
                    "com.acme.cli.Parser#asyncOp",
                ),
            )
        assertEquals(0, explainCode, explainErr)
        assertTrue(explainOut.contains("GOOD CANDIDATE FOR @SbobScope"))
        assertTrue(explainOut.contains("DO NOT USE @SbobScope (BUILD WILL FAIL)"))
        assertFalse(explainOut.contains("CLONE_VM"))

        val (jsonCode, jsonOut, jsonErr) =
            runCli(
                listOf(
                    "explain",
                    "--jar",
                    jar.toString(),
                    "--format",
                    "json",
                    "--target",
                    "com.acme.cli.Parser#clean",
                ),
            )
        assertEquals(0, jsonCode, jsonErr)
        assertTrue(jsonOut.contains("\"scopeSuitability\""))
        assertTrue(jsonOut.contains("\"GOOD_CANDIDATE\""))

        val (badCode, _, _) =
            runCli(listOf("explain", "--jar", jar.toString(), "--target", "com.acme.cli.Missing#nope"))
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION.code, badCode)
    }

    private fun runCli(args: List<String>): Triple<Int, String, String> {
        val outBuf = StringWriter()
        val errBuf = StringWriter()
        val code = SbobCli.execute(args, PrintWriter(outBuf, true), PrintWriter(errBuf, true))
        return Triple(code, outBuf.toString(), errBuf.toString())
    }

    private fun buildFixtureJar(dest: Path): Path {
        val cf = ClassFile.of()
        val appBytes =
            cf.build(ClassDesc.ofInternalName("com/acme/cli/App")) { cb ->
                cb.withVersion(69, 0)
                cb.withFlags(ClassFile.ACC_PUBLIC)
                cb.withSuperclass(ConstantDescs.CD_Object)
                cb.withMethodBody(
                    "main",
                    MethodTypeDesc.ofDescriptor("([Ljava/lang/String;)V"),
                    ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC,
                ) { code ->
                    code
                        .aconst_null()
                        .invokestatic(
                            ClassDesc.ofInternalName("java/nio/file/Files"),
                            "readString",
                            MethodTypeDesc.ofDescriptor("(Ljava/nio/file/Path;)Ljava/lang/String;"),
                        ).pop()
                        .aconst_null()
                        .invokestatic(
                            ClassDesc.ofInternalName("com/acme/cli/Parser"),
                            "clean",
                            MethodTypeDesc.ofDescriptor("(Ljava/lang/String;)Ljava/lang/String;"),
                        ).pop()
                        .invokestatic(
                            ClassDesc.ofInternalName("com/acme/cli/Parser"),
                            "asyncOp",
                            MethodTypeDesc.ofDescriptor("()Ljava/util/concurrent/CompletableFuture;"),
                        ).pop()
                        .return_()
                }
            }
        val parserBytes =
            cf.build(ClassDesc.ofInternalName("com/acme/cli/Parser")) { cb ->
                cb.withVersion(69, 0)
                cb.withFlags(ClassFile.ACC_PUBLIC)
                cb.withSuperclass(ConstantDescs.CD_Object)
                cb.withMethodBody(
                    "clean",
                    MethodTypeDesc.ofDescriptor("(Ljava/lang/String;)Ljava/lang/String;"),
                    ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC,
                ) { code ->
                    code.aload(0).areturn()
                }
                val scopeAnn = RuntimeInvisibleAnnotationsAttribute.of(Annotation.of(ClassDesc.ofInternalName("dev/mazewall/sbob/annotations/SbobScope")))
                cb.withMethod(
                    "asyncOp",
                    MethodTypeDesc.ofDescriptor("()Ljava/util/concurrent/CompletableFuture;"),
                    ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC,
                ) { mb ->
                    mb.with(scopeAnn)
                    mb.withCode { code ->
                        code
                            .aconst_null()
                            .invokestatic(
                                ClassDesc.ofInternalName("java/util/concurrent/CompletableFuture"),
                                "runAsync",
                                MethodTypeDesc.ofDescriptor("(Ljava/lang/Runnable;)Ljava/util/concurrent/CompletableFuture;"),
                            ).areturn()
                    }
                }
            }
        val manifest =
            listOf("Manifest-Version: 1.0", "Main-Class: com.acme.cli.App")
                .joinToString("\r\n", postfix = "\r\n\r\n")
                .toByteArray(StandardCharsets.UTF_8)
        JarOutputStream(Files.newOutputStream(dest)).use { jos ->
            listOf(
                "META-INF/MANIFEST.MF" to manifest,
                "com/acme/cli/App.class" to appBytes,
                "com/acme/cli/Parser.class" to parserBytes,
            ).forEach { (name, bytes) ->
                jos.putNextEntry(JarEntry(name))
                jos.write(bytes)
                jos.closeEntry()
            }
        }
        return dest
    }
}
