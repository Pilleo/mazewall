package dev.mazewall.sbob.cli

import dev.mazewall.sbob.core.ResilienceCoverageReport
import dev.mazewall.sbob.core.ResilienceInventory
import dev.mazewall.sbob.schema.ExitCode
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.PrintWriter
import java.io.StringWriter
import java.lang.classfile.ClassFile
import java.lang.constant.ClassDesc
import java.lang.constant.ConstantDescs
import java.lang.constant.MethodTypeDesc
import java.nio.file.Files
import java.nio.file.Path
import java.util.jar.Attributes
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream
import java.util.jar.Manifest

class SbobCliResilienceTest {
    @TempDir
    lateinit var tempDir: Path

    @Test
    fun `help documents resilience-inventory subcommand`() {
        val out = StringWriter()
        val err = StringWriter()
        val code = SbobCli.execute(listOf("resilience-inventory", "--help"), PrintWriter(out), PrintWriter(err))
        assertEquals(0, code)
        assertTrue(out.toString().contains("sbob resilience-inventory"))
        assertTrue(out.toString().contains("--entry-class"))
        assertTrue(out.toString().contains("policyEligibility=false"))
    }

    @Test
    fun `resilience-inventory writes deterministic advisory json output`() {
        val jarPath = tempDir.resolve("sample.jar")
        val outPath = tempDir.resolve("resilience.json")
        writeSampleJar(jarPath)

        val out = StringWriter()
        val err = StringWriter()
        val code =
            SbobCli.execute(
                listOf("resilience-inventory", "--target", jarPath.toString(), "--output", outPath.toString()),
                PrintWriter(out),
                PrintWriter(err),
            )
        assertEquals(0, code, "stderr: $err")
        assertTrue(Files.isRegularFile(outPath))
        val json = Files.readString(outPath)
        val decoded = ResilienceInventory.fromJson(json)
        assertFalse(decoded.policyEligibility)
        assertEquals(1, decoded.schemaVersion)
        assertEquals("sample.jar", decoded.jarName)
    }

    @Test
    fun `resilience-inventory fails closed when target is missing`() {
        val out = StringWriter()
        val err = StringWriter()
        val code = SbobCli.execute(listOf("resilience-inventory"), PrintWriter(out), PrintWriter(err))
        assertTrue(code != 0)
    }

    @Test
    fun `help documents resilience-coverage subcommand`() {
        val out = StringWriter()
        val err = StringWriter()
        val code = SbobCli.execute(listOf("resilience-coverage", "--help"), PrintWriter(out), PrintWriter(err))
        assertEquals(0, code)
        assertTrue(out.toString().contains("sbob resilience-coverage"))
        assertTrue(out.toString().contains("policyEligibility=false"))
    }

    @Test
    fun `resilience-coverage writes deterministic json and markdown outputs`() {
        val jarPath = tempDir.resolve("cov-sample.jar")
        val invPath = tempDir.resolve("inv.json")
        val eventPath = tempDir.resolve("kernelhound-resilience-events-42.jsonl")
        val outJson = tempDir.resolve("cov.json")
        val outMd = tempDir.resolve("cov.md")
        writeSampleJar(jarPath)

        val invCode =
            SbobCli.execute(
                listOf("resilience-inventory", "--target", jarPath.toString(), "--output", invPath.toString()),
                PrintWriter(StringWriter()),
                PrintWriter(StringWriter()),
            )
        assertEquals(0, invCode)

        Files.writeString(
            eventPath,
            listOf(
                """{"schemaVersion":1,"type":"scope_open","policyEligibility":false,"scopeId":1,"scopeName":"s1","forbidFdLeaks":true,"forbidThreadLeaks":true,"forbidNativeThreadLeaks":false}""",
                """{"schemaVersion":1,"type":"session_end","policyEligibility":false,"pid":42,"truncated":false,"droppedObservationCount":0}""",
            ).joinToString("\n"),
        )

        val jsonErr = StringWriter()
        val jsonCode =
            SbobCli.execute(
                listOf(
                    "resilience-coverage",
                    "--inventory",
                    invPath.toString(),
                    "--events",
                    eventPath.toString(),
                    "--format",
                    "json",
                    "--output",
                    outJson.toString(),
                ),
                PrintWriter(StringWriter()),
                PrintWriter(jsonErr),
            )
        assertEquals(0, jsonCode, "stderr: $jsonErr")
        val decoded = ResilienceCoverageReport.fromJson(Files.readString(outJson))
        assertFalse(decoded.policyEligibility)
        assertEquals(1, decoded.eventFileCount)

        val mdOut = StringWriter()
        val mdCode =
            SbobCli.execute(
                listOf(
                    "resilience-coverage",
                    "--inventory",
                    invPath.toString(),
                    "--format",
                    "markdown",
                    "--output",
                    outMd.toString(),
                ),
                PrintWriter(mdOut),
                PrintWriter(StringWriter()),
            )
        assertEquals(0, mdCode)
        assertTrue(Files.readString(outMd).contains("UNRECORDED"))
    }

    @Test
    fun `resilience-coverage fails closed with exit 10 on invalid event log schema`() {
        val jarPath = tempDir.resolve("bad-cov.jar")
        val invPath = tempDir.resolve("bad-inv.json")
        val eventPath = tempDir.resolve("bad-events.jsonl")
        writeSampleJar(jarPath)
        assertEquals(
            0,
            SbobCli.execute(
                listOf("resilience-inventory", "--target", jarPath.toString(), "--output", invPath.toString()),
                PrintWriter(StringWriter()),
                PrintWriter(StringWriter()),
            ),
        )
        Files.writeString(
            eventPath,
            """{"schemaVersion":99,"type":"session_end","policyEligibility":false,"pid":1,"truncated":false,"droppedObservationCount":0}""",
        )
        val err = StringWriter()
        val code =
            SbobCli.execute(
                listOf("resilience-coverage", "--inventory", invPath.toString(), "--events", eventPath.toString()),
                PrintWriter(StringWriter()),
                PrintWriter(err),
            )
        assertEquals(ExitCode.ERR_INVALID_INPUT.code, code)
        val errText = err.toString()
        val tag = "[ERR_INVALID_INPUT (10)]"
        assertEquals(1, errText.split(tag).size - 1, "Expected single error tag prefix in stderr: $errText")
    }

    @Test
    fun `resilience-inventory handles directory of jars without Main-Class`() {
        val jarsDir = tempDir.resolve("jars-dir")
        val nestedDir = jarsDir.resolve("nested")
        Files.createDirectories(nestedDir)
        val outPath = tempDir.resolve("dir-resilience.json")

        writeLibraryJar(jarsDir.resolve("alpha.jar"), "org/example/Alpha")
        writeLibraryJar(nestedDir.resolve("beta.jar"), "org/example/Beta")

        val out = StringWriter()
        val err = StringWriter()
        val code =
            SbobCli.execute(
                listOf("resilience-inventory", "--target", jarsDir.toString(), "--output", outPath.toString()),
                PrintWriter(out),
                PrintWriter(err),
            )
        assertEquals(0, code, "stderr: $err")
        val decoded = ResilienceInventory.fromJson(Files.readString(outPath))
        assertFalse(decoded.policyEligibility)
        assertEquals("jars-dir", decoded.jarName)
        assertTrue(decoded.blindSpots.any { "No Main-Class or --entry-class" in it })
    }

    @Test
    fun `resilience-inventory returns exit 0 with UNMODELED_NATIVE_METHOD blindSpot for ACC_NATIVE jar`() {
        val jarPath = tempDir.resolve("native-cli.jar")
        val outPath = tempDir.resolve("native-inv.json")
        val classBytes =
            ClassFile.of().build(ClassDesc.ofInternalName("com/acme/NativeCliApp")) { cb ->
                cb.withFlags(ClassFile.ACC_PUBLIC)
                cb.withMethodBody(
                    "main",
                    MethodTypeDesc.of(ConstantDescs.CD_void, ClassDesc.ofDescriptor("[Ljava/lang/String;")),
                    ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC,
                ) { code ->
                    code.invokestatic(
                        ClassDesc.ofInternalName("com/acme/NativeCliApp"),
                        "nativeHook",
                        MethodTypeDesc.of(ConstantDescs.CD_void),
                    )
                    code.return_()
                }
                cb.withMethod(
                    "nativeHook",
                    MethodTypeDesc.of(ConstantDescs.CD_void),
                    ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC or ClassFile.ACC_NATIVE,
                ) {}
            }
        val manifest = Manifest()
        manifest.mainAttributes[Attributes.Name.MANIFEST_VERSION] = "1.0"
        manifest.mainAttributes[Attributes.Name.MAIN_CLASS] = "com.acme.NativeCliApp"
        JarOutputStream(Files.newOutputStream(jarPath), manifest).use { jos ->
            jos.putNextEntry(JarEntry("com/acme/NativeCliApp.class"))
            jos.write(classBytes)
            jos.closeEntry()
        }

        val err = StringWriter()
        val code =
            SbobCli.execute(
                listOf("resilience-inventory", "--target", jarPath.toString(), "--output", outPath.toString()),
                PrintWriter(StringWriter()),
                PrintWriter(err),
            )
        assertEquals(0, code, "stderr: $err")
        val decoded = ResilienceInventory.fromJson(Files.readString(outPath))
        assertFalse(decoded.policyEligibility)
        assertTrue(
            decoded.blindSpots.any { it.contains("UNMODELED_NATIVE_METHOD: com/acme/NativeCliApp#nativeHook()V") },
            "Expected UNMODELED_NATIVE_METHOD blindSpot, got: ${decoded.blindSpots}",
        )
    }

    private fun writeLibraryJar(
        path: Path,
        internalName: String,
    ) {
        val classBytes =
            ClassFile.of().build(ClassDesc.ofInternalName(internalName)) { cb ->
                cb.withFlags(ClassFile.ACC_PUBLIC)
                cb.withMethodBody("work", MethodTypeDesc.of(ConstantDescs.CD_void), ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC) { code ->
                    code.return_()
                }
            }
        val manifest = Manifest()
        manifest.mainAttributes[Attributes.Name.MANIFEST_VERSION] = "1.0"
        JarOutputStream(Files.newOutputStream(path), manifest).use { jos ->
            jos.putNextEntry(JarEntry("$internalName.class"))
            jos.write(classBytes)
            jos.closeEntry()
        }
    }

    private fun writeSampleJar(path: Path) {
        val classBytes =
            ClassFile.of().build(ClassDesc.ofInternalName("com/acme/Main")) { cb ->
                cb.withFlags(ClassFile.ACC_PUBLIC)
                cb.withMethodBody(
                    "main",
                    MethodTypeDesc.of(ConstantDescs.CD_void, ClassDesc.ofDescriptor("[Ljava/lang/String;")),
                    ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC,
                ) { code ->
                    code.return_()
                }
            }
        val manifest = Manifest()
        manifest.mainAttributes[Attributes.Name.MANIFEST_VERSION] = "1.0"
        manifest.mainAttributes[Attributes.Name.MAIN_CLASS] = "com.acme.Main"
        JarOutputStream(Files.newOutputStream(path), manifest).use { jos ->
            jos.putNextEntry(JarEntry("com/acme/Main.class"))
            jos.write(classBytes)
            jos.closeEntry()
        }
    }
}
