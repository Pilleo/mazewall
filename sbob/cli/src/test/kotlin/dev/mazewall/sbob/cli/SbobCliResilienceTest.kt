package dev.mazewall.sbob.cli

import dev.mazewall.sbob.core.ResilienceInventory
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
