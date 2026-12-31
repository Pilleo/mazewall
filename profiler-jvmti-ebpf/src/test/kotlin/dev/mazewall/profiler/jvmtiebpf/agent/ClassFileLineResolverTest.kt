package dev.mazewall.profiler.jvmtiebpf.agent

import dev.mazewall.profiler.jvmtiebpf.attribution.ManagedFrameKind
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.File
import java.lang.classfile.Attributes
import java.lang.classfile.ClassFile
import java.nio.file.Files
import java.nio.file.Path
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream
import javax.tools.ToolProvider

class ClassFileLineResolverTest {
    @TempDir
    lateinit var tempDir: Path

    @Test
    fun `resolves source file and line numbers from directory and jar without loading classes`() {
        val classesDir = compileSampleClass()
        val jarPath = tempDir.resolve("sample.jar")
        val classBytes = Files.readAllBytes(classesDir.resolve("sample/SampleTarget.class"))
        JarOutputStream(Files.newOutputStream(jarPath)).use { jar ->
            jar.putNextEntry(JarEntry("sample/SampleTarget.class"))
            jar.write(classBytes)
            jar.closeEntry()
        }

        val parsedMethod =
            ClassFile
                .of()
                .parse(classBytes)
                .methods()
                .first { it.methodName().stringValue() == "compute" }
        val desc = parsedMethod.methodType().stringValue()
        val code = parsedMethod.findAttribute(Attributes.code()).orElseThrow()
        val table = code.findAttribute(Attributes.lineNumberTable()).orElseThrow()
        val first = table.lineNumbers().first()
        val last = table.lineNumbers().last()

        for (entry in listOf(classesDir, jarPath)) {
            ClassFileLineResolver(listOf(entry)).use { resolver ->
                val atFirst = resolver.resolve("sample.SampleTarget", "compute", desc, first.startPc().toLong(), ManagedFrameKind.JAVA)
                assertEquals("SampleTarget.java", atFirst.fileName)
                assertEquals(first.lineNumber(), atFirst.lineNumber)

                val atLast = resolver.resolve("sample.SampleTarget", "compute", desc, last.startPc().toLong() + 1L, ManagedFrameKind.JAVA)
                assertEquals("SampleTarget.java", atLast.fileName)
                assertEquals(last.lineNumber(), atLast.lineNumber)

                val native = resolver.resolve("sample.SampleTarget", "nativeCall", "()V", 0L, ManagedFrameKind.NATIVE_METHOD)
                assertEquals("SampleTarget.java", native.fileName)
                assertEquals(-2, native.lineNumber)

                val missing = resolver.resolve("sample.Missing", "run", "()V", 0L, ManagedFrameKind.JAVA)
                assertNull(missing.fileName)
                assertEquals(-1, missing.lineNumber)
            }
        }
    }

    @Test
    fun `extracts classpath entries from cp, classpath, equals form, and jar`() {
        val dirA = Files.createDirectory(tempDir.resolve("a"))
        val dirB = Files.createDirectory(tempDir.resolve("b"))
        val jarFile = Files.createFile(tempDir.resolve("app.jar"))
        val sep = File.pathSeparator

        assertEquals(listOf(dirA, dirB), ClassFileLineResolver.extractClasspathEntries(listOf("java", "-cp", "$dirA$sep$dirB", "Main")))
        assertEquals(listOf(dirA), ClassFileLineResolver.extractClasspathEntries(listOf("java", "-classpath", "$dirA$sep${tempDir.resolve("missing")}", "Main")))
        assertEquals(listOf(dirB), ClassFileLineResolver.extractClasspathEntries(listOf("java", "--class-path=$dirB", "Main")))
        assertEquals(listOf(jarFile), ClassFileLineResolver.extractClasspathEntries(listOf("java", "-jar", jarFile.toString())))
        assertTrue(ClassFileLineResolver.extractClasspathEntries(listOf("java", "Main")).isEmpty())
    }

    @Test
    fun `degrades safely on corrupt class bytes`() {
        val badDir = Files.createDirectories(tempDir.resolve("bad/sample"))
        Files.write(badDir.resolve("Corrupt.class"), byteArrayOf(1, 2, 3, 4))
        ClassFileLineResolver(listOf(tempDir.resolve("bad"))).use { resolver ->
            val location = resolver.resolve("sample.Corrupt", "run", "()V", 0L, ManagedFrameKind.JAVA)
            assertNull(location.fileName)
            assertEquals(-1, location.lineNumber)
        }
    }

    private fun compileSampleClass(): Path {
        val srcDir = Files.createDirectories(tempDir.resolve("src/sample"))
        val outDir = Files.createDirectories(tempDir.resolve("classes"))
        val src = srcDir.resolve("SampleTarget.java")
        Files.writeString(
            src,
            """
            package sample;
            public class SampleTarget {
                public int compute(int x) {
                    int y = x + 1;
                    return y * 2;
                }
                public native void nativeCall();
            }
            """.trimIndent(),
        )
        val javac = checkNotNull(ToolProvider.getSystemJavaCompiler())
        val rc = javac.run(null, null, null, "-g", "-d", outDir.toString(), src.toString())
        assertEquals(0, rc)
        return outDir
    }
}
