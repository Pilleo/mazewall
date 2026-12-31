package dev.mazewall.profiler.internal.stackslot

import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream
import javax.tools.ToolProvider
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

class StackSlotClassFileLineResolverTest {
    private fun compileSampleClass(
        tempDir: Path,
        className: String = "SampleTarget",
    ): Path {
        val srcDir = Files.createDirectories(tempDir.resolve("src-$className"))
        val classesDir = Files.createDirectories(tempDir.resolve("classes-$className"))
        val srcFile = srcDir.resolve("$className.java")
        Files.writeString(
            srcFile,
            """
            public final class $className {
                public int compute(int x) {
                    int y = x + 1;
                    return y * 2;
                }
            }
            """.trimIndent(),
        )
        val compiler = ToolProvider.getSystemJavaCompiler() ?: error("JDK compiler required")
        assertEquals(0, compiler.run(null, null, null, "-g", "-d", classesDir.toString(), srcFile.toString()))
        return classesDir
    }

    private fun createJar(
        jarPath: Path,
        entries: Map<String, ByteArray>,
    ): Path {
        JarOutputStream(Files.newOutputStream(jarPath)).use { jar ->
            for ((name, bytes) in entries) {
                jar.putNextEntry(JarEntry(name))
                jar.write(bytes)
                jar.closeEntry()
            }
        }
        return jarPath
    }

    @Test
    fun `resolves classes through symlinked classpath directory and rejects escaping symlink`(
        @TempDir tempDir: Path,
    ) {
        val realClassesDir = compileSampleClass(tempDir, "SymTarget")
        val symlinkDir = tempDir.resolve("linked-classes")
        Files.createSymbolicLink(symlinkDir, realClassesDir)

        val outsideClassesDir = compileSampleClass(tempDir, "OutsideTarget")
        val outsideClassFile = outsideClassesDir.resolve("OutsideTarget.class")
        Files.createSymbolicLink(realClassesDir.resolve("OutsideTarget.class"), outsideClassFile)

        StackSlotClassFileLineResolver(listOf(symlinkDir)).use { resolver ->
            val resolved = resolver.resolve("SymTarget", "compute", "(I)I", 0)
            assertEquals("SymTarget.java", resolved.fileName)
            assertEquals(3, resolved.lineNumber)

            val escaped = resolver.resolve("OutsideTarget", "compute", "(I)I", 0)
            assertNull(escaped.fileName)
            assertEquals(-1, escaped.lineNumber)
        }
    }

    @Test
    fun `caches open ZipFile across lookups and closes cleanly on close`(
        @TempDir tempDir: Path,
    ) {
        val classesDir = compileSampleClass(tempDir, "JarTarget")
        val classBytes = Files.readAllBytes(classesDir.resolve("JarTarget.class"))
        val jarPath = createJar(tempDir.resolve("cached.jar"), mapOf("JarTarget.class" to classBytes))

        val resolver = StackSlotClassFileLineResolver(listOf(jarPath))
        resolver.use {
            assertEquals(0, it.openZipCount)
            val first = it.resolve("JarTarget", "compute", "(I)I", 0)
            assertEquals("JarTarget.java", first.fileName)
            assertEquals(1, it.openZipCount)

            val miss = it.resolve("MissingOne", "m", "()V", 0)
            assertNull(miss.fileName)
            assertEquals(1, it.openZipCount)

            val secondMiss = it.resolve("MissingTwo", "m", "()V", 0)
            assertNull(secondMiss.fileName)
            assertEquals(1, it.openZipCount)
        }
        assertEquals(0, resolver.openZipCount)
        assertEquals(0, resolver.positiveCacheSize)
        assertEquals(0, resolver.negativeCacheSize)
    }

    @Test
    fun `keeps negative lookup cache bounded and isolated from positive cache`(
        @TempDir tempDir: Path,
    ) {
        val classesDir = compileSampleClass(tempDir, "CachedPos")
        StackSlotClassFileLineResolver(listOf(classesDir)).use { resolver ->
            val pos = resolver.resolve("CachedPos", "compute", "(I)I", 0)
            assertEquals("CachedPos.java", pos.fileName)
            assertEquals(1, resolver.positiveCacheSize)

            val totalMisses = StackSlotClassFileLineResolver.MAX_NEGATIVE_CACHE_ENTRIES + 64
            for (i in 0 until totalMisses) {
                val miss = resolver.resolve("missing.Miss$i", "m", "()V", 0)
                assertNull(miss.fileName)
            }

            assertEquals(1, resolver.positiveCacheSize)
            assertTrue(resolver.negativeCacheSize <= StackSlotClassFileLineResolver.MAX_NEGATIVE_CACHE_ENTRIES)
            assertEquals(StackSlotClassFileLineResolver.MAX_NEGATIVE_CACHE_ENTRIES, resolver.negativeCacheSize)

            val stillCached = resolver.resolve("CachedPos", "compute", "(I)I", 0)
            assertEquals("CachedPos.java", stillCached.fileName)
            assertEquals(3, stillCached.lineNumber)
        }
    }

    @Test
    fun `rejects oversized classfiles from directory and jar entries`(
        @TempDir tempDir: Path,
    ) {
        val oversizedBytes = ByteArray(StackSlotClassFileLineResolver.MAX_CLASS_BYTES + 1)
        val classesDir = Files.createDirectories(tempDir.resolve("huge-classes"))
        Files.write(classesDir.resolve("HugeDir.class"), oversizedBytes)
        val jarPath = createJar(tempDir.resolve("huge.jar"), mapOf("HugeJar.class" to oversizedBytes))

        StackSlotClassFileLineResolver(listOf(classesDir, jarPath)).use { resolver ->
            val dirLoc = resolver.resolve("HugeDir", "m", "()V", 0)
            assertNull(dirLoc.fileName)
            assertEquals(-1, dirLoc.lineNumber)

            val jarLoc = resolver.resolve("HugeJar", "m", "()V", 0)
            assertNull(jarLoc.fileName)
            assertEquals(-1, jarLoc.lineNumber)
        }
    }
}
