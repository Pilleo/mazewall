package dev.mazewall.sbob.core.internal

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertSame
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.Closeable
import java.io.IOException
import java.net.URLClassLoader
import java.nio.file.FileSystems
import java.nio.file.Files
import java.nio.file.Path

class JdkRuntimeIndexCleanupTest {
    @Test
    fun `openJrtWithLoader closes loader if newFileSystem throws`() {
        var loaderClosed = false
        val primary = IOException("newFileSystem failed")
        val loader = object : URLClassLoader(emptyArray(), null) {
            override fun close() {
                loaderClosed = true
            }
        }
        val thrown = assertThrows(IOException::class.java) {
            JdkRuntimeIndex.openJrtWithLoader(loader, newFileSystem = { _, _, _ -> throw primary })
        }
        assertSame(primary, thrown)
        assertTrue(loaderClosed)
    }

    @Test
    fun `openJrtWithLoader promotes fatal Error from loader close during rollback`() {
        val primary = IOException("newFileSystem failed")
        val fatal = OutOfMemoryError("loader close fatal")
        val loader = object : URLClassLoader(emptyArray(), null) {
            override fun close() {
                throw fatal
            }
        }
        val thrown = assertThrows(OutOfMemoryError::class.java) {
            JdkRuntimeIndex.openJrtWithLoader(loader, newFileSystem = { _, _, _ -> throw primary })
        }
        assertSame(fatal, thrown)
        assertEquals(listOf(primary), thrown.suppressed.toList())
    }

    @Test
    fun `closeIndependently always closes second resource and promotes fatal Error`() {
        var secondClosed = false
        val firstFailure = IOException("fs close failed")
        val secondFailure = IOException("loader close failed")
        val thrown = assertThrows(IOException::class.java) {
            JdkRuntimeIndex.closeIndependently(
                Closeable { throw firstFailure },
                Closeable {
                    secondClosed = true
                    throw secondFailure
                },
            )
        }
        assertTrue(secondClosed)
        assertSame(firstFailure, thrown)
        assertEquals(listOf(secondFailure), thrown.suppressed.toList())

        val fatal = AssertionError("loader fatal")
        val fatalThrown = assertThrows(AssertionError::class.java) {
            JdkRuntimeIndex.closeIndependently(
                Closeable { throw firstFailure },
                Closeable { throw fatal },
            )
        }
        assertSame(fatal, fatalThrown)
        assertEquals(listOf(firstFailure), fatalThrown.suppressed.toList())
    }

    @Test
    fun `openWithJrtOpener closes opened jrt filesystem when initialization fails`(
        @TempDir tempDir: Path,
    ) {
        var closed = false
        val fs = FileSystems.getDefault()
        val missingHome = tempDir.resolve("missing")
        Files.createDirectories(missingHome)
        assertThrows(Throwable::class.java) {
            JdkRuntimeIndex.openWithJrtOpener(missingHome, tempDir) { _, _ ->
                fs to Closeable { closed = true }
            }
        }
        assertTrue(closed, "Opened JRT closeable must be closed when initialization throws")
    }

    @Test
    fun `openJrtFileSystem passes java_home env and target jrt-fs classloader for non-host JDK home`(
        @TempDir tempDir: Path,
    ) {
        val runningHome = Path.of(System.getProperty("java.home")).toRealPath()
        val targetHome = Files.createDirectories(tempDir.resolve("target-jdk"))
        val libDir = Files.createDirectories(targetHome.resolve("lib"))
        val jrtJar = libDir.resolve("jrt-fs.jar")
        java.util.jar
            .JarOutputStream(Files.newOutputStream(jrtJar))
            .use { jos ->
                jos.putNextEntry(java.util.jar.JarEntry("META-INF/services/java.nio.file.spi.FileSystemProvider"))
                jos.write("jdk.internal.jrtfs.JrtFileSystemProvider\n".toByteArray(java.nio.charset.StandardCharsets.UTF_8))
                jos.closeEntry()
            }

        var capturedEnv: Map<String, Any>? = null
        var capturedLoader: ClassLoader? = null
        val sentinelZip = tempDir.resolve("sentinel.zip")
        val sentinelFs =
            FileSystems.newFileSystem(java.net.URI.create("jar:${sentinelZip.toUri()}"), mapOf("create" to "true"))
        val (fs, closer) =
            JdkRuntimeIndex.openJrtFileSystem(targetHome.toRealPath(), runningHome) { _, env, loader ->
                capturedEnv = env
                capturedLoader = loader
                sentinelFs
            }
        assertSame(sentinelFs, fs)
        assertEquals(targetHome.toRealPath().toString(), capturedEnv?.get("java.home"))
        assertTrue(capturedLoader is URLClassLoader)
        assertEquals(jrtJar.toUri().toURL(), (capturedLoader as URLClassLoader).urLs.single())
        closer?.close()
    }

    @Test
    fun `openJrtFileSystem default opener loads target jrt FileSystemProvider via ServiceLoader`(
        @TempDir tempDir: Path,
    ) {
        val runningHome = Path.of(System.getProperty("java.home")).toRealPath()
        val targetHome = Files.createDirectories(tempDir.resolve("custom-jdk"))
        val libDir = Files.createDirectories(targetHome.resolve("lib"))
        val jrtJar = libDir.resolve("jrt-fs.jar")
        // Empty jar with no jrt FileSystemProvider must fail with ERR_INVALID_JDK_IMAGE instead of opening host jrt:/
        java.util.jar
            .JarOutputStream(Files.newOutputStream(jrtJar))
            .use { }

        val ex =
            assertThrows(dev.mazewall.sbob.schema.SbobFailureException::class.java) {
                JdkRuntimeIndex.openJrtFileSystem(targetHome.toRealPath(), runningHome)
            }
        assertEquals(dev.mazewall.sbob.schema.ExitCode.ERR_INVALID_JDK_IMAGE, ex.exitCode)
        assertTrue(ex.message.orEmpty().contains("jrt"))
    }

    @Test
    fun `methodExists caches class metadata consistently`() {
        JdkRuntimeIndex.open(null).use { jdk ->
            assertTrue(jdk.methodExists("java/lang/String", "length", "()I"))
            assertTrue(jdk.methodExists("java/lang/String", "length", "()I"))
            assertTrue(!jdk.methodExists("java/lang/String", "noSuchMethod", "()V"))
            assertTrue(!jdk.methodExists("java/lang/String", "noSuchMethod", "()V"))
        }
    }
}
