package dev.mazewall.enforcer.internal.supervisor

import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.File
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import java.util.jar.Attributes
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream
import java.util.jar.Manifest
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertTrue

class BypassPathsTest {
    @TempDir
    lateinit var tempDir: Path

    @Test
    fun `resolveForPolicy classifies resolved missing symlink-loop and access-denied paths`() {
        val file = tempDir.resolve("real.txt")
        Files.writeString(file, "ok")
        val resolved = BypassPaths.resolveForPolicy(file)
        assertIs<BypassPaths.PathResolution.Resolved>(resolved)
        assertEquals(file.toRealPath(), resolved.path)

        val missing = BypassPaths.resolveForPolicy(tempDir.resolve("does-not-exist"))
        assertIs<BypassPaths.PathResolution.Unsafe>(missing)
        assertEquals("missing", missing.reason)

        val loopA = tempDir.resolve("loopA")
        val loopB = tempDir.resolve("loopB")
        Files.createSymbolicLink(loopA, loopB)
        Files.createSymbolicLink(loopB, loopA)
        val loop = BypassPaths.resolveForPolicy(loopA)
        assertIs<BypassPaths.PathResolution.Unsafe>(loop)
        assertTrue(loop.reason in setOf("symlink-loop", "filesystem"), "unexpected reason: ${loop.reason}")

        val blockedDir = tempDir.resolve("blocked")
        Files.createDirectories(blockedDir)
        val hiddenChild = blockedDir.resolve("child")
        Files.writeString(hiddenChild, "secret")
        val originalPerms = Files.getPosixFilePermissions(blockedDir)
        Files.setPosixFilePermissions(blockedDir, PosixFilePermissions.fromString("---------"))
        try {
            if (!Files.isReadable(blockedDir)) {
                val denied = BypassPaths.resolveForPolicy(hiddenChild)
                assertIs<BypassPaths.PathResolution.Unsafe>(denied)
                assertEquals("access-denied", denied.reason)
            }
        } finally {
            Files.setPosixFilePermissions(blockedDir, originalPerms)
        }
    }

    @Test
    fun `toRealPathWithFallback resolves existing ancestor symlink and appends missing tail`() {
        val realDir = tempDir.resolve("real-dir")
        Files.createDirectories(realDir)
        val linkDir = tempDir.resolve("link-dir")
        Files.createSymbolicLink(linkDir, realDir)

        val existing = realDir.resolve("file.txt")
        Files.writeString(existing, "x")
        assertEquals(existing.toRealPath(), BypassPaths.toRealPathWithFallback(linkDir.resolve("file.txt")))

        val missingTail = BypassPaths.toRealPathWithFallback(linkDir.resolve("missing1/missing2"))
        assertEquals(realDir.toRealPath().resolve("missing1/missing2"), missingTail)
    }

    @Test
    fun `discoverSafeBypassPaths handles empty inputs javaHome classpath manifest jars corrupt jars and javaagents`() {
        assertTrue(BypassPaths.discoverSafeBypassPaths(null, null, emptyList()).isEmpty())
        assertTrue(BypassPaths.discoverSafeBypassPaths("", "", listOf("-Xmx512m", "-javaagent:")).isEmpty())

        val classesDir = tempDir.resolve("classes")
        val libDir = tempDir.resolve("libs")
        Files.createDirectories(classesDir)
        Files.createDirectories(libDir)
        val relDep = libDir.resolve("rel.jar")
        val absDep = libDir.resolve("abs.jar")
        Files.writeString(relDep, "placeholder")
        Files.writeString(absDep, "placeholder")

        val manifestJar = libDir.resolve("app.jar")
        val manifest =
            Manifest().apply {
                mainAttributes[Attributes.Name.MANIFEST_VERSION] = "1.0"
                mainAttributes[Attributes.Name.CLASS_PATH] = "rel.jar ${absDep.toUri()}  http://[bad noscheme://host/x"
            }
        JarOutputStream(Files.newOutputStream(manifestJar), manifest).use { jos ->
            jos.putNextEntry(JarEntry("META-INF/dummy.txt"))
            jos.write("hi".toByteArray(Charsets.UTF_8))
            jos.closeEntry()
        }

        val corruptJar = libDir.resolve("corrupt.jar")
        Files.writeString(corruptJar, "not-a-zip")
        val missingJar = libDir.resolve("missing.jar")
        val missingHome = tempDir.resolve("no-such-jdk")
        val agentJar = libDir.resolve("agent.jar")
        Files.writeString(agentJar, "agent")

        val classPath =
            listOf(
                "",
                classesDir.toString(),
                manifestJar.toString(),
                corruptJar.toString(),
                missingJar.toString(),
            ).joinToString(File.pathSeparator)

        val discovered =
            BypassPaths.discoverSafeBypassPaths(
                javaHome = missingHome.toString(),
                classPath = classPath,
                jvmArgs = listOf("-Xmx512m", "-javaagent:", "-javaagent:$agentJar=opt=1"),
            )

        assertTrue(discovered.contains(missingHome.toAbsolutePath().normalize()))
        assertTrue(discovered.contains(classesDir.toRealPath()))
        assertTrue(discovered.contains(relDep.toRealPath()))
        assertTrue(discovered.contains(absDep.toRealPath()))
        assertTrue(discovered.contains(agentJar.toRealPath()))
    }

    @Test
    fun `isBypassPath rejects missing paths and accepts files inside java home`() {
        assertFalse(BypassPaths.isBypassPath(tempDir.resolve("definitely-missing")))
        val javaHome = Path.of(System.getProperty("java.home"))
        assertTrue(BypassPaths.isBypassPath(javaHome))
    }
}
