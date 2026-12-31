@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.profiler.api

import dev.mazewall.enforcer.api.execution.PinnedArtifactsManifest
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.ByteArrayOutputStream
import java.io.PrintStream
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.security.MessageDigest
import java.util.HexFormat
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream
import javax.tools.ToolProvider
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class ArtifactsLockCommandTest {
    @TempDir
    lateinit var tempDir: Path

    @Test
    fun `writes canonical pinned-artifacts manifest and validates entry in class_path`() {
        val appJar = compileFixtureJar("app-lock.jar")
        val modJar = Files.writeString(tempDir.resolve("helper.jar"), "stub-module-jar")
        val outManifest = tempDir.resolve("pinned-artifacts.json")
        val stdout = ByteArrayOutputStream()

        val exit =
            ArtifactsLockCommand.execute(
                listOf(
                    "--entry",
                    "com.example.lock.LockFixture#readFile(Ljava/nio/file/Path;)[B",
                    "--read-root",
                    "/srv/data",
                    "--write-root",
                    "/srv/out",
                    "--live-dir",
                    "/etc/mazewall/live",
                    "--module-jar",
                    "helper=$modJar",
                    "--class-jar",
                    "app=$appJar",
                    "--out",
                    outManifest.toString(),
                ),
                stdout = PrintStream(stdout, true, StandardCharsets.UTF_8),
            )
        assertEquals(0, exit)
        assertTrue(stdout.toString(StandardCharsets.UTF_8).contains("LOCKED PinnedArtifactsManifest"))

        val loaded = PinnedArtifactsManifest.load(outManifest)
        loaded.verifyFilesOnDisk()
        assertEquals("com.example.lock.LockFixture", loaded.entry.owner)
        assertEquals("readFile", loaded.entry.name)
        assertEquals("(Ljava/nio/file/Path;)[B", loaded.entry.descriptor)
        assertEquals(Path.of("/srv/data"), loaded.readRoot)
        assertEquals(Path.of("/srv/out"), loaded.writeRoot)
        assertEquals(Path.of("/etc/mazewall/live"), loaded.liveDir)
        assertEquals(sha256(appJar), loaded.classPath.single().sha256)
        assertEquals(sha256(modJar), loaded.modulePath.single().sha256)
    }

    @Test
    fun `pins repeatable native-agent entries and rejects duplicate roles`() {
        val appJar = compileFixtureJar("app-native-lock.jar")
        val stackSlotSo = Files.writeString(tempDir.resolve("libmazewall_stack_slot.so"), "slot-bytes")
        val liveStackSo = Files.writeString(tempDir.resolve("libmazewall_live_stack.so"), "live-bytes")
        val outManifest = tempDir.resolve("pinned-native-artifacts.json")
        val stdout = ByteArrayOutputStream()

        val exit =
            ArtifactsLockCommand.execute(
                listOf(
                    "--entry",
                    "com.example.lock.LockFixture#readFile(Ljava/nio/file/Path;)[B",
                    "--class-jar",
                    "app=$appJar",
                    "--native-agent",
                    "stack_slot_agent=$stackSlotSo",
                    "--native-agent",
                    "live_stack_agent=$liveStackSo",
                    "--out",
                    outManifest.toString(),
                ),
                stdout = PrintStream(stdout, true, StandardCharsets.UTF_8),
            )
        assertEquals(0, exit)
        assertTrue(stdout.toString(StandardCharsets.UTF_8).contains("native_agents=2"))

        val loaded = PinnedArtifactsManifest.load(outManifest)
        loaded.verifyFilesOnDisk()
        assertEquals(2, loaded.nativeAgents.size)
        assertEquals(sha256(stackSlotSo), loaded.nativeAgents[0].sha256)
        assertEquals(sha256(liveStackSo), loaded.nativeAgents[1].sha256)
        assertTrue(Files.readString(outManifest).contains("\"native_agents\""))

        val dupOut = tempDir.resolve("dup-native-artifacts.json")
        assertFailsWith<IllegalArgumentException> {
            ArtifactsLockCommand.execute(
                listOf(
                    "--entry",
                    "com.example.lock.LockFixture#readFile(Ljava/nio/file/Path;)[B",
                    "--class-jar",
                    "app=$appJar",
                    "--native-agent",
                    "app=$stackSlotSo",
                    "--out",
                    dupOut.toString(),
                ),
            )
        }
        assertFalse(Files.exists(dupOut))
    }

    @Test
    fun `fails closed when entry is missing or duplicate role or output exists`() {
        val appJar = compileFixtureJar("app-fail.jar")
        val outManifest = tempDir.resolve("fail-artifacts.json")

        // Missing method in existing class
        assertFailsWith<IllegalArgumentException> {
            ArtifactsLockCommand.execute(
                listOf(
                    "--entry",
                    "com.example.lock.LockFixture#nonexistent()V",
                    "--class-jar",
                    "app=$appJar",
                    "--out",
                    outManifest.toString(),
                ),
            )
        }
        assertFalse(Files.exists(outManifest))

        // Missing class
        assertFailsWith<IllegalArgumentException> {
            ArtifactsLockCommand.execute(
                listOf(
                    "--entry",
                    "com.example.lock.MissingClass#run()V",
                    "--class-jar",
                    "app=$appJar",
                    "--out",
                    outManifest.toString(),
                ),
            )
        }
        assertFalse(Files.exists(outManifest))

        // Duplicate role
        val otherJar = Files.writeString(tempDir.resolve("other.jar"), "other-jar")
        assertFailsWith<IllegalArgumentException> {
            ArtifactsLockCommand.execute(
                listOf(
                    "--entry",
                    "com.example.lock.LockFixture#readFile(Ljava/nio/file/Path;)[B",
                    "--module-jar",
                    "same=$otherJar",
                    "--class-jar",
                    "same=$appJar",
                    "--out",
                    outManifest.toString(),
                ),
            )
        }

        // Refuse overwriting existing output
        Files.writeString(outManifest, "{}")
        assertFailsWith<IllegalArgumentException> {
            ArtifactsLockCommand.execute(
                listOf(
                    "--entry",
                    "com.example.lock.LockFixture#readFile(Ljava/nio/file/Path;)[B",
                    "--class-jar",
                    "app=$appJar",
                    "--out",
                    outManifest.toString(),
                ),
            )
        }
    }

    @Test
    fun `eagerly rejects abstract native forbidden owner and reflection entry methods`() {
        val appJar = compileFixtureJar("app-ineligible.jar")
        val outManifest = tempDir.resolve("ineligible.json")

        val reflectMethodClass = listOf("java", "lang", "reflect", "Method").joinToString(".")
        val ineligibleEntries =
            listOf(
                "com.example.lock.LockFixture#nativeMethod()V" to "native",
                "com.example.lock.AbstractLockFixture#abstractMethod()V" to "abstract",
                "java.lang.Class#forName(Ljava/lang/String;)Ljava/lang/Class;" to "forbidden",
                "$reflectMethodClass#invoke(Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;" to "Forbidden",
            )
        for ((entry, expectedFragment) in ineligibleEntries) {
            val failure =
                assertFailsWith<IllegalArgumentException> {
                    ArtifactsLockCommand.execute(
                        listOf(
                            "--entry",
                            entry,
                            "--class-jar",
                            "app=$appJar",
                            "--out",
                            outManifest.toString(),
                        ),
                    )
                }
            assertTrue(
                failure.message.orEmpty().contains(expectedFragment, ignoreCase = true),
                "Expected '$expectedFragment' in failure message for $entry, got: ${failure.message}",
            )
            assertFalse(Files.exists(outManifest))
        }
    }

    @Test
    fun `rejects missing file invalid flags and dangling symlink output`() {
        val appJar = compileFixtureJar("app-symlink.jar")
        val outManifest = tempDir.resolve("missing.json")
        assertFailsWith<IllegalArgumentException> {
            ArtifactsLockCommand.execute(
                listOf(
                    "--entry",
                    "com.example.Main#main([Ljava/lang/String;)V",
                    "--class-jar",
                    "app=${tempDir.resolve("does-not-exist.jar")}",
                    "--out",
                    outManifest.toString(),
                ),
            )
        }
        assertFailsWith<IllegalArgumentException> {
            ArtifactsLockCommand.parseArgs(listOf("--entry", "a#b()V", "--class-jar", "app=relative.jar", "--out", outManifest.toString()))
        }
        assertFailsWith<IllegalArgumentException> {
            ArtifactsLockCommand.parseArgs(listOf("--entry", "a#b()V", "--write-root", "relative/out", "--class-jar", "app=$appJar", "--out", outManifest.toString()))
        }
        assertFailsWith<IllegalArgumentException> {
            ArtifactsLockCommand.parseArgs(listOf("--entry", "a#b()V", "--out", outManifest.toString()))
        }

        val dangling = tempDir.resolve("dangling-manifest.json")
        Files.createSymbolicLink(dangling, tempDir.resolve("never-created.json"))
        assertFailsWith<IllegalArgumentException> {
            ArtifactsLockCommand.execute(
                listOf(
                    "--entry",
                    "com.example.lock.LockFixture#readFile(Ljava/nio/file/Path;)[B",
                    "--class-jar",
                    "app=$appJar",
                    "--out",
                    dangling.toString(),
                ),
            )
        }
    }

    private fun sha256(path: Path): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(path))
        return HexFormat.of().formatHex(digest)
    }

    private fun compileFixtureJar(name: String): Path {
        val srcRoot = tempDir.resolve("src-$name")
        val classesRoot = tempDir.resolve("classes-$name")
        val pkgDir = srcRoot.resolve("com/example/lock")
        Files.createDirectories(pkgDir)
        Files.createDirectories(classesRoot)
        val sourceFile = pkgDir.resolve("LockFixture.java")
        Files.writeString(
            sourceFile,
            """
            package com.example.lock;
            import java.io.IOException;
            import java.nio.file.Files;
            import java.nio.file.Path;
            public final class LockFixture {
                public byte[] readFile(Path p) throws IOException {
                    return Files.readAllBytes(p);
                }
                public native void nativeMethod();
            }
            """.trimIndent(),
        )
        val abstractFile = pkgDir.resolve("AbstractLockFixture.java")
        Files.writeString(
            abstractFile,
            """
            package com.example.lock;
            public abstract class AbstractLockFixture {
                public abstract void abstractMethod();
            }
            """.trimIndent(),
        )
        val compiler = requireNotNull(ToolProvider.getSystemJavaCompiler()) { "JDK compiler required" }
        val exitCode =
            compiler.run(
                null,
                null,
                null,
                "-g",
                "-d",
                classesRoot.toString(),
                sourceFile.toString(),
                abstractFile.toString(),
            )
        assertEquals(0, exitCode, "Fixture compilation failed")
        val jarPath = tempDir.resolve(name)
        JarOutputStream(Files.newOutputStream(jarPath)).use { jar ->
            for (classRel in listOf("com/example/lock/LockFixture.class", "com/example/lock/AbstractLockFixture.class")) {
                jar.putNextEntry(JarEntry(classRel))
                jar.write(Files.readAllBytes(classesRoot.resolve(classRel)))
                jar.closeEntry()
            }
        }
        return jarPath
    }
}
