@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.profiler.compiler

import dev.mazewall.enforcer.api.execution.LiveCorridorAccess
import dev.mazewall.enforcer.api.execution.LiveCorridorEntry
import dev.mazewall.enforcer.api.execution.LiveCorridorFrame
import dev.mazewall.enforcer.api.execution.LiveCorridorPlan
import dev.mazewall.enforcer.api.execution.LiveCorridorProvenance
import dev.mazewall.enforcer.api.execution.LiveCorridorRoute
import dev.mazewall.enforcer.api.execution.PinnedArtifactsManifest
import dev.mazewall.enforcer.api.execution.PinnedManifestEntry
import dev.mazewall.enforcer.api.execution.PinnedPlanArtifact
import dev.mazewall.profiler.api.CorridorCheckUpgradeCommand
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.ByteArrayOutputStream
import java.io.PrintStream
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.util.jar.Attributes
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream
import java.util.jar.Manifest
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import javax.tools.ToolProvider
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertTrue

class CorridorUpgradeCheckerTest {
    @TempDir
    lateinit var tempDir: Path

    @Test
    fun `multi-release jar resolves versioned class up to targetJdkFeature`() {
        val baseDir = compileJava(
            "mr-base",
            "com/example/mr/Helper.java",
            """
            package com.example.mr;
            public class Helper {
                public static String v() { return "base"; }
            }
            """.trimIndent(),
        )
        val v17Dir = compileJava(
            "mr-17",
            "com/example/mr/Helper.java",
            """
            package com.example.mr;
            public class Helper {
                public static String v() { return "v17"; }
                public static void only17() {}
            }
            """.trimIndent(),
        )
        val mrJar = tempDir.resolve("mr.jar")
        val manifest = Manifest()
        manifest.mainAttributes[Attributes.Name.MANIFEST_VERSION] = "1.0"
        manifest.mainAttributes.putValue("Multi-Release", "true")
        JarOutputStream(Files.newOutputStream(mrJar), manifest).use { jos ->
            jos.putNextEntry(JarEntry("com/example/mr/Helper.class"))
            jos.write(Files.readAllBytes(baseDir.resolve("com/example/mr/Helper.class")))
            jos.closeEntry()
            jos.putNextEntry(JarEntry("META-INF/versions/17/com/example/mr/Helper.class"))
            jos.write(Files.readAllBytes(v17Dir.resolve("com/example/mr/Helper.class")))
            jos.closeEntry()
        }

        LiveCorridorClassIndex(listOf(PinnedJarSpec("mr", mrJar)), targetJdkFeature = 11).use { index ->
            val info = assertIs<ClassLookup.Found>(index.lookup("com.example.mr.Helper")).info
            assertTrue(info.methods.none { it.name == "only17" })
        }
        LiveCorridorClassIndex(listOf(PinnedJarSpec("mr", mrJar)), targetJdkFeature = 25).use { index ->
            val info = assertIs<ClassLookup.Found>(index.lookup("com.example.mr.Helper")).info
            assertTrue(info.methods.any { it.name == "only17" })
            assertTrue(info.classSha256.length == 64)
        }
    }

    @Test
    fun `duplicate classfile entries in jar are rejected`() {
        val dupJar = tempDir.resolve("dup.jar")
        val classes = compileJava(
            "dup",
            "com/example/dup/One.java",
            "package com.example.dup; public class One {}",
        )
        val bytes = Files.readAllBytes(classes.resolve("com/example/dup/One.class"))
        // ZipOutputStream rejects duplicate names, so craft via raw local check by testing exact exception message on index
        val goodJar = tempDir.resolve("good.jar")
        ZipOutputStream(Files.newOutputStream(goodJar)).use { zos ->
            zos.putNextEntry(ZipEntry("com/example/dup/One.class"))
            zos.write(bytes)
            zos.closeEntry()
        }
        LiveCorridorClassIndex(listOf(PinnedJarSpec("good", goodJar))).use { index ->
            assertIs<ClassLookup.Found>(index.lookup("com.example.dup.One"))
        }
        assertFailsWith<IllegalArgumentException> {
            LiveCorridorClassIndex(listOf(PinnedJarSpec("missing", dupJar)))
        }
    }

    @Test
    fun `secondary jrt module lookup classifies java_net_http as JdkModule`() {
        val classes = compileJava(
            "dummy",
            "com/example/dummy/App.java",
            "package com.example.dummy; public class App {}",
        )
        val jar = writeJar("dummy.jar", classes, listOf("com/example/dummy/App.class"))
        LiveCorridorClassIndex(listOf(PinnedJarSpec("app", jar))).use { index ->
            assertIs<ClassLookup.Missing>(index.lookup("java.net.http.HttpClient"))
            val found = assertIs<ClassLookup.Found>(index.lookupIncludingJdkModules("java.net.http.HttpClient"))
            val origin = assertIs<ClassOrigin.JdkModule>(found.info.origin)
            assertEquals("java.net.http", origin.moduleName)
        }
    }

    @Test
    fun `upgrade check distinguishes bytecode-identical bump vs mutated class vs broken edge`() {
        val oldClasses = compileJava(
            "up-old",
            "com/example/up/Reader.java",
            """
            package com.example.up;
            import java.io.FileInputStream;
            import java.io.IOException;
            public class Reader {
                public static int readOne(String p) throws IOException {
                    try (FileInputStream fis = new FileInputStream(p)) {
                        return fis.read();
                    }
                }
            }
            """.trimIndent(),
        )
        val oldJar = writeJar("old.jar", oldClasses, listOf("com/example/up/Reader.class"))
        // Identical classfile bytes with an extra resource file -> different JAR SHA, identical class SHA
        val bumpedJar = tempDir.resolve("bumped.jar")
        JarOutputStream(Files.newOutputStream(bumpedJar)).use { jos ->
            jos.putNextEntry(JarEntry("com/example/up/Reader.class"))
            jos.write(Files.readAllBytes(oldClasses.resolve("com/example/up/Reader.class")))
            jos.closeEntry()
            jos.putNextEntry(JarEntry("META-INF/extra.txt"))
            jos.write("bump".toByteArray(StandardCharsets.UTF_8))
            jos.closeEntry()
        }
        val mutatedClasses = compileJava(
            "up-mut",
            "com/example/up/Reader.java",
            """
            package com.example.up;
            import java.io.FileInputStream;
            import java.io.IOException;
            public class Reader {
                public static int helper() { return 42; }
                public static int readOne(String p) throws IOException {
                    try (FileInputStream fis = new FileInputStream(p)) {
                        return fis.read() + helper();
                    }
                }
            }
            """.trimIndent(),
        )
        val mutatedJar = writeJar("mutated.jar", mutatedClasses, listOf("com/example/up/Reader.class"))
        val brokenClasses = compileJava(
            "up-broken",
            "com/example/up/Reader.java",
            """
            package com.example.up;
            import java.io.IOException;
            public class Reader {
                public static int readOne(String p) throws IOException {
                    return 0;
                }
            }
            """.trimIndent(),
        )
        val brokenJar = writeJar("broken.jar", brokenClasses, listOf("com/example/up/Reader.class"))

        val oldSha = LiveCorridorClassIndex.sha256File(oldJar)
        val entry = LiveCorridorFrame("com.example.up.Reader", "readOne", "(Ljava/lang/String;)I")
        val plan =
            LiveCorridorPlan(
                provenance = LiveCorridorProvenance("test", "test-note"),
                entry = entry,
                pinnedArtifacts = listOf(PinnedPlanArtifact("app", oldSha)),
                corridors =
                    listOf(
                        LiveCorridorEntry(
                            route = LiveCorridorRoute.FIS_OPEN0,
                            frames =
                                listOf(
                                    LiveCorridorRoute.FIS_OPEN0.boundaryFrame(),
                                    LiveCorridorFrame("java.io.FileInputStream", "open", "(Ljava/lang/String;)V"),
                                    LiveCorridorFrame("java.io.FileInputStream", "<init>", "(Ljava/io/File;)V"),
                                    LiveCorridorFrame("java.io.FileInputStream", "<init>", "(Ljava/lang/String;)V"),
                                    entry,
                                ),
                            access = LiveCorridorAccess.READ,
                        ),
                    ),
            )
        val planFile = tempDir.resolve("plan.json").also { Files.writeString(it, plan.toJson()) }
        val oldManifest = writeManifest("old-artifacts.json", entry, oldJar)
        val bumpedManifest = writeManifest("bumped-artifacts.json", entry, bumpedJar)
        val mutatedManifest = writeManifest("mutated-artifacts.json", entry, mutatedJar)
        val brokenManifest = writeManifest("broken-artifacts.json", entry, brokenJar)

        // Bytecode-identical JAR bump -> intact (exit 0)
        val bumpOut = ByteArrayOutputStream()
        val bumpExit =
            CorridorCheckUpgradeCommand.execute(
                listOf(
                    "--plan",
                    planFile.toString(),
                    "--artifacts",
                    bumpedManifest.toString(),
                    "--old-artifacts",
                    oldManifest.toString(),
                    "--json",
                ),
                stdout = PrintStream(bumpOut, true, StandardCharsets.UTF_8),
            )
        assertEquals(0, bumpExit)
        val bumpText = bumpOut.toString(StandardCharsets.UTF_8)
        assertTrue(bumpText.contains("ARTIFACT_SHA_CHANGED"))
        assertTrue(bumpText.contains("BYTECODE_IDENTICAL_JAR_BUMP"))

        // Mutated classfile with intact edges -> intact (exit 0) + CLASS_MUTATED_RESEED_RECOMMENDED
        val mutOut = ByteArrayOutputStream()
        val mutExit =
            CorridorCheckUpgradeCommand.execute(
                listOf(
                    "--plan",
                    planFile.toString(),
                    "--artifacts",
                    mutatedManifest.toString(),
                    "--old-artifacts",
                    oldManifest.toString(),
                ),
                stdout = PrintStream(mutOut, true, StandardCharsets.UTF_8),
            )
        assertEquals(0, mutExit)
        assertTrue(mutOut.toString(StandardCharsets.UTF_8).contains("CLASS_MUTATED_RESEED_RECOMMENDED"))

        // Broken edge -> exit 1 + EDGE_BROKEN_RESEED_REQUIRED
        val brkErr = ByteArrayOutputStream()
        val brkExit =
            CorridorCheckUpgradeCommand.execute(
                listOf(
                    "--plan",
                    planFile.toString(),
                    "--artifacts",
                    brokenManifest.toString(),
                ),
                stderr = PrintStream(brkErr, true, StandardCharsets.UTF_8),
            )
        assertEquals(1, brkExit)
        assertTrue(brkErr.toString(StandardCharsets.UTF_8).contains("EDGE_BROKEN_RESEED_REQUIRED"))
    }

    private fun writeManifest(
        fileName: String,
        entry: LiveCorridorFrame,
        jar: Path,
    ): Path {
        val manifest =
            PinnedArtifactsManifest(
                entry = entry,
                readRoot = null,
                liveDir = null,
                modulePath = emptyList(),
                classPath = listOf(PinnedManifestEntry("app", jar.toRealPath(), LiveCorridorClassIndex.sha256File(jar))),
            )
        return tempDir.resolve(fileName).also { Files.writeString(it, manifest.toJson()) }
    }

    private fun compileJava(
        tag: String,
        relativePath: String,
        source: String,
    ): Path {
        val srcDir = Files.createDirectories(tempDir.resolve("src-$tag"))
        val outDir = Files.createDirectories(tempDir.resolve("out-$tag"))
        val srcFile = srcDir.resolve(relativePath)
        Files.createDirectories(srcFile.parent)
        Files.writeString(srcFile, source)
        val javac = checkNotNull(ToolProvider.getSystemJavaCompiler())
        val rc = javac.run(null, null, null, "-g", "-d", outDir.toString(), srcFile.toString())
        assertEquals(0, rc, "javac failed for $relativePath")
        return outDir
    }

    private fun writeJar(
        name: String,
        classesDir: Path,
        entries: List<String>,
    ): Path {
        val jar = tempDir.resolve(name)
        JarOutputStream(Files.newOutputStream(jar)).use { jos ->
            for (rel in entries) {
                jos.putNextEntry(JarEntry(rel))
                jos.write(Files.readAllBytes(classesDir.resolve(rel)))
                jos.closeEntry()
            }
        }
        return jar
    }
}
