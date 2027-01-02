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
        writeDuplicateEntryZip(dupJar, "com/example/dup/One.class", bytes)

        val err =
            assertFailsWith<IllegalArgumentException> {
                LiveCorridorClassIndex(listOf(PinnedJarSpec("dup", dupJar))).use { }
            }
        assertTrue(
            err.message.orEmpty().contains("Duplicate classfile entry"),
            "Expected duplicate classfile entry error, got: ${err.message}",
        )
    }

    private fun writeDuplicateEntryZip(
        target: Path,
        entryName: String,
        payload: ByteArray,
    ) {
        val nameBytes = entryName.toByteArray(StandardCharsets.UTF_8)
        val crc =
            java.util.zip
                .CRC32()
                .apply { update(payload) }
                .value
                .toInt()
        val out = ByteArrayOutputStream()

        fun writeLe16(v: Int) {
            out.write(v and 0xFF)
            out.write((v ushr 8) and 0xFF)
        }

        fun writeLe32(v: Int) {
            writeLe16(v and 0xFFFF)
            writeLe16((v ushr 16) and 0xFFFF)
        }

        val offsets = ArrayList<Int>(2)
        repeat(2) {
            offsets.add(out.size())
            writeLe32(0x04034B50) // local file header
            writeLe16(20) // version needed
            writeLe16(0) // flags
            writeLe16(0) // STORE
            writeLe16(0) // mod time
            writeLe16(0) // mod date
            writeLe32(crc)
            writeLe32(payload.size)
            writeLe32(payload.size)
            writeLe16(nameBytes.size)
            writeLe16(0) // extra len
            out.write(nameBytes)
            out.write(payload)
        }
        val cdStart = out.size()
        for (offset in offsets) {
            writeLe32(0x02014B50) // central directory header
            writeLe16(20) // version made by
            writeLe16(20) // version needed
            writeLe16(0) // flags
            writeLe16(0) // STORE
            writeLe16(0) // mod time
            writeLe16(0) // mod date
            writeLe32(crc)
            writeLe32(payload.size)
            writeLe32(payload.size)
            writeLe16(nameBytes.size)
            writeLe16(0) // extra len
            writeLe16(0) // comment len
            writeLe16(0) // disk start
            writeLe16(0) // internal attrs
            writeLe32(0) // external attrs
            writeLe32(offset)
            out.write(nameBytes)
        }
        val cdSize = out.size() - cdStart
        writeLe32(0x06054B50) // EOCD
        writeLe16(0)
        writeLe16(0)
        writeLe16(2)
        writeLe16(2)
        writeLe32(cdSize)
        writeLe32(cdStart)
        writeLe16(0)
        Files.write(target, out.toByteArray())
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

    @Test
    fun `upgrade check reports missing label, missing entry class, missing frame method, and forbidden owner`() {
        val classes = compileJava(
            "up-extra",
            "com/example/upx/App.java",
            """
            package com.example.upx;
            public abstract class App {
                public abstract void abs();
                public static void ok() {}
            }
            """.trimIndent(),
        )
        val jar = writeJar("upx.jar", classes, listOf("com/example/upx/App.class"))
        val sha = LiveCorridorClassIndex.sha256File(jar)
        val missingEntry = LiveCorridorFrame("com.example.upx.Missing", "go", "()V")
        val missingPlan =
            LiveCorridorPlan(
                provenance = LiveCorridorProvenance("test", "note"),
                entry = missingEntry,
                pinnedArtifacts = listOf(PinnedPlanArtifact("other-label", sha)),
                corridors =
                    listOf(
                        LiveCorridorEntry(
                            route = LiveCorridorRoute.OPENAT0,
                            frames =
                                listOf(
                                    LiveCorridorRoute.OPENAT0.boundaryFrame(),
                                    LiveCorridorFrame("java.lang.Class", "forName", "(Ljava/lang/String;)Ljava/lang/Class;"),
                                    LiveCorridorFrame("com.example.upx.App", "abs", "()V"),
                                    missingEntry,
                                ),
                            access = LiveCorridorAccess.READ,
                        ),
                    ),
            )
        val report =
            CorridorUpgradeChecker.check(
                UpgradeCheckOptions(
                    plan = missingPlan,
                    candidateJars = listOf(PinnedJarSpec("app", jar)),
                ),
            )
        assertFalse(report.intact)
        val kinds = report.findings.map { it.kind }.toSet()
        assertTrue(UpgradeFindingKind.EDGE_BROKEN_RESEED_REQUIRED in kinds)
        assertTrue(UpgradeFindingKind.LAMBDA_OR_BRIDGE_REGRESSION in kinds)
        assertTrue(report.formatText().contains("BROKEN"))
        assertTrue(report.toJson().contains("\"intact\": false"))
    }

    @Test
    fun `class index handles javaHome validation, declaresMethod, and non-multi-release versioned jar`() {
        val classes = compileJava(
            "idx-extra",
            "com/example/idx/Base.java",
            "package com.example.idx; public class Base { public void hello() {} }",
        )
        val jar = tempDir.resolve("non-mr.jar")
        JarOutputStream(Files.newOutputStream(jar)).use { jos ->
            jos.putNextEntry(JarEntry("com/example/idx/Base.class"))
            jos.write(Files.readAllBytes(classes.resolve("com/example/idx/Base.class")))
            jos.closeEntry()
            jos.putNextEntry(JarEntry("META-INF/versions/17/com/example/idx/Base.class"))
            jos.write(Files.readAllBytes(classes.resolve("com/example/idx/Base.class")))
            jos.closeEntry()
        }
        val currentHome = Path.of(System.getProperty("java.home")).toAbsolutePath().normalize()
        LiveCorridorClassIndex(listOf(PinnedJarSpec("idx", jar)), javaHome = currentHome).use { index ->
            assertTrue(index.declaresMethod("com.example.idx.Base", "hello", "()V"))
            assertFalse(index.declaresMethod("com.example.idx.Base", "nope", "()V"))
            assertFalse(index.declaresMethod("com.example.idx.Missing", "hello", "()V"))
        }
        assertFailsWith<IllegalArgumentException> {
            LiveCorridorClassIndex(listOf(PinnedJarSpec("idx", jar)), javaHome = Path.of("relative/jdk"))
        }
        assertFailsWith<IllegalArgumentException> {
            LiveCorridorClassIndex(listOf(PinnedJarSpec("idx", jar)), javaHome = tempDir.resolve("no-such-jdk"))
        }
    }
}
