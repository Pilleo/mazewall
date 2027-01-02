@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.profiler.api

import dev.mazewall.enforcer.api.execution.LiveCorridorAccess
import dev.mazewall.enforcer.api.execution.LiveCorridorEntry
import dev.mazewall.enforcer.api.execution.LiveCorridorFrame
import dev.mazewall.enforcer.api.execution.LiveCorridorPlan
import dev.mazewall.enforcer.api.execution.LiveCorridorProvenance
import dev.mazewall.enforcer.api.execution.LiveCorridorRoute
import dev.mazewall.enforcer.api.execution.PinnedArtifactsManifest
import dev.mazewall.enforcer.api.execution.PinnedManifestEntry
import dev.mazewall.enforcer.api.execution.PinnedPlanArtifact
import dev.mazewall.profiler.compiler.LiveCorridorClassIndex
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.ByteArrayOutputStream
import java.io.PrintStream
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream
import javax.tools.ToolProvider
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class CorridorCliCommandsTest {
    @TempDir
    lateinit var tempDir: Path

    @Test
    fun `LiveCorridorCli handles version, unknown commands, and error exit codes`() {
        val verOut = ByteArrayOutputStream()
        assertEquals(0, LiveCorridorCli.run(arrayOf("version"), stdout = streamOf(verOut)))
        assertTrue(verOut.toString(StandardCharsets.UTF_8).contains("live-corridor-cli-1"))

        val verErr = ByteArrayOutputStream()
        assertEquals(2, LiveCorridorCli.run(arrayOf("version", "extra"), stderr = streamOf(verErr)))
        assertTrue(verErr.toString(StandardCharsets.UTF_8).contains("usage:"))

        val unknownErr = ByteArrayOutputStream()
        assertEquals(2, LiveCorridorCli.run(arrayOf("nope"), stderr = streamOf(unknownErr)))
        assertTrue(unknownErr.toString(StandardCharsets.UTF_8).contains("corridor-check-upgrade"))

        val badJson = tempDir.resolve("bad.json").also { Files.writeString(it, "{not-json") }
        val serErr = ByteArrayOutputStream()
        assertEquals(
            2,
            LiveCorridorCli.run(
                arrayOf("corridor-diff", "--baseline", badJson.toString(), "--candidate", badJson.toString()),
                stderr = streamOf(serErr),
            ),
        )

        val missingFile = tempDir.resolve("missing.json")
        val argErr = ByteArrayOutputStream()
        assertEquals(
            2,
            LiveCorridorCli.run(
                arrayOf("corridor-diff", "--baseline", missingFile.toString(), "--candidate", missingFile.toString()),
                stderr = streamOf(argErr),
            ),
        )
    }

    @Test
    fun `LiveCorridorCli dispatches corridor-check-upgrade with flags and error handling`() {
        val jar = compileReaderJar("cli-up")
        val sha = LiveCorridorClassIndex.sha256File(jar)
        val entry = LiveCorridorFrame("com.example.cli.Reader", "readOne", "(Ljava/lang/String;)I")
        val plan =
            LiveCorridorPlan(
                provenance = LiveCorridorProvenance("test", "note"),
                entry = entry,
                pinnedArtifacts = listOf(PinnedPlanArtifact(jar.fileName.toString(), sha)),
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
        val planPath = tempDir.resolve("cli-plan.json").also { Files.writeString(it, plan.toJson()) }
        val javaHome = Path.of(System.getProperty("java.home")).toAbsolutePath().normalize()

        val okOut = ByteArrayOutputStream()
        assertEquals(
            0,
            LiveCorridorCli.run(
                arrayOf(
                    "corridor-check-upgrade",
                    "--plan",
                    planPath.toString(),
                    "--pin-jar",
                    jar.toString(),
                    "--java-home",
                    javaHome.toString(),
                    "--target-jdk-feature",
                    Runtime.version().feature().toString(),
                ),
                stdout = streamOf(okOut),
            ),
        )
        assertTrue(okOut.toString(StandardCharsets.UTF_8).contains("INTACT"))

        val errOut = ByteArrayOutputStream()
        assertEquals(
            2,
            LiveCorridorCli.run(
                arrayOf("corridor-check-upgrade", "--plan", planPath.toString(), "--pin-jar", "bad=$jar", "--target-jdk-feature", "8"),
                stderr = streamOf(errOut),
            ),
        )
        assertEquals(
            2,
            LiveCorridorCli.run(
                arrayOf("corridor-check-upgrade", "--plan", planPath.toString(), "--pin-jar", "a=$jar", "--target-jdk-feature", "abc"),
                stderr = silent(),
            ),
        )
        assertEquals(
            2,
            LiveCorridorCli.run(
                arrayOf("corridor-check-upgrade", "--plan", planPath.toString(), "--unknown"),
                stderr = silent(),
            ),
        )
        assertEquals(
            2,
            LiveCorridorCli.run(
                arrayOf("corridor-check-upgrade", "--plan", planPath.toString(), "--json", "--json", "--pin-jar", jar.toString()),
                stderr = silent(),
            ),
        )
        assertEquals(
            2,
            LiveCorridorCli.run(
                arrayOf("corridor-check-upgrade", "--plan", planPath.toString(), "--pin-jar"),
                stderr = silent(),
            ),
        )
        assertEquals(
            2,
            LiveCorridorCli.run(
                arrayOf("corridor-check-upgrade", "--plan", "relative.json", "--pin-jar", jar.toString()),
                stderr = silent(),
            ),
        )
    }

    @Test
    fun `LiveCorridorCli dispatches corridor-diff and rejects invalid flag combinations`() {
        val entry = LiveCorridorFrame("com.example.App", "run", "()V")
        val frames = listOf(LiveCorridorRoute.OPENAT0.boundaryFrame(), entry)
        val sha = "b".repeat(64)
        val plan =
            LiveCorridorPlan(
                provenance = LiveCorridorProvenance("test", "note"),
                entry = entry,
                pinnedArtifacts = listOf(PinnedPlanArtifact("app", sha)),
                corridors = listOf(LiveCorridorEntry(LiveCorridorRoute.OPENAT0, frames, LiveCorridorAccess.READ)),
            )
        val planPath = tempDir.resolve("diff-plan.json").also { Files.writeString(it, plan.toJson()) }

        val okOut = ByteArrayOutputStream()
        assertEquals(
            0,
            LiveCorridorCli.run(
                arrayOf(
                    "corridor-diff",
                    "--baseline",
                    planPath.toString(),
                    "--candidate",
                    planPath.toString(),
                    "--fail-on-expansion",
                    "--fail-on-additions",
                    "--fail-on-write-additions",
                    "--fail-on-unmediated-drift",
                ),
                stdout = streamOf(okOut),
            ),
        )
        assertTrue(okOut.toString(StandardCharsets.UTF_8).contains("UNCHANGED=1"))

        assertEquals(2, LiveCorridorCli.run(arrayOf("corridor-diff", "--baseline", planPath.toString()), stderr = silent()))
        assertEquals(2, LiveCorridorCli.run(arrayOf("corridor-diff", "--baseline", "rel.json", "--candidate", planPath.toString()), stderr = silent()))
        assertEquals(2, LiveCorridorCli.run(arrayOf("corridor-diff", "--baseline", planPath.toString(), "--unknown"), stderr = silent()))
        assertEquals(2, LiveCorridorCli.run(arrayOf("corridor-diff", "--baseline", planPath.toString(), "--candidate", planPath.toString(), "--json", "--json"), stderr = silent()))
        assertEquals(
            2,
            LiveCorridorCli.run(
                arrayOf(
                    "corridor-diff",
                    "--baseline",
                    planPath.toString(),
                    "--candidate",
                    planPath.toString(),
                    "--allow-degraded-stack-slots",
                    "--allow-degraded-stack-slots",
                ),
                stderr = silent(),
            ),
        )
        assertEquals(
            2,
            LiveCorridorCli.run(arrayOf("corridor-diff", "--baseline", planPath.toString(), "--candidate", planPath.toString(), "--fail-on-expansion", "--fail-on-expansion"), stderr = silent()),
        )
        assertEquals(
            2,
            LiveCorridorCli.run(arrayOf("corridor-diff", "--baseline", planPath.toString(), "--candidate", planPath.toString(), "--fail-on-additions", "--fail-on-additions"), stderr = silent()),
        )
        assertEquals(
            2,
            LiveCorridorCli
                .run(arrayOf("corridor-diff", "--baseline", planPath.toString(), "--candidate", planPath.toString(), "--fail-on-write-additions", "--fail-on-write-additions"), stderr = silent()),
        )
        assertEquals(
            2,
            LiveCorridorCli
                .run(arrayOf("corridor-diff", "--baseline", planPath.toString(), "--candidate", planPath.toString(), "--fail-on-unmediated-drift", "--fail-on-unmediated-drift"), stderr = silent()),
        )
        assertEquals(2, LiveCorridorCli.run(arrayOf("corridor-diff", "--baseline", planPath.toString(), "--candidate", planPath.toString(), "--artifacts", planPath.toString()), stderr = silent()))
        assertEquals(2, LiveCorridorCli.run(arrayOf("corridor-diff", "--baseline", planPath.toString(), "--profile", planPath.toString()), stderr = silent()))
    }

    @Test
    fun `LiveCorridorCli dispatches corridor-xray across entry and artifacts modes and validates flags`() {
        val jar = compileReaderJar("cli-xr")
        val sha = LiveCorridorClassIndex.sha256File(jar)
        val entry = LiveCorridorFrame("com.example.cli.Reader", "readOne", "(Ljava/lang/String;)I")
        val manifest =
            PinnedArtifactsManifest(
                entry = entry,
                readRoot = null,
                liveDir = null,
                modulePath = emptyList(),
                classPath = listOf(PinnedManifestEntry("app", jar.toRealPath(), sha)),
            )
        val manifestPath = tempDir.resolve("xr-artifacts.json").also { Files.writeString(it, manifest.toJson()) }

        val textOut = ByteArrayOutputStream()
        assertEquals(
            0,
            LiveCorridorCli.run(
                arrayOf(
                    "corridor-xray",
                    "--entry",
                    "com.example.cli.Reader#readOne(Ljava/lang/String;)I",
                    "--artifacts",
                    manifestPath.toString(),
                    "--app-role",
                    "app",
                    "--include-jvm-baseline",
                ),
                stdout = streamOf(textOut),
            ),
        )
        assertTrue(textOut.toString(StandardCharsets.UTF_8).contains("CORRIDOR X-RAY (preflight): OK"))

        val jsonOut = ByteArrayOutputStream()
        assertEquals(
            0,
            LiveCorridorCli.run(
                arrayOf(
                    "corridor-xray",
                    "--entry",
                    "com.example.cli.Reader#readOne(Ljava/lang/String;)I",
                    "--pin-jar",
                    jar.toString(),
                    "--json",
                ),
                stdout = streamOf(jsonOut),
            ),
        )
        assertTrue(jsonOut.toString(StandardCharsets.UTF_8).contains("PREFLIGHT_LEGACY_JAVA_IO_NON_ASCII"))

        assertEquals(2, LiveCorridorCli.run(arrayOf("corridor-xray", "--pin-jar", jar.toString()), stderr = silent()))
        assertEquals(2, LiveCorridorCli.run(arrayOf("corridor-xray", "--entry", "a#b()V", "--unknown"), stderr = silent()))
        assertEquals(2, LiveCorridorCli.run(arrayOf("corridor-xray", "--entry", "a#b()V", "--pin-jar", jar.toString(), "--app-role", " "), stderr = silent()))
        assertEquals(2, LiveCorridorCli.run(arrayOf("corridor-xray", "--entry", "a#b()V", "--pin-jar", jar.toString(), "--json", "--json"), stderr = silent()))
        assertEquals(2, LiveCorridorCli.run(arrayOf("corridor-xray", "--entry", "a#b()V", "--pin-jar", jar.toString(), "--include-jvm-baseline", "--include-jvm-baseline"), stderr = silent()))
        assertEquals(2, LiveCorridorCli.run(arrayOf("corridor-xray", "--entry", "a#b()V", "--pin-jar", jar.toString(), "--fail-on-native-bypass", "--fail-on-native-bypass"), stderr = silent()))
        assertEquals(2, LiveCorridorCli.run(arrayOf("corridor-xray", "--entry", "a#b()V", "--pin-jar", jar.toString(), "--fail-on-aliasing", "--fail-on-aliasing"), stderr = silent()))
        assertEquals(2, LiveCorridorCli.run(arrayOf("corridor-xray", "--entry", "a#b()V", "--artifacts", manifestPath.toString(), "--pin-jar", jar.toString()), stderr = silent()))
    }

    private fun compileReaderJar(tag: String): Path {
        val srcDir = Files.createDirectories(tempDir.resolve("src-$tag"))
        val outDir = Files.createDirectories(tempDir.resolve("out-$tag"))
        val srcFile = srcDir.resolve("com/example/cli/Reader.java")
        Files.createDirectories(srcFile.parent)
        Files.writeString(
            srcFile,
            """
            package com.example.cli;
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
        val javac = checkNotNull(ToolProvider.getSystemJavaCompiler())
        assertEquals(0, javac.run(null, null, null, "-g", "-d", outDir.toString(), srcFile.toString()))
        val jar = tempDir.resolve("$tag.jar")
        JarOutputStream(Files.newOutputStream(jar)).use { jos ->
            jos.putNextEntry(JarEntry("com/example/cli/Reader.class"))
            jos.write(Files.readAllBytes(outDir.resolve("com/example/cli/Reader.class")))
            jos.closeEntry()
        }
        return jar
    }

    private fun streamOf(out: ByteArrayOutputStream): PrintStream = PrintStream(out, true, StandardCharsets.UTF_8)

    private fun silent(): PrintStream = streamOf(ByteArrayOutputStream())
}
