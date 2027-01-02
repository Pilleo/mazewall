package dev.mazewall.build

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path

class ArchitectureAtlasTest {
    @TempDir
    lateinit var repoRoot: Path

    private val fixtureModules =
        listOf(
            AtlasModuleMetadata(":platform", "platform", "platform/api/platform.api"),
            AtlasModuleMetadata(":enforcer", "enforcer", "enforcer/api/enforcer.api"),
            AtlasModuleMetadata(":sbob:annotations", "sbob/annotations", null),
        )

    @Test
    fun `scans mass, JPMS exports, dependencies, compressed concepts, entrypoints, and kernel sprawl`() {
        writeFixtureRepository()

        val snapshot = ArchitectureAtlasPolicy.scanRepository(repoRoot, fixtureModules, "2026-12-24")

        assertEquals(3, snapshot.modules.size)
        assertEquals(4, snapshot.totalFiles)
        assertEquals(18, snapshot.totalLoc)
        assertEquals(7, snapshot.totalApiLines)
        assertEquals(2, snapshot.totalApiConcepts)

        val platform = snapshot.modules.first { it.modulePath == ":platform" }
        assertEquals("1 public, 1 qualified", platform.jpmsSummary)
        assertTrue(platform.dependencies.isEmpty())

        val enforcer = snapshot.modules.first { it.modulePath == ":enforcer" }
        assertEquals("1 public", enforcer.jpmsSummary)
        assertEquals(listOf(":platform"), enforcer.dependencies)

        val annotations = snapshot.modules.first { it.modulePath == ":sbob:annotations" }
        assertEquals("automatic", annotations.jpmsSummary)
        assertEquals(null, annotations.apiLines)

        assertEquals(
            listOf("enforcer/src/main/kotlin/dev/mazewall/enforcer/DemoMain.kt"),
            snapshot.entrypoints.map { it.relativePath },
        )
        assertEquals(
            listOf("enforcer/src/main/kotlin/dev/mazewall/enforcer/DemoComposer.kt"),
            snapshot.seccompComposers,
        )
        assertEquals(
            listOf("enforcer/src/main/kotlin/dev/mazewall/enforcer/DemoComposer.kt"),
            snapshot.landlockAppliers,
        )
        assertEquals(
            listOf("platform/src/main/kotlin/dev/mazewall/platform/ConnMachine.kt"),
            snapshot.stateMachineFiles,
        )
        assertEquals("dev.mazewall.enforcer", snapshot.topPackages.first().packageName)
        assertEquals(2, snapshot.topPackages.first().fileCount)
    }

    @Test
    fun `update preserves last_verified and verify fails closed on drift`() {
        writeFixtureRepository()
        val atlasPath = repoRoot.resolve(ArchitectureAtlasPolicy.ATLAS_RELATIVE_PATH)
        Files.createDirectories(atlasPath.parent)
        Files.writeString(
            atlasPath,
            """
            ---
            status: active
            owner_packages: ["dev.mazewall.build"]
            last_verified: 2026-01-15
            ---
            stale
            """.trimIndent() + "\n",
        )

        val updated = ArchitectureAtlasPolicy.update(repoRoot, atlasPath, fixtureModules)
        assertEquals("2026-01-15", updated.lastVerified)
        val markdown = Files.readString(atlasPath)
        assertTrue(markdown.contains("last_verified: 2026-01-15"))
        assertTrue(markdown.contains("flowchart LR"))
        assertFalse(markdown.contains("test-support"))
        assertTrue(markdown.trimEnd('\n').lineSequence().count() <= ArchitectureAtlasPolicy.MAX_ATLAS_LINES)

        ArchitectureAtlasPolicy.verify(repoRoot, atlasPath, fixtureModules)

        Files.writeString(atlasPath, markdown + "\nextra drift line\n")
        val error =
            assertThrows(IllegalStateException::class.java) {
                ArchitectureAtlasPolicy.verify(repoRoot, atlasPath, fixtureModules)
            }
        assertTrue(error.message!!.contains("Architecture atlas drift detected"))
        assertTrue(error.message!!.contains("updateArchitectureAtlas"))
    }

    @Test
    fun `rendered atlas excludes volatile metrics while metrics report includes them`() {
        writeFixtureRepository()
        val snapshotBefore = ArchitectureAtlasPolicy.scanRepository(repoRoot, fixtureModules, "2026-12-24")
        val atlasBefore = ArchitectureAtlasPolicy.renderMarkdown(snapshotBefore)
        val metricsMarkdown = ArchitectureAtlasPolicy.renderMetricsMarkdown(snapshotBefore)

        assertFalse(atlasBefore.contains("| Public `.api` surface |"))
        assertFalse(atlasBefore.contains("| Top ${ArchitectureAtlasPolicy.TOP_PACKAGE_LIMIT} package hotspots |"))
        assertFalse(atlasBefore.contains("| LOC |"))
        assertFalse(atlasBefore.contains("| Files |"))
        assertFalse(atlasBefore.contains("`${snapshotBefore.totalLoc}` LOC"))
        assertTrue(atlasBefore.contains("reportArchitectureMetrics"))
        assertTrue(atlasBefore.contains("| Module | JPMS Exports | Module Dependencies |"))

        assertTrue(metricsMarkdown.contains("| Public `.api` surface |"))
        assertTrue(metricsMarkdown.contains("| Top ${ArchitectureAtlasPolicy.TOP_PACKAGE_LIMIT} package hotspots |"))
        assertTrue(metricsMarkdown.contains("`${snapshotBefore.totalFiles}` files, `${snapshotBefore.totalLoc}` LOC"))
        assertTrue(metricsMarkdown.contains("| Module | Files | LOC | `.api` Lines | Concepts |"))

        val targetSource = repoRoot.resolve("enforcer/src/main/kotlin/dev/mazewall/enforcer/DemoMain.kt")
        Files.writeString(targetSource, Files.readString(targetSource) + "\n// extra line 1\n// extra line 2\n")
        val snapshotAfter = ArchitectureAtlasPolicy.scanRepository(repoRoot, fixtureModules, "2026-12-24")
        val atlasAfter = ArchitectureAtlasPolicy.renderMarkdown(snapshotAfter)

        assertEquals(snapshotBefore.totalLoc + 3, snapshotAfter.totalLoc)
        assertEquals(atlasBefore, atlasAfter)
    }

    @Test
    fun `verify fails closed when atlas file is missing or exceeds line budget`() {
        writeFixtureRepository()
        val atlasPath = repoRoot.resolve(ArchitectureAtlasPolicy.ATLAS_RELATIVE_PATH)

        val missingError =
            assertThrows(IllegalStateException::class.java) {
                ArchitectureAtlasPolicy.verify(repoRoot, atlasPath, fixtureModules)
            }
        assertTrue(missingError.message!!.contains("Missing architecture atlas file"))

        Files.createDirectories(atlasPath.parent)
        Files.writeString(atlasPath, (1..181).joinToString("\n") { "line $it" } + "\n")
        val budgetError =
            assertThrows(IllegalStateException::class.java) {
                ArchitectureAtlasPolicy.verify(repoRoot, atlasPath, fixtureModules)
            }
        assertTrue(budgetError.message!!.contains("exceeds 180-line budget"))
    }

    @Test
    fun `discoverPublishedModules ignores indented includes and non-published modules`() {
        writeFile(
            "settings.gradle.kts",
            """
            include(":alpha")
            include(":alpha:sub")
            include(":nonpub")
            if (true) {
                include(":optin")
            }
            """.trimIndent() + "\n",
        )
        writeFile("alpha/build.gradle.kts", "plugins { id(\"mazewall.publishing-conventions\") }\n")
        writeFile("alpha/api/alpha.api", "public final class Alpha\n")
        writeFile("alpha/sub/build.gradle.kts", "plugins { id(\"mazewall.publishing-conventions\") }\n")
        writeFile("nonpub/build.gradle.kts", "plugins { id(\"mazewall.quality-conventions\") }\n")
        writeFile("optin/build.gradle.kts", "plugins { id(\"mazewall.publishing-conventions\") }\n")

        val discovered = ArchitectureAtlasPolicy.discoverPublishedModules(repoRoot)

        assertEquals(
            listOf(
                AtlasModuleMetadata(":alpha", "alpha", "alpha/api/alpha.api"),
                AtlasModuleMetadata(":alpha:sub", "alpha/sub", null),
            ),
            discovered,
        )
    }

    @Test
    fun `discoverPublishedModules matches the real repository published module list and order`() {
        val realRoot = Path.of("..").toAbsolutePath().normalize()
        val discovered = ArchitectureAtlasPolicy.discoverPublishedModules(realRoot)

        assertEquals(
            listOf(
                ":platform",
                ":enforcer",
                ":profiler",
                ":kernelhound",
                ":kernelhound-sbob",
                ":kernelhound-portals",
                ":portals:runtime",
                ":portals:codegen",
                ":portals:worker",
                ":portals:processor",
                ":portals:testing",
                ":sbob:annotations",
                ":sbob:schema",
                ":sbob:core",
                ":sbob:graalvm-feature",
                ":sbob:cli",
                ":sbob:gradle-plugin",
                ":sbob:maven-plugin",
                ":sbob:runtime",
                ":sbob:agent",
                ":sbob:spring-boot",
                ":sbob:adapters",
                ":sbob:micronaut",
            ),
            discovered.map { it.modulePath },
        )
        val withoutApi = discovered.filter { it.apiSnapshotPath == null }.map { it.modulePath }
        assertEquals(listOf(":portals:processor", ":sbob:annotations", ":sbob:maven-plugin", ":sbob:micronaut"), withoutApi)
    }

    private fun writeFixtureRepository() {
        // :platform
        writeFile(
            "platform/src/main/java/module-info.java",
            """
            module dev.mazewall.platform {
                exports dev.mazewall.platform;
                exports dev.mazewall.ffi to dev.mazewall.enforcer;
            }
            """.trimIndent() + "\n",
        )
        writeFile(
            "platform/src/main/kotlin/dev/mazewall/platform/ConnMachine.kt",
            """
            package dev.mazewall.platform

            class ConnMachine
            """.trimIndent() + "\n",
        )
        writeFile(
            "platform/api/platform.api",
            """
            public final class dev/mazewall/platform/ConnMachine
            public final class dev/mazewall/platform/ConnMachine${'$'}Companion
            public final class dev/mazewall/platform/ConnMachine${'$'}${'$'}serializer
            """.trimIndent() + "\n",
        )

        // :enforcer
        writeFile(
            "enforcer/build.gradle.kts",
            """
            dependencies {
                api(project(":platform"))
                testImplementation(project(":test-support:shared"))
            }
            """.trimIndent() + "\n",
        )
        writeFile(
            "enforcer/src/main/java/module-info.java",
            """
            module dev.mazewall.enforcer {
                exports dev.mazewall.enforcer;
            }
            """.trimIndent() + "\n",
        )
        writeFile(
            "enforcer/src/main/kotlin/dev/mazewall/enforcer/DemoComposer.kt",
            """
            package dev.mazewall.enforcer

            fun compose() {
                builder.checkArch(arch)
                Landlock.apply(rules)
            }
            """.trimIndent() + "\n",
        )
        writeFile(
            "enforcer/src/main/kotlin/dev/mazewall/enforcer/DemoMain.kt",
            """
            package dev.mazewall.enforcer

            object DemoMain {
                fun main(args: Array<String>) {
                    println(args.size)
                }
            }
            """.trimIndent() + "\n",
        )
        writeFile(
            "enforcer/src/main/kotlin/dev/mazewall/enforcer/BpfBuilder.kt",
            """
            package dev.mazewall.enforcer

            class BpfBuilder { fun checkArch(x: Int) = x }
            """.trimIndent(),
        )
        // Overwrite check to count exact non-excluded files:
        Files.delete(repoRoot.resolve("enforcer/src/main/kotlin/dev/mazewall/enforcer/BpfBuilder.kt"))
        writeFile(
            "enforcer/api/enforcer.api",
            """
            public final class dev/mazewall/enforcer/DemoMain
            // trailing comment
            // line 3
            // line 4
            """.trimIndent() + "\n",
        )

        // :sbob:annotations (automatic module, no .api)
        writeFile(
            "sbob/annotations/src/main/java/dev/mazewall/sbob/annotations/Marker.java",
            """
            package dev.mazewall.sbob.annotations;
            public @interface Marker {}
            """.trimIndent() + "\n",
        )
    }

    private fun writeFile(
        relativePath: String,
        content: String,
    ) {
        val target = repoRoot.resolve(relativePath)
        Files.createDirectories(target.parent)
        Files.writeString(target, content)
    }
}
