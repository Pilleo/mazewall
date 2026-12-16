package io.mazewall.build

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path

class StageTestKitMavenRepoTaskTest {
    @TempDir
    lateinit var tempDir: Path

    @Test
    fun `stages artifacts into maven layout skips non-runtime jars cleans stale files and writes path-free manifest`() {
        val files21 = tempDir.resolve("files-2.1")
        val targetRepo = tempDir.resolve("target-repo")
        val manifest = tempDir.resolve("manifest.txt")

        val coordHashDir = files21.resolve("org.example/demo-lib/1.2.3/abc123")
        Files.createDirectories(coordHashDir)
        Files.writeString(coordHashDir.resolve("demo-lib-1.2.3.jar"), "jar-bytes")
        Files.writeString(coordHashDir.resolve("demo-lib-1.2.3.pom"), "<project/>")
        Files.writeString(coordHashDir.resolve("demo-lib-1.2.3.module"), "{}")
        Files.writeString(coordHashDir.resolve("demo-lib-1.2.3-sources.jar"), "sources")
        Files.writeString(coordHashDir.resolve("demo-lib-1.2.3-javadoc.jar"), "javadoc")
        Files.writeString(coordHashDir.resolve("demo-lib-1.2.3-tests.jar"), "tests")

        val stale = targetRepo.resolve("org/old/stale-lib/0.0.1/stale.jar")
        Files.createDirectories(stale.parent)
        Files.writeString(stale, "old")

        StageTestKitMavenRepoTask.stageRepository(
            files21 = files21,
            requestedCoordinates = setOf("org.example:demo-lib:1.2.3"),
            targetRoot = targetRepo,
            manifest = manifest,
        )

        assertFalse(Files.exists(stale))
        val stagedDir = targetRepo.resolve("org/example/demo-lib/1.2.3")
        assertTrue(Files.isRegularFile(stagedDir.resolve("demo-lib-1.2.3.jar")))
        assertTrue(Files.isRegularFile(stagedDir.resolve("demo-lib-1.2.3.pom")))
        assertTrue(Files.isRegularFile(stagedDir.resolve("demo-lib-1.2.3.module")))
        assertFalse(Files.exists(stagedDir.resolve("demo-lib-1.2.3-sources.jar")))
        assertFalse(Files.exists(stagedDir.resolve("demo-lib-1.2.3-javadoc.jar")))
        assertFalse(Files.exists(stagedDir.resolve("demo-lib-1.2.3-tests.jar")))

        val manifestText = Files.readString(manifest)
        assertFalse(manifestText.contains(tempDir.toString()))
        assertEquals(
            listOf(
                "org.example/demo-lib/1.2.3/demo-lib-1.2.3.jar:9",
                "org.example/demo-lib/1.2.3/demo-lib-1.2.3.module:2",
                "org.example/demo-lib/1.2.3/demo-lib-1.2.3.pom:10",
            ),
            manifestText.lines().filter(String::isNotBlank),
        )
    }

    @Test
    fun `follows module redirect and pom parent regardless of parent tag order`() {
        val files21 = tempDir.resolve("files-2.1")
        val targetRepo = tempDir.resolve("target-repo")
        val manifest = tempDir.resolve("manifest.txt")

        val jvmDir = files21.resolve("org.jetbrains.kotlinx/kotlinx-coroutines-core-jvm/1.8.0/h1")
        Files.createDirectories(jvmDir)
        Files.writeString(jvmDir.resolve("kotlinx-coroutines-core-jvm-1.8.0.jar"), "coro")
        Files.writeString(
            jvmDir.resolve("kotlinx-coroutines-core-jvm-1.8.0.module"),
            """
            {
              "component": {
                "url": "../../kotlinx-coroutines-core/1.8.0/kotlinx-coroutines-core-1.8.0.module"
              }
            }
            """.trimIndent(),
        )
        Files.writeString(
            jvmDir.resolve("kotlinx-coroutines-core-jvm-1.8.0.pom"),
            """
            <project>
              <parent>
                <artifactId>example-parent</artifactId>
                <version>9.0.0</version>
                <groupId>org.example.parent</groupId>
              </parent>
            </project>
            """.trimIndent(),
        )

        val rootModuleDir = files21.resolve("org.jetbrains.kotlinx/kotlinx-coroutines-core/1.8.0/h2")
        Files.createDirectories(rootModuleDir)
        Files.writeString(rootModuleDir.resolve("kotlinx-coroutines-core-1.8.0.module"), "{}")

        val parentPomDir = files21.resolve("org.example.parent/example-parent/9.0.0/h3")
        Files.createDirectories(parentPomDir)
        Files.writeString(parentPomDir.resolve("example-parent-9.0.0.pom"), "<project/>")

        StageTestKitMavenRepoTask.stageRepository(
            files21 = files21,
            requestedCoordinates = setOf("org.jetbrains.kotlinx:kotlinx-coroutines-core-jvm:1.8.0"),
            targetRoot = targetRepo,
            manifest = manifest,
        )

        assertTrue(
            Files.isRegularFile(
                targetRepo.resolve("org/jetbrains/kotlinx/kotlinx-coroutines-core/1.8.0/kotlinx-coroutines-core-1.8.0.module"),
            ),
        )
        assertTrue(
            Files.isRegularFile(
                targetRepo.resolve("org/example/parent/example-parent/9.0.0/example-parent-9.0.0.pom"),
            ),
        )
    }

    @Test
    fun `fails closed when requested coordinate is missing from module cache`() {
        val files21 = tempDir.resolve("files-2.1")
        Files.createDirectories(files21)

        assertThrows(IllegalStateException::class.java) {
            StageTestKitMavenRepoTask.stageRepository(
                files21 = files21,
                requestedCoordinates = setOf("org.example:missing:1.0.0"),
                targetRoot = tempDir.resolve("target-repo"),
                manifest = tempDir.resolve("manifest.txt"),
            )
        }
    }

    @Test
    fun `stages imported BOMs with property substitution and parent POMs while skipping absent optional BOMs`() {
        val files21 = tempDir.resolve("files-2.1")
        val targetRepo = tempDir.resolve("target-repo")
        val manifest = tempDir.resolve("manifest.txt")

        val rootBomDir = files21.resolve("org.example.boot/boot-bom/4.1.1/h1")
        Files.createDirectories(rootBomDir)
        Files.writeString(
            rootBomDir.resolve("boot-bom-4.1.1.pom"),
            """
            <project>
              <groupId>org.example.boot</groupId>
              <artifactId>boot-bom</artifactId>
              <version>4.1.1</version>
              <properties>
                <spring-framework.version>7.0.9</spring-framework.version>
                <absent-bom.version>1.2.3</absent-bom.version>
              </properties>
              <dependencyManagement>
                <dependencies>
                  <dependency>
                    <groupId>org.example.spring</groupId>
                    <artifactId>spring-bom</artifactId>
                    <version>${'$'}{spring-framework.version}</version>
                    <type>pom</type>
                    <scope>import</scope>
                  </dependency>
                  <dependency>
                    <groupId>org.example.optional</groupId>
                    <artifactId>absent-bom</artifactId>
                    <version>${'$'}{absent-bom.version}</version>
                    <scope>import</scope>
                  </dependency>
                  <dependency>
                    <groupId>org.example.runtime</groupId>
                    <artifactId>not-imported</artifactId>
                    <version>${'$'}{project.version}</version>
                  </dependency>
                </dependencies>
              </dependencyManagement>
            </project>
            """.trimIndent(),
        )

        val importedBomDir = files21.resolve("org.example.spring/spring-bom/7.0.9/h2")
        Files.createDirectories(importedBomDir)
        Files.writeString(
            importedBomDir.resolve("spring-bom-7.0.9.pom"),
            """
            <project>
              <parent>
                <groupId>org.example.spring</groupId>
                <artifactId>spring-parent</artifactId>
                <version>7.0.9</version>
              </parent>
            </project>
            """.trimIndent(),
        )

        val parentPomDir = files21.resolve("org.example.spring/spring-parent/7.0.9/h3")
        Files.createDirectories(parentPomDir)
        Files.writeString(parentPomDir.resolve("spring-parent-7.0.9.pom"), "<project/>")

        StageTestKitMavenRepoTask.stageRepository(
            files21 = files21,
            requestedCoordinates = setOf("org.example.boot:boot-bom:4.1.1"),
            targetRoot = targetRepo,
            manifest = manifest,
        )

        assertTrue(Files.isRegularFile(targetRepo.resolve("org/example/boot/boot-bom/4.1.1/boot-bom-4.1.1.pom")))
        assertTrue(Files.isRegularFile(targetRepo.resolve("org/example/spring/spring-bom/7.0.9/spring-bom-7.0.9.pom")))
        assertTrue(Files.isRegularFile(targetRepo.resolve("org/example/spring/spring-parent/7.0.9/spring-parent-7.0.9.pom")))
        assertFalse(Files.exists(targetRepo.resolve("org/example/optional/absent-bom")))
        assertFalse(Files.exists(targetRepo.resolve("org/example/runtime/not-imported")))
    }
}
