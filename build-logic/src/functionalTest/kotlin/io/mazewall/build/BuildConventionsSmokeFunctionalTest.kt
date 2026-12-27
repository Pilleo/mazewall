package io.mazewall.build

import org.gradle.testkit.runner.GradleRunner
import org.gradle.testkit.runner.TaskOutcome
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path

class BuildConventionsSmokeFunctionalTest {
    @TempDir
    lateinit var projectDir: Path

    @Test
    fun `publishing conventions mark enforcer and profiler coroutines optional under configuration cache`() {
        writeBaseGradleProperties()
        Files.writeString(
            projectDir.resolve("settings.gradle.kts"),
            """
            dependencyResolutionManagement {
                versionCatalogs {
                    create("libs") {
                        version("jacoco", "0.8.16")
                        version("ktlintEngine", "2.0.0")
                    }
                }
            }
            rootProject.name = "pub-fixture"
            include(":enforcer", ":profiler")
            """.trimIndent(),
        )
        val moduleBuildScript =
            """
            plugins {
                `java-library`
                id("mazewall.publishing-conventions")
            }
            dependencies {
                implementation("org.jetbrains.kotlinx:kotlinx-coroutines-core-jvm:1.11.0")
            }
            publishing {
                publications {
                    create<MavenPublication>("mavenJava") {
                        from(components["java"])
                    }
                }
            }
            """.trimIndent()
        for (module in listOf("enforcer", "profiler")) {
            Files.createDirectories(projectDir.resolve(module))
            Files.writeString(projectDir.resolve("$module/build.gradle.kts"), moduleBuildScript)
        }

        val first =
            run(
                ":enforcer:generatePomFileForMavenJavaPublication",
                ":profiler:generatePomFileForMavenJavaPublication",
                "--configuration-cache",
            )
        assertEquals(TaskOutcome.SUCCESS, first.task(":enforcer:generatePomFileForMavenJavaPublication")?.outcome)
        assertEquals(TaskOutcome.SUCCESS, first.task(":profiler:generatePomFileForMavenJavaPublication")?.outcome)
        assertTrue(first.output.contains("Configuration cache entry stored"))

        val second =
            run(
                "--rerun-tasks",
                ":enforcer:generatePomFileForMavenJavaPublication",
                ":profiler:generatePomFileForMavenJavaPublication",
                "--configuration-cache",
            )
        assertTrue(second.output.contains("Configuration cache entry reused"))

        for (module in listOf("enforcer", "profiler")) {
            val pom = Files.readString(projectDir.resolve("$module/build/publications/mavenJava/pom-default.xml"))
            assertTrue(pom.contains("<artifactId>kotlinx-coroutines-core-jvm</artifactId>"), "Expected coroutines in $module POM")
            assertTrue(pom.contains("<optional>true</optional>"), "Expected optional=true in $module POM")
        }
    }

    @Test
    fun `tracked ci cache retention init script compiles and runs under configuration cache`() {
        writeBaseGradleProperties()
        Files.writeString(projectDir.resolve("settings.gradle.kts"), "rootProject.name = \"init-fixture\"\n")
        val initScript = findRepoRoot().resolve("gradle/ci-cache-retention.init.gradle.kts")
        assertTrue(Files.isRegularFile(initScript), "Expected init script at $initScript")

        val first = run("-I", initScript.toAbsolutePath().toString(), "help", "--configuration-cache")
        assertEquals(TaskOutcome.SUCCESS, first.task(":help")?.outcome)
        assertTrue(first.output.contains("Configuration cache entry stored"))

        val second = run("-I", initScript.toAbsolutePath().toString(), "help", "--configuration-cache")
        assertEquals(TaskOutcome.SUCCESS, second.task(":help")?.outcome)
        assertTrue(second.output.contains("Configuration cache entry reused"))
    }

    @Test
    fun `consumer verification configures offline and evidence modes under configuration cache`() {
        writeBaseGradleProperties()
        Files.writeString(
            projectDir.resolve("settings.gradle.kts"),
            """
            dependencyResolutionManagement {
                repositoriesMode.set(org.gradle.api.initialization.resolve.RepositoriesMode.FAIL_ON_PROJECT_REPOS)
                repositories {
                    val isCi =
                        providers.environmentVariable("CI").orNull.equals("true", ignoreCase = true) ||
                            providers.environmentVariable("GITHUB_ACTIONS").orNull.equals("true", ignoreCase = true)
                    if (isCi) {
                        maven {
                            name = "GoogleMavenCentralMirror"
                            url = uri("https://maven-central.storage-download.googleapis.com/maven2/")
                            mavenContent {
                                releasesOnly()
                            }
                        }
                    }
                    mavenCentral()
                }
                versionCatalogs {
                    create("libs") {
                        version("jacoco", "0.8.16")
                        version("ktlintEngine", "2.0.0")
                        version("kotlin", "2.4.21")
                        version("springBoot4", "4.2.1")
                        library("kotlinxSerialization", "org.jetbrains.kotlinx:kotlinx-serialization-json:1.13.0")
                        library("spring-boot4-bom", "org.springframework.boot:spring-boot-dependencies:4.2.1")
                    }
                }
            }
            rootProject.name = "consumer-fixture"
            include(":test-support:shared")
            """.trimIndent(),
        )
        Files.createDirectories(projectDir.resolve("test-support/shared"))
        Files.writeString(projectDir.resolve("test-support/shared/build.gradle.kts"), "plugins { `java-library` }\n")
        Files.writeString(
            projectDir.resolve("build.gradle.kts"),
            """
            plugins { id("mazewall.consumer-verification") }
            dependencyLocking { lockMode.set(org.gradle.api.artifacts.dsl.LockMode.DEFAULT) }
            dependencies {
                testImplementation("org.junit.jupiter:junit-jupiter-api:6.1.3")
            }
            """.trimIndent(),
        )

        val localRepo = Files.createDirectories(projectDir.resolve("local-maven"))
        val first = run("consumerCheck", "-PconsumerRepository=${localRepo.toAbsolutePath()}", "--dry-run", "--configuration-cache")
        assertTrue(first.output.contains(":stageConsumerMavenRepo "))
        assertTrue(first.output.contains(":consumerCheck "))
        assertTrue(first.output.contains("Configuration cache entry stored"))

        val second = run("consumerCheck", "-PconsumerRepository=${localRepo.toAbsolutePath()}", "--dry-run", "--configuration-cache")
        assertTrue(second.output.contains("Configuration cache entry reused"))

        val evidenceDryRun =
            run(
                "consumerCheck",
                "-PconsumerRepository=${localRepo.toAbsolutePath()}",
                "-PconsumerEvidence=true",
                "-PconsumerOffline=false",
                "--dry-run",
                "--configuration-cache",
            )
        assertTrue(evidenceDryRun.output.contains(":consumerCheck "))
    }

    private fun writeBaseGradleProperties() {
        Files.writeString(
            projectDir.resolve("gradle.properties"),
            "org.gradle.jvmargs=-Xms256m -XX:MaxRAMPercentage=12.0 -XX:MaxMetaspaceSize=1g -Dfile.encoding=UTF-8 --enable-native-access=ALL-UNNAMED\n",
        )
    }

    private fun run(vararg arguments: String): org.gradle.testkit.runner.BuildResult =
        GradleRunner
            .create()
            .withProjectDir(projectDir.toFile())
            .withPluginClasspath()
            .withArguments(*arguments, "--stacktrace")
            .build()

    private fun findRepoRoot(): Path {
        var current = Path.of(".").toAbsolutePath().normalize()
        while (!Files.isRegularFile(current.resolve("gradle/ci-cache-retention.init.gradle.kts"))) {
            current = current.parent ?: error("Unable to locate repo root")
        }
        return current
    }
}
