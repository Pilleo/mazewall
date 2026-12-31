package dev.mazewall.build

import org.gradle.testkit.runner.GradleRunner
import org.gradle.testkit.runner.TaskOutcome
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.File
import java.nio.file.Files
import java.nio.file.Path

class BuildLifecycleFunctionalTest {
    @TempDir
    lateinit var projectDir: Path

    @Test
    fun `unit and kernel lifecycles are disjoint and compilation is read only`() {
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
            rootProject.name = "fixture"
            include(":library")
            """.trimIndent(),
        )
        Files.createDirectories(projectDir.resolve("library/src/main/kotlin/example"))
        Files.writeString(projectDir.resolve("library/src/main/kotlin/example/Example.kt"), "package example\nclass Example\n")
        Files.writeString(
            projectDir.resolve("library/build.gradle.kts"),
            """
            plugins { id("mazewall.quality-conventions") }
            tasks.register("integrationTest")
            tasks.register("freshJvmTest")
            """.trimIndent(),
        )

        val unit = run(":library:unitCheck", "--dry-run")
        assertFalse(unit.output.lineSequence().any { it.startsWith(":library:integrationTest ") })

        val kernel = run(":library:kernelCheck", "--dry-run")
        assertTrue(kernel.output.lineSequence().any { it.startsWith(":library:integrationTest ") })
        assertTrue(kernel.output.lineSequence().any { it.startsWith(":library:freshJvmTest ") })
        assertTrue(kernel.output.lineSequence().any { it.startsWith(":library:jacocoKernelTestReport ") })
        assertFalse(kernel.output.lineSequence().any { it.startsWith(":library:test ") })
        assertFalse(kernel.output.lineSequence().any { it.startsWith(":library:jacocoKernelCoverageVerification ") })

        val compile = run(":library:compileKotlin", "--dry-run")
        assertFalse(compile.output.contains("ktlintFormat"))

        val check = run(":library:check", "--dry-run")
        assertFalse(check.output.contains("ktlintFormat"))
        assertFalse(check.output.contains("integrationTest"))
    }

    @Test
    fun `kernelCheck skips zero-kernel and equal-floor unit suites while retaining strictly-higher combined floors`() {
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
            rootProject.name = "fixture"
            include(":unitOnly", ":platform", ":portals:runtime")
            """.trimIndent(),
        )
        for (mod in listOf("unitOnly", "platform", "portals/runtime")) {
            val dir = projectDir.resolve("$mod/src/main/kotlin/example")
            Files.createDirectories(dir)
            Files.writeString(dir.resolve("Example.kt"), "package example\nclass Example\n")
        }
        Files.writeString(
            projectDir.resolve("unitOnly/build.gradle.kts"),
            """
            plugins { id("mazewall.quality-conventions") }
            """.trimIndent(),
        )
        val kernelModuleBuild =
            """
            plugins { id("mazewall.quality-conventions") }
            tasks.register("integrationTest", org.gradle.api.tasks.testing.Test::class.java)
            """.trimIndent()
        Files.writeString(projectDir.resolve("platform/build.gradle.kts"), kernelModuleBuild)
        Files.writeString(projectDir.resolve("portals/runtime/build.gradle.kts"), kernelModuleBuild)

        val unitOnlyKernel = run(":unitOnly:kernelCheck", "--dry-run")
        assertFalse(unitOnlyKernel.output.lineSequence().any { it.startsWith(":unitOnly:test ") })
        assertFalse(unitOnlyKernel.output.lineSequence().any { it.startsWith(":unitOnly:jacocoKernelTestReport ") })
        assertFalse(unitOnlyKernel.output.lineSequence().any { it.startsWith(":unitOnly:jacocoCombinedReport ") })
        assertFalse(unitOnlyKernel.output.lineSequence().any { it.startsWith(":unitOnly:jacocoKernelCoverageVerification ") })

        val equalFloorKernel = run(":platform:kernelCheck", "--dry-run")
        assertTrue(equalFloorKernel.output.lineSequence().any { it.startsWith(":platform:integrationTest ") })
        assertTrue(equalFloorKernel.output.lineSequence().any { it.startsWith(":platform:jacocoKernelTestReport ") })
        assertFalse(equalFloorKernel.output.lineSequence().any { it.startsWith(":platform:test ") })
        assertFalse(equalFloorKernel.output.lineSequence().any { it.startsWith(":platform:jacocoKernelCoverageVerification ") })

        val higherCombinedKernel = run(":portals:runtime:kernelCheck", "--dry-run")
        assertTrue(higherCombinedKernel.output.lineSequence().any { it.startsWith(":portals:runtime:test ") })
        assertTrue(higherCombinedKernel.output.lineSequence().any { it.startsWith(":portals:runtime:integrationTest ") })
        assertTrue(higherCombinedKernel.output.lineSequence().any { it.startsWith(":portals:runtime:jacocoKernelTestReport ") })
        assertTrue(higherCombinedKernel.output.lineSequence().any { it.startsWith(":portals:runtime:jacocoCombinedReport ") })
        assertTrue(higherCombinedKernel.output.lineSequence().any { it.startsWith(":portals:runtime:jacocoKernelCoverageVerification ") })
    }

    @Test
    fun `root kernelCheck verifies cross-module platform coverage without enforcer unit tests`() {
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
            rootProject.name = "fixture"
            include(
                ":platform",
                ":enforcer",
                ":profiler",
                ":portals:runtime",
                ":portals:codegen",
                ":portals:worker",
                ":test-support:shared",
                ":sbob:schema",
                ":sbob:core",
                ":sbob:graalvm-feature",
                ":sbob:cli",
                ":sbob:gradle-plugin",
                ":sbob:runtime",
                ":sbob:agent",
                ":sbob:spring-boot",
            )
            """.trimIndent(),
        )
        Files.writeString(
            projectDir.resolve("build.gradle.kts"),
            """
            plugins { id("mazewall.root-conventions") }
            dependencies {
                testImplementation("org.junit.jupiter:junit-jupiter-api:6.1.3")
            }
            """.trimIndent(),
        )
        val subprojectsWithAbi =
            listOf(
                "platform",
                "enforcer",
                "profiler",
                "portals/runtime",
                "portals/codegen",
                "portals/worker",
                "test-support/shared",
                "sbob/schema",
                "sbob/core",
                "sbob/graalvm-feature",
                "sbob/cli",
                "sbob/gradle-plugin",
                "sbob/runtime",
                "sbob/agent",
                "sbob/spring-boot",
            )
        for (mod in subprojectsWithAbi) {
            Files.createDirectories(projectDir.resolve("$mod/src/main/kotlin/example"))
            Files.writeString(projectDir.resolve("$mod/src/main/kotlin/example/Example.kt"), "package example\nclass Example\n")
        }
        val baseKernelSubproject =
            """
            plugins { id("mazewall.quality-conventions") }
            tasks.register("integrationTest", org.gradle.api.tasks.testing.Test::class.java)
            tasks.register("freshJvmTest", org.gradle.api.tasks.testing.Test::class.java)
            tasks.register("checkKotlinAbi")
            """.trimIndent()
        for (mod in listOf("platform", "enforcer", "profiler", "portals/runtime")) {
            Files.writeString(projectDir.resolve("$mod/build.gradle.kts"), baseKernelSubproject)
        }
        val standardAbiModules =
            listOf(
                "portals/codegen",
                "portals/worker",
                "sbob/schema",
                "sbob/core",
                "sbob/graalvm-feature",
                "sbob/cli",
                "sbob/gradle-plugin",
                "sbob/runtime",
                "sbob/agent",
                "sbob/spring-boot",
            )
        for (mod in standardAbiModules) {
            Files.writeString(
                projectDir.resolve("$mod/build.gradle.kts"),
                """
                plugins { id("mazewall.quality-conventions") }
                tasks.register("checkKotlinAbi")
                """.trimIndent(),
            )
        }
        Files.writeString(
            projectDir.resolve("test-support/shared/build.gradle.kts"),
            """
            plugins { id("mazewall.quality-conventions") }
            """.trimIndent(),
        )

        val rootKernel = run(":kernelCheck", "-PmazewallKernelLane=BASELINE", "--dry-run")
        assertTrue(rootKernel.output.lineSequence().any { it.startsWith(":platform:test ") })
        assertTrue(rootKernel.output.lineSequence().any { it.startsWith(":platform:integrationTest ") })
        assertTrue(rootKernel.output.lineSequence().any { it.startsWith(":enforcer:integrationTest ") })
        assertTrue(rootKernel.output.lineSequence().any { it.startsWith(":enforcer:freshJvmTest ") })
        assertTrue(rootKernel.output.lineSequence().any { it.startsWith(":jacocoPlatformKernelCoverageVerification ") })
        assertFalse(rootKernel.output.lineSequence().any { it.startsWith(":enforcer:test ") })
        assertFalse(rootKernel.output.lineSequence().any { it.startsWith(":portals:codegen:test ") })
        assertFalse(rootKernel.output.lineSequence().any { it.startsWith(":portals:worker:test ") })
        assertFalse(rootKernel.output.lineSequence().any { it.startsWith(":sbob:schema:test ") })
        assertFalse(rootKernel.output.lineSequence().any { it.startsWith(":sbob:core:test ") })
        assertFalse(rootKernel.output.lineSequence().any { it.startsWith(":sbob:graalvm-feature:test ") })
        assertFalse(rootKernel.output.lineSequence().any { it.startsWith(":sbob:cli:test ") })
        assertFalse(rootKernel.output.lineSequence().any { it.startsWith(":sbob:gradle-plugin:test ") })
        assertFalse(rootKernel.output.lineSequence().any { it.startsWith(":sbob:runtime:test ") })
        assertFalse(rootKernel.output.lineSequence().any { it.startsWith(":sbob:agent:test ") })
        assertFalse(rootKernel.output.lineSequence().any { it.startsWith(":sbob:spring-boot:test ") })
    }

    @Test
    fun `baseline kernel tasks cache across clean builds in CI while fresh-evidence and confined tasks stay uncached`() {
        val junitJars =
            System
                .getProperty("java.class.path")
                .split(File.pathSeparator)
                .filter { entry ->
                    val name = Path
                        .of(entry)
                        .fileName
                        ?.toString()
                        .orEmpty()
                    entry.endsWith(".jar") &&
                        (name.startsWith("junit-") || name.startsWith("opentest4j-") || name.startsWith("apiguardian-"))
                }.map { it.replace("\\", "/") }
        assertTrue(junitJars.isNotEmpty(), "Expected offline JUnit jars on test classpath")
        val filesExpr = junitJars.joinToString(", ") { "\"$it\"" }

        Files.writeString(
            projectDir.resolve("settings.gradle.kts"),
            """
            buildCache {
                local {
                    directory = file("local-build-cache")
                }
            }
            rootProject.name = "cache-fixture"
            """.trimIndent(),
        )
        Files.createDirectories(projectDir.resolve("src/test/java/example"))
        Files.writeString(
            projectDir.resolve("src/test/java/example/SampleTest.java"),
            """
            package example;
            import org.junit.jupiter.api.Test;
            public class SampleTest {
                @Test void ok() {}
            }
            """.trimIndent(),
        )
        Files.writeString(
            projectDir.resolve("build.gradle.kts"),
            """
            plugins {
                id("mazewall.java-conventions")
                base
            }
            dependencyLocking { lockMode.set(org.gradle.api.artifacts.dsl.LockMode.DEFAULT) }
            dependencies {
                testImplementation(files($filesExpr))
            }
            val suiteDirs = sourceSets["test"].output.classesDirs
            val suiteCp = sourceSets["test"].runtimeClasspath
            for (taskName in listOf("integrationTest", "freshJvmTest", "confinedIntegrationTest", "rootfulContainerTest", "integrationTestFocused")) {
                tasks.register<org.gradle.api.tasks.testing.Test>(taskName) {
                    testClassesDirs = suiteDirs
                    classpath = suiteCp
                    if (taskName == "confinedIntegrationTest") {
                        maxParallelForks = 2
                        doFirst {
                            println(
                                "FORKS:${'$'}name=${'$'}maxParallelForks INCLUDES=${'$'}includes EXCLUDES=${'$'}excludes",
                            )
                        }
                    }
                }
            }
            """.trimIndent(),
        )
        Files.writeString(
            projectDir.resolve("gradle.properties"),
            "org.gradle.jvmargs=-Xms256m -XX:MaxRAMPercentage=12.0 -XX:MaxMetaspaceSize=1g -Dfile.encoding=UTF-8 --enable-native-access=ALL-UNNAMED\n",
        )

        fun runEnv(
            env: Map<String, String>,
            vararg args: String,
        ): org.gradle.testkit.runner.BuildResult {
            val baseEnv =
                System
                    .getenv()
                    .toMutableMap()
                    .apply {
                        remove("CI")
                        remove("GITHUB_ACTIONS")
                        remove("MAZEWALL_FRESH_KERNEL_EVIDENCE")
                        remove("MAZEWALL_IN_CONTAINER")
                        putAll(env)
                    }
            return GradleRunner
                .create()
                .withProjectDir(projectDir.toFile())
                .withPluginClasspath()
                .withEnvironment(baseEnv)
                .withArguments(*args, "--build-cache", "--configuration-cache", "--stacktrace")
                .build()
        }

        // 1. Seed build cache with baseline, freshJvm, confined, rootful, focused
        val seed =
            runEnv(
                mapOf("CI" to "true"),
                "integrationTest",
                "freshJvmTest",
                "confinedIntegrationTest",
                "rootfulContainerTest",
                "integrationTestFocused",
            )
        assertEquals(TaskOutcome.SUCCESS, seed.task(":integrationTest")?.outcome)
        assertEquals(TaskOutcome.SUCCESS, seed.task(":freshJvmTest")?.outcome)
        assertEquals(TaskOutcome.SUCCESS, seed.task(":confinedIntegrationTest")?.outcome)
        assertTrue(seed.output.contains("FORKS:confinedIntegrationTest=2"))
        assertTrue(seed.output.contains("**/*\$*.class"))

        // 2. After clean, baseline, freshJvm & confined hit FROM-CACHE even in CI=true, while rootful/focused stay uncached
        assertEquals(TaskOutcome.SUCCESS, runEnv(mapOf("CI" to "true"), "clean").task(":clean")?.outcome)
        val cached =
            runEnv(
                mapOf("CI" to "true"),
                "integrationTest",
                "freshJvmTest",
                "confinedIntegrationTest",
                "rootfulContainerTest",
                "integrationTestFocused",
            )
        assertEquals(TaskOutcome.FROM_CACHE, cached.task(":integrationTest")?.outcome)
        assertEquals(TaskOutcome.FROM_CACHE, cached.task(":freshJvmTest")?.outcome)
        assertEquals(TaskOutcome.FROM_CACHE, cached.task(":confinedIntegrationTest")?.outcome)
        assertEquals(TaskOutcome.SUCCESS, cached.task(":rootfulContainerTest")?.outcome)
        assertEquals(TaskOutcome.SUCCESS, cached.task(":integrationTestFocused")?.outcome)

        // 3. Explicit fresh-evidence property & env bypass both cache and up-to-date
        assertEquals(
            TaskOutcome.SUCCESS,
            runEnv(mapOf("CI" to "true"), "integrationTest", "-Pmazewall.freshKernelEvidence=true").task(":integrationTest")?.outcome,
        )
        assertEquals(
            TaskOutcome.SUCCESS,
            runEnv(mapOf("CI" to "true"), "confinedIntegrationTest", "-Pmazewall.freshKernelEvidence=true").task(":confinedIntegrationTest")?.outcome,
        )
        assertEquals(
            TaskOutcome.SUCCESS,
            runEnv(mapOf("CI" to "true", "MAZEWALL_FRESH_KERNEL_EVIDENCE" to "1"), "integrationTest").task(":integrationTest")?.outcome,
        )
        assertEquals(
            TaskOutcome.SUCCESS,
            runEnv(mapOf("CI" to "true", "MAZEWALL_FRESH_KERNEL_EVIDENCE" to "true"), "integrationTest").task(":integrationTest")?.outcome,
        )

        // 4. Container mode works without infra/dev/, hits FROM-CACHE after clean, and misses when podman-seccomp.json changes
        assertEquals(TaskOutcome.SUCCESS, runEnv(mapOf("MAZEWALL_IN_CONTAINER" to "true"), "integrationTest").task(":integrationTest")?.outcome)
        runEnv(mapOf("MAZEWALL_IN_CONTAINER" to "true"), "clean")
        assertEquals(
            TaskOutcome.FROM_CACHE,
            runEnv(mapOf("MAZEWALL_IN_CONTAINER" to "true"), "integrationTest").task(":integrationTest")?.outcome,
        )
        Files.createDirectories(projectDir.resolve("infra/dev"))
        Files.writeString(projectDir.resolve("infra/dev/podman-seccomp.json"), "{}\n")
        runEnv(mapOf("MAZEWALL_IN_CONTAINER" to "true"), "clean")
        assertEquals(
            TaskOutcome.SUCCESS,
            runEnv(mapOf("MAZEWALL_IN_CONTAINER" to "true"), "integrationTest").task(":integrationTest")?.outcome,
        )
    }

    private fun run(vararg arguments: String): org.gradle.testkit.runner.BuildResult {
        val gradleProperties = projectDir.resolve("gradle.properties")
        if (!Files.exists(gradleProperties)) {
            Files.writeString(
                gradleProperties,
                "org.gradle.jvmargs=-Xms256m -XX:MaxRAMPercentage=12.0 -XX:MaxMetaspaceSize=1g -Dfile.encoding=UTF-8 --enable-native-access=ALL-UNNAMED\n",
            )
        }
        return GradleRunner
            .create()
            .withProjectDir(projectDir.toFile())
            .withPluginClasspath()
            .withArguments(*arguments, "--stacktrace")
            .build()
    }
}
