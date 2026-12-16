package io.mazewall.build

import org.gradle.testkit.runner.GradleRunner
import org.gradle.testkit.runner.UnexpectedBuildFailure
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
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
                repositories { mavenCentral() }
                versionCatalogs {
                    create("libs") {
                        version("jacoco", "0.8.16")
                        version("ktlintEngine", "2.0.0")
                        version("kotlin", "2.4.21")
                        library("kotlinxSerialization", "org.jetbrains.kotlinx:kotlinx-serialization-json:1.13.0")
                        library("spring-boot4-bom", "org.springframework.boot:spring-boot-dependencies:4.1.1")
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
            )
            """.trimIndent(),
        )
        Files.writeString(
            projectDir.resolve("build.gradle.kts"),
            """
            plugins { id("mazewall.root-conventions") }
            dependencies {
                testImplementation("org.junit.jupiter:junit-jupiter-api:5.14.5")
            }
            """.trimIndent(),
        )
        val subprojectsWithAbi =
            listOf("platform", "enforcer", "profiler", "portals/runtime", "portals/codegen", "portals/worker", "test-support/shared")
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
        for (mod in listOf("portals/codegen", "portals/worker")) {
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
    }

    @Test
    fun `settings reject project-owned repositories`() {
        Files.writeString(
            projectDir.resolve("settings.gradle.kts"),
            """
            import org.gradle.api.initialization.resolve.RepositoriesMode
            dependencyResolutionManagement {
                repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
                repositories { mavenCentral() }
            }
            """.trimIndent(),
        )
        Files.writeString(projectDir.resolve("build.gradle.kts"), "repositories { mavenCentral() }")

        val failure =
            org.junit.jupiter.api.assertThrows<UnexpectedBuildFailure> {
                run("help")
            }
        assertTrue(failure.buildResult.output.contains("repository 'MavenRepo' was added by build file"))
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
