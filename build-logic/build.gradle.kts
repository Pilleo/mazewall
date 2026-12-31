import org.gradle.api.plugins.jvm.JvmTestSuite
import org.gradle.plugin.devel.tasks.ValidatePlugins
import org.jlleitschuh.gradle.ktlint.KtlintExtension
import org.jlleitschuh.gradle.ktlint.reporter.ReporterType
import java.io.File
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path

plugins {
    `kotlin-dsl`
    alias(libs.plugins.ktlint)
    jacoco
    `jvm-test-suite`
}

class TestKitJvmArguments(
    @get:org.gradle.api.tasks.Internal val gradleUserHome: File,
) : org.gradle.process.CommandLineArgumentProvider {
    @get:org.gradle.api.tasks.Input
    val cacheLayout = "mazewall/test-kit"

    override fun asArguments(): List<String> {
        val testKitDir = resolveTestKitDir()
        ensureRetentionInitScript(testKitDir.toPath())
        return listOf(
            "-Dorg.gradle.testkit.dir=${testKitDir.absolutePath}",
            "-Dmazewall.test.gradleUserHome=${gradleUserHome.absolutePath}",
        )
    }

    private fun resolveTestKitDir(): File {
        val xdgCacheHome = System.getenv("XDG_CACHE_HOME")
        if (!xdgCacheHome.isNullOrBlank()) {
            return File(xdgCacheHome, cacheLayout)
        }
        val home = System.getenv("HOME")
        if (!home.isNullOrBlank()) {
            return File(File(home, ".cache"), cacheLayout)
        }
        val base = gradleUserHome.parentFile ?: gradleUserHome
        return File(File(base, ".cache"), cacheLayout)
    }

    private fun ensureRetentionInitScript(testKitDir: Path) {
        val initScript = testKitDir.resolve("init.d/mazewall-ci-cache-retention.init.gradle.kts")
        if (Files.isRegularFile(initScript) &&
            Files.readString(initScript, StandardCharsets.UTF_8) == CACHE_RETENTION_INIT_SCRIPT
        ) {
            return
        }
        Files.createDirectories(initScript.parent)
        Files.writeString(initScript, CACHE_RETENTION_INIT_SCRIPT, StandardCharsets.UTF_8)
    }

    companion object {
        private val CACHE_RETENTION_INIT_SCRIPT =
            """
            import org.gradle.api.cache.Cleanup

            beforeSettings {
                caches {
                    cleanup.set(Cleanup.ALWAYS)
                    releasedWrappers.setRemoveUnusedEntriesAfterDays(7)
                    snapshotWrappers.setRemoveUnusedEntriesAfterDays(3)
                    downloadedResources.setRemoveUnusedEntriesAfterDays(14)
                    createdResources.setRemoveUnusedEntriesAfterDays(3)
                    buildCache.setRemoveUnusedEntriesAfterDays(1)
                    daemonLogs.setRemoveUnusedEntriesAfterDays(1)
                }
            }
            """.trimIndent() + "\n"
    }
}

java {
    toolchain.languageVersion.set(JavaLanguageVersion.of(25))
}

kotlin {
    jvmToolchain(25)
    compilerOptions {
        jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_25)
        allWarningsAsErrors.set(true)
    }
}

tasks.withType<JavaCompile>().configureEach {
    options.release.set(25)
    options.compilerArgs.addAll(listOf("-Xlint:deprecation", "-Xlint:unchecked", "-Werror"))
}

tasks.named<ValidatePlugins>("validatePlugins") {
    enableStricterValidation.set(true)
    failOnWarning.set(true)
}

configure<KtlintExtension> {
    version.set(libs.versions.ktlintEngine.get())
    verbose.set(true)
    outputToConsole.set(true)
    coloredOutput.set(true)
    reporters {
        reporter(ReporterType.PLAIN)
    }
    filter {
        exclude { element -> element.file.path.contains("generated-sources") }
    }
}

dependencyLocking {
    lockAllConfigurations()
    lockMode.set(LockMode.STRICT)
}

dependencies {
    implementation(libs.kotlinGradlePlugin)
    implementation(libs.dokka.gradle.plugin)
    implementation(libs.detekt.gradle.plugin)
    implementation(libs.ktlint.gradle.plugin)
    implementation(libs.pitest.gradle.plugin)
    implementation(libs.dependency.analysis.gradle.plugin)
    "testImplementation"(kotlin("test"))
}

testing {
    suites {
        val test =
            named<JvmTestSuite>("test") {
                useJUnitJupiter()
                dependencies {
                    implementation(platform(libs.junit.bom))
                    implementation(libs.junit.jupiter.api)
                    implementation(libs.junit.jupiter.params)
                    runtimeOnly(libs.junit.jupiter.engine)
                    runtimeOnly(libs.junit.platform.launcher)
                }
            }

        register<JvmTestSuite>("functionalTest") {
            useJUnitJupiter()
            dependencies {
                implementation(gradleTestKit())
                implementation(platform(libs.junit.bom))
                implementation(libs.junit.jupiter.api)
                runtimeOnly(libs.junit.jupiter.engine)
                runtimeOnly(libs.junit.platform.launcher)
            }
            targets {
                all {
                    testTask.configure {
                        shouldRunAfter(test)
                        jvmArgumentProviders.add(TestKitJvmArguments(gradle.gradleUserHomeDir))
                    }
                }
            }
        }
    }
}

dependencies {
    "functionalTestImplementation"(kotlin("test"))
}

gradlePlugin {
    plugins {
    }
    testSourceSets(sourceSets["functionalTest"])
}

jacoco {
    toolVersion = libs.versions.jacoco.get()
}

tasks.jacocoTestReport {
    dependsOn(tasks.test)
    reports {
        xml.required.set(true)
        html.required.set(false)
    }
    classDirectories.setFrom(
        files(
            classDirectories.files.map {
                fileTree(it) {
                    include("dev/mazewall/build/**")
                }
            },
        ),
    )
}

val jacocoCoverageVerification =
    tasks.named<JacocoCoverageVerification>("jacocoTestCoverageVerification") {
        dependsOn(tasks.jacocoTestReport)
        classDirectories.setFrom(
            files(
                classDirectories.files.map {
                    fileTree(it) {
                        include("dev/mazewall/build/**")
                    }
                },
            ),
        )
        violationRules {
            rule {
                element = "BUNDLE"
                limit {
                    counter = "INSTRUCTION"
                    value = "COVEREDRATIO"
                    minimum = "0.75".toBigDecimal()
                }
            }
        }
    }

tasks.named("check") {
    dependsOn(testing.suites.named("functionalTest"), jacocoCoverageVerification)
}
