import org.gradle.api.plugins.jvm.JvmTestSuite
import org.gradle.plugin.devel.tasks.ValidatePlugins
import org.jlleitschuh.gradle.ktlint.KtlintExtension
import org.jlleitschuh.gradle.ktlint.reporter.ReporterType

plugins {
    `kotlin-dsl`
    alias(libs.plugins.ktlint)
    jacoco
    `jvm-test-suite`
}

class TestKitJvmArguments(
    @get:org.gradle.api.tasks.Internal val gradleUserHome: java.io.File,
) : org.gradle.process.CommandLineArgumentProvider {
    @get:org.gradle.api.tasks.Input
    val cacheLayout = "caches/mazewall-test-kit"

    override fun asArguments() =
        listOf(
            "-Dorg.gradle.testkit.dir=${gradleUserHome.resolve(cacheLayout).absolutePath}",
            "-Dmazewall.test.gradleUserHome=${gradleUserHome.absolutePath}",
        )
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
                    include("io/mazewall/build/**")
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
                        include("io/mazewall/build/**")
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
