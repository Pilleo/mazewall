import dev.detekt.gradle.Detekt
import io.mazewall.build.BuildPolicy
import org.gradle.api.artifacts.VersionCatalogsExtension
import java.io.File

plugins {
    id("mazewall.test-conventions")
    id("dev.detekt")
    id("org.jlleitschuh.gradle.ktlint")
    id("com.github.spotbugs")
    jacoco
}

val libs = extensions.getByType<VersionCatalogsExtension>().named("libs")

extensions.configure<JacocoPluginExtension> {
    toolVersion = libs.findVersion("jacoco").get().requiredVersion
}

configure<org.jlleitschuh.gradle.ktlint.KtlintExtension> {
    version.set(libs.findVersion("ktlintEngine").get().requiredVersion)
    verbose.set(true)
    outputToConsole.set(true)
    coloredOutput.set(true)
    reporters {
        reporter(org.jlleitschuh.gradle.ktlint.reporter.ReporterType.PLAIN)
        reporter(org.jlleitschuh.gradle.ktlint.reporter.ReporterType.HTML)
    }
}

tasks.withType<Detekt>().configureEach {
    jdkHome.set(layout.dir(providers.systemProperty("java.home").map(::File)))
}

spotbugs {
    ignoreFailures.set(false)
    showStackTraces.set(true)
    showProgress.set(false)
    effort.set(com.github.spotbugs.snom.Effort.DEFAULT)
    reportLevel.set(com.github.spotbugs.snom.Confidence.HIGH)
}

val spotbugsHeap =
    providers
        .gradleProperty("mazewall.spotbugs.heap")
        .orElse(
            BuildPolicy.adaptiveSpotBugsHeap(
                providers.environmentVariable("CI").orNull.equals("true", ignoreCase = true) ||
                    providers.environmentVariable("GITHUB_ACTIONS").orNull.equals("true", ignoreCase = true),
                BuildPolicy.hostMemoryGiB(),
            ),
        )

tasks.withType<com.github.spotbugs.snom.SpotBugsTask>().configureEach {
    maxHeapSize.set(spotbugsHeap)
}

tasks.matching { it.name.startsWith("spotbugsTest") || it.name.startsWith("spotbugsIntegrationTest") }.configureEach {
    enabled = false
}

if (project != rootProject) {
    val unitTest = tasks.named<Test>("test")
    val unitCheck = if ("unitCheck" in tasks.names) tasks.named("unitCheck") else tasks.register("unitCheck")
    unitCheck.configure {
        group = "verification"
        description = "Runs host-safe unit tests and enforces unit-only coverage."
        dependsOn(unitTest, "jacocoTestCoverageVerification")
    }
    val kernelCheck = if ("kernelCheck" in tasks.names) tasks.named("kernelCheck") else tasks.register("kernelCheck")
    kernelCheck.configure {
        group = "verification"
        description = "Runs privileged kernel and fresh-JVM integration tests."
        dependsOn(provider { tasks.names.filter { it == "integrationTest" || it == "integrationTestFreshJvm" }.map { tasks.named(it) } })
        dependsOn("jacocoKernelTestReport", "jacocoKernelCoverageVerification")
    }
    tasks.named("check") {
        dependsOn("unitCheck")
    }
}
