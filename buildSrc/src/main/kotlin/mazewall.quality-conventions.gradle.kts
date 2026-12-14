import dev.detekt.gradle.Detekt
import io.mazewall.build.BuildPolicy
import org.gradle.api.artifacts.VersionCatalogsExtension
import java.io.File

plugins {
    id("mazewall.test-conventions")
    id("dev.detekt")
    id("org.jlleitschuh.gradle.ktlint")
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
    }
}

tasks.withType<Detekt>().configureEach {
    jdkHome.set(layout.dir(providers.systemProperty("java.home").map(::File)))
    reports {
        checkstyle.required.set(true)
        html.required.set(false)
        sarif.required.set(false)
        markdown.required.set(false)
    }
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
