import dev.detekt.gradle.Detekt
import dev.detekt.gradle.extensions.DetektExtension
import dev.detekt.gradle.extensions.FailOnSeverity
import org.gradle.api.artifacts.VersionCatalogsExtension
import org.gradle.api.plugins.JavaPluginExtension
import org.gradle.jvm.toolchain.JavaToolchainService
import org.jlleitschuh.gradle.ktlint.KtlintExtension
import org.jlleitschuh.gradle.ktlint.reporter.ReporterType

plugins {
    id("mazewall.test-conventions")
    id("dev.detekt")
    id("org.jlleitschuh.gradle.ktlint")
    id("mazewall.jacoco-conventions")
}

val libs = extensions.getByType<VersionCatalogsExtension>().named("libs")

configure<KtlintExtension> {
    version.set(libs.findVersion("ktlintEngine").get().requiredVersion)
    verbose.set(true)
    outputToConsole.set(true)
    coloredOutput.set(true)
    reporters {
        reporter(ReporterType.PLAIN)
    }
}

configure<DetektExtension> {
    buildUponDefaultConfig = false
    allRules = false
    val sharedConfig = file("$rootDir/config/detekt/detekt.yml")
    if (sharedConfig.isFile) {
        config.setFrom(files(sharedConfig))
    }
    val moduleBaseline = file("$rootDir/config/detekt/${project.name}-baseline.xml")
    if (moduleBaseline.isFile) {
        baseline = moduleBaseline
    }
    source.setFrom(files("src/main/kotlin"))
    failOnSeverity = FailOnSeverity.Error
    parallel = true
}

if (project != rootProject && !project.path.startsWith(":demos:")) {
    if (rootProject.findProject(":detekt-rules") != null) {
        dependencies {
            "detektPlugins"(project(":detekt-rules")) {
                isTransitive = false
            }
        }
    }
    val requiredDetektTasks = setOf("detektMain", "detektTooling", "detektTriage", "detektProfileDiagnostics")
    tasks.named("check") {
        dependsOn(provider { tasks.names.filter { it in requiredDetektTasks }.map(tasks::named) })
    }
}

val javaToolchain = extensions.getByType<JavaPluginExtension>().toolchain
val javaToolchains = extensions.getByType<JavaToolchainService>()
tasks.withType<Detekt>().configureEach {
    jdkHome.set(javaToolchains.launcherFor(javaToolchain).map { it.metadata.installationPath })
    reports {
        checkstyle.required.set(true)
        html.required.set(false)
        sarif.required.set(false)
        markdown.required.set(false)
    }
}
