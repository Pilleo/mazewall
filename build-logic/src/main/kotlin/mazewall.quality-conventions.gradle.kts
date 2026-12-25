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
    val zone0Config = file("$rootDir/config/detekt/detekt-zone0.yml")
    if (sharedConfig.isFile) {
        if (project.path != ":profiler-jvmti-ebpf" && !project.path.startsWith(":demos:") && zone0Config.isFile) {
            config.setFrom(files(sharedConfig, zone0Config))
        } else {
            config.setFrom(files(sharedConfig))
        }
    }
    val moduleBaseline = file("$rootDir/config/detekt/${project.name}-baseline.xml")
    if (moduleBaseline.isFile) {
        baseline = moduleBaseline
    }
    source.setFrom(files("src/main/kotlin"))
    failOnSeverity =
        if (project.path == ":profiler-jvmti-ebpf" || project.path.startsWith(":demos:")) {
            FailOnSeverity.Error
        } else {
            FailOnSeverity.Warning
        }
    parallel = false
}

val detektTestTaskNames =
    setOf("detektTest", "detektIntegrationTest", "detektFreshJvmTest", "detektConfinedIntegrationTest")
val coreDetektTestModules =
    setOf(
        ":",
        ":platform",
        ":enforcer",
        ":profiler",
        ":portals:runtime",
        ":portals:codegen",
        ":portals:worker",
        ":sbob:schema",
        ":sbob:core",
        ":sbob:graalvm-feature",
        ":sbob:cli",
        ":sbob:gradle-plugin",
        ":sbob:runtime",
        ":sbob:agent",
        ":sbob:spring-boot",
        ":sbob:adapters",
    )
if (!project.path.startsWith(":demos:")) {
    if (project.path != ":detekt-rules" && rootProject.findProject(":detekt-rules") != null) {
        dependencies {
            "detektPlugins"(project(":detekt-rules")) {
                isTransitive = false
            }
        }
    }
    val testConfig = file("$rootDir/config/detekt/detekt-test.yml")
    if (project.path != ":detekt-rules" && testConfig.isFile) {
        tasks.withType<Detekt>().matching { it.name in detektTestTaskNames }.configureEach {
            config.setFrom(files(testConfig))
            baseline.set(null as java.io.File?)
            libraries.setFrom(files())
            friendPaths.setFrom(files())
            jdkHome.set(null as org.gradle.api.file.Directory?)
        }
    }
    val requiredDetektTasks =
        buildSet {
            addAll(listOf("detektMain", "detektTooling", "detektTriage", "detektProfileDiagnostics"))
            if (project.path in coreDetektTestModules) {
                addAll(detektTestTaskNames)
            }
        }
    tasks.named("check") {
        dependsOn(provider { tasks.names.filter { it in requiredDetektTasks }.map(tasks::named) })
    }
}

val javaToolchain = extensions.getByType<JavaPluginExtension>().toolchain
val javaToolchains = extensions.getByType<JavaToolchainService>()
tasks.withType<Detekt>().configureEach {
    if (name !in detektTestTaskNames) {
        jdkHome.set(javaToolchains.launcherFor(javaToolchain).map { it.metadata.installationPath })
    }
    reports {
        checkstyle.required.set(true)
        html.required.set(false)
        sarif.required.set(false)
        markdown.required.set(false)
    }
}
