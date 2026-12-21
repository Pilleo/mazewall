import org.jlleitschuh.gradle.ktlint.KtlintExtension
import org.jlleitschuh.gradle.ktlint.reporter.ReporterType

plugins {
    id("mazewall.base-conventions")
    kotlin("jvm")
    id("org.jlleitschuh.gradle.ktlint")
}

kotlin {
    jvmToolchain(25)
    compilerOptions.jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_25)
}

tasks.withType<JavaCompile>().configureEach {
    options.release.set(25)
}

configure<KtlintExtension> {
    version.set(libs.versions.ktlintEngine.get())
    verbose.set(true)
    outputToConsole.set(true)
    coloredOutput.set(true)
    reporters {
        reporter(ReporterType.PLAIN)
    }
}

dependencies {
    compileOnly(libs.detekt.api)
    testImplementation(platform(libs.junit.bom))
    testImplementation(libs.junit.jupiter.api)
    testImplementation(libs.detekt.api)
    testImplementation(libs.detekt.tooling)
    testRuntimeOnly(libs.detekt.core)
    testRuntimeOnly(libs.kotlin.analysis.api.standalone.implementation)
    testRuntimeOnly(libs.junit.jupiter.engine)
    testRuntimeOnly(libs.junit.platform.launcher)
}

tasks.withType<Test>().configureEach {
    useJUnitPlatform()
}
