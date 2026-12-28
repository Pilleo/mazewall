import org.jlleitschuh.gradle.ktlint.KtlintExtension
import org.jlleitschuh.gradle.ktlint.reporter.ReporterType

plugins {
    id("mazewall.base-conventions")
    base
    id("org.jlleitschuh.gradle.ktlint")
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

/*
 * Non-published aggregate for the broker runtime, code generator, isolated
 * worker, and JSR-269 contract processor. Child project dependencies retain the
 * broker/worker classpath boundary.
 */
tasks.register("test") {
    group = "verification"
    description = "Runs host tests for every portal-family module"
    dependsOn(":portals:runtime:test", ":portals:codegen:test", ":portals:worker:test", ":portals:processor:test", ":portals:testing:test")
}

tasks.register("integrationTest") {
    group = "verification"
    description = "Runs process-portal integration tests"
    dependsOn(":portals:runtime:integrationTest", ":portals:worker:integrationTest")
}

tasks.named("build") {
    dependsOn(":portals:runtime:build", ":portals:codegen:build", ":portals:worker:build", ":portals:processor:build", ":portals:testing:build")
}

tasks.named("check") {
    group = "verification"
    description = "Runs all portal-family verification tasks"
    dependsOn(":portals:runtime:check", ":portals:codegen:check", ":portals:worker:check", ":portals:processor:check", ":portals:testing:check", ":portals:integrationTest")
}
