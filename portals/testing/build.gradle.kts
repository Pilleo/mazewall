import io.mazewall.build.configureJpmsModule

plugins {
    id("mazewall.quality-conventions")
    id("mazewall.publishing-conventions")
}

// Distinct internal Gradle group prevents (group, project.name) collision with root :testing ("io.mazewall:testing")
// while MavenPublication pins published coordinates to io.mazewall:portals-testing.
group = "io.mazewall.portal"

description = "Test-only in-memory loopback harness for Mazewall Portal contracts (never bundled in production runtimes)"

publishing {
    publications {
        create<MavenPublication>("mavenJava") {
            groupId = "io.mazewall"
            artifactId = "portals-${project.name}"
            from(components["java"])
        }
    }
}

configureJpmsModule("io.mazewall.portal.testing")

kotlin {
    explicitApi()
    jvmToolchain(25)
    @OptIn(org.jetbrains.kotlin.gradle.dsl.abi.ExperimentalAbiValidation::class)
    abiValidation {
        filters {
            exclude {
                annotatedWith.add("io.mazewall.platform.lifecycle.MazewallInternal")
            }
        }
    }
}

base {
    archivesName.set("portals-${project.name}")
}

dependencies {
    api(project(":portals:runtime"))
    testImplementation(kotlin("test"))
    testImplementation(platform(libs.junit.bom))
    testImplementation(libs.junit.jupiter.api)
    testImplementation(libs.junit.jupiter.params)
    testRuntimeOnly(libs.junit.jupiter.engine)
}

tasks.test {
    useJUnitPlatform()
}
