import dev.mazewall.build.configureJpmsModule

plugins {
    id("mazewall.quality-conventions")
    id("mazewall.publishing-conventions")
}

// Distinct internal Gradle group preserves legacy collision avoidance with former root :testing ("dev.mazewall:testing")
// while MavenPublication pins published coordinates to dev.mazewall:portals-testing.
group = "dev.mazewall.portal"

description = "Test-only in-memory loopback harness for Mazewall Portal contracts (never bundled in production runtimes)"

publishing {
    publications {
        create<MavenPublication>("mavenJava") {
            groupId = "dev.mazewall"
            artifactId = "portals-${project.name}"
            from(components["java"])
        }
    }
}

configureJpmsModule("dev.mazewall.portal.testing")

kotlin {
    explicitApi()
    jvmToolchain(25)
    @OptIn(org.jetbrains.kotlin.gradle.dsl.abi.ExperimentalAbiValidation::class)
    abiValidation {
        filters {
            exclude {
                annotatedWith.add("dev.mazewall.platform.lifecycle.MazewallInternal")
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
