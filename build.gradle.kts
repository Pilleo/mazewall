import org.gradle.api.attributes.LibraryElements
import org.gradle.api.attributes.Usage

plugins {
    id("mazewall.root-conventions")
}

val sbobRuntimeArchUnit =
    configurations.create("sbobRuntimeArchUnit") {
        isCanBeConsumed = false
        isCanBeResolved = true
        isTransitive = false
        attributes.attribute(Usage.USAGE_ATTRIBUTE, objects.named(Usage.JAVA_RUNTIME))
        attributes.attribute(LibraryElements.LIBRARY_ELEMENTS_ATTRIBUTE, objects.named(LibraryElements.JAR))
        resolutionStrategy.deactivateDependencyLocking()
    }

sourceSets.test {
    kotlin.setSrcDirs(listOf("tests/repository/src/test/kotlin"))
    java.setSrcDirs(listOf("tests/repository/src/test/java"))
    resources.setSrcDirs(listOf("tests/repository/src/test/resources"))
}

tasks.named<Test>("test") {
    useJUnitPlatform()
    classpath += sbobRuntimeArchUnit
    // SingletonProviderArchitectureTest + PackageCycleArchitectureTest share one CacheMode.FOREVER ArchUnit import.
    maxParallelForks = 1
    maxHeapSize = "512m"
    inputs.file(layout.projectDirectory.file("scripts/run_containerized_tests.sh")).withPathSensitivity(PathSensitivity.RELATIVE)
}

dependencies {
    testImplementation(project(":test-support:shared"))
    testImplementation(project(":test-support:containers"))
    testImplementation(kotlin("test"))
    testImplementation(libs.archunit.junit6)
    testImplementation(platform(libs.junit.bom))
    testImplementation(libs.junit.jupiter.api)
    testImplementation(libs.junit.jupiter.params)
    testImplementation(libs.junit.platform.launcher)
    testCompileOnly(project(":platform"))
    testRuntimeOnly(libs.junit.jupiter.engine)
    testRuntimeOnly(libs.junit.platform.launcher)
    listOf(
        "enforcer",
        "platform",
        "profiler",
        "portals:runtime",
        "portals:worker",
        "portals:codegen",
        "sbob:annotations",
        "sbob:schema",
        "sbob:core",
        "sbob:graalvm-feature",
        "sbob:cli",
        "sbob:agent",
    ).forEach { module ->
        testRuntimeOnly(project(":$module"))
    }
    sbobRuntimeArchUnit(project(":sbob:runtime"))
    listOf("sbob:gradle-plugin", "sbob:spring-boot").forEach { module ->
        testRuntimeOnly(project(":$module")) {
            isTransitive = false
        }
    }
}
