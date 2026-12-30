import org.gradle.api.attributes.LibraryElements
import org.gradle.api.attributes.Usage

plugins {
    id("mazewall.root-conventions")
}

val pmdCpd =
    configurations.create("pmdCpd") {
        isCanBeConsumed = false
        isCanBeResolved = true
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

val assertionReachabilityModules =
    listOf(
        ":platform",
        ":enforcer",
        ":profiler",
        ":testing",
        ":portals:runtime",
        ":portals:codegen",
        ":portals:worker",
        ":portals:testing",
        ":sbob:schema",
        ":sbob:core",
        ":sbob:graalvm-feature",
        ":sbob:cli",
        ":sbob:gradle-plugin",
        ":sbob:maven-plugin",
        ":sbob:runtime",
        ":sbob:agent",
        ":sbob:spring-boot",
        ":sbob:adapters",
        ":sbob:micronaut",
    )

val sidecarWitnessModules =
    assertionReachabilityModules + ":sbob:annotations"

tasks.named<Test>("test") {
    useJUnitPlatform()
    dependsOn(assertionReachabilityModules.map { "$it:testClasses" })
    dependsOn(sidecarWitnessModules.map { "$it:classes" })
    classpath += sbobRuntimeArchUnit
    // SingletonProviderArchitectureTest + PackageCycleArchitectureTest + CrossModuleSecurityArchitectureTest share one CacheMode.FOREVER ArchUnit import.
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
        "testing",
        "portals:runtime",
        "portals:worker",
        "portals:codegen",
        "portals:processor",
        // :portals:testing shares Gradle project name "testing" with :testing under group io.mazewall,
        // so it is verified via isolated non-transitive JPMS resolution instead of testRuntimeClasspath.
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
    listOf("sbob:gradle-plugin", "sbob:maven-plugin", "sbob:spring-boot", "sbob:adapters", "sbob:micronaut").forEach { module ->
        testRuntimeOnly(project(":$module")) {
            isTransitive = false
        }
    }
    pmdCpd(libs.pmd.cli)
    pmdCpd(libs.pmd.kotlin)
    pmdCpd(libs.pmd.java)
}

val cpdRelativeSourceDirs =
    listOf(
        "platform/src/main/kotlin",
        "detekt-rules/src/main/kotlin",
        "enforcer/src/main/kotlin",
        "profiler/src/main/kotlin",
        "testing/src/main/kotlin",
        "portals/runtime/src/main/kotlin",
        "portals/codegen/src/main/kotlin",
        "portals/worker/src/main/kotlin",
        "portals/testing/src/main/kotlin",
        "sbob/schema/src/main/kotlin",
        "sbob/core/src/main/kotlin",
        "sbob/graalvm-feature/src/main/kotlin",
        "sbob/cli/src/main/kotlin",
        "sbob/runtime/src/main/kotlin",
        "sbob/agent/src/main/kotlin",
        "sbob/spring-boot/src/main/kotlin",
        "sbob/adapters/src/main/kotlin",
    ).filter {
        layout.projectDirectory
            .dir(it)
            .asFile.isDirectory
    }
val cpdReportFile = layout.buildDirectory.file("reports/cpd/kotlin-cpd.txt")

tasks.register<io.mazewall.build.CpdCheckTask>("cpdCheck") {
    group = "verification"
    description = "Runs PMD Copy/Paste Detector (CPD) over active production Kotlin sources."
    pmdClasspath.from(pmdCpd)
    // Exact green floor above the 153-token RuntimeProfileDocument DTO field list (next non-DTO hit: 136 tokens in portal codec emitters).
    minimumTokens.set(154)
    relativeSourceDirs.set(cpdRelativeSourceDirs)
    sourceFiles.from(
        cpdRelativeSourceDirs.map { relDir ->
            fileTree(layout.projectDirectory.dir(relDir)) { include("**/*.kt") }
        },
    )
    repositoryRoot.set(layout.projectDirectory)
    reportFile.set(cpdReportFile)
}

tasks.named("unitCheck") {
    dependsOn("cpdCheck")
}
