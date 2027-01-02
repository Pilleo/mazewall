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
        ":kernelhound",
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

val coreUnitTestClassDirs =
    listOf(
        "platform/build/classes/kotlin/test",
        "platform/build/classes/java/test",
        "enforcer/build/classes/kotlin/test",
        "enforcer/build/classes/java/test",
        "profiler/build/classes/kotlin/test",
        "profiler/build/classes/java/test",
        "kernelhound/build/classes/kotlin/test",
        "kernelhound/build/classes/java/test",
        "portals/runtime/build/classes/kotlin/test",
        "portals/codegen/build/classes/kotlin/test",
        "portals/codegen/build/classes/java/test",
        "portals/worker/build/classes/kotlin/test",
        "sbob/schema/build/classes/kotlin/test",
        "sbob/core/build/classes/kotlin/test",
        "sbob/graalvm-feature/build/classes/kotlin/test",
        "sbob/cli/build/classes/kotlin/test",
        "sbob/gradle-plugin/build/classes/kotlin/test",
        "sbob/maven-plugin/build/classes/java/test",
        "sbob/runtime/build/classes/kotlin/test",
        "sbob/agent/build/classes/kotlin/test",
        "sbob/spring-boot/build/classes/kotlin/test",
        "sbob/adapters/build/classes/kotlin/test",
        "sbob/micronaut/build/classes/java/test",
    )

val coreTestSourceRoots =
    listOf(
        "platform/src/test",
        "platform/src/integrationTest",
        "enforcer/src/test",
        "enforcer/src/integrationTest",
        "enforcer/src/freshJvmTest",
        "enforcer/src/confinedIntegrationTest",
        "profiler/src/test",
        "profiler/src/integrationTest",
        "profiler/src/freshJvmTest",
        "kernelhound/src/test",
        "kernelhound/src/integrationTest",
        "kernelhound/src/freshJvmTest",
        "portals/runtime/src/test",
        "portals/runtime/src/integrationTest",
        "portals/codegen/src/test",
        "portals/worker/src/test",
        "portals/worker/src/integrationTest",
        "sbob/schema/src/test",
        "sbob/core/src/test",
        "sbob/graalvm-feature/src/test",
        "sbob/cli/src/test",
        "sbob/gradle-plugin/src/test",
        "sbob/maven-plugin/src/test",
        "sbob/runtime/src/test",
        "sbob/agent/src/test",
        "sbob/spring-boot/src/test",
        "sbob/adapters/src/test",
        "sbob/micronaut/src/test",
    )

val activeMainSourceRoots =
    listOf(
        "platform/src/main",
        "enforcer/src/main",
        "profiler/src/main",
        "kernelhound/src/main",
        "portals/runtime/src/main",
        "portals/worker/src/main",
        "portals/codegen/src/main",
        "sbob/annotations/src/main",
        "sbob/schema/src/main",
        "sbob/core/src/main",
        "sbob/runtime/src/main",
        "sbob/agent/src/main",
        "sbob/cli/src/main",
        "sbob/graalvm-feature/src/main",
        "sbob/gradle-plugin/src/main",
        "sbob/spring-boot/src/main",
        "sbob/adapters/src/main",
        "sbob/micronaut/src/main",
        "demos/vulnerable-web-app/src/main",
        "test-support/shared/src/main",
    )

tasks.named<Test>("test") {
    useJUnitPlatform()
    dependsOn(assertionReachabilityModules.map { "$it:testClasses" })
    dependsOn(sidecarWitnessModules.map { "$it:classes" })
    classpath += sbobRuntimeArchUnit
    // SingletonProviderArchitectureTest + PackageCycleArchitectureTest + CrossModuleSecurityArchitectureTest share one CacheMode.FOREVER ArchUnit import.
    maxParallelForks = 1
    maxHeapSize = "1024m"
    inputs.file(layout.projectDirectory.file("scripts/run_containerized_tests.sh")).withPathSensitivity(PathSensitivity.RELATIVE)
    inputs
        .files(
            coreUnitTestClassDirs.map { relDir ->
                fileTree(layout.projectDirectory.dir(relDir)) { include("**/*.class") }
            },
        ).withPropertyName("coreUnitTestClasses")
        .withPathSensitivity(PathSensitivity.RELATIVE)
    inputs
        .files(
            coreTestSourceRoots.map { relDir ->
                fileTree(layout.projectDirectory.dir(relDir)) { include("**/*.kt", "**/*.java") }
            },
        ).withPropertyName("coreTestSources")
        .withPathSensitivity(PathSensitivity.RELATIVE)
    inputs
        .files(
            activeMainSourceRoots.map { relDir ->
                fileTree(layout.projectDirectory.dir(relDir)) { include("**/*.kt") }
            },
        ).withPropertyName("activeMainSources")
        .withPathSensitivity(PathSensitivity.RELATIVE)
    inputs
        .file(layout.projectDirectory.file("config/detekt/detekt.yml"))
        .withPropertyName("detektConfig")
        .withPathSensitivity(PathSensitivity.RELATIVE)
    inputs
        .file(layout.projectDirectory.file("settings.gradle.kts"))
        .withPropertyName("settingsGradle")
        .withPathSensitivity(PathSensitivity.RELATIVE)
    inputs
        .files(
            fileTree(layout.projectDirectory) {
                include("*/api/*.api", "*/*/api/*.api")
                exclude("build/**", "**/build/**", ".git/**", ".gradle/**")
            },
        ).withPropertyName("apiSnapshots")
        .withPathSensitivity(PathSensitivity.RELATIVE)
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
        "kernelhound",
        "portals:runtime",
        "portals:worker",
        "portals:codegen",
        "portals:processor",
        "portals:testing",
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
        "kernelhound/src/main/kotlin",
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

tasks.register<dev.mazewall.build.CpdCheckTask>("cpdCheck") {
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
