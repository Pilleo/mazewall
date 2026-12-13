// The settings file is the entry point of every Gradle build.
// Its primary purpose is to define the subprojects.
// It is also used for some aspects of project-wide configuration, like managing plugins, dependencies, etc.
// https://docs.gradle.org/current/userguide/settings_file_basics.html
buildCache {
    local {
        isEnabled = true
    }
}

val availableCpus = Runtime.getRuntime().availableProcessors()
if (gradle.startParameter.maxWorkerCount == availableCpus && providers.gradleProperty("org.gradle.workers.max").orNull == null) {
    val isCi =
        providers.environmentVariable("CI").orNull.equals("true", ignoreCase = true) ||
            providers.environmentVariable("GITHUB_ACTIONS").orNull.equals("true", ignoreCase = true)
    val totalMemGiB =
        (
            java.lang.management.ManagementFactory
                .getOperatingSystemMXBean() as? com.sun.management.OperatingSystemMXBean
        )?.totalMemorySize
            ?.div(1024L * 1024L * 1024L)
            ?: 8L
    gradle.startParameter.maxWorkerCount =
        if (isCi) {
            2.coerceAtMost(availableCpus)
        } else {
            minOf((availableCpus / 3).coerceAtLeast(2), (totalMemGiB / 8L).toInt().coerceAtLeast(2)).coerceIn(2, 6)
        }
}

dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    // Use Maven Central as the default repository (where Gradle will download dependencies) in all subprojects.
    repositories {
        mavenCentral()
        maven { url = uri("https://jitpack.io") }
        System.getenv("GITHUB_ACTOR")?.let { actor ->
            maven {
                url = uri("https://maven.pkg.github.com/Pilleo/mazewall")
                credentials {
                    username = actor
                    password = System.getenv("GITHUB_TOKEN")
                }
            }
        }
    }
}

plugins {
    // Use the Foojay Toolchains plugin to automatically download JDKs required by subprojects.
    id("org.gradle.toolchains.foojay-resolver-convention") version "1.0.0"
}

// Include the `app` and `utils` subprojects in the build.
// If there are changes in only one of the projects, Gradle will rebuild only the one that has changed.
// Learn more about structuring projects with Gradle - https://docs.gradle.org/8.7/userguide/multi_project_builds.html
include(":platform")
include(":detekt-rules")
include(":enforcer")
include(":lockdown")
include(":profiler")
include(":portals")
include(":portals:runtime")
include(":portals:codegen")
include(":portals:worker")
include(":demos:cli-demo")
include(":demos:vulnerable-web-app")
include(":demos:agent-sandbox-demo")

// Incubating framework adapters are verified explicitly without changing core dependencies.
if (providers.gradleProperty("includeSpringIntegration").orNull == "true") {
    include(":integrations:spring:mazewall-spring-boot")
    include(":integrations:spring:mazewall-spring-boot-starter")
}

// The demo consumes the plugin built by scripts/koog-build.sh in a preceding build.
// Bootstrap includes only the adapter, so demo buildscript evaluation cannot race its producer.
if (providers.gradleProperty("includeKoogIntegration").orNull == "true") {
    include(":integrations:koog")
    if (providers.gradleProperty("koogBootstrap").orNull != "true") {
        include(":demos:koog-contained-tool")
        include(":demos:koog-contained-tool:service-api")
        if (providers.gradleProperty("koogNativeFixtures").orNull == "true") {
            include(":koog-denied-api")
            project(":koog-denied-api").projectDir = file("tests/consumers/koog-portal/denied-api")
        }
    }
}

rootProject.name = "mazewall"
