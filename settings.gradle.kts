// The settings file is the entry point of every Gradle build.
// Its primary purpose is to define the subprojects.
// It is also used for some aspects of project-wide configuration, like managing plugins, dependencies, etc.
// https://docs.gradle.org/current/userguide/settings_file_basics.html
pluginManagement {
    includeBuild("build-logic")
    repositories {
        exclusiveContent {
            forRepository {
                gradlePluginPortal()
            }
            filter {
                includeModuleByRegex(".*", ".*\\.gradle\\.plugin")
                includeGroupByRegex("org\\.gradle\\.toolchains(\\..*)?")
                includeGroupByRegex("org\\.gradle\\.kotlin(\\..*)?")
                includeGroupByRegex("org\\.jlleitschuh\\.gradle(\\..*)?")
            }
        }
        val isCi =
            providers.environmentVariable("CI").orNull.equals("true", ignoreCase = true) ||
                providers.environmentVariable("GITHUB_ACTIONS").orNull.equals("true", ignoreCase = true)
        if (isCi) {
            maven {
                name = "GoogleMavenCentralMirror"
                url = uri("https://maven-central.storage-download.googleapis.com/maven2/")
                mavenContent {
                    releasesOnly()
                }
            }
        }
        mavenCentral()
        gradlePluginPortal()
    }
}

buildCache {
    local {
        isEnabled = true
    }
}

val isCi =
    providers.environmentVariable("CI").orNull.equals("true", ignoreCase = true) ||
        providers.environmentVariable("GITHUB_ACTIONS").orNull.equals("true", ignoreCase = true)
val availableCpus = Runtime.getRuntime().availableProcessors()
if (gradle.startParameter.maxWorkerCount == availableCpus && providers.gradleProperty("org.gradle.workers.max").orNull == null) {
    val totalMemGiB =
        (
            java.lang.management.ManagementFactory
                .getOperatingSystemMXBean() as? com.sun.management.OperatingSystemMXBean
        )?.totalMemorySize
            ?.div(1024L * 1024L * 1024L)
            ?: 8L
    gradle.startParameter.maxWorkerCount =
        if (isCi) {
            if (availableCpus >= 4 && totalMemGiB >= 12L) 4 else 2.coerceAtMost(availableCpus)
        } else {
            minOf((availableCpus / 2).coerceAtLeast(2), (totalMemGiB / 6L).toInt().coerceAtLeast(2)).coerceIn(2, 8)
        }
}

dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    // Use Maven Central as the default repository (where Gradle will download dependencies) in all subprojects.
    repositories {
        if (isCi) {
            maven {
                name = "GoogleMavenCentralMirror"
                url = uri("https://maven-central.storage-download.googleapis.com/maven2/")
                mavenContent {
                    releasesOnly()
                }
            }
        }
        mavenCentral()
        System.getenv("GITHUB_ACTOR")?.let { actor ->
            maven {
                url = uri("https://maven.pkg.github.com/Pilleo/mazewall")
                content {
                    includeGroupByRegex("dev\\.mazewall(\\..*)?")
                }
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
include(":profiler")
include(":kernelhound")
include(":kernelhound-sbob")
include(":kernelhound-portals")
include(":portals")
include(":portals:runtime")
include(":portals:codegen")
include(":portals:worker")
include(":portals:processor")
include(":portals:testing")
include(":test-support:containers")
include(":test-support:shared")
include(":test-support:native-fixtures")
include(":test-support:enforcer-fixtures")
include(":demos:cli-demo")
include(":demos:vulnerable-web-app")
include(":demos:agent-sandbox-demo")
include(":demos:sbob-demo")
include(":demos:portal-document-parser")
include(":demos:live-corridor-demo")
include(":sbob:annotations")
include(":sbob:schema")
include(":sbob:core")
include(":sbob:graalvm-feature")
include(":sbob:cli")
include(":sbob:gradle-plugin")
include(":sbob:maven-plugin")
include(":sbob:runtime")
include(":sbob:agent")
include(":sbob:spring-boot")
include(":sbob:adapters")
include(":sbob:micronaut")

// Incubating framework adapters are verified explicitly without changing core dependencies.
if (providers.gradleProperty("includeSpringIntegration").orNull == "true") {
    include(":integrations:spring:mazewall-spring-boot")
    include(":integrations:spring:mazewall-spring-boot-starter")
}

// Opt-in unpublished JVMTI-eBPF stack profiler module (keeps core :profiler fast and clean).
if (providers.gradleProperty("includeTierE").isPresent) {
    error("Gradle property -PincludeTierE was renamed to -PincludeJvmtiEbpfProfiler=true (module :profiler-jvmti-ebpf).")
}
if (providers.gradleProperty("includeJvmtiEbpfProfiler").orNull == "true") {
    include(":profiler-jvmti-ebpf")
}

rootProject.name = "mazewall"
