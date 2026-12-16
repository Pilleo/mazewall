pluginManagement {
    repositories {
        exclusiveContent {
            forRepository {
                gradlePluginPortal()
            }
            filter {
                includeModuleByRegex(".*", ".*\\.gradle\\.plugin")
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

val isCi =
    providers.environmentVariable("CI").orNull.equals("true", ignoreCase = true) ||
        providers.environmentVariable("GITHUB_ACTIONS").orNull.equals("true", ignoreCase = true)

dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        exclusiveContent {
            forRepository {
                gradlePluginPortal()
            }
            filter {
                includeGroupByRegex("org\\.jlleitschuh\\.gradle(\\..*)?")
            }
        }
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
    versionCatalogs {
        create("libs") {
            from(files("../gradle/libs.versions.toml"))
        }
    }
}

rootProject.name = "mazewall-build-logic"
