plugins {
    id("mazewall.root-conventions")
    alias(libs.plugins.dependencyCheck)
}

sourceSets.test {
    kotlin.setSrcDirs(listOf("tests/repository/src/test/kotlin"))
    java.setSrcDirs(listOf("tests/repository/src/test/java"))
    resources.setSrcDirs(listOf("tests/repository/src/test/resources"))
}

tasks.named<Test>("test") {
    useJUnitPlatform()
    inputs.file(layout.projectDirectory.file("scripts/run_containerized_tests.sh")).withPathSensitivity(PathSensitivity.RELATIVE)
}

dependencies {
    testImplementation(project(":test-support:shared"))
    testImplementation(project(":test-support:containers"))
    testImplementation(kotlin("test"))
    testImplementation(libs.archunit.junit5)
    testImplementation(platform(libs.junit.bom))
    testImplementation(libs.junit.jupiter.api)
    testImplementation(libs.junit.jupiter.params)
    testImplementation("org.junit.platform:junit-platform-launcher:1.10.2")
    testCompileOnly(project(":platform"))
    testRuntimeOnly(libs.junit.jupiter.engine)
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
    listOf("enforcer", "platform", "profiler", "portals:runtime", "portals:worker", "portals:codegen").forEach { module ->
        testRuntimeOnly(project(":$module"))
    }
}

dependencyCheck {
    failBuildOnCVSS = 7.0f
    format = "ALL"
    suppressionFile = "$rootDir/config/dependency-check/suppressions.xml"
    analyzers {
        ossIndex.enabled = false
    }
    skipProjects = listOf(":demos:cli-demo", ":demos:vulnerable-web-app")
    scanConfigurations = listOf("compileClasspath", "runtimeClasspath")
}
