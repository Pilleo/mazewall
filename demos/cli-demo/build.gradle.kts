import io.mazewall.build.grantFriendAccess

plugins {
    id("mazewall.test-conventions")
    id("mazewall.demo-conventions")
    application
}
java {
    toolchain {
        languageVersion.set(JavaLanguageVersion.of(25))
    }
}
kotlin {
    jvmToolchain(25)
}

// These in-repository demonstration tests exercise raw attack primitives.  The
// published CLI application still depends only on the enforcer/profiler facades.
grantFriendAccess(setOf("test"), ":platform")
application {
    mainClass.set("demo.DemoAppKt")
    applicationDefaultJvmArgs = listOf("--enable-native-access=ALL-UNNAMED")
}

dependencies {
    testImplementation(project(":test-support:shared"))
    testImplementation(project(":test-support:enforcer-fixtures"))
    testImplementation(project(":platform"))
    implementation(project(":enforcer"))
    implementation(project(":profiler"))
    testImplementation(libs.junit.jupiter)
    testRuntimeOnly(libs.junit.platform.launcher)
    testImplementation(kotlin("test"))
}

tasks.register<JavaExec>("runWorkspaceExample") {
    group = "application"
    description = "Read an approved workspace file and demonstrate a real denied sibling open in a fresh JVM."
    dependsOn(tasks.jar)
    javaLauncher.set(javaToolchains.launcherFor(java.toolchain))
    classpath = files(tasks.named<Jar>("jar").flatMap { it.archiveFile }, configurations.named("runtimeClasspath"))
    mainClass.set("demo.WorkspaceExample")
    jvmArgs("--enable-native-access=ALL-UNNAMED")
}

tasks.register<JavaExec>("runSubprocessWedgeExample") {
    group = "application"
    description = "Confine an external OS binary with MazewallProcess without CLONE_NEWUSER."
    dependsOn(tasks.jar)
    javaLauncher.set(javaToolchains.launcherFor(java.toolchain))
    classpath = files(tasks.named<Jar>("jar").flatMap { it.archiveFile }, configurations.named("runtimeClasspath"))
    mainClass.set("demo.SubprocessWedgeExample")
    jvmArgs("--enable-native-access=ALL-UNNAMED")
}
