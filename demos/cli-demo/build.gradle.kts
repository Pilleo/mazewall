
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
    implementation(project(":kernelhound"))
    implementation(project(":kernelhound-sbob"))
    implementation(project(":kernelhound-portals"))
    implementation(project(":sbob:core"))
    implementation(project(":portals:testing"))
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

tasks.register<JavaExec>("runConcurrencyRaceExample") {
    group = "application"
    description = "Demonstrate KernelHound catching lost updates, native FFM carrier stalls, and orphaned async I/O."
    dependsOn(tasks.jar)
    javaLauncher.set(javaToolchains.launcherFor(java.toolchain))
    classpath = files(tasks.named<Jar>("jar").flatMap { it.archiveFile }, configurations.named("runtimeClasspath"))
    mainClass.set("demo.ConcurrencyRaceExample")
    jvmArgs("--enable-native-access=ALL-UNNAMED")
}

tasks.register<JavaExec>("runTrickyKernelTestingExample") {
    group = "application"
    description = "Demonstrate KernelHound catching unbound event-loop stalls, FFM pthread_mutex contention, sendfile/mmap blind spots, and ENOSPC crash-consistency bugs."
    dependsOn(tasks.jar)
    javaLauncher.set(javaToolchains.launcherFor(java.toolchain))
    classpath = files(tasks.named<Jar>("jar").flatMap { it.archiveFile }, configurations.named("runtimeClasspath"))
    mainClass.set("demo.TrickyKernelTestingExample")
    jvmArgs("--enable-native-access=ALL-UNNAMED")
}

tasks.register<JavaExec>("runSbobAndPortalKernelTestingExample") {
    group = "application"
    description = "Demonstrate SbobKernelHound catching unwaived FFM openat blind spots and PortalKernelHound catching swallowed-IOException worker escapes."
    dependsOn(tasks.jar)
    javaLauncher.set(javaToolchains.launcherFor(java.toolchain))
    classpath = files(tasks.named<Jar>("jar").flatMap { it.archiveFile }, configurations.named("runtimeClasspath"))
    mainClass.set("demo.SbobAndPortalKernelTestingExample")
    jvmArgs("--enable-native-access=ALL-UNNAMED")
}

tasks.register<JavaExec>("runCrossModuleSynergyTestingExample") {
    group = "application"
    description = "Demonstrate Wave 5 synergies: BarrierControl mid-syscall cancellation, descendant subprocess inspection/orphan detection, and Portals v5 two-domain checks."
    dependsOn(tasks.jar)
    javaLauncher.set(javaToolchains.launcherFor(java.toolchain))
    classpath = files(tasks.named<Jar>("jar").flatMap { it.archiveFile }, configurations.named("runtimeClasspath"))
    mainClass.set("demo.CrossModuleSynergyTestingExample")
    jvmArgs("--enable-native-access=ALL-UNNAMED")
}
