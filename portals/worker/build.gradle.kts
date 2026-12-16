import io.mazewall.build.configureJpmsModule
import io.mazewall.build.grantFriendAccess

plugins {
    id("mazewall.quality-conventions")
    id("mazewall.publishing-conventions")
}

publishing {
    publications {
        create<MavenPublication>("mavenJava") { from(components["java"]) }
    }
}

configureJpmsModule("io.mazewall.portal.worker")

kotlin {
    explicitApi()
    jvmToolchain(25)
    @OptIn(org.jetbrains.kotlin.gradle.dsl.abi.ExperimentalAbiValidation::class)
    abiValidation {
        filters {
            include {
                byNames.addAll(
                    "io.mazewall.portal.worker.PortalGeneratedDescriptorsKt",
                    "io.mazewall.portal.worker.PortalWorkerConstructionContext",
                    "io.mazewall.portal.worker.PortalWorkerFactory",
                    "io.mazewall.portal.worker.PortalWorkerMain",
                )
            }
        }
    }
}

sourceSets {
    create("integrationTest") {
        compileClasspath += main.get().output + test.get().output
        runtimeClasspath += main.get().output + test.get().output
    }
}

val kotlinExtension = extensions.getByType<org.jetbrains.kotlin.gradle.dsl.KotlinJvmProjectExtension>()
val kotlinCompilations = kotlinExtension.target.compilations
val profileDiagnostics = sourceSets.create("profileDiagnostics")
kotlinCompilations.named(profileDiagnostics.name) {
    associateWith(kotlinCompilations.getByName("main"))
}
kotlinCompilations.named("integrationTest") {
    associateWith(kotlinCompilations.getByName("main"))
    associateWith(kotlinCompilations.getByName("test"))
}
configurations.named("integrationTestImplementation") {
    extendsFrom(configurations.testImplementation.get())
}
configurations.named("integrationTestRuntimeOnly") {
    extendsFrom(configurations.testRuntimeOnly.get())
}
grantFriendAccess(setOf("main", "test", "integrationTest"), ":platform", ":portals:runtime")
grantFriendAccess(setOf("test", "integrationTest"), ":test-support:native-fixtures")

dependencies {
    api(project(":portals:runtime"))
    implementation(project(":platform"))
    implementation(project(":enforcer"))
    add(profileDiagnostics.implementationConfigurationName, project(":profiler"))
    testImplementation(project(":test-support:shared"))
    testImplementation(project(":test-support:native-fixtures"))
    testImplementation(kotlin("test"))
    testImplementation(platform(libs.junit.bom))
    testImplementation(libs.junit.jupiter.api)
    testRuntimeOnly(libs.junit.jupiter.engine)
}

tasks.test {
    useJUnitPlatform()
}

tasks.register<Test>("integrationTest") {
    group = "verification"
    description = "Runs Linux Landlock and Seccomp worker isolation kernel tests."
    testClassesDirs = sourceSets["integrationTest"].output.classesDirs
    classpath = sourceSets["integrationTest"].runtimeClasspath
    useJUnitPlatform()
    forkEvery = 0
    maxParallelForks = 1
}

val profileDiagnosticsJar =
    tasks.register<Jar>("profileDiagnosticsJar") {
        archiveClassifier.set("profile-diagnostics")
        from(profileDiagnostics.output)
    }

tasks.register<JavaExec>("runPortalProfileDiagnostics") {
    group = "application"
    description = "Run a standalone Portal worker with a complete measured profile document"
    javaLauncher = javaToolchains.launcherFor { languageVersion = JavaLanguageVersion.of(25) }
    // Load late worker classes from opened archives after the worker installs containment.
    classpath = files(tasks.named<Jar>("jar"), profileDiagnosticsJar) +
        configurations.getByName(profileDiagnostics.runtimeClasspathConfigurationName)
    mainClass.set("io.mazewall.portal.worker.PortalProfileDiagnosticsMain")
    jvmArgs("--enable-native-access=ALL-UNNAMED")
}
