plugins {
    id("mazewall.quality-conventions")
    `maven-publish`
}

publishing {
    publications {
        create<MavenPublication>("mavenJava") { from(components["java"]) }
    }
}

kotlin {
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

val kotlinExtension = extensions.getByType<org.jetbrains.kotlin.gradle.dsl.KotlinJvmProjectExtension>()
val kotlinCompilations = kotlinExtension.target.compilations
val profileDiagnostics = sourceSets.create("profileDiagnostics")
kotlinCompilations.named(profileDiagnostics.name) {
    associateWith(kotlinCompilations.getByName("main"))
}
val platformJar = project(":platform").tasks.named<Jar>("jar").flatMap { it.archiveFile }
val portalJar = project(":portals:runtime").tasks.named<Jar>("jar").flatMap { it.archiveFile }
kotlinCompilations.matching { it.name in setOf("main", "test") }.configureEach {
    compileTaskProvider.configure {
        dependsOn(platformJar, portalJar)
        (this as org.jetbrains.kotlin.gradle.tasks.BaseKotlinCompile).friendPaths.from(platformJar, portalJar)
    }
}

dependencies {
    api(project(":portals:runtime"))
    implementation(project(":platform"))
    implementation(project(":enforcer"))
    add(profileDiagnostics.implementationConfigurationName, project(":profiler"))
    testImplementation(kotlin("test"))
    testImplementation(platform(libs.junit.bom))
    testImplementation(libs.junit.jupiter.api)
    testRuntimeOnly(libs.junit.jupiter.engine)
}

tasks.test {
    useJUnitPlatform()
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
