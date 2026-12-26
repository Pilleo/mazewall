import io.mazewall.build.FocusedTestTasks
import io.mazewall.build.PortalWorkerClasspathArgProvider
import io.mazewall.build.configureJpmsModule
import io.mazewall.build.registerKernelSourceSet
import org.gradle.api.attributes.LibraryElements
import java.math.BigDecimal

plugins {
    id("mazewall.quality-conventions")
    id("mazewall.publishing-conventions")
    id("mazewall.pitest-conventions")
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
            exclude {
                annotatedWith.add("io.mazewall.platform.lifecycle.MazewallInternal")
            }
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

registerKernelSourceSet("integrationTest")

val kotlinExtension = extensions.getByType<org.jetbrains.kotlin.gradle.dsl.KotlinJvmProjectExtension>()
val kotlinCompilations = kotlinExtension.target.compilations
val profileDiagnostics = sourceSets.create("profileDiagnostics")
kotlinCompilations.named(profileDiagnostics.name) {
    associateWith(kotlinCompilations.getByName("main"))
}

val portalWorkerRuntimeJars: FileCollection =
    configurations
        .named("runtimeClasspath")
        .get()
        .incoming
        .artifactView {
            attributes.attribute(LibraryElements.LIBRARY_ELEMENTS_ATTRIBUTE, objects.named(LibraryElements.JAR))
        }.files

val portalWorkerJarFiles: FileCollection = portalWorkerRuntimeJars + files(tasks.named<Jar>("jar").flatMap { it.archiveFile })

val portalWorkerCpArgProvider =
    objects.newInstance(PortalWorkerClasspathArgProvider::class.java).apply {
        workerCp.from(portalWorkerJarFiles)
    }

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
    testImplementation(libs.junit.jupiter.params)
    testRuntimeOnly(libs.junit.jupiter.engine)
}

tasks.test {
    useJUnitPlatform()
}

fun Test.configureWorkerIntegrationSuite() {
    group = "verification"
    description = "Runs Linux Landlock and Seccomp worker isolation kernel tests."
    testClassesDirs = sourceSets["integrationTest"].output.classesDirs
    classpath = sourceSets["integrationTest"].runtimeClasspath
    useJUnitPlatform()
    forkEvery = 0
    maxParallelForks = 1
    jvmArgumentProviders.add(portalWorkerCpArgProvider)
}

tasks.register<Test>("integrationTest") {
    configureWorkerIntegrationSuite()
}

if (FocusedTestTasks.requested(gradle.startParameter)) {
    tasks.register<Test>("integrationTestFocused") {
        configureWorkerIntegrationSuite()
    }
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

pitest {
    targetClasses.set(
        setOf(
            "io.mazewall.portal.worker.PortalWorkerMachine*",
            "io.mazewall.portal.worker.PortalDispatcherRegistry*",
            "io.mazewall.portal.worker.PortalDispatcherTable*",
        ),
    )
    targetTests.set(
        setOf(
            "io.mazewall.portal.worker.PortalWorkerMachineTest",
            "io.mazewall.portal.worker.PortalDispatcherRegistryTest",
            "io.mazewall.portal.worker.PortalDispatcherTableTest",
        ),
    )
    timeoutConstInMillis.set(2000)
    timeoutFactor.set(BigDecimal.valueOf(1.25))
    coverageThreshold.set(91)
    mutationThreshold.set(86)
    testStrengthThreshold.set(92)
}
