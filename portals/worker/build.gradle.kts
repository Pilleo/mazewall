import io.mazewall.build.configureJpmsModule
import io.mazewall.build.registerKernelSourceSet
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

pitest {
    targetClasses.set(
        setOf(
            "io.mazewall.portal.worker.PortalWorkerMachine*",
            "io.mazewall.portal.worker.PortalBuiltinDispatch*",
            "io.mazewall.portal.worker.PortalDispatcherRegistry*",
            "io.mazewall.portal.worker.PortalDispatcherTable*",
            "io.mazewall.portal.worker.PortalGeneratedDescriptors*",
            "io.mazewall.portal.worker.PortalWorkerConstructionContext*",
            "io.mazewall.portal.worker.PortalWorkerServiceRegistry*",
        ),
    )
    targetTests.set(
        setOf(
            "io.mazewall.portal.worker.PortalWorkerMachineTest",
            "io.mazewall.portal.worker.PortalBuiltinDispatchTest",
            "io.mazewall.portal.worker.PortalDispatcherRegistryTest",
            "io.mazewall.portal.worker.PortalDispatcherTableTest",
            "io.mazewall.portal.worker.PortalGeneratedDescriptorTest",
            "io.mazewall.portal.worker.PortalWorkerConstructionContextTest",
            "io.mazewall.portal.worker.PortalWorkerServiceRegistryTest",
            "io.mazewall.portal.worker.PortalWorkerMainDecisionTest",
        ),
    )
    timeoutConstInMillis.set(2000)
    timeoutFactor.set(BigDecimal.valueOf(1.25))
    coverageThreshold.set(92)
    mutationThreshold.set(72)
    testStrengthThreshold.set(76)
}
