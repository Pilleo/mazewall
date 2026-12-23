import io.mazewall.build.StageTestKitMavenRepoTask
import org.gradle.api.artifacts.component.ModuleComponentIdentifier
import org.gradle.api.artifacts.component.ProjectComponentIdentifier
import org.gradle.api.attributes.LibraryElements
import org.gradle.api.file.FileCollection
import java.math.BigDecimal

plugins {
    id("mazewall.quality-conventions")
    id("mazewall.publishing-conventions")
    id("mazewall.pitest-conventions")
    `java-gradle-plugin`
}

kotlin {
    explicitApi()
    jvmToolchain(25)
    @OptIn(org.jetbrains.kotlin.gradle.dsl.abi.ExperimentalAbiValidation::class)
    abiValidation {
        filters {
            include {
                byNames.addAll(
                    "io.mazewall.portal.codegen.PortalCodegenConventionsExtension",
                    "io.mazewall.portal.codegen.PortalCodegenExtension",
                    "io.mazewall.portal.codegen.PortalCodegenPlugin",
                    "io.mazewall.portal.codegen.PortalGroupCatalogExtension",
                    "io.mazewall.portal.codegen.PortalHostCallRule",
                    "io.mazewall.portal.codegen.PortalHostCallsExtension",
                    "io.mazewall.portal.codegen.PortalJvmMethod",
                    "io.mazewall.portal.codegen.PortalServiceRegistration",
                    "io.mazewall.portal.codegen.PortalServiceSpec",
                )
            }
        }
    }
}

tasks.named<Jar>("jar") {
    manifest {
        attributes("Automatic-Module-Name" to "io.mazewall.portal.codegen")
    }
}

dependencies {
    implementation(libs.kotlinGradlePlugin)
    compileOnly(kotlin("reflect"))
    runtimeOnly(kotlin("reflect"))
    implementation(libs.kotlinpoet)
    implementation(project(":platform"))
    implementation(project(":portals:runtime"))
    implementation(project(":portals:worker"))
    testImplementation(gradleTestKit())
    testImplementation(kotlin("test"))
    testImplementation(platform(libs.junit.bom))
    testImplementation(project(":test-support:shared"))
    testImplementation(libs.junit.jupiter.api)
    testImplementation(libs.junit.jupiter.params)
    testRuntimeOnly(libs.junit.jupiter.engine)
}

gradlePlugin {
    plugins {
        create("portalCodegen") {
            id = "io.mazewall.portal.codegen"
            implementationClass = "io.mazewall.portal.codegen.PortalCodegenPlugin"
        }
    }
}

tasks.withType<org.jetbrains.kotlin.gradle.tasks.KotlinCompile>().configureEach {
    compilerOptions.javaParameters.set(true)
}

tasks.withType<JavaCompile>().configureEach {
    options.compilerArgs.add("-parameters")
}

val stageTestKitMavenRepo =
    tasks.register<StageTestKitMavenRepoTask>("stageTestKitMavenRepo") {
        val sourceConfigs =
            listOf(
                "kotlinBuildToolsApiClasspath",
                "kotlinCompilerClasspath",
                "kotlinCompilerPluginClasspathMain",
                "runtimeClasspath",
            ).map { name ->
                requireNotNull(configurations.findByName(name)) {
                    "Missing required configuration '$name' for offline Maven repo staging"
                }
            }
        sourceConfigs.forEach { cfg ->
            resolvedArtifacts.from(
                cfg.incoming
                    .artifactView {
                        componentFilter { id -> id is ModuleComponentIdentifier }
                    }.files,
            )
            coordinates.addAll(
                cfg.incoming.resolutionResult.rootComponent.map { root ->
                    StageTestKitMavenRepoTask.extractCoordinates(root)
                },
            )
        }
        gradleUserHomeDir.set(gradle.gradleUserHomeDir)
        outputRepoDir.set(layout.buildDirectory.dir("testkit-m2"))
        manifestFile.set(layout.buildDirectory.file("testkit-m2-manifest.txt"))
    }

val kotlinVersion = libs.versions.kotlin.get()

fun runtimeProjectJar(projectPath: String): FileCollection =
    configurations.runtimeClasspath
        .get()
        .incoming
        .artifactView {
            attributes.attribute(
                LibraryElements.LIBRARY_ELEMENTS_ATTRIBUTE,
                objects.named(LibraryElements.JAR),
            )
            componentFilter { id ->
                id is ProjectComponentIdentifier && id.projectPath == projectPath
            }
        }.files

tasks.test {
    useJUnitPlatform {
        excludeTags("portal-testkit")
    }
    include("**/*Test.class", "**/*Tests.class")
    exclude("**/*\$*.class")
    jvmArgumentProviders.add(io.mazewall.build.TestKitCacheArguments(gradle.gradleUserHomeDir))
    systemProperty("portal.codegen.kotlinVersion", kotlinVersion)
}

tasks.register<Test>("functionalTest") {
    group = "verification"
    description = "Runs Gradle TestKit end-to-end portal codegen functional tests."
    testClassesDirs =
        sourceSets.test
            .get()
            .output.classesDirs
    classpath = sourceSets.test.get().runtimeClasspath
    useJUnitPlatform {
        includeTags("portal-testkit")
    }
    include("**/*Test.class", "**/*Tests.class")
    exclude("**/*\$*.class")
    val isCi =
        providers.environmentVariable("CI").orNull.equals("true", ignoreCase = true) ||
            providers.environmentVariable("GITHUB_ACTIONS").orNull.equals("true", ignoreCase = true)
    val cpus = Runtime.getRuntime().availableProcessors()
    val totalMemGiB =
        io.mazewall.build.BuildPolicy
            .hostMemoryGiB()
    maxParallelForks =
        if (isCi) {
            1
        } else {
            minOf(
                2,
                io.mazewall.build.BuildPolicy
                    .adaptiveFreshJvmForks(false, cpus, totalMemGiB),
            )
        }
    extensions.findByType<org.gradle.testing.jacoco.plugins.JacocoTaskExtension>()?.isEnabled = false
    jvmArgumentProviders.add(io.mazewall.build.TestKitCacheArguments(gradle.gradleUserHomeDir))
    val fixtureArgs =
        objects.newInstance(io.mazewall.build.PortalCodegenFixtureArguments::class.java).apply {
            portalJar.from(runtimeProjectJar(":portals:runtime"))
            platformJar.from(runtimeProjectJar(":platform"))
            enforcerJar.from(runtimeProjectJar(":enforcer"))
            offlineMavenManifest.set(stageTestKitMavenRepo.flatMap { it.manifestFile })
            offlineMavenRepo.set(stageTestKitMavenRepo.flatMap { it.outputRepoDir })
        }
    jvmArgumentProviders.add(fixtureArgs)
    systemProperty("portal.codegen.kotlinVersion", kotlinVersion)
    // Gradle TestKit daemons spawned by functionalTest intentionally outlive individual test classes.
    systemProperty("mazewall.leakAudit.descendants", "false")
}

pitest {
    targetClasses.set(
        setOf(
            "io.mazewall.portal.codegen.BoundaryTypes*",
            "io.mazewall.portal.codegen.PortalCodecEmitter*",
            "io.mazewall.portal.codegen.PortalWireSchema*",
            "io.mazewall.portal.codegen.PortalServiceSchema*",
            "io.mazewall.portal.codegen.PortalGroupCatalog*",
            "io.mazewall.portal.codegen.PortalManifestGenerator*",
            "io.mazewall.portal.codegen.ResolvedPortalContract*",
        ),
    )
    targetTests.set(
        setOf(
            "io.mazewall.portal.codegen.BoundaryTypesStrictTest",
            "io.mazewall.portal.codegen.BoundaryTypesMatrixTest",
            "io.mazewall.portal.codegen.PortalCodecEmitterMatrixTest",
            "io.mazewall.portal.codegen.PortalGroupCatalogTest",
            "io.mazewall.portal.codegen.PortalManifestGeneratorTest",
            "io.mazewall.portal.codegen.PortalWireSchemaTest",
            "io.mazewall.portal.codegen.ResolvedPortalContractTest",
            "io.mazewall.portal.codegen.PortalCodegenHardeningTest",
        ),
    )
    timeoutConstInMillis.set(2000)
    timeoutFactor.set(BigDecimal.valueOf(1.25))
    coverageThreshold.set(89)
    mutationThreshold.set(58)
    testStrengthThreshold.set(65)
}
