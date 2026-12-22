import io.mazewall.build.StageTestKitMavenRepoTask
import org.gradle.api.artifacts.component.ModuleComponentIdentifier
import org.gradle.api.file.RegularFileProperty
import org.gradle.api.provider.Property
import org.gradle.api.tasks.Input
import org.gradle.api.tasks.InputFile
import org.gradle.api.tasks.PathSensitive
import org.gradle.api.tasks.PathSensitivity
import org.gradle.process.CommandLineArgumentProvider
import java.math.BigDecimal

plugins {
    id("mazewall.quality-conventions")
    id("mazewall.publishing-conventions")
    id("mazewall.pitest-conventions")
    `java-gradle-plugin`
}

kotlin {
    jvmToolchain(25)
    explicitApi()
    compilerOptions {
        optIn.set(emptyList())
    }
    @OptIn(org.jetbrains.kotlin.gradle.dsl.abi.ExperimentalAbiValidation::class)
    abiValidation()
}

afterEvaluate {
    tasks.withType<org.jetbrains.kotlin.gradle.tasks.KotlinCompile>().configureEach {
        val cleanArgs =
            compilerOptions.freeCompilerArgs
                .get()
                .toList()
                .filterNot { it.contains("MazewallInternal") }
        compilerOptions.freeCompilerArgs.set(cleanArgs)
        compilerOptions.optIn.set(emptyList())
    }
}

gradlePlugin {
    plugins {
        create("sbob") {
            id = "io.mazewall.sbob"
            implementationClass = "io.mazewall.sbob.gradle.SbobGradlePlugin"
        }
    }
}

base {
    archivesName.set("sbob-${project.name}")
}

publishing {
    publications.withType<MavenPublication>().configureEach {
        if (name == "pluginMaven") {
            artifactId = "sbob-gradle-plugin"
        }
    }
}

tasks.withType<Jar>().configureEach {
    manifest {
        attributes("Automatic-Module-Name" to "io.mazewall.sbob.gradle")
    }
}

dependencies {
    api(project(":sbob:annotations"))
    api(project(":sbob:schema"))
    api(project(":sbob:core"))
    api(project(":sbob:graalvm-feature"))

    testImplementation(platform(libs.junit.bom))
    testImplementation(libs.junit.jupiter)
    testImplementation(libs.junit.jupiter.params)
    testRuntimeOnly(libs.junit.platform.launcher)
}

abstract class SbobConsumerTestArguments : CommandLineArgumentProvider {
    @get:Input
    abstract val repoPath: Property<String>

    @get:Input
    abstract val offlineRepoPath: Property<String>

    @get:InputFile
    @get:PathSensitive(PathSensitivity.NONE)
    abstract val offlineManifest: RegularFileProperty

    @get:Input
    abstract val consumerProjectDir: Property<String>

    @get:Input
    abstract val gradlewPath: Property<String>

    @get:Input
    abstract val sbobVersion: Property<String>

    override fun asArguments(): Iterable<String> =
        listOf(
            "-Dsbob.consumer.repo=${repoPath.get()}",
            "-Dsbob.consumer.offlineRepo=${offlineRepoPath.get()}",
            "-Dsbob.consumer.offlineManifest=${offlineManifest.get().asFile.absolutePath}",
            "-Dsbob.consumer.projectDir=${consumerProjectDir.get()}",
            "-Dsbob.consumer.gradlew=${gradlewPath.get()}",
            "-Dsbob.consumer.version=${sbobVersion.get()}",
        )
}

val stageSbobConsumerThirdPartyRepo =
    tasks.register<StageTestKitMavenRepoTask>("stageSbobConsumerThirdPartyRepo") {
        val runtimeCfg = configurations.named("runtimeClasspath").get()
        resolvedArtifacts.from(
            runtimeCfg.incoming
                .artifactView {
                    componentFilter { id -> id is ModuleComponentIdentifier }
                }.files,
        )
        coordinates.addAll(
            runtimeCfg.incoming.resolutionResult.rootComponent.map { root ->
                StageTestKitMavenRepoTask.extractCoordinates(root)
            },
        )
        gradleUserHomeDir.set(gradle.gradleUserHomeDir)
        outputRepoDir.set(layout.buildDirectory.dir("sbob-consumer-thirdparty-m2"))
        manifestFile.set(layout.buildDirectory.file("sbob-consumer-thirdparty-m2-manifest.txt"))
    }

tasks.test {
    useJUnitPlatform {
        excludeTags("sbob-consumer")
    }
}

val sbobConsumerRepoDir = rootProject.layout.buildDirectory.dir("sbob-consumer-m2")
val sbobConsumerProjectDir = rootProject.layout.projectDirectory.dir("tests/consumers/sbob-plugin")
val rootGradlew = rootProject.layout.projectDirectory.file("gradlew")
val sbobConsumerPublishTasks =
    listOf(
        ":sbob:annotations:publishAllPublicationsToSbobConsumerLocalRepository",
        ":sbob:schema:publishAllPublicationsToSbobConsumerLocalRepository",
        ":sbob:core:publishAllPublicationsToSbobConsumerLocalRepository",
        ":sbob:graalvm-feature:publishAllPublicationsToSbobConsumerLocalRepository",
        ":sbob:gradle-plugin:publishAllPublicationsToSbobConsumerLocalRepository",
    )

tasks.register<Test>("functionalTest") {
    group = "verification"
    description = "Verifies the published io.mazewall.sbob Gradle plugin in an offline standalone consumer project."
    dependsOn(sbobConsumerPublishTasks)
    dependsOn(stageSbobConsumerThirdPartyRepo)
    testClassesDirs =
        sourceSets.test
            .get()
            .output.classesDirs
    classpath = sourceSets.test.get().runtimeClasspath
    useJUnitPlatform {
        includeTags("sbob-consumer")
    }
    extensions.findByType<org.gradle.testing.jacoco.plugins.JacocoTaskExtension>()?.isEnabled = false
    outputs.doNotCacheIf("Spawns an isolated offline Gradle consumer build") { true }
    inputs.dir(sbobConsumerRepoDir).withPropertyName("sbobConsumerRepo").withPathSensitivity(PathSensitivity.RELATIVE)
    inputs.dir(sbobConsumerProjectDir).withPropertyName("sbobConsumerProject").withPathSensitivity(PathSensitivity.RELATIVE)
    val consumerArgs =
        objects.newInstance(SbobConsumerTestArguments::class.java).apply {
            repoPath.set(sbobConsumerRepoDir.map { it.asFile.absolutePath })
            offlineRepoPath.set(stageSbobConsumerThirdPartyRepo.flatMap { it.outputRepoDir.map { dir -> dir.asFile.absolutePath } })
            offlineManifest.set(stageSbobConsumerThirdPartyRepo.flatMap { it.manifestFile })
            consumerProjectDir.set(sbobConsumerProjectDir.asFile.absolutePath)
            gradlewPath.set(rootGradlew.asFile.absolutePath)
            sbobVersion.set(project.version.toString())
        }
    jvmArgumentProviders.add(consumerArgs)
}

pitest {
    jvmArgs.add("-Xmx512m")
    targetClasses.set(
        setOf(
            "io.mazewall.sbob.gradle.internal.TaskOptionsMapper*",
        ),
    )
    targetTests.set(
        setOf(
            "io.mazewall.sbob.gradle.TaskOptionsMapperTest",
        ),
    )
    timeoutConstInMillis.set(2000)
    timeoutFactor.set(BigDecimal.valueOf(1.25))
    coverageThreshold.set(95)
    mutationThreshold.set(86)
    testStrengthThreshold.set(86)
}
