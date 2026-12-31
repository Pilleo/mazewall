import dev.mazewall.build.ConsumerCheckArgumentProvider
import dev.mazewall.build.StageTestKitMavenRepoTask
import org.gradle.api.artifacts.VersionCatalogsExtension
import org.gradle.api.artifacts.component.ModuleComponentIdentifier
import org.gradle.api.attributes.Usage
import org.gradle.api.specs.Specs
import org.gradle.api.tasks.testing.Test
import java.io.File
import java.net.URI

plugins {
    id("mazewall.quality-conventions")
}

val consumerVerification =
    sourceSets.create("consumerVerification") {
        kotlin.srcDir("tests/repository/src/consumerVerification/kotlin")
        val junitArtifacts =
            configurations.testRuntimeClasspath
                .get()
                .incoming
                .artifactView {
                    componentFilter { id ->
                        id is ModuleComponentIdentifier &&
                            (id.group.startsWith("org.junit.") || id.group in setOf("org.opentest4j", "org.apiguardian"))
                    }
                }.files
        compileClasspath += files(junitArtifacts)
        runtimeClasspath += files(output, junitArtifacts)
    }

val consumerOfflineSpring =
    configurations.create("consumerOfflineSpring") {
        isCanBeConsumed = false
        isCanBeResolved = true
        attributes.attribute(Usage.USAGE_ATTRIBUTE, objects.named(Usage.JAVA_RUNTIME))
    }

val consumerOfflineToolchains =
    configurations.create("consumerOfflineToolchains") {
        isCanBeConsumed = false
        isCanBeResolved = true
        attributes.attribute(Usage.USAGE_ATTRIBUTE, objects.named(Usage.JAVA_RUNTIME))
    }

val libs = extensions.getByType<VersionCatalogsExtension>().named("libs")
dependencies {
    add(consumerVerification.implementationConfigurationName, project(":test-support:shared"))
    add(consumerVerification.implementationConfigurationName, libs.findLibrary("kotlinxSerialization").get())
    add(consumerOfflineSpring.name, platform(libs.findLibrary("spring-boot4-bom").get()))
    add(consumerOfflineSpring.name, "org.springframework:spring-aop")
    add(consumerOfflineSpring.name, "org.springframework:spring-jdbc")
    add(consumerOfflineToolchains.name, "com.google.code.gson:gson:2.10.1")
}

val stageConsumerMavenRepo =
    tasks.register<StageTestKitMavenRepoTask>("stageConsumerMavenRepo") {
        val sourceConfigs =
            listOf(
                consumerOfflineSpring.name,
                consumerOfflineToolchains.name,
                "kotlinBuildToolsApiClasspath",
                "kotlinCompilerClasspath",
                "kotlinCompilerPluginClasspathMain",
                "testRuntimeClasspath",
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
        coordinates.addAll(
            listOf(
                "org.gradle.toolchains.foojay-resolver-convention:org.gradle.toolchains.foojay-resolver-convention.gradle.plugin:1.0.0",
                "org.gradle.toolchains:foojay-resolver:1.0.0",
            ),
        )
        gradleUserHomeDir.set(gradle.gradleUserHomeDir)
        outputRepoDir.set(layout.buildDirectory.dir("consumer-m2"))
        manifestFile.set(layout.buildDirectory.file("consumer-m2-manifest.txt"))
    }

tasks.register<Test>("consumerHarnessTest") {
    group = "verification"
    description = "Checks portable consumer harness ownership without requiring published applications."
    testClassesDirs = consumerVerification.output.classesDirs
    classpath = consumerVerification.runtimeClasspath
    useJUnitPlatform { excludeTags("packaged-consumer", "consumer-bootstrap", "consumer-native", "boundary-evidence", "optional-integration") }
}

tasks.named("check") { dependsOn("consumerHarnessTest") }

tasks.register<Test>("consumerCheck") {
    group = "verification"
    description = "Verifies independent Java and stable Kotlin consumers of real publications on JDK 25."
    testClassesDirs = consumerVerification.output.classesDirs
    classpath = consumerVerification.runtimeClasspath
    useJUnitPlatform { includeTags("packaged-consumer") }
    val rootKotlinVersion = libs.findVersion("kotlin").get().requiredVersion
    val requestedKotlinVersion = providers.gradleProperty("consumerKotlinVersion").orElse(rootKotlinVersion).get()
    val offlineEnabled =
        providers
            .gradleProperty("consumerOffline")
            .orElse("true")
            .get()
            .toBoolean()
    val consumerEvidence = providers.gradleProperty("consumerEvidence").orNull
    val consumerRepositoryProp = providers.gradleProperty("consumerRepository").orNull
    val localRepoDir =
        consumerRepositoryProp
            ?.takeIf { !it.startsWith("http://") && !it.startsWith("https://") }
            ?.let { raw -> if (raw.startsWith("file:")) File(URI(raw)) else File(raw) }
    val consumerArgs =
        objects.newInstance(ConsumerCheckArgumentProvider::class.java).apply {
            consumerWorkspace.set(layout.projectDirectory)
            consumerProjectFiles.from(
                fileTree(layout.projectDirectory.dir("tests/consumers")) {
                    exclude("**/build/**", "**/.gradle/**", "**/.kotlin/**", "locks/0.1.0-ci/**")
                },
                layout.projectDirectory.file("gradle/wrapper/gradle-wrapper.properties"),
                layout.projectDirectory.file("gradle/libs.versions.toml"),
            )
            consumerVersion.set(providers.gradleProperty("consumerVersion"))
            consumerKotlinVersion.set(providers.gradleProperty("consumerKotlinVersion").orElse(rootKotlinVersion))
            consumerSpringBootVersion.set(
                providers.gradleProperty("consumerSpringBootVersion").orElse(libs.findVersion("springBoot4").get().requiredVersion),
            )
            consumerJdk.set(providers.gradleProperty("consumerJdk"))
            consumerWriteLocks.set(providers.gradleProperty("consumerWriteLocks"))
            verificationLock.set(providers.gradleProperty("verificationLock"))
            includeProfilerApi.set(providers.gradleProperty("includeProfilerApi"))
            includePortalApi.set(providers.gradleProperty("includePortalApi"))
            consumerRepositoryPath.set(providers.gradleProperty("consumerRepository"))
            if (localRepoDir != null) {
                stagedLibraryArtifacts.from(
                    fileTree(localRepoDir) {
                        exclude("**/maven-metadata*")
                    },
                )
            }
            if (offlineEnabled && requestedKotlinVersion == rootKotlinVersion) {
                dependsOn(stageConsumerMavenRepo)
                offlineMavenManifest.set(stageConsumerMavenRepo.flatMap { it.manifestFile })
                consumerOfflineRepo.set(stageConsumerMavenRepo.flatMap { it.outputRepoDir })
            }
        }
    jvmArgumentProviders.add(consumerArgs)
    if (consumerEvidence != null) {
        systemProperty("consumerEvidence", consumerEvidence)
    }
    val cacheableConsumerRun =
        consumerEvidence == null &&
            offlineEnabled &&
            requestedKotlinVersion == rootKotlinVersion &&
            localRepoDir != null
    if (!cacheableConsumerRun) {
        outputs.upToDateWhen(Specs.SATISFIES_NONE)
        outputs.doNotCacheIf("Consumer check requires fresh execution in this mode", Specs.SATISFIES_ALL)
    }
}

tasks.matching { it.name == "unitCheck" }.configureEach { dependsOn("consumerHarnessTest") }

tasks.register<Test>("verifyIntegrationBoundaryEvidence") {
    group = "verification"
    description = "Validates bounded boundary observations and corruption controls; custody authentication remains separate."
    testClassesDirs = consumerVerification.output.classesDirs
    classpath = consumerVerification.runtimeClasspath
    useJUnitPlatform { includeTags("boundary-evidence") }
    for (name in listOf("boundaryRaw", "boundaryCustody")) {
        providers.gradleProperty(name).orNull?.let { systemProperty(name, it) }
    }
    testLogging.showStandardStreams = true
    outputs.upToDateWhen { false }
    outputs.cacheIf { false }
}

tasks.register<Test>("consumerBootstrapCheck") {
    group = "verification"
    description = "Exercises real Portal producer freshness and packaging in a disposable checkout."
    testClassesDirs = consumerVerification.output.classesDirs
    classpath = consumerVerification.runtimeClasspath
    useJUnitPlatform { includeTags("consumer-bootstrap") }
    systemProperty("consumerWorkspace", layout.projectDirectory.asFile.absolutePath)
    providers.gradleProperty("verificationLock").orNull?.let { systemProperty("verificationLock", it) }
    outputs.upToDateWhen { false }
    outputs.cacheIf { false }
}

tasks.register<Test>("consumerNativeCheck") {
    group = "verification"
    description = "Checks finished publication bytes, external fixture review and required native application effects."
    testClassesDirs = consumerVerification.output.classesDirs
    classpath = consumerVerification.runtimeClasspath
    useJUnitPlatform { includeTags("consumer-native") }
    maxParallelForks = 1
    systemProperty("consumerWorkspace", layout.projectDirectory.asFile.absolutePath)
    for (name in listOf("verificationLock", "consumerRepository", "consumerVersion", "consumerRevision", "consumerBootJar", "consumerEvidence")) {
        providers.gradleProperty(name).orNull?.let { systemProperty(name, it) }
    }
    outputs.upToDateWhen { false }
    outputs.cacheIf { false }
}

tasks.register<Test>("optionalIntegrationCheck") {
    group = "verification"
    description = "Stages exact optional publications and verifies real JDBC/Security and finished Boot consumers."
    testClassesDirs = consumerVerification.output.classesDirs
    classpath = consumerVerification.runtimeClasspath
    useJUnitPlatform { includeTags("optional-integration") }
    maxParallelForks = 1
    systemProperty("consumerWorkspace", layout.projectDirectory.asFile.absolutePath)
    providers.gradleProperty("verificationLock").orNull?.let { systemProperty("verificationLock", it) }
    testLogging.showStandardStreams = true
    outputs.upToDateWhen { false }
    outputs.cacheIf { false }
}
