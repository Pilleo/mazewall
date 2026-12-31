import dev.mazewall.build.registerKernelSourceSet
import org.gradle.api.artifacts.Configuration
import org.gradle.api.file.ConfigurableFileCollection
import org.gradle.api.file.RegularFileProperty
import org.gradle.api.provider.Property
import org.gradle.api.tasks.Classpath
import org.gradle.api.tasks.Input
import org.gradle.api.tasks.InputFile
import org.gradle.api.tasks.PathSensitive
import org.gradle.api.tasks.PathSensitivity
import org.gradle.api.tasks.bundling.Jar
import org.gradle.api.tasks.testing.Test
import org.gradle.process.CommandLineArgumentProvider
import java.io.File

plugins {
    id("mazewall.quality-conventions")
    id("mazewall.publishing-conventions")
}

base {
    archivesName.set("sbob-${project.name}")
}

publishing {
    publications {
        create<MavenPublication>("mavenJava") {
            artifactId = "sbob-${project.name}"
            from(components["java"])
        }
    }
}

kotlin {
    jvmToolchain(25)
    explicitApi()
    compilerOptions {
        optIn.set(emptyList())
    }
    @OptIn(org.jetbrains.kotlin.gradle.dsl.abi.ExperimentalAbiValidation::class)
    abiValidation {
        filters {
            exclude {
                byNames.add("dev.mazewall.sbob.adapters.internal.**")
            }
        }
    }
}

registerKernelSourceSet("integrationTest")

tasks.named<Jar>("jar") {
    manifest {
        attributes("Automatic-Module-Name" to "dev.mazewall.sbob.adapters")
    }
}

val agentBundle: Configuration =
    configurations.create("agentBundle") {
        isCanBeConsumed = false
        isCanBeResolved = true
    }

val micronautProcessor: Configuration =
    configurations.create("micronautProcessor") {
        isCanBeConsumed = false
        isCanBeResolved = true
    }

val realMicronautAppRuntime: Configuration =
    configurations.create("realMicronautAppRuntime") {
        isCanBeConsumed = false
        isCanBeResolved = true
    }

val realMicronautCompileSupport: Configuration =
    configurations.create("realMicronautCompileSupport") {
        isCanBeConsumed = false
        isCanBeResolved = true
        isTransitive = false
    }

val quarkusFastJarRuntime: Configuration =
    configurations.create("quarkusFastJarRuntime") {
        isCanBeConsumed = false
        isCanBeResolved = true
    }

val helidonSeRuntime: Configuration =
    configurations.create("helidonSeRuntime") {
        isCanBeConsumed = false
        isCanBeResolved = true
    }

abstract class AdaptersAgentBundleArgumentProvider : CommandLineArgumentProvider {
    @get:InputFile
    @get:PathSensitive(PathSensitivity.NONE)
    abstract val agentJar: RegularFileProperty

    override fun asArguments(): Iterable<String> = listOf("-Dsbob.agent.bundleJar=${agentJar.get().asFile.absolutePath}")
}

abstract class AdaptersClasspathArgumentProvider : CommandLineArgumentProvider {
    @get:Input
    abstract val propertyName: Property<String>

    @get:Classpath
    abstract val runtimeJars: ConfigurableFileCollection

    override fun asArguments(): Iterable<String> = listOf("-D${propertyName.get()}=${runtimeJars.files.joinToString(File.pathSeparator) { it.absolutePath }}")
}

abstract class AdaptersSingleJarArgumentProvider : CommandLineArgumentProvider {
    @get:Input
    abstract val propertyName: Property<String>

    @get:InputFile
    @get:PathSensitive(PathSensitivity.NONE)
    abstract val jarFile: RegularFileProperty

    override fun asArguments(): Iterable<String> = listOf("-D${propertyName.get()}=${jarFile.get().asFile.absolutePath}")
}

val agentBundleProvider =
    objects.newInstance(AdaptersAgentBundleArgumentProvider::class.java).apply {
        agentJar.set(
            project.layout.file(
                agentBundle.elements.map { elems -> elems.single().asFile },
            ),
        )
    }

val micronautProcessorProvider =
    objects.newInstance(AdaptersClasspathArgumentProvider::class.java).apply {
        propertyName.set("sbob.micronaut.processorClasspath")
        runtimeJars.from(micronautProcessor)
    }

val micronautAppRuntimeProvider =
    objects.newInstance(AdaptersClasspathArgumentProvider::class.java).apply {
        propertyName.set("sbob.micronaut.appRuntimeClasspath")
        runtimeJars.from(realMicronautAppRuntime)
    }

val micronautCompileSupportProvider =
    objects.newInstance(AdaptersSingleJarArgumentProvider::class.java).apply {
        propertyName.set("sbob.micronaut.compileSupportJar")
        jarFile.set(
            project.layout.file(
                realMicronautCompileSupport.elements.map { elems -> elems.single().asFile },
            ),
        )
    }

val quarkusFastJarRuntimeProvider =
    objects.newInstance(AdaptersClasspathArgumentProvider::class.java).apply {
        propertyName.set("sbob.quarkus.fastJarClasspath")
        runtimeJars.from(quarkusFastJarRuntime)
    }

val helidonSeRuntimeProvider =
    objects.newInstance(AdaptersClasspathArgumentProvider::class.java).apply {
        propertyName.set("sbob.helidon.seClasspath")
        runtimeJars.from(helidonSeRuntime)
    }

tasks.register<Test>("integrationTest") {
    group = "verification"
    description = "Live kernel E2E tests for real Micronaut, Quarkus fast-jar, Helidon 4 SE, and GraalVM native parity under SBoB enforcement."
    val integrationSourceSet = sourceSets.named("integrationTest")
    testClassesDirs = integrationSourceSet.get().output.classesDirs
    classpath = integrationSourceSet.get().runtimeClasspath
    useJUnitPlatform()
    dependsOn(agentBundle)
    dependsOn(realMicronautCompileSupport)
    dependsOn(tasks.named("jar"))
    dependsOn(":sbob:micronaut:jar")
    val isCi =
        providers.environmentVariable("CI").orNull.equals("true", ignoreCase = true) ||
            providers.environmentVariable("GITHUB_ACTIONS").orNull.equals("true", ignoreCase = true)
    forkEvery = 0
    maxParallelForks =
        dev.mazewall.build.BuildPolicy.resolveFreshJvmForks(
            providers.gradleProperty("mazewall.freshJvm.maxParallelForks").orNull,
            isCi,
            Runtime.getRuntime().availableProcessors(),
            dev.mazewall.build.BuildPolicy
                .hostMemoryGiB(),
        )
    maxHeapSize = "1536m"
    systemProperty("junit.jupiter.execution.timeout.default", "4 m")
    systemProperty("mazewall.leakAudit.descendants", "false")
    jvmArgs("--enable-native-access=ALL-UNNAMED")
    jvmArgumentProviders.add(agentBundleProvider)
    jvmArgumentProviders.add(micronautProcessorProvider)
    jvmArgumentProviders.add(micronautAppRuntimeProvider)
    jvmArgumentProviders.add(micronautCompileSupportProvider)
    jvmArgumentProviders.add(quarkusFastJarRuntimeProvider)
    jvmArgumentProviders.add(helidonSeRuntimeProvider)
}

dependencies {
    api(project(":sbob:core"))

    agentBundle(project(path = ":sbob:agent", configuration = "agentBundleElements"))

    micronautProcessor(platform(libs.micronaut.bom))
    micronautProcessor("io.micronaut:micronaut-inject-java")
    micronautProcessor("io.micronaut.serde:micronaut-serde-processor")
    micronautProcessor(project(":sbob:micronaut"))

    realMicronautAppRuntime(platform(libs.micronaut.bom))
    realMicronautAppRuntime("io.micronaut:micronaut-http-server-netty")
    realMicronautAppRuntime("io.micronaut.serde:micronaut-serde-jackson")
    realMicronautAppRuntime("ch.qos.logback:logback-classic")
    realMicronautAppRuntime(libs.sqlite.jdbc)
    realMicronautAppRuntime(project(":sbob:annotations"))
    realMicronautAppRuntime(project(":sbob:micronaut"))

    realMicronautCompileSupport(project(":sbob:agent"))

    quarkusFastJarRuntime(platform(libs.micronaut.bom))
    quarkusFastJarRuntime("io.quarkus:quarkus-bootstrap-runner:3.40.2.1")
    quarkusFastJarRuntime("io.netty:netty-codec-http")
    quarkusFastJarRuntime("io.netty:netty-transport")
    quarkusFastJarRuntime(project(":sbob:annotations"))

    helidonSeRuntime("io.helidon.webserver:helidon-webserver:4.5.8")
    helidonSeRuntime(project(":sbob:annotations"))

    testImplementation(platform(libs.junit.bom))
    testImplementation(project(":test-support:shared"))
    testImplementation(libs.junit.jupiter)
    testImplementation(libs.junit.jupiter.params)
    testRuntimeOnly(libs.junit.platform.launcher)

    "integrationTestImplementation"(project(":sbob:core"))
    "integrationTestImplementation"(project(":sbob:runtime"))
    "integrationTestImplementation"(project(":sbob:annotations"))
    "integrationTestImplementation"("io.quarkus:quarkus-bootstrap-runner:3.40.2.1")
    "integrationTestImplementation"(platform(libs.junit.bom))
    "integrationTestImplementation"(libs.junit.jupiter)
    "integrationTestImplementation"(libs.junit.jupiter.params)
    "integrationTestRuntimeOnly"(libs.junit.platform.launcher)
}
