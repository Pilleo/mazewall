import io.mazewall.build.registerKernelSourceSet
import org.gradle.api.artifacts.Configuration
import org.gradle.api.file.ConfigurableFileCollection
import org.gradle.api.file.RegularFileProperty
import org.gradle.api.tasks.Classpath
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
    abiValidation()
}

registerKernelSourceSet("integrationTest")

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

tasks.named<Jar>("jar") {
    manifest {
        attributes("Automatic-Module-Name" to "io.mazewall.sbob.spring")
    }
}

val agentBundle: Configuration by configurations.creating {
    isCanBeConsumed = false
    isCanBeResolved = true
}

val realBootAppRuntime: Configuration by configurations.creating {
    isCanBeConsumed = false
    isCanBeResolved = true
}

abstract class SpringAgentBundleArgumentProvider : CommandLineArgumentProvider {
    @get:InputFile
    @get:PathSensitive(PathSensitivity.NONE)
    abstract val agentJar: RegularFileProperty

    override fun asArguments(): Iterable<String> = listOf("-Dsbob.agent.bundleJar=${agentJar.get().asFile.absolutePath}")
}

abstract class RealAppClasspathArgumentProvider : CommandLineArgumentProvider {
    @get:Classpath
    abstract val runtimeJars: ConfigurableFileCollection

    override fun asArguments(): Iterable<String> = listOf("-Dsbob.spring.realAppClasspath=${runtimeJars.files.joinToString(File.pathSeparator) { it.absolutePath }}")
}

val agentBundleProvider =
    objects.newInstance(SpringAgentBundleArgumentProvider::class.java).apply {
        agentJar.set(
            project.layout.file(
                agentBundle.elements.map { elems -> elems.single().asFile },
            ),
        )
    }

val realAppClasspathProvider =
    objects.newInstance(RealAppClasspathArgumentProvider::class.java).apply {
        runtimeJars.from(tasks.named<Jar>("jar"), configurations.runtimeClasspath, realBootAppRuntime)
    }

tasks.register<Test>("integrationTest") {
    group = "verification"
    description = "Live kernel E2E tests for real Spring Boot 4.2 AOT + binary JDBC under SBoB enforcement."
    val integrationSourceSet = sourceSets.named("integrationTest")
    testClassesDirs = integrationSourceSet.get().output.classesDirs
    classpath = integrationSourceSet.get().runtimeClasspath
    useJUnitPlatform()
    dependsOn(agentBundle)
    dependsOn(tasks.named("jar"))
    maxHeapSize = "1536m"
    systemProperty("junit.jupiter.execution.timeout.default", "4 m")
    jvmArgs("--enable-native-access=ALL-UNNAMED")
    jvmArgumentProviders.add(agentBundleProvider)
    jvmArgumentProviders.add(realAppClasspathProvider)
}

dependencies {
    api(project(":sbob:runtime"))
    api(project(":sbob:agent"))
    api(platform(libs.spring.boot4.bom))
    api("org.springframework:spring-context")
    compileOnly("org.springframework.boot:spring-boot")
    compileOnly("org.springframework.boot:spring-boot-autoconfigure")
    compileOnly("org.springframework.boot:spring-boot-actuator")

    agentBundle(project(path = ":sbob:agent", configuration = "agentBundleElements"))

    realBootAppRuntime(platform(libs.spring.boot4.bom))
    realBootAppRuntime("org.springframework.boot:spring-boot-starter-web")
    realBootAppRuntime("org.springframework.boot:spring-boot-starter-jdbc")
    realBootAppRuntime("org.xerial:sqlite-jdbc:3.55.0.0")
    realBootAppRuntime(project(":sbob:annotations"))

    testImplementation("org.springframework.boot:spring-boot")
    testImplementation("org.springframework.boot:spring-boot-autoconfigure")
    testImplementation("org.springframework.boot:spring-boot-actuator")
    testImplementation("org.springframework.boot:spring-boot-test")
    testImplementation("org.springframework:spring-test")
    testImplementation("org.assertj:assertj-core")
    testImplementation(platform(libs.junit.bom))
    testImplementation(libs.junit.jupiter)
    testImplementation(libs.junit.jupiter.params)
    testRuntimeOnly(libs.junit.platform.launcher)

    "integrationTestImplementation"(platform(libs.spring.boot4.bom))
    "integrationTestImplementation"("org.springframework.boot:spring-boot-starter-web")
    "integrationTestImplementation"("org.springframework.boot:spring-boot-starter-jdbc")
    "integrationTestImplementation"("org.springframework.boot:spring-boot-loader-tools:${libs.versions.springBoot4.get()}")
    "integrationTestImplementation"("org.xerial:sqlite-jdbc:3.55.0.0")
    "integrationTestImplementation"(project(":sbob:core"))
    "integrationTestImplementation"(project(":sbob:annotations"))
    "integrationTestImplementation"(platform(libs.junit.bom))
    "integrationTestImplementation"(libs.junit.jupiter)
    "integrationTestImplementation"(libs.junit.jupiter.params)
    "integrationTestRuntimeOnly"(libs.junit.platform.launcher)
}
