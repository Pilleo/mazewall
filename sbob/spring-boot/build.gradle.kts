import io.mazewall.build.registerKernelSourceSet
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
import java.math.BigDecimal

plugins {
    id("mazewall.quality-conventions")
    id("mazewall.publishing-conventions")
    id("mazewall.pitest-conventions")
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

val agentBundle: Configuration =
    configurations.create("agentBundle") {
        isCanBeConsumed = false
        isCanBeResolved = true
    }

val realBootAppRuntime: Configuration =
    configurations.create("realBootAppRuntime") {
        isCanBeConsumed = false
        isCanBeResolved = true
    }

val realSecurityAppRuntime: Configuration =
    configurations.create("realSecurityAppRuntime") {
        isCanBeConsumed = false
        isCanBeResolved = true
    }

val realWebFluxAppRuntime: Configuration =
    configurations.create("realWebFluxAppRuntime") {
        isCanBeConsumed = false
        isCanBeResolved = true
    }

val realJpaAppRuntime: Configuration =
    configurations.create("realJpaAppRuntime") {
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
    @get:Input
    abstract val propertyName: Property<String>

    @get:Classpath
    abstract val runtimeJars: ConfigurableFileCollection

    override fun asArguments(): Iterable<String> = listOf("-D${propertyName.get()}=${runtimeJars.files.joinToString(File.pathSeparator) { it.absolutePath }}")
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
        propertyName.set("sbob.spring.realAppClasspath")
        runtimeJars.from(tasks.named<Jar>("jar"), configurations.runtimeClasspath, realBootAppRuntime)
    }

val realSecurityAppClasspathProvider =
    objects.newInstance(RealAppClasspathArgumentProvider::class.java).apply {
        propertyName.set("sbob.spring.realSecurityAppClasspath")
        runtimeJars.from(tasks.named<Jar>("jar"), configurations.runtimeClasspath, realSecurityAppRuntime)
    }

val realWebFluxAppClasspathProvider =
    objects.newInstance(RealAppClasspathArgumentProvider::class.java).apply {
        propertyName.set("sbob.spring.realWebFluxAppClasspath")
        runtimeJars.from(tasks.named<Jar>("jar"), configurations.runtimeClasspath, realWebFluxAppRuntime)
    }

val realJpaAppClasspathProvider =
    objects.newInstance(RealAppClasspathArgumentProvider::class.java).apply {
        propertyName.set("sbob.spring.realJpaAppClasspath")
        runtimeJars.from(tasks.named<Jar>("jar"), configurations.runtimeClasspath, realJpaAppRuntime)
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
    // Live Spring Boot integration suite installs permanent USER_NOTIF filters served by the shared
    // JVM-lifetime ProfilerDaemon until JVM shutdown; unit tasks.test stays hard-fail on all 6 gates.
    systemProperty("mazewall.leakAudit.descendants", "false")
    jvmArgs("--enable-native-access=ALL-UNNAMED")
    jvmArgumentProviders.add(agentBundleProvider)
    jvmArgumentProviders.add(realAppClasspathProvider)
    jvmArgumentProviders.add(realSecurityAppClasspathProvider)
    jvmArgumentProviders.add(realWebFluxAppClasspathProvider)
    jvmArgumentProviders.add(realJpaAppClasspathProvider)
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

    realSecurityAppRuntime(platform(libs.spring.boot4.bom))
    realSecurityAppRuntime("org.springframework.boot:spring-boot-starter-web")
    realSecurityAppRuntime("org.springframework.boot:spring-boot-starter-security")
    realSecurityAppRuntime("org.springframework.boot:spring-boot-starter-jdbc")
    realSecurityAppRuntime("org.xerial:sqlite-jdbc:3.55.0.0")
    realSecurityAppRuntime(project(":sbob:annotations"))

    realWebFluxAppRuntime(platform(libs.spring.boot4.bom))
    realWebFluxAppRuntime("org.springframework.boot:spring-boot-starter-webflux")
    realWebFluxAppRuntime(project(":sbob:annotations"))

    realJpaAppRuntime(platform(libs.spring.boot4.bom))
    realJpaAppRuntime("org.springframework.boot:spring-boot-starter-web")
    realJpaAppRuntime("org.springframework.boot:spring-boot-starter-data-jpa")
    realJpaAppRuntime("com.h2database:h2")
    realJpaAppRuntime(project(":sbob:annotations"))

    testImplementation("org.springframework.boot:spring-boot")
    testImplementation("org.springframework.boot:spring-boot-autoconfigure")
    testImplementation("org.springframework.boot:spring-boot-test")
    testImplementation("org.springframework:spring-test")
    testImplementation("org.assertj:assertj-core")
    testImplementation(platform(libs.junit.bom))
    testImplementation(libs.junit.jupiter)
    testImplementation(libs.junit.jupiter.params)
    testImplementation(project(":test-support:shared"))
    testRuntimeOnly(libs.junit.platform.launcher)

    "integrationTestImplementation"(platform(libs.spring.boot4.bom))
    "integrationTestImplementation"("org.springframework.boot:spring-boot-starter-web")
    "integrationTestImplementation"("org.springframework.boot:spring-boot-starter-jdbc")
    "integrationTestImplementation"("org.springframework.boot:spring-boot-loader-tools:${libs.versions.springBoot4.get()}")
    "integrationTestImplementation"("org.xerial:sqlite-jdbc:3.55.0.0")
    "integrationTestImplementation"(project(":sbob:core"))
    "integrationTestImplementation"(project(":sbob:cli"))
    "integrationTestImplementation"(project(":sbob:annotations"))
    "integrationTestImplementation"(project(":profiler"))
    "integrationTestImplementation"(platform(libs.junit.bom))
    "integrationTestImplementation"(libs.junit.jupiter)
    "integrationTestImplementation"(libs.junit.jupiter.params)
    "integrationTestRuntimeOnly"(libs.junit.platform.launcher)
}

pitest {
    jvmArgs.add("-Xmx512m")
    targetClasses.set(
        setOf(
            "io.mazewall.sbob.spring.*",
        ),
    )
    targetTests.set(
        setOf(
            "io.mazewall.sbob.spring.SbobSpringBootRatchetTest",
        ),
    )
    timeoutConstInMillis.set(5000)
    timeoutFactor.set(BigDecimal.valueOf(1.25))
    coverageThreshold.set(90)
    mutationThreshold.set(74)
    testStrengthThreshold.set(80)
}
