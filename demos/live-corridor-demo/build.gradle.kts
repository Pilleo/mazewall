import org.gradle.api.file.ConfigurableFileCollection
import org.gradle.api.file.RegularFileProperty
import org.gradle.api.tasks.InputFile
import org.gradle.api.tasks.InputFiles
import org.gradle.api.tasks.PathSensitive
import org.gradle.api.tasks.PathSensitivity
import org.gradle.api.tasks.testing.Test
import org.gradle.jvm.tasks.Jar
import org.gradle.process.CommandLineArgumentProvider

plugins {
    id("mazewall.test-conventions")
    id("mazewall.demo-conventions")
    application
}

java {
    toolchain {
        languageVersion.set(JavaLanguageVersion.of(25))
    }
}

kotlin {
    jvmToolchain(25)
}

application {
    mainClass.set("demo.corridor.LiveCorridorWalkthrough")
    applicationDefaultJvmArgs = listOf("--enable-native-access=ALL-UNNAMED")
}

// Pure-JDK target application source set with ZERO Mazewall compile dependencies.
val appSourceSet =
    sourceSets.create("app") {
        java.srcDir("src/app/java")
    }

val reportReaderJarTask =
    tasks.register<Jar>("reportReaderJar") {
        group = "build"
        description = "Packages pure-JDK demo.corridor workload classes into report-reader.jar."
        archiveFileName.set("report-reader.jar")
        from(appSourceSet.output) {
            include("demo/corridor/**")
        }
        isPreserveFileTimestamps = false
        isReproducibleFileOrder = true
    }

val stackSlotAgentInput =
    configurations.create("stackSlotAgentInput") {
        isCanBeConsumed = false
        isCanBeResolved = true
        resolutionStrategy.deactivateDependencyLocking()
    }

val platformJarInput =
    configurations.create("platformJarInput") {
        isCanBeConsumed = false
        isCanBeResolved = true
        isTransitive = false
        resolutionStrategy.deactivateDependencyLocking()
    }

val enforcerJarInput =
    configurations.create("enforcerJarInput") {
        isCanBeConsumed = false
        isCanBeResolved = true
        isTransitive = false
        resolutionStrategy.deactivateDependencyLocking()
    }

dependencies {
    implementation(project(":enforcer"))
    implementation(project(":profiler"))
    // Compile main/test against pure-JDK app classes without leaking Mazewall into src/app/java.
    implementation(files(appSourceSet.output))

    stackSlotAgentInput(project(path = ":profiler", configuration = "stackSlotNativeElements"))
    platformJarInput(project(":platform"))
    enforcerJarInput(project(":enforcer"))

    testImplementation(platform(libs.junit.bom))
    testImplementation(libs.junit.jupiter)
    testRuntimeOnly(libs.junit.platform.launcher)
    testImplementation(kotlin("test"))
}

abstract class LiveCorridorDemoArgumentsProvider : CommandLineArgumentProvider {
    @get:InputFiles
    @get:PathSensitive(PathSensitivity.NAME_ONLY)
    abstract val stackSlotAgentFiles: ConfigurableFileCollection

    @get:InputFile
    @get:PathSensitive(PathSensitivity.NAME_ONLY)
    abstract val reportReaderJar: RegularFileProperty

    @get:InputFiles
    @get:PathSensitive(PathSensitivity.NAME_ONLY)
    abstract val platformJarFiles: ConfigurableFileCollection

    @get:InputFiles
    @get:PathSensitive(PathSensitivity.NAME_ONLY)
    abstract val enforcerJarFiles: ConfigurableFileCollection

    @get:InputFiles
    @get:PathSensitive(PathSensitivity.NAME_ONLY)
    abstract val runtimeClasspath: ConfigurableFileCollection

    override fun asArguments(): Iterable<String> {
        val agent = stackSlotAgentFiles.singleFile
        val platformJar = platformJarFiles.singleFile
        val enforcerJar = enforcerJarFiles.singleFile
        val kotlinStdlibRegex = Regex("^kotlin-stdlib-\\d.*\\.jar$")
        val kotlinStdlibJar =
            runtimeClasspath.files.firstOrNull { kotlinStdlibRegex.matches(it.name) }
                ?: error("Could not locate kotlin-stdlib-<version>.jar on runtimeClasspath")
        return listOf(
            "-Ddemo.stackSlotAgent=${agent.absolutePath}",
            "-Ddemo.reportReaderJar=${reportReaderJar.get().asFile.absolutePath}",
            "-Ddemo.platformJar=${platformJar.absolutePath}",
            "-Ddemo.enforcerJar=${enforcerJar.absolutePath}",
            "-Ddemo.kotlinStdlibJar=${kotlinStdlibJar.absolutePath}",
        )
    }
}

val demoArgsProvider =
    objects.newInstance(LiveCorridorDemoArgumentsProvider::class.java).apply {
        stackSlotAgentFiles.from(stackSlotAgentInput)
        reportReaderJar.set(reportReaderJarTask.flatMap { it.archiveFile })
        platformJarFiles.from(platformJarInput)
        enforcerJarFiles.from(enforcerJarInput)
        runtimeClasspath.from(configurations.named("runtimeClasspath"))
    }

tasks.named<Test>("test") {
    jvmArgs("--enable-native-access=ALL-UNNAMED")
    jvmArgumentProviders.add(demoArgsProvider)
    dependsOn(reportReaderJarTask, stackSlotAgentInput, platformJarInput, enforcerJarInput)
}

tasks.register<JavaExec>("runLiveCorridorWalkthrough") {
    group = "application"
    description = "Runs the zero-eBPF Live Corridor workflow (artifacts-lock -> corridor-seed -> corridor-plan -> corridor-seal --dry-run)."
    dependsOn(tasks.jar, reportReaderJarTask, stackSlotAgentInput, platformJarInput, enforcerJarInput)
    javaLauncher.set(javaToolchains.launcherFor(java.toolchain))
    classpath = files(tasks.named<Jar>("jar").flatMap { it.archiveFile }, configurations.named("runtimeClasspath"))
    mainClass.set("demo.corridor.LiveCorridorWalkthrough")
    jvmArgs("--enable-native-access=ALL-UNNAMED")
    jvmArgumentProviders.add(demoArgsProvider)
}

tasks.register<Sync>("stageDemoRuntime") {
    group = "distribution"
    description = "Stages report-reader.jar and demo runtime JARs into build/demo-dist for run-demo.sh."
    dependsOn(tasks.jar, reportReaderJarTask)
    from(reportReaderJarTask.flatMap { it.archiveFile })
    from(tasks.named<Jar>("jar").flatMap { it.archiveFile })
    from(configurations.named("runtimeClasspath"))
    into(layout.buildDirectory.dir("demo-dist"))
}
