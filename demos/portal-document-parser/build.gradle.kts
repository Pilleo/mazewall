import java.io.File
import org.gradle.api.attributes.LibraryElements
import org.gradle.api.attributes.Usage
import org.gradle.api.file.ConfigurableFileCollection
import org.gradle.api.tasks.InputFiles
import org.gradle.api.tasks.PathSensitive
import org.gradle.api.tasks.PathSensitivity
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

val workerSourceSet =
    sourceSets.create("worker") {
        java.srcDir("src/worker/java")
        compileClasspath += sourceSets.main.get().output
        runtimeClasspath += sourceSets.main.get().output
    }

val workerJar =
    tasks.register<Jar>("workerJar") {
        archiveBaseName.set("portal-document-parser-worker")
        from(workerSourceSet.output)
        filePermissions { unix("0644") }
        dirPermissions { unix("0755") }
    }

val portalWorkerClasspath =
    configurations.create("portalWorkerClasspath") {
        isCanBeConsumed = false
        isCanBeResolved = true
        attributes.attribute(Usage.USAGE_ATTRIBUTE, objects.named(Usage.JAVA_RUNTIME))
        attributes.attribute(LibraryElements.LIBRARY_ELEMENTS_ATTRIBUTE, objects.named(LibraryElements.JAR))
    }

abstract class DemoPortalWorkerClasspathProvider : CommandLineArgumentProvider {
    @get:InputFiles
    @get:PathSensitive(PathSensitivity.NAME_ONLY)
    abstract val workerJars: ConfigurableFileCollection

    override fun asArguments(): Iterable<String> =
        listOf(
            "-Ddemo.portal.workerClasspath=" + workerJars.files.joinToString(File.pathSeparator) { it.absolutePath },
        )
}

val demoWorkerCpProvider =
    objects.newInstance(DemoPortalWorkerClasspathProvider::class.java).apply {
        workerJars.from(portalWorkerClasspath)
        workerJars.from(tasks.named<Jar>("jar").flatMap { it.archiveFile })
        workerJars.from(workerJar.flatMap { it.archiveFile })
    }

application {
    mainClass.set("demo.portal.parser.DocumentParserServer")
    applicationDefaultJvmArgs = listOf("--enable-native-access=ALL-UNNAMED")
}

tasks.named<Test>("test") {
    dependsOn(tasks.named("jar"), workerJar)
    jvmArgumentProviders.add(demoWorkerCpProvider)
    jvmArgs("--enable-native-access=ALL-UNNAMED")
}

tasks.named<JavaExec>("run") {
    dependsOn(tasks.named("jar"), workerJar)
    jvmArgumentProviders.add(demoWorkerCpProvider)
    jvmArgs("--enable-native-access=ALL-UNNAMED")
}

dependencies {
    implementation(project(":portals:runtime"))
    add(workerSourceSet.implementationConfigurationName, project(":portals:runtime"))
    add(workerSourceSet.implementationConfigurationName, sourceSets.main.get().output)
    portalWorkerClasspath(project(":portals:worker"))
    testImplementation(platform(libs.junit.bom))
    testImplementation(libs.junit.jupiter)
    testRuntimeOnly(libs.junit.platform.launcher)
}
