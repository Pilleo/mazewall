import org.gradle.api.file.RegularFileProperty
import org.gradle.api.tasks.InputFile
import org.gradle.api.tasks.PathSensitive
import org.gradle.api.tasks.PathSensitivity
import org.gradle.api.tasks.bundling.Jar
import org.gradle.process.CommandLineArgumentProvider

plugins {
    id("mazewall.quality-conventions")
    id("mazewall.publishing-conventions")
}

publishing {
    publications {
        create<MavenPublication>("mavenJava") {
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

val agentManifestAttributes =
    mapOf(
        "Automatic-Module-Name" to "io.mazewall.sbob.agent",
        "Premain-Class" to "io.mazewall.sbob.agent.SbobPremain",
        "Can-Retransform-Classes" to "true",
        "Can-Redefine-Classes" to "false",
    )

tasks.named<Jar>("jar") {
    manifest {
        attributes(agentManifestAttributes)
    }
}

val agentBundleJar =
    tasks.register<Jar>("agentBundleJar") {
        group = "build"
        description = "Builds self-contained SBoB -javaagent JAR for HotSpot premain injection."
        archiveClassifier.set("agent")
        duplicatesStrategy = DuplicatesStrategy.EXCLUDE
        dependsOn(tasks.named("classes"))
        dependsOn(configurations.runtimeClasspath)
        from(sourceSets.main.get().output)
        from(
            configurations.runtimeClasspath.map { cp ->
                cp.files.map { file -> if (file.isDirectory) file else zipTree(file) }
            },
        ) {
            exclude("META-INF/*.SF", "META-INF/*.DSA", "META-INF/*.RSA", "module-info.class", "**/module-info.class")
        }
        manifest {
            attributes(agentManifestAttributes)
        }
    }

val agentBundleElements =
    configurations.create("agentBundleElements") {
        isCanBeConsumed = true
        isCanBeResolved = false
        outgoing.artifact(agentBundleJar)
    }

abstract class AgentBundleArgumentProvider : CommandLineArgumentProvider {
    @get:InputFile
    @get:PathSensitive(PathSensitivity.NONE)
    abstract val agentJar: RegularFileProperty

    override fun asArguments(): Iterable<String> = listOf("-Dsbob.agent.bundleJar=${agentJar.get().asFile.absolutePath}")
}

tasks.named<Test>("test") {
    dependsOn(agentBundleJar)
    jvmArgumentProviders.add(
        objects.newInstance(AgentBundleArgumentProvider::class.java).apply {
            agentJar.set(agentBundleJar.flatMap { it.archiveFile })
        },
    )
}

dependencies {
    api(project(":sbob:runtime"))

    testImplementation(platform(libs.junit.bom))
    testImplementation(libs.junit.jupiter)
    testImplementation(libs.junit.jupiter.params)
    testRuntimeOnly(libs.junit.platform.launcher)
}
