import io.mazewall.build.configureJpmsModule
import io.mazewall.build.registerKernelSourceSet
import org.gradle.api.file.RegularFileProperty
import org.gradle.api.tasks.InputFile
import org.gradle.api.tasks.PathSensitive
import org.gradle.api.tasks.PathSensitivity
import org.gradle.api.tasks.bundling.Jar
import org.gradle.api.tasks.testing.Test
import org.gradle.process.CommandLineArgumentProvider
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

configureJpmsModule("io.mazewall.sbob.agent")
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

val agentManifestAttributes =
    mapOf(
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

publishing {
    publications.named<MavenPublication>("mavenJava") {
        artifact(agentBundleJar)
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

val agentBundleProvider =
    objects.newInstance(AgentBundleArgumentProvider::class.java).apply {
        agentJar.set(agentBundleJar.flatMap { it.archiveFile })
    }

tasks.named<Test>("test") {
    dependsOn(agentBundleJar)
    jvmArgumentProviders.add(agentBundleProvider)
}

tasks.register<Test>("integrationTest") {
    group = "verification"
    description = "Privileged Linux kernel integration tests for live SBoB -javaagent kernelMode=enforce"
    val integrationSourceSet = sourceSets.named("integrationTest")
    testClassesDirs = integrationSourceSet.get().output.classesDirs
    classpath = integrationSourceSet.get().runtimeClasspath
    useJUnitPlatform()
    dependsOn(agentBundleJar)
    jvmArgs("--enable-native-access=ALL-UNNAMED")
    jvmArgumentProviders.add(agentBundleProvider)
}

dependencies {
    api(project(":sbob:runtime"))

    testImplementation(platform(libs.junit.bom))
    testImplementation(libs.junit.jupiter)
    testImplementation(libs.junit.jupiter.params)
    testImplementation(project(":test-support:shared"))
    testRuntimeOnly(libs.junit.platform.launcher)
}

pitest {
    targetClasses.set(
        setOf(
            "io.mazewall.sbob.agent.AgentOptions*",
            "io.mazewall.sbob.agent.SbobClassFileTransformer*",
            "io.mazewall.sbob.agent.SbobAgent*",
            "io.mazewall.sbob.agent.SbobPremain*",
            "io.mazewall.sbob.agent.internal.NativeLibraryCallSiteRewriter*",
            "io.mazewall.sbob.agent.internal.RuntimeDiagnosticsProbe*",
        ),
    )
    targetTests.set(
        setOf(
            "io.mazewall.sbob.agent.SbobAgentUnitTest",
            "io.mazewall.sbob.agent.SbobAgentHardeningTest",
        ),
    )
    timeoutConstInMillis.set(2000)
    timeoutFactor.set(BigDecimal.valueOf(1.25))
    coverageThreshold.set(84)
    mutationThreshold.set(81)
    testStrengthThreshold.set(89)
}
