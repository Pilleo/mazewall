import io.mazewall.build.BuildPolicy
import io.mazewall.build.FocusedTestTasks
import io.mazewall.build.GenerateInvocationStateBtf
import io.mazewall.build.StackSlotNativeArgumentProvider
import io.mazewall.build.grantFriendAccess
import org.gradle.api.artifacts.component.ProjectComponentIdentifier
import org.gradle.language.jvm.tasks.ProcessResources
import org.gradle.process.ExecOperations
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.security.MessageDigest
import java.util.HexFormat
import javax.inject.Inject

plugins {
    id("mazewall.quality-conventions")
    application
    alias(libs.plugins.kotlinPluginSerialization)
}

kotlin {
    jvmToolchain(25)
}

application {
    mainClass.set("io.mazewall.profiler.jvmtiebpf.daemon.JvmtiEbpfDaemonMain")
    applicationName = "jvmti-ebpf-daemon"
    applicationDefaultJvmArgs =
        listOf(
            "--enable-native-access=ALL-UNNAMED",
            "-Dfile.encoding=UTF-8",
            "-Dsun.jnu.encoding=UTF-8",
        )
}

val isCiEnv =
    providers.environmentVariable("CI").orNull.equals("true", ignoreCase = true) ||
        providers.environmentVariable("GITHUB_ACTIONS").orNull.equals("true", ignoreCase = true)
val requireClangBtf =
    isCiEnv || providers.gradleProperty("mazewallRequireClangBtf").orNull.equals("true", ignoreCase = true)
val prebuiltBtf = layout.projectDirectory.file("src/main/c/btf/invocation_state.btf.prebuilt")
val generateInvocationStateBtf =
    tasks.register<GenerateInvocationStateBtf>("generateInvocationStateBtf") {
        source.set(layout.projectDirectory.file("src/main/c/btf/invocation_state.c"))
        resource.set(layout.buildDirectory.file("generated/resources/btf/invocation_state.btf"))
        clangVersion.set(providers.of(io.mazewall.build.ClangVersionValueSource::class.java) {})
        requireClang.set(requireClangBtf)
        if (prebuiltBtf.asFile.isFile) {
            fallbackBtf.set(prebuiltBtf)
        }
    }

sourceSets {
    main {
        resources.srcDir(files(layout.buildDirectory.dir("generated/resources")).builtBy(generateInvocationStateBtf))
    }
    create("integrationTest") {
        compileClasspath += main.get().output + test.get().output
        runtimeClasspath += main.get().output + test.get().output
    }
    create("freshJvmTest") {
        compileClasspath += main.get().output + test.get().output + sourceSets["integrationTest"].output
        runtimeClasspath += main.get().output + test.get().output + sourceSets["integrationTest"].output
    }
    create("rootfulContainerTest") {
        compileClasspath += main.get().output + test.get().output + sourceSets["integrationTest"].output
        runtimeClasspath += main.get().output + test.get().output + sourceSets["integrationTest"].output
    }
}

tasks.named<ProcessResources>("processTestResources") {
    from(layout.projectDirectory.file("native/tests/TierEAllTargetWorkload.java")) { into("tierE") }
}

val toolingSourceSet =
    sourceSets.create("tooling") {
        compileClasspath += sourceSets.main.get().output
        runtimeClasspath += sourceSets.main.get().output
    }

sourceSets.test {
    compileClasspath += toolingSourceSet.output
    runtimeClasspath += toolingSourceSet.output
}

for (suite in listOf("integrationTest", "freshJvmTest", "rootfulContainerTest")) {
    sourceSets.named(suite) {
        compileClasspath += toolingSourceSet.output
        runtimeClasspath += toolingSourceSet.output
    }
    configurations.named("${suite}Implementation") {
        extendsFrom(configurations.testImplementation.get())
    }
    configurations.named("${suite}RuntimeOnly") {
        extendsFrom(configurations.testRuntimeOnly.get())
    }
}

dependencies {
    implementation(project(":platform"))
    implementation(project(":enforcer"))
    implementation(project(":profiler"))
    implementation(libs.kotlinxSerialization)
    implementation(libs.kotlinxCoroutines)
    compileOnly(libs.jetbrains.annotations)

    "toolingImplementation"(project(":test-support:containers"))

    testImplementation(project(":test-support:shared"))
    testImplementation(project(":test-support:native-fixtures"))
    testImplementation(project(":test-support:enforcer-fixtures"))
    testImplementation(project(":test-support:containers"))
    testImplementation(kotlin("test"))
    testImplementation(libs.junit.jupiter.api)
    testImplementation(libs.junit.jupiter.params)
    testImplementation(libs.archunit.junit6)
    testRuntimeOnly(kotlin("reflect"))
    testRuntimeOnly(libs.junit.jupiter.engine)
    testRuntimeOnly(libs.slf4j.nop)
}

configurations.named("toolingImplementation") {
    extendsFrom(configurations.implementation.get())
}

val containerSupportJars =
    configurations.named("toolingRuntimeClasspath").map { cfg ->
        cfg.incoming
            .artifactView {
                componentFilter { id ->
                    id is ProjectComponentIdentifier && id.projectPath == ":test-support:containers"
                }
            }.files
    }

val tierEToolingJar =
    tasks.register<Jar>("tierEToolingJar") {
        archiveBaseName.set("jvmti-ebpf-tools")
        from(toolingSourceSet.output)
        from(containerSupportJars.map { files -> files.map(::zipTree) })
    }

val tierEToolsStartScripts =
    tasks.register<org.gradle.jvm.application.tasks.CreateStartScripts>("tierEToolsStartScripts") {
        applicationName = "jvmti-ebpf-tools"
        mainClass.set("io.mazewall.profiler.jvmtiebpf.tools.JvmtiEbpfToolsMainKt")
        classpath = files(tierEToolingJar, tasks.named("jar"), configurations.runtimeClasspath)
        defaultJvmOpts = application.applicationDefaultJvmArgs
        outputDir =
            layout.buildDirectory
                .dir("jvmti-ebpf-tools-scripts")
                .get()
                .asFile
    }

val tierETargetHelperStartScripts =
    tasks.register<org.gradle.jvm.application.tasks.CreateStartScripts>("tierETargetHelperStartScripts") {
        applicationName = "jvmti-ebpf-target-helper"
        mainClass.set("io.mazewall.profiler.jvmtiebpf.daemon.JvmtiEbpfTargetHelperKt")
        classpath = files(tasks.named("jar"), configurations.runtimeClasspath)
        defaultJvmOpts = application.applicationDefaultJvmArgs
        outputDir =
            layout.buildDirectory
                .dir("jvmti-ebpf-target-helper-scripts")
                .get()
                .asFile
    }

distributions.main {
    contents {
        from(tierEToolingJar) { into("lib") }
        from(tierEToolsStartScripts) {
            into("bin")
            filePermissions { unix("rwxr-xr-x") }
        }
        from(tierETargetHelperStartScripts) {
            into("bin")
            filePermissions { unix("rwxr-xr-x") }
        }
    }
}

val kotlinExtension = extensions.getByType<org.jetbrains.kotlin.gradle.dsl.KotlinJvmProjectExtension>()
val kotlinCompilations = kotlinExtension.target.compilations
grantFriendAccess(
    setOf("main", "test", "integrationTest", "freshJvmTest", "rootfulContainerTest", "tooling"),
    ":platform",
    ":enforcer",
    ":profiler",
)
grantFriendAccess(
    setOf("test", "integrationTest", "freshJvmTest", "rootfulContainerTest"),
    ":test-support:shared",
    ":test-support:native-fixtures",
    ":test-support:enforcer-fixtures",
    ":test-support:containers",
)
kotlinCompilations.named("integrationTest") {
    associateWith(kotlinCompilations.getByName("main"))
    associateWith(kotlinCompilations.getByName("test"))
    associateWith(kotlinCompilations.getByName("tooling"))
}
for (suite in listOf("freshJvmTest", "rootfulContainerTest")) {
    kotlinCompilations.named(suite) {
        associateWith(kotlinCompilations.getByName("main"))
        associateWith(kotlinCompilations.getByName("test"))
        associateWith(kotlinCompilations.getByName("tooling"))
        associateWith(kotlinCompilations.getByName("integrationTest"))
    }
}
kotlinCompilations.named("test") {
    associateWith(kotlinCompilations.getByName("tooling"))
}
kotlinCompilations.named("tooling") {
    associateWith(kotlinCompilations.getByName("main"))
}

fun Test.configureJvmtiEbpfSuite(suiteName: String) {
    val suite = sourceSets[suiteName]
    group = "verification"
    testClassesDirs = suite.output.classesDirs
    classpath = suite.runtimeClasspath
    environment("TIER_E_A4_DIAGNOSTIC_ARM", "")
    environment("TIER_E_TEST_BOUNDARY_DIAGNOSTICS", "")
}

val integrationTest =
    tasks.register<Test>("integrationTest") {
        configureJvmtiEbpfSuite("integrationTest")
        description = "JVMTI-eBPF Stack Profiler integration tests that do not install on the JUnit worker JVM"
        outputs.cacheIf { false }
        forkEvery = 0
        maxParallelForks = 1
        dependsOn("rootfulContainerTest")
    }

val rootfulContainerTest =
    tasks.register<Test>("rootfulContainerTest") {
        configureJvmtiEbpfSuite("rootfulContainerTest")
        description = "Short endpoint-gated Docker/Podman rootful JVMTI-eBPF Stack Profiler tests"
        dependsOn("installDist")
        useJUnitPlatform { includeTags("rootful-container") }
        for (name in listOf("TIER_E_CONTAINER_ENGINE", "MAZEWALL_DOCKER_HOST", "DOCKER_HOST", "CONTAINER_HOST", "TIER_E_DOCKER_IMAGE")) {
            val selected =
                if (name == "DOCKER_HOST" && providers.environmentVariable("MAZEWALL_DOCKER_HOST").isPresent) {
                    ""
                } else {
                    providers.environmentVariable(name).orElse("").get()
                }
            environment(name, selected)
        }
        environment(
            "TIER_E_QUALIFICATION_ARTIFACTS",
            providers
                .environmentVariable("TIER_E_QUALIFICATION_ARTIFACTS")
                .orElse(
                    layout.buildDirectory
                        .dir("jvmti-ebpf-installed-qualification")
                        .get()
                        .asFile.absolutePath,
                ).get(),
        )
        outputs.cacheIf { false }
        forkEvery = 1
        maxParallelForks = 1
    }

fun Test.configureJvmtiEbpfFreshJvmLane() {
    configureJvmtiEbpfSuite("freshJvmTest")
    description = "JVMTI-eBPF Stack Profiler kernel tests that install seccomp/USER_NOTIF on the worker JVM"
    forkEvery = 1
    outputs.cacheIf { false }
}

@CacheableTask
abstract class CompileStackSlotNativeTask
    @Inject
    constructor(
        private val execOperations: ExecOperations,
    ) : DefaultTask() {
        @get:InputFile
        @get:PathSensitive(PathSensitivity.RELATIVE)
        abstract val sourceFile: RegularFileProperty

        @get:InputFiles
        @get:PathSensitive(PathSensitivity.RELATIVE)
        abstract val headerFiles: ConfigurableFileCollection

        @get:Internal
        abstract val includeDir: DirectoryProperty

        @get:Internal
        abstract val jdkHome: Property<String>

        @get:Input
        abstract val javaToolchainVersion: Property<Int>

        @get:Input
        abstract val osArch: Property<String>

        @get:Input
        abstract val clangVersion: Property<String>

        @get:OutputFile
        abstract val outputLibrary: RegularFileProperty

        @TaskAction
        fun compile() {
            val outFile = outputLibrary.get().asFile
            outFile.parentFile?.mkdirs()
            val resolvedJdkHome = jdkHome.get()
            execOperations.exec {
                commandLine(
                    "clang++",
                    "-std=c++20",
                    "-O2",
                    "-fPIC",
                    "-shared",
                    "-fvisibility=hidden",
                    "-fvisibility-inlines-hidden",
                    "-Wall",
                    "-Wextra",
                    "-Werror",
                    "-Wl,--build-id=sha1",
                    "-I${includeDir.get().asFile.absolutePath}",
                    "-I$resolvedJdkHome/include",
                    "-I$resolvedJdkHome/include/linux",
                    sourceFile.get().asFile.absolutePath,
                    "-o",
                    outFile.absolutePath,
                )
            }
        }
    }

val compileStackSlotNative =
    tasks.register<CompileStackSlotNativeTask>("compileStackSlotNative") {
        group = "build"
        description = "Compiles libmazewall_stack_slot.so with clang++ for Architecture B JVMTI+USER_NOTIF hybrid profiling."
        sourceFile.set(layout.projectDirectory.file("native/src/stack_slot_agent.cpp"))
        headerFiles.from(
            layout.projectDirectory.file("native/include/stack_slot_abi.h"),
            layout.projectDirectory.file("native/include/stack_slot_table.hpp"),
        )
        includeDir.set(layout.projectDirectory.dir("native/include"))
        jdkHome.set(
            javaToolchains
                .launcherFor {
                    languageVersion.set(JavaLanguageVersion.of(BuildPolicy.TOOLCHAIN_VERSION))
                }.map { it.metadata.installationPath.asFile.absolutePath },
        )
        javaToolchainVersion.set(BuildPolicy.TOOLCHAIN_VERSION)
        osArch.set(providers.systemProperty("os.arch"))
        clangVersion.set(providers.of(io.mazewall.build.ClangVersionValueSource::class.java) {})
        outputLibrary.set(layout.buildDirectory.file("native/stack-slot/libmazewall_stack_slot.so"))
    }

abstract class StageStackSlotNativeTask : DefaultTask() {
    @get:InputFile
    @get:PathSensitive(PathSensitivity.NAME_ONLY)
    abstract val stackSlotAgent: RegularFileProperty

    @get:OutputDirectory
    abstract val outputDir: DirectoryProperty

    @TaskAction
    fun stage() {
        val out = outputDir.get().asFile
        out.mkdirs()
        val src = stackSlotAgent.get().asFile
        val dst = out.resolve(src.name)
        Files.copy(src.toPath(), dst.toPath(), StandardCopyOption.REPLACE_EXISTING)
        val digest = MessageDigest.getInstance("SHA-256")
        val hash = HexFormat.of().formatHex(digest.digest(Files.readAllBytes(dst.toPath())))
        out.resolve("SHA256SUMS").writeText("$hash  ${src.name}\n")
    }
}

tasks.register<StageStackSlotNativeTask>("distStackSlotNative") {
    group = "distribution"
    description = "Builds and stages libmazewall_stack_slot.so and SHA256SUMS for Architecture B hybrid profiling."
    stackSlotAgent.set(compileStackSlotNative.flatMap { it.outputLibrary })
    outputDir.set(layout.buildDirectory.dir("distributions/stack-slot-native"))
}

val freshJvmTest =
    tasks.register<Test>("freshJvmTest") {
        configureJvmtiEbpfFreshJvmLane()
        mustRunAfter(integrationTest)
    }

tasks.register<Test>("stackSlotIntegrationTest") {
    configureJvmtiEbpfFreshJvmLane()
    description = "Runs the Architecture B JVMTI stack-slot + USER_NOTIF integration test with libmazewall_stack_slot.so."
    filter {
        includeTestsMatching("io.mazewall.profiler.jvmtiebpf.JvmtiStackSlotUserNotifIntegrationTest")
    }
    jvmArgumentProviders.add(
        objects.newInstance(StackSlotNativeArgumentProvider::class.java).apply {
            stackSlotAgent.set(compileStackSlotNative.flatMap { it.outputLibrary })
        },
    )
}

if (FocusedTestTasks.requested(gradle.startParameter)) {
    val integrationTestFocused =
        tasks.register<Test>("integrationTestFocused") {
            configureJvmtiEbpfSuite("integrationTest")
        }
    tasks.register<Test>("freshJvmTestFocused") {
        configureJvmtiEbpfFreshJvmLane()
        mustRunAfter(integrationTestFocused)
    }
}

tasks.withType<Test>().configureEach {
    providers.systemProperty("tier.e.agent").orNull?.let { systemProperty("tier.e.agent", it) }
    providers.systemProperty("tier.e.workloadClasspath").orNull?.let { systemProperty("tier.e.workloadClasspath", it) }
}

tasks.check {
    dependsOn(integrationTest, freshJvmTest)
}

val installedDistributionTestClasses =
    listOf(
        "io.mazewall.profiler.jvmtiebpf.tools.TierEInstalledLauncherTest",
        "io.mazewall.profiler.jvmtiebpf.daemon.JvmtiEbpfTargetHelperTest",
    )

tasks.test {
    filter {
        installedDistributionTestClasses.forEach { excludeTestsMatching(it) }
    }
}

val installedDistributionTest =
    tasks.register<Test>("installedDistributionTest") {
        description = "Runs JVMTI-eBPF Stack Profiler tests that exercise the installed jvmti-ebpf-daemon distribution."
        group = "verification"
        testClassesDirs = sourceSets["test"].output.classesDirs
        classpath = sourceSets["test"].runtimeClasspath
        dependsOn("installDist")
        inputs
            .dir(layout.buildDirectory.dir("install/jvmti-ebpf-daemon"))
            .withPropertyName("installedJvmtiEbpfDistribution")
            .withPathSensitivity(PathSensitivity.RELATIVE)
        useJUnitPlatform()
        filter {
            installedDistributionTestClasses.forEach { includeTestsMatching(it) }
        }
    }

tasks.named("unitCheck") {
    dependsOn(installedDistributionTest)
}
