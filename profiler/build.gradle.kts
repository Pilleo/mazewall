import io.mazewall.build.BuildPolicy
import io.mazewall.build.ClangVersionValueSource
import io.mazewall.build.ConformanceFixturesArgumentProvider
import io.mazewall.build.FocusedTestTasks
import io.mazewall.build.StackSlotNativeArgumentProvider
import io.mazewall.build.configureJpmsModule
import io.mazewall.build.registerKernelSourceSet
import org.gradle.api.specs.Specs
import org.gradle.language.jvm.tasks.ProcessResources
import org.gradle.process.ExecOperations
import org.gradle.work.DisableCachingByDefault
import java.io.File
import java.io.RandomAccessFile
import java.math.BigDecimal
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.security.MessageDigest
import java.util.HexFormat
import javax.inject.Inject

plugins {
    id("mazewall.quality-conventions")
    id("mazewall.publishing-conventions")
    id("mazewall.pitest-conventions")
    alias(libs.plugins.kotlinPluginSerialization)
}

kotlin {
    jvmToolchain(25)
    explicitApi()
    @OptIn(org.jetbrains.kotlin.gradle.dsl.abi.ExperimentalAbiValidation::class)
    abiValidation {
        filters {
            exclude {
                annotatedWith.add("io.mazewall.platform.lifecycle.MazewallInternal")
            }
        }
    }
}

configureJpmsModule("io.mazewall.profiler")

// Native HotSpot Go asset tasks are opt-in (-PincludeHotSpotGoBuild=true or INCLUDE_HOTSPOT_GO_BUILD=true)
// and are never prerequisites of JVM builds.
val includeHotSpotGoBuild =
    providers.gradleProperty("includeHotSpotGoBuild").orNull == "true" ||
        providers
            .environmentVariable("INCLUDE_HOTSPOT_GO_BUILD")
            .orNull
            ?.lowercase()
            .let { it == "true" || it == "1" }

if (includeHotSpotGoBuild) {
    val hotSpotToolsBinary = layout.projectDirectory.file("hotspot-agentless/build/mw-collector-tools")
    val buildHotSpotTools =
        tasks.register<Exec>("buildHotSpotTools") {
            group = "distribution"
            description = "Compile the pinned native asset maintenance tool from its declared sources."
            workingDir(layout.projectDirectory.dir("hotspot-agentless"))
            inputs.files(fileTree("hotspot-agentless/cmd/mw-collector-tools"), fileTree("hotspot-agentless/internal/tooling"))
            inputs.files("hotspot-agentless/go.mod", "hotspot-agentless/go.sum", "hotspot-agentless/dependencies.lock.json")
            inputs.property(
                "goCompilerVersion",
                providers
                    .exec { commandLine("go", "version") }
                    .standardOutput.asText
                    .map { it.trim() },
            )
            outputs.file(hotSpotToolsBinary)
            environment("CGO_ENABLED", "0")
            environment("GOOS", "linux")
            environment("GOARCH", "amd64")
            commandLine("go", "build", "-trimpath", "-buildvcs=false", "-o", "build/mw-collector-tools", "./cmd/mw-collector-tools")
        }

    tasks.register<Exec>("buildHotSpotAssets") {
        group = "distribution"
        description = "Build the pinned external HotSpot collector and verified local OCI bundle (requires Go/Docker)."
        workingDir(layout.projectDirectory.dir("hotspot-agentless"))
        commandLine("make", "bundle")
    }

    tasks.register<Exec>("verifyHotSpotAssets") {
        group = "verification"
        description = "Verify an existing local HotSpot bundle without constructing native inputs."
        dependsOn(buildHotSpotTools)
        workingDir(layout.projectDirectory.dir("hotspot-agentless"))
        commandLine(hotSpotToolsBinary.asFile.absolutePath, "verify", "--bundle", "build/assets")
        mustRunAfter("buildHotSpotAssets")
    }

    tasks.register<Exec>("distHotSpotAssets") {
        group = "distribution"
        description = "Package verified local HotSpot assets, selected dependency notices and corresponding native source."
        dependsOn("verifyHotSpotAssets")
        workingDir(layout.projectDirectory.dir("hotspot-agentless"))
        commandLine(
            hotSpotToolsBinary.asFile.absolutePath,
            "release",
            "--bundle",
            "build/assets",
            "--output",
            "build/distributions/mazewall-hotspot-${project.version}-linux-amd64.tar.gz",
            "--library-version",
            project.version.toString(),
        )
    }

    tasks.register<Exec>("installHotSpotAssets") {
        group = "distribution"
        description = "Verify/install an existing bundle into a new explicit -PhotSpotAssetsDirectory path."
        workingDir(layout.projectDirectory.dir("hotspot-agentless"))
        dependsOn(buildHotSpotTools)
        mustRunAfter("buildHotSpotAssets", "verifyHotSpotAssets")
        val destination = providers.gradleProperty("hotSpotAssetsDirectory")
        executable = hotSpotToolsBinary.asFile.absolutePath
        argumentProviders.add(
            CommandLineArgumentProvider {
                listOf("install", "--bundle", "build/assets", "--output", destination.get())
            },
        )
    }
}

// Standalone failure-triage entrypoint: keeps :runTriage free of :platform/:enforcer/BTF compilation.
val triageSourceSet = sourceSets.create("triage")
val triageJar =
    tasks.register<Jar>("triageJar") {
        archiveClassifier.set("triage")
        from(triageSourceSet.output)
    }
val triageRuntimeElements =
    configurations.create("triageRuntimeElements") {
        isCanBeConsumed = true
        isCanBeResolved = false
        extendsFrom(configurations.getByName(triageSourceSet.runtimeClasspathConfigurationName))
        outgoing.artifact(triageJar)
    }

// Developer-only verification utilities are not part of the published profiler
// jar. Ordinary Kotlin unit tests can exercise them without Docker/Podman.
val toolingSourceSet =
    sourceSets.create("tooling") {
        compileClasspath += sourceSets.main.get().output + triageSourceSet.output
        runtimeClasspath += sourceSets.main.get().output + triageSourceSet.output
    }
val toolingJar =
    tasks.register<Jar>("toolingJar") {
        archiveClassifier.set("tooling")
        from(toolingSourceSet.output)
    }
val toolingRuntimeElements =
    configurations.create("toolingRuntimeElements") {
        isCanBeConsumed = true
        isCanBeResolved = false
        extendsFrom(configurations.getByName(toolingSourceSet.runtimeClasspathConfigurationName))
        outgoing.artifact(toolingJar)
    }
val conformanceWorkloadInput =
    configurations.create("conformanceWorkloadInput") {
        isCanBeConsumed = false
        isCanBeResolved = true
        resolutionStrategy.deactivateDependencyLocking()
    }
val conformanceRetransformAgentInput =
    configurations.create("conformanceRetransformAgentInput") {
        isCanBeConsumed = false
        isCanBeResolved = true
        resolutionStrategy.deactivateDependencyLocking()
    }
sourceSets.test {
    compileClasspath += toolingSourceSet.output + triageSourceSet.output
    runtimeClasspath += toolingSourceSet.output + triageSourceSet.output
}
registerKernelSourceSet("integrationTest", extraSourceSets = listOf("test", "tooling", "triage"))
registerKernelSourceSet("freshJvmTest", extraSourceSets = listOf("test", "integrationTest", "tooling", "triage"))
dependencies {
    "triageImplementation"(libs.kotlinxSerialization)
    "toolingImplementation"(project(":test-support:containers"))
    conformanceWorkloadInput(project(path = ":test-support:enforcer-fixtures", configuration = "conformanceWorkloadElements"))
    conformanceRetransformAgentInput(project(path = ":test-support:enforcer-fixtures", configuration = "conformanceRetransformAgentElements"))
}
configurations.named("toolingImplementation") {
    extendsFrom(configurations.implementation.get())
}

// Associate integration tests with main and test to allow accessing internal members and test utilities
val kotlinExtension = extensions.getByType<org.jetbrains.kotlin.gradle.dsl.KotlinJvmProjectExtension>()
val kotlinCompilations = kotlinExtension.target.compilations
kotlinCompilations.named("test") {
    associateWith(kotlinCompilations.getByName("tooling"))
    associateWith(kotlinCompilations.getByName("triage"))
}
kotlinCompilations.named("tooling") {
    associateWith(kotlinCompilations.getByName("main"))
    associateWith(kotlinCompilations.getByName("triage"))
}

fun Test.configureProfilerSuite(suiteName: String) {
    val suite = sourceSets[suiteName]
    group = "verification"
    testClassesDirs = suite.output.classesDirs
    classpath = suite.runtimeClasspath
    environment("TIER_E_A4_DIAGNOSTIC_ARM", "")
    environment("TIER_E_TEST_BOUNDARY_DIAGNOSTICS", "")
}

fun Test.configureHotSpotNativeAcceptanceEnvironment() {
    val nativeAcceptance =
        providers.environmentVariable("MW_HOTSPOT_NATIVE_ACCEPTANCE").orElse("").get() == "true"
    val observedAcceptance =
        providers.environmentVariable("MW_HOTSPOT_OBSERVED_ACCEPTANCE").orElse("").get() == "true"
    val assetTestDir = providers.environmentVariable("MW_HOTSPOT_ASSET_TEST_DIR").orElse("").get()
    val straceAvailable =
        providers
            .environmentVariable("PATH")
            .map { pathEnv ->
                pathEnv.split(File.pathSeparator).any { entry ->
                    entry.isNotEmpty() && Files.isExecutable(Path.of(entry, "strace"))
                }
            }.orElse(false)
    val hotSpotAcceptanceEnabled = nativeAcceptance || observedAcceptance
    inputs.property("nativeHotSpotAcceptance", nativeAcceptance)
    inputs.property("observedHotSpotAcceptance", observedAcceptance)
    inputs.property("hotSpotAssetTestDir", assetTestDir)
    inputs.property("straceAvailable", straceAvailable)
    environment(
        "MW_HOTSPOT_NATIVE_ACCEPTANCE",
        providers.environmentVariable("MW_HOTSPOT_NATIVE_ACCEPTANCE").orElse("").get(),
    )
    environment(
        "MW_HOTSPOT_OBSERVED_ACCEPTANCE",
        providers.environmentVariable("MW_HOTSPOT_OBSERVED_ACCEPTANCE").orElse("").get(),
    )
    environment("MW_HOTSPOT_ASSET_TEST_DIR", assetTestDir)
    if (hotSpotAcceptanceEnabled) {
        outputs.upToDateWhen(Specs.SATISFIES_NONE)
        outputs.doNotCacheIf("Live HotSpot acceptance requires fresh execution", Specs.SATISFIES_ALL)
    }
}

fun Test.configureProfilerBaselineLane() {
    configureProfilerSuite("integrationTest")
    description = "Kernel tests that do not install on the JUnit worker JVM"
    configureHotSpotNativeAcceptanceEnvironment()
    forkEvery = 0
    maxParallelForks = 1
}

val integrationTest =
    tasks.register<Test>("integrationTest") {
        configureProfilerBaselineLane()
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

        @get:InputFile
        @get:PathSensitive(PathSensitivity.RELATIVE)
        abstract val versionScript: RegularFileProperty

        @get:Internal
        abstract val includeDir: DirectoryProperty

        @get:Internal
        abstract val projectDirFile: DirectoryProperty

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
            val projectDirPath = projectDirFile.get().asFile.absolutePath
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
                    "-ffile-prefix-map=$projectDirPath=.",
                    "-ffile-prefix-map=$resolvedJdkHome=/jdk",
                    "-Wl,--build-id=sha1",
                    "-Wl,--version-script=${versionScript.get().asFile.absolutePath}",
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
        headerFiles.from(layout.projectDirectory.asFileTree.matching { include("native/include/**") })
        versionScript.set(layout.projectDirectory.file("native/stack_slot.map"))
        includeDir.set(layout.projectDirectory.dir("native/include"))
        projectDirFile.set(layout.projectDirectory)
        jdkHome.set(
            javaToolchains
                .launcherFor {
                    languageVersion.set(JavaLanguageVersion.of(BuildPolicy.TOOLCHAIN_VERSION))
                }.map { it.metadata.installationPath.asFile.absolutePath },
        )
        javaToolchainVersion.set(BuildPolicy.TOOLCHAIN_VERSION)
        osArch.set(providers.systemProperty("os.arch"))
        clangVersion.set(providers.of(ClangVersionValueSource::class.java) {})
        outputLibrary.set(layout.buildDirectory.file("native/stack-slot/libmazewall_stack_slot.so"))
    }

@DisableCachingByDefault(because = "Staging copy task")
abstract class StageStackSlotNativeTask : DefaultTask() {
    @get:InputFile
    @get:PathSensitive(PathSensitivity.NAME_ONLY)
    abstract val stackSlotAgent: RegularFileProperty

    @get:OutputDirectory
    abstract val outputDir: DirectoryProperty

    @TaskAction
    fun stage() {
        val out = outputDir.get().asFile
        out.deleteRecursively()
        out.mkdirs()
        val src = stackSlotAgent.get().asFile
        val dst = out.resolve(src.name)
        Files.copy(src.toPath(), dst.toPath(), StandardCopyOption.REPLACE_EXISTING)
        val digest = MessageDigest.getInstance("SHA-256")
        val hash = HexFormat.of().formatHex(digest.digest(Files.readAllBytes(dst.toPath())))
        out.resolve("SHA256SUMS").writeText("$hash  ${src.name}\n")
    }
}

val distStackSlotNative =
    tasks.register<StageStackSlotNativeTask>("distStackSlotNative") {
        group = "distribution"
        description = "Builds and stages libmazewall_stack_slot.so and SHA256SUMS for Architecture B hybrid profiling."
        stackSlotAgent.set(compileStackSlotNative.flatMap { it.outputLibrary })
        outputDir.set(layout.buildDirectory.dir("distributions/stack-slot-native"))
    }

tasks.register<Tar>("packageStackSlotNativeTar") {
    group = "distribution"
    description = "Packages libmazewall_stack_slot.so and SHA256SUMS into a reproducible tar.gz archive."
    dependsOn(distStackSlotNative)
    archiveBaseName.set("mazewall-profiler")
    archiveClassifier.set("linux-x86_64-native")
    archiveExtension.set("tar.gz")
    destinationDirectory.set(layout.buildDirectory.dir("distributions"))
    compression = Compression.GZIP
    isPreserveFileTimestamps = false
    isReproducibleFileOrder = true
    dirPermissions { unix("0755") }
    filePermissions { unix("0755") }
    from(distStackSlotNative.flatMap { it.outputDir })
    filesMatching("SHA256SUMS") {
        permissions { unix("0644") }
    }
    doLast {
        val archive = archiveFile.get().asFile
        RandomAccessFile(archive, "rw").use { raf ->
            check(raf.length() >= 10L) { "Expected valid GZIP header in ${archive.absolutePath}" }
            val magic0 = raf.readUnsignedByte()
            val magic1 = raf.readUnsignedByte()
            check(magic0 == 0x1F && magic1 == 0x8B) { "Invalid GZIP magic in ${archive.absolutePath}" }
            raf.seek(4L)
            raf.write(byteArrayOf(0, 0, 0, 0))
            raf.seek(9L)
            raf.writeByte(0xFF)
        }
    }
}

val stackSlotNativeElements =
    configurations.create("stackSlotNativeElements") {
        isCanBeConsumed = true
        isCanBeResolved = false
        outgoing.artifact(compileStackSlotNative.flatMap { it.outputLibrary })
    }

fun Test.configureProfilerFreshJvmLane(requiredFlavoursValue: String? = null) {
    configureProfilerSuite("freshJvmTest")
    description = "Kernel tests that install seccomp/USER_NOTIF on the worker JVM"
    forkEvery = 1
    jvmArgumentProviders.add(
        objects.newInstance(StackSlotNativeArgumentProvider::class.java).apply {
            stackSlotAgent.set(compileStackSlotNative.flatMap { it.outputLibrary })
        },
    )
    jvmArgumentProviders.add(
        objects.newInstance(ConformanceFixturesArgumentProvider::class.java).apply {
            workloadJar.from(conformanceWorkloadInput)
            retransformAgentJar.from(conformanceRetransformAgentInput)
            requiredFlavoursValue?.let { requiredFlavours.set(it) }
            providers.systemProperty("mazewall.conformance.matrixOut").orNull?.let { matrixOut.set(it) }
        },
    )
    providers.systemProperty("mazewall.vtStressIterations").orNull?.let {
        systemProperty("mazewall.vtStressIterations", it)
    }
}

val freshJvmTest =
    tasks.register<Test>("freshJvmTest") {
        configureProfilerFreshJvmLane()
        mustRunAfter(integrationTest)
    }

tasks.register<Test>("stackSlotIntegrationTest") {
    configureProfilerFreshJvmLane(
        requiredFlavoursValue = "user_notif_in_process,subprocess_user_notif_plain,arch_b_stack_slot",
    )
    description = "Runs the unified ProfilerConformanceIntegrationTest suite with libmazewall_stack_slot.so."
    forkEvery = 0
    maxParallelForks = 1
    outputs.cacheIf { false }
    filter {
        includeTestsMatching("io.mazewall.profiler.ProfilerConformanceIntegrationTest")
    }
}

if (FocusedTestTasks.requested(gradle.startParameter)) {
    val integrationTestFocused =
        tasks.register<Test>("integrationTestFocused") {
            configureProfilerBaselineLane()
        }
    tasks.register<Test>("freshJvmTestFocused") {
        configureProfilerFreshJvmLane()
        mustRunAfter(integrationTestFocused)
    }
}

tasks.check {
    dependsOn(integrationTest, freshJvmTest)
}

tasks.named<ProcessResources>("processTestResources") {
    from(rootProject.file("profiler/experiments/hotspot-agentless/src/ObservedWorkload.java")) {
        into("hotspot")
    }
}

fun Test.configureHotSpotObservedEnvironment() {
    val observedHotSpotAcceptance = providers.environmentVariable("MW_HOTSPOT_OBSERVED_ACCEPTANCE").orElse("").get() == "true"
    inputs.property("observedHotSpotAcceptance", observedHotSpotAcceptance)
    if (observedHotSpotAcceptance) {
        outputs.upToDateWhen(org.gradle.api.specs.Specs.SATISFIES_NONE)
        outputs.doNotCacheIf("Observed HotSpot acceptance requires fresh execution", org.gradle.api.specs.Specs.SATISFIES_ALL)
    }
    for (name in listOf("MW_HOTSPOT_OBSERVED_ACCEPTANCE", "MW_HOTSPOT_OBSERVED_JAVA", "MW_HOTSPOT_ASSET_TEST_DIR")) {
        environment(name, providers.environmentVariable(name).orElse("").get())
    }
}

tasks.test {
    configureHotSpotObservedEnvironment()
}

dependencies {
    api(project(":platform"))
    api(project(":enforcer"))
    api(project(":sbob:schema"))
    implementation(libs.kotlinxSerialization)
    compileOnly(libs.jetbrains.annotations)
    compileOnly(libs.kotlinxCoroutines)

    testImplementation(project(":test-support:shared"))
    testImplementation(project(":test-support:native-fixtures"))
    testImplementation(project(":test-support:enforcer-fixtures"))
    testImplementation(project(":test-support:containers"))
    testImplementation(project(":sbob:runtime"))
    testImplementation(kotlin("test"))
    testImplementation(libs.junit.jupiter.api)
    testImplementation(libs.junit.jupiter.params)
    testImplementation(libs.archunit.junit6)
    testImplementation(libs.kotlinxCoroutines)
    testRuntimeOnly(kotlin("reflect"))
    testRuntimeOnly(libs.junit.jupiter.engine)
    testRuntimeOnly(libs.slf4j.nop)
}

publishing {
    publications {
        create<MavenPublication>("mavenJava") {
            from(components["java"])
        }
    }
}

pitest {
    targetClasses.set(
        setOf(
            "io.mazewall.profiler.compiler.BobCompiler*",
            "io.mazewall.profiler.internal.engine.SyscallPathResolver*",
            "io.mazewall.profiler.internal.engine.ProfilerSessionMachine*",
            "io.mazewall.profiler.compiler.SubprocessSpecCompiler*",
            "io.mazewall.profiler.compiler.OpenFlagsDecoder*",
            "io.mazewall.profiler.compiler.EndpointClassifier*",
            "io.mazewall.profiler.compiler.MutationTrapAudit*",
            "io.mazewall.profiler.internal.SockaddrDecoder*",
            "io.mazewall.profiler.internal.TraceEventDecoder*",
            "io.mazewall.profiler.internal.TraceListenerMachine*",
            "io.mazewall.profiler.internal.engine.SubprocessUserNotifFilter*",
            "io.mazewall.profiler.internal.engine.ProfilerPreparationProtocol*",
        ),
    )

    targetTests.set(
        setOf(
            "io.mazewall.profiler.compiler.BobCompilerTest",
            "io.mazewall.profiler.compiler.RuntimeProfileExporterTest",
            "io.mazewall.profiler.internal.engine.SyscallPathResolverTest",
            "io.mazewall.profiler.internal.engine.ProfilerSessionMachineTest",
            "io.mazewall.profiler.compiler.SubprocessSpecCompilerTest",
            "io.mazewall.profiler.compiler.OpenFlagsDecoderTest",
            "io.mazewall.profiler.compiler.OpenFlagsAndEndpointClassifierTest",
            "io.mazewall.profiler.compiler.MutationTrapAuditTest",
            "io.mazewall.profiler.internal.TraceEventDecoderTest",
            "io.mazewall.profiler.internal.TraceListenerMachineTest",
            "io.mazewall.profiler.internal.engine.SubprocessUserNotifFilterTest",
            "io.mazewall.profiler.internal.engine.ProfilerPreparationProtocolTest",
            "io.mazewall.profiler.internal.engine.ProfilerPreparationProtocolLangSecTest",
            "io.mazewall.profiler.internal.engine.ConnectAddressResolverTest",
        ),
    )

    timeoutConstInMillis.set(2000)
    timeoutFactor.set(BigDecimal.valueOf(1.25))

    // Host-unit floor for profile-evidence and policy-compilation behavior.
    coverageThreshold.set(90)
    mutationThreshold.set(80)
    testStrengthThreshold.set(82)
}
