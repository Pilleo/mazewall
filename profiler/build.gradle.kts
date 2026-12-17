import io.mazewall.build.FocusedTestTasks
import io.mazewall.build.configureJpmsModule
import io.mazewall.build.grantFriendAccess
import org.gradle.api.specs.Specs
import org.gradle.language.jvm.tasks.ProcessResources
import java.io.File
import java.math.BigDecimal
import java.nio.file.Files
import java.nio.file.Path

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
    abiValidation()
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

sourceSets {
    create("integrationTest") {
        compileClasspath += main.get().output + test.get().output
        runtimeClasspath += main.get().output + test.get().output
    }
    create("freshJvmTest") {
        compileClasspath += main.get().output + test.get().output + sourceSets["integrationTest"].output
        runtimeClasspath += main.get().output + test.get().output + sourceSets["integrationTest"].output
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
sourceSets.test {
    compileClasspath += toolingSourceSet.output + triageSourceSet.output
    runtimeClasspath += toolingSourceSet.output + triageSourceSet.output
}
for (suite in listOf("integrationTest", "freshJvmTest")) {
    sourceSets.named(suite) {
        compileClasspath += toolingSourceSet.output + triageSourceSet.output
        runtimeClasspath += toolingSourceSet.output + triageSourceSet.output
    }
    configurations.named("${suite}Implementation") {
        extendsFrom(configurations.testImplementation.get())
    }
    configurations.named("${suite}RuntimeOnly") {
        extendsFrom(configurations.testRuntimeOnly.get())
    }
}
dependencies {
    "triageImplementation"(libs.kotlinxSerialization)
    "toolingImplementation"(project(":test-support:containers"))
}
configurations.named("toolingImplementation") {
    extendsFrom(configurations.implementation.get())
}

// Associate integration tests with main and test to allow accessing internal members and test utilities
val kotlinExtension = extensions.getByType<org.jetbrains.kotlin.gradle.dsl.KotlinJvmProjectExtension>()
val kotlinCompilations = kotlinExtension.target.compilations
grantFriendAccess(
    setOf("main", "test", "integrationTest", "freshJvmTest", "tooling"),
    ":platform",
    ":enforcer",
)
grantFriendAccess(
    setOf("test", "integrationTest", "freshJvmTest"),
    ":test-support:shared",
    ":test-support:native-fixtures",
    ":test-support:enforcer-fixtures",
    ":test-support:containers",
)
kotlinCompilations.named("integrationTest") {
    associateWith(kotlinCompilations.getByName("main"))
    associateWith(kotlinCompilations.getByName("test"))
    associateWith(kotlinCompilations.getByName("tooling"))
    associateWith(kotlinCompilations.getByName("triage"))
}
kotlinCompilations.named("freshJvmTest") {
    associateWith(kotlinCompilations.getByName("main"))
    associateWith(kotlinCompilations.getByName("test"))
    associateWith(kotlinCompilations.getByName("tooling"))
    associateWith(kotlinCompilations.getByName("triage"))
    associateWith(kotlinCompilations.getByName("integrationTest"))
}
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

fun Test.configureProfilerFreshJvmLane() {
    configureProfilerSuite("freshJvmTest")
    description = "Kernel tests that install seccomp/USER_NOTIF on the worker JVM"
    forkEvery = 1
}

val freshJvmTest =
    tasks.register<Test>("freshJvmTest") {
        configureProfilerFreshJvmLane()
        mustRunAfter(integrationTest)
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
    api(libs.kotlinxSerialization)
    implementation(libs.kotlinxCoroutines)
    compileOnly(libs.jetbrains.annotations)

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
            "io.mazewall.profiler.api.ProfilingCoverage*",
            "io.mazewall.profiler.api.BillOfBehavior*",
        ),
    )

    excludedClasses.set(
        setOf(
            "io.mazewall.profiler.internal.ProfilerDaemon*",
        ),
    )

    targetTests.set(
        setOf(
            "io.mazewall.profiler.compiler.BobCompilerTest",
            "io.mazewall.profiler.internal.engine.SyscallPathResolverTest",
            "io.mazewall.profiler.internal.engine.ProfilerSessionMachineTest",
            "io.mazewall.profiler.ProfilingCoverageTest",
            "io.mazewall.profiler.api.ProfilerSessionApiTest",
            "io.mazewall.profiler.api.BillOfBehaviorTest",
        ),
    )

    timeoutConstInMillis.set(2000)
    timeoutFactor.set(BigDecimal.valueOf(1.25))

    // Host-unit floor for profile-evidence and policy-compilation behavior.
    coverageThreshold.set(93)
    mutationThreshold.set(65)
    testStrengthThreshold.set(75)
}
