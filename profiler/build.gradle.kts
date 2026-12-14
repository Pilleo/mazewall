import io.mazewall.build.GenerateInvocationStateBtf
import org.gradle.language.jvm.tasks.ProcessResources

plugins {
    id("mazewall.quality-conventions")
    application
    id("info.solidsoft.pitest")
    alias(libs.plugins.kotlinPluginSerialization)
}

kotlin {
    jvmToolchain(25)
    explicitApi()
    @OptIn(org.jetbrains.kotlin.gradle.dsl.abi.ExperimentalAbiValidation::class)
    abiValidation()
}

application {
    mainClass.set("io.mazewall.profiler.tierE.daemon.TierEKotlinDaemonMain")
    applicationName = "tier-e-daemon"
    applicationDefaultJvmArgs =
        listOf(
            "--enable-native-access=ALL-UNNAMED",
            "-Dfile.encoding=UTF-8",
            "-Dsun.jnu.encoding=UTF-8",
        )
}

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
    main {
        resources.srcDir(layout.buildDirectory.dir("generated/resources"))
    }
    create("integrationTest") {
        compileClasspath += main.get().output + test.get().output
        runtimeClasspath += main.get().output + test.get().output
    }
}

tasks.named<ProcessResources>("processTestResources") {
    from(rootProject.file("profiler/native/tests/TierEAllTargetWorkload.java")) { into("tierE") }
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
sourceSets.named("integrationTest") {
    compileClasspath += toolingSourceSet.output + triageSourceSet.output
    runtimeClasspath += toolingSourceSet.output + triageSourceSet.output
}
dependencies {
    "triageImplementation"(libs.kotlinxSerialization)
    "toolingImplementation"(rootProject.sourceSets["containerTestSupport"].output)
}
configurations.named("toolingImplementation") {
    extendsFrom(configurations.implementation.get())
}

val tierEToolingJar =
    tasks.register<Jar>("tierEToolingJar") {
        archiveBaseName.set("tier-e-tools")
        from(toolingSourceSet.output)
        from(rootProject.sourceSets["containerTestSupport"].output)
    }

val tierEToolsStartScripts =
    tasks.register<org.gradle.jvm.application.tasks.CreateStartScripts>("tierEToolsStartScripts") {
        applicationName = "tier-e-tools"
        mainClass.set("io.mazewall.profiler.tierE.tools.TierEToolsMainKt")
        classpath = files(tierEToolingJar, tasks.named("jar"), configurations.runtimeClasspath)
        defaultJvmOpts = application.applicationDefaultJvmArgs
        outputDir =
            layout.buildDirectory
                .dir("tier-e-tools-scripts")
                .get()
                .asFile
    }

val tierETargetHelperStartScripts =
    tasks.register<org.gradle.jvm.application.tasks.CreateStartScripts>("tierETargetHelperStartScripts") {
        applicationName = "tier-e-target-helper"
        mainClass.set("io.mazewall.profiler.tierE.daemon.TierETargetHelperKt")
        classpath = files(tasks.named("jar"), configurations.runtimeClasspath)
        defaultJvmOpts = application.applicationDefaultJvmArgs
        outputDir =
            layout.buildDirectory
                .dir("tier-e-target-helper-scripts")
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

val generateInvocationStateBtf =
    tasks.register<GenerateInvocationStateBtf>("generateInvocationStateBtf") {
        source.set(layout.projectDirectory.file("src/main/c/btf/invocation_state.c"))
        objectFile.set(layout.buildDirectory.file("generated/btf/invocation_state.o"))
        resource.set(layout.buildDirectory.file("generated/resources/btf/invocation_state.btf"))
    }

tasks.named("processResources") {
    dependsOn(generateInvocationStateBtf)
}

// Associate integration tests with main and test to allow accessing internal members and test utilities
val kotlinExtension = extensions.getByType<org.jetbrains.kotlin.gradle.dsl.KotlinJvmProjectExtension>()
val kotlinCompilations = kotlinExtension.target.compilations
val enforcerJar = project(":enforcer").tasks.named<Jar>("jar").flatMap { it.archiveFile }
val platformJar = project(":platform").tasks.named<Jar>("jar").flatMap { it.archiveFile }
// Friend paths name packaged artifacts. Resolve the same artifacts instead of Java-library
// classes-directory variants, which Kotlin treats as a different visibility boundary.
configurations.matching { it.name == "compileClasspath" || it.name.endsWith("CompileClasspath") }.configureEach {
    attributes.attribute(LibraryElements.LIBRARY_ELEMENTS_ATTRIBUTE, objects.named(LibraryElements.JAR))
}
kotlinCompilations.matching { it.name in setOf("main", "test", "integrationTest", "tooling") }.configureEach {
    compileTaskProvider.configure {
        dependsOn(enforcerJar, platformJar)
        (this as org.jetbrains.kotlin.gradle.tasks.BaseKotlinCompile).friendPaths.from(enforcerJar, platformJar)
    }
}
kotlinCompilations.named("integrationTest") {
    associateWith(kotlinCompilations.getByName("main"))
    associateWith(kotlinCompilations.getByName("test"))
    associateWith(kotlinCompilations.getByName("tooling"))
    associateWith(kotlinCompilations.getByName("triage"))
}
tasks.named<org.jetbrains.kotlin.gradle.tasks.KotlinCompile>("compileIntegrationTestKotlin") {
    dependsOn("testClasses")
    friendPaths.from(
        sourceSets.main
            .get()
            .output.classesDirs,
        sourceSets.test
            .get()
            .output.classesDirs,
    )
}
kotlinCompilations.named("test") {
    associateWith(kotlinCompilations.getByName("tooling"))
    associateWith(kotlinCompilations.getByName("triage"))
}
kotlinCompilations.named("tooling") {
    associateWith(kotlinCompilations.getByName("main"))
    associateWith(kotlinCompilations.getByName("triage"))
}

configurations.named("integrationTestImplementation") {
    extendsFrom(configurations.testImplementation.get())
}

configurations.named("integrationTestRuntimeOnly") {
    extendsFrom(configurations.testRuntimeOnly.get())
}

fun Test.configureIntegrationSourceSet() {
    group = "verification"
    testClassesDirs = sourceSets["integrationTest"].output.classesDirs
    classpath = sourceSets["integrationTest"].runtimeClasspath
}

rootProject.allprojects {
    tasks.withType<Test>().configureEach {
        environment("TIER_E_A4_DIAGNOSTIC_ARM", "")
        environment("TIER_E_TEST_BOUNDARY_DIAGNOSTICS", "")
    }
}

fun Test.configureProfilerBaselineLane() {
    configureIntegrationSourceSet()
    description = "Kernel tests that do not install on the JUnit worker JVM"
    useJUnitPlatform {
        excludeTags("needs-fresh-jvm")
        excludeTags("rootful-container")
    }
    // Local up-to-date freshness is keyed by kernelEnvironment; never restore from build cache.
    outputs.cacheIf { false }
    forkEvery = 0
    maxParallelForks = 1
}

val integrationTest =
    tasks.register<Test>("integrationTest") {
        configureProfilerBaselineLane()
        dependsOn("rootfulContainerTest")
    }

// Local up-to-date freshness is keyed by kernelEnvironment (including DOCKER_HOST / CONTAINER_HOST
// and socket availability); never restore from the build cache.
val rootfulContainerTest =
    tasks.register<Test>("rootfulContainerTest") {
        configureIntegrationSourceSet()
        description = "Short endpoint-gated Docker/Podman rootful tests"
        dependsOn("installDist")
        useJUnitPlatform { includeTags("rootful-container") }
        // A reused Gradle daemon can retain stale DOCKER_HOST values from a
        // previous invocation. Forward the current operator selection into
        // this worker, including blanks that clear stale daemon settings.
        for (name in listOf("TIER_E_CONTAINER_ENGINE", "MAZEWALL_DOCKER_HOST", "DOCKER_HOST", "CONTAINER_HOST", "TIER_E_DOCKER_IMAGE")) {
            val selected =
                if (name == "DOCKER_HOST" && providers.environmentVariable("MAZEWALL_DOCKER_HOST").isPresent) {
                    "" // Explicit Tier E socket overrides a stale CLI default in this worker.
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
                        .dir("tier-e-installed-qualification")
                        .get()
                        .asFile.absolutePath,
                ).get(),
        )
        // Freshness is keyed by kernelEnvironment; never restore from the build cache.
        outputs.cacheIf { false }
        maxParallelForks = 1
    }

fun Test.configureProfilerFreshJvmLane() {
    configureIntegrationSourceSet()
    description = "Kernel tests that install seccomp/USER_NOTIF on the worker JVM"
    useJUnitPlatform {
        includeTags("needs-fresh-jvm")
    }
    forkEvery = 1
    // Freshness is keyed by kernelEnvironment; never restore from the build cache.
    outputs.cacheIf { false }
    doFirst(io.mazewall.build.FreshJvmClassFilterAction())
}

val integrationTestFreshJvm =
    tasks.register<Test>("integrationTestFreshJvm") {
        configureProfilerFreshJvmLane()
    }

val focusedKernelRequested =
    io.mazewall.build.FocusedTestTasks
        .requested(gradle.startParameter)
if (focusedKernelRequested) {
    val integrationTestFocused =
        tasks.register<Test>("integrationTestFocused") {
            configureProfilerBaselineLane()
        }
    tasks.register<Test>("integrationTestFreshJvmFocused") {
        configureProfilerFreshJvmLane()
        mustRunAfter(integrationTestFocused)
    }
}

// Rootful Tier E fixtures run in a fresh worker and need their native paths
// forwarded explicitly; Gradle project properties are not inherited by every
// test worker automatically.
tasks.withType<Test>().configureEach {
    System.getProperty("tier.e.agent")?.let { systemProperty("tier.e.agent", it) }
    System.getProperty("tier.e.workloadClasspath")?.let { systemProperty("tier.e.workloadClasspath", it) }
}

// Fresh-JVM tests spawn a child using this task's runtime classpath. Keep the
// ordinary integration source set quiescent while that child is loading classes.
integrationTestFreshJvm.configure {
    mustRunAfter(integrationTest)
}

tasks.check {
    dependsOn(integrationTest, integrationTestFreshJvm)
}

tasks.named<ProcessResources>("processTestResources") {
    from(rootProject.file("profiler/experiments/hotspot-agentless/src/ObservedWorkload.java")) {
        into("hotspot")
    }
}

val installedDistributionTestClasses =
    listOf(
        "io.mazewall.profiler.tierE.tools.TierEInstalledLauncherTest",
        "io.mazewall.profiler.tierE.daemon.TierETargetHelperTest",
    )

fun Test.configureHotSpotObservedEnvironment() {
    val observedHotSpotAcceptance = providers.environmentVariable("MW_HOTSPOT_OBSERVED_ACCEPTANCE").orElse("").get() == "true"
    inputs.property("observedHotSpotAcceptance", observedHotSpotAcceptance)
    outputs.upToDateWhen { !observedHotSpotAcceptance }
    outputs.cacheIf { !observedHotSpotAcceptance }
    for (name in listOf("MW_HOTSPOT_OBSERVED_ACCEPTANCE", "MW_HOTSPOT_OBSERVED_JAVA", "MW_HOTSPOT_ASSET_TEST_DIR")) {
        environment(name, providers.environmentVariable(name).orElse("").get())
    }
}

tasks.test {
    configureHotSpotObservedEnvironment()
    filter {
        installedDistributionTestClasses.forEach { excludeTestsMatching(it) }
    }
}

val installedDistributionTest =
    tasks.register<Test>("installedDistributionTest") {
        description = "Runs profiler tests that exercise the installed tier-e-daemon distribution."
        group = "verification"
        testClassesDirs = sourceSets["test"].output.classesDirs
        classpath = sourceSets["test"].runtimeClasspath
        dependsOn("installDist")
        inputs
            .dir(layout.buildDirectory.dir("install/tier-e-daemon"))
            .withPropertyName("installedTierEDistribution")
            .withPathSensitivity(PathSensitivity.RELATIVE)
        useJUnitPlatform()
        configureHotSpotObservedEnvironment()
        filter {
            installedDistributionTestClasses.forEach { includeTestsMatching(it) }
        }
    }

tasks.named("unitCheck") {
    dependsOn(installedDistributionTest)
}

dependencies {
    api(project(":platform"))
    api(project(":enforcer"))
    implementation(libs.kotlinxSerialization)
    implementation(libs.kotlinxCoroutines)

    testImplementation(kotlin("test"))
    testImplementation(libs.junit.jupiter.api)
    testImplementation(libs.junit.jupiter.params)
    testImplementation(libs.archunit.junit5)
    testImplementation(libs.kotest.assertions)
    testImplementation(libs.kotest.runner)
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
    junit5PluginVersion.set("1.2.1")
    targetClasses.set(
        setOf(
            "io.mazewall.profiler.compiler.BobCompiler*",
            "io.mazewall.profiler.internal.engine.SyscallPathResolver*",
            "io.mazewall.profiler.internal.engine.ProfilerSessionMachine*",
            "io.mazewall.profiler.api.ProfilingCoverage*",
            "io.mazewall.profiler.api.BillOfBehavior*",
            "io.mazewall.profiler.tierE.daemon.ControlProtocol*",
        ),
    )

    excludedClasses.set(
        setOf(
            "io.mazewall.profiler.internal.ProfilerDaemon*",
            "io.mazewall.profiler.engine.ProfilerTransport*",
            "io.mazewall.profiler.StraceProfiler*",
            "io.mazewall.profiler.ebpf.*",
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
            "io.mazewall.profiler.tierE.daemon.ControlProtocolTest",
        ),
    )

    timeoutConstInMillis.set(2000)
    timeoutFactor.set(BigDecimal.valueOf(1.25))

    // Host-unit floor for profile-evidence and policy-compilation behavior.
    coverageThreshold.set(93)
    mutationThreshold.set(65)
    testStrengthThreshold.set(75)
}

apply(from = rootProject.file("gradle/pitest-limits.gradle"))
