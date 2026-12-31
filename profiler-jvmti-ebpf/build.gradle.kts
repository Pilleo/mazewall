import dev.mazewall.build.ConformanceFixturesArgumentProvider
import dev.mazewall.build.FocusedTestTasks
import dev.mazewall.build.GenerateInvocationStateBtf
import dev.mazewall.build.StackSlotNativeArgumentProvider
import dev.mazewall.build.grantFriendAccess
import org.gradle.api.artifacts.component.ProjectComponentIdentifier
import org.gradle.language.jvm.tasks.ProcessResources

plugins {
    id("mazewall.quality-conventions")
    application
    alias(libs.plugins.kotlinPluginSerialization)
}

kotlin {
    jvmToolchain(25)
}

application {
    mainClass.set("dev.mazewall.profiler.jvmtiebpf.daemon.JvmtiEbpfDaemonMain")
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
        clangVersion.set(providers.of(dev.mazewall.build.ClangVersionValueSource::class.java) {})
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
val stackSlotAgentInput =
    configurations.create("stackSlotAgentInput") {
        isCanBeConsumed = false
        isCanBeResolved = true
        resolutionStrategy.deactivateDependencyLocking()
    }

dependencies {
    implementation(project(":platform"))
    implementation(project(":enforcer"))
    implementation(project(":profiler"))
    implementation(libs.kotlinxSerialization)
    implementation(libs.kotlinxCoroutines)
    compileOnly(libs.jetbrains.annotations)

    "toolingImplementation"(project(":test-support:containers"))

    testImplementation(project(path = ":profiler", configuration = "toolingRuntimeElements"))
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

    conformanceWorkloadInput(project(path = ":test-support:enforcer-fixtures", configuration = "conformanceWorkloadElements"))
    conformanceRetransformAgentInput(project(path = ":test-support:enforcer-fixtures", configuration = "conformanceRetransformAgentElements"))
    stackSlotAgentInput(project(path = ":profiler", configuration = "stackSlotNativeElements"))
}

fun Test.attachConformanceFixtures(requiredFlavoursValue: String? = null) {
    jvmArgumentProviders.add(
        objects.newInstance(ConformanceFixturesArgumentProvider::class.java).apply {
            workloadJar.from(conformanceWorkloadInput)
            retransformAgentJar.from(conformanceRetransformAgentInput)
            requiredFlavoursValue?.let { requiredFlavours.set(it) }
            providers.systemProperty("mazewall.conformance.matrixOut").orNull?.let { matrixOut.set(it) }
        },
    )
    jvmArgumentProviders.add(
        objects.newInstance(StackSlotNativeArgumentProvider::class.java).apply {
            stackSlotAgent.set(layout.file(stackSlotAgentInput.elements.map { it.single().asFile }))
        },
    )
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
        mainClass.set("dev.mazewall.profiler.jvmtiebpf.tools.JvmtiEbpfToolsMainKt")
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
        mainClass.set("dev.mazewall.profiler.jvmtiebpf.daemon.JvmtiEbpfTargetHelperKt")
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
        attachConformanceFixtures()
    }

fun Test.configureJvmtiEbpfFreshJvmLane() {
    configureJvmtiEbpfSuite("freshJvmTest")
    description = "JVMTI-eBPF Stack Profiler kernel tests that install seccomp/USER_NOTIF on the worker JVM"
    forkEvery = 1
    outputs.cacheIf { false }
    attachConformanceFixtures()
}

val freshJvmTest =
    tasks.register<Test>("freshJvmTest") {
        configureJvmtiEbpfFreshJvmLane()
        mustRunAfter(integrationTest)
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
    providers.systemProperty("tier.e.testFaultsAgent").orNull?.let { systemProperty("tier.e.testFaultsAgent", it) }
    providers.systemProperty("tier.e.agentTestClasses").orNull?.let { systemProperty("tier.e.agentTestClasses", it) }
    providers.systemProperty("tier.e.nativeTestsRequired").orNull?.let { systemProperty("tier.e.nativeTestsRequired", it) }
    providers.systemProperty("tier.e.workloadClasspath").orNull?.let { systemProperty("tier.e.workloadClasspath", it) }
    providers.systemProperty("tier.e.stackSlotAgent").orNull?.let { systemProperty("tier.e.stackSlotAgent", it) }
    providers.systemProperty("tier.e.stackSlotAgentRequired").orNull?.let { systemProperty("tier.e.stackSlotAgentRequired", it) }
    providers.systemProperty("tier.e.rootfulRequired").orNull?.let { systemProperty("tier.e.rootfulRequired", it) }
}

tasks.check {
    dependsOn(integrationTest, freshJvmTest)
}

val installedDistributionTestClasses =
    listOf(
        "dev.mazewall.profiler.jvmtiebpf.tools.TierEInstalledLauncherTest",
        "dev.mazewall.profiler.jvmtiebpf.daemon.JvmtiEbpfTargetHelperTest",
    )

tasks.test {
    attachConformanceFixtures()
    filter {
        installedDistributionTestClasses.forEach { excludeTestsMatching(it) }
    }
}

tasks.register<Test>("conformanceDifferentialTest") {
    description = "Runs ProfilerFlavourDifferentialTest in a single JVM with requiredFlavours enforcement."
    group = "verification"
    testClassesDirs = sourceSets["test"].output.classesDirs
    classpath = sourceSets["test"].runtimeClasspath
    forkEvery = 0
    maxParallelForks = 1
    outputs.cacheIf { false }
    useJUnitPlatform()
    attachConformanceFixtures(requiredFlavoursValue = "jvmti_only,arch_b_stack_slot")
    filter {
        includeTestsMatching("dev.mazewall.profiler.jvmtiebpf.ProfilerFlavourDifferentialTest")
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
