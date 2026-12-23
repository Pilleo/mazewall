import io.mazewall.build.ConfinedFixtureClasspathArgumentProvider
import io.mazewall.build.ConfinedLaneFingerprintTask
import io.mazewall.build.FocusedTestTasks
import io.mazewall.build.KernelEnvironmentFingerprint
import io.mazewall.build.ManagedT4FixtureArgumentProvider
import io.mazewall.build.MapFilesAccessCheckAction
import io.mazewall.build.configureJpmsModule
import io.mazewall.build.registerKernelSourceSet
import io.mazewall.build.resolveKernelLane
import org.gradle.api.specs.Specs
import org.gradle.api.tasks.PathSensitivity
import java.io.File
import java.math.BigDecimal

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
                byNames.addAll(
                    "io.mazewall.enforcer.internal.**",
                    "io.mazewall.enforcer.subprocess.**",
                    "io.mazewall.ffi.enforcer.**",
                    "io.mazewall.landlock.**",
                    "io.mazewall.seccomp.**",
                )
            }
        }
    }
}

configureJpmsModule("io.mazewall.enforcer")

registerKernelSourceSet("integrationTest") {
    kotlin.exclude("**/CetExploitDemoTest.kt")
}
registerKernelSourceSet("freshJvmTest", extraSourceSets = listOf("test", "integrationTest"))
registerKernelSourceSet("confinedIntegrationTest", extraSourceSets = emptyList())

val resolvedPlatformJar =
    configurations.runtimeClasspath
        .get()
        .incoming
        .artifactView {
            attributes.attribute(
                org.gradle.api.attributes.LibraryElements.LIBRARY_ELEMENTS_ATTRIBUTE,
                objects.named(org.gradle.api.attributes.LibraryElements.JAR),
            )
            componentFilter { id ->
                id is org.gradle.api.artifacts.component.ProjectComponentIdentifier && id.projectPath == ":platform"
            }
        }.files

val compileVulnerableRop =
    tasks.register<Exec>("compileVulnerableRop") {
        group = "build"
        description = "Compiles the vulnerable C library for CET testing"
        onlyIf("CET C fixture requires Linux x86_64") {
            System.getProperty("os.name") == "Linux" && System.getProperty("os.arch") in setOf("amd64", "x86_64")
        }
        inputs
            .files(
                rootProject.file("scripts/run_cet_demo.sh"),
                rootProject.file("scripts/cet_fixture_fingerprint.sh"),
                rootProject.file("enforcer/src/test/c/libvulnerable_rop.c"),
            ).withPathSensitivity(PathSensitivity.RELATIVE)
        val compilerFingerprint =
            providers
                .exec {
                    commandLine("bash", rootProject.file("scripts/cet_fixture_fingerprint.sh"))
                }.standardOutput.asText
                .map { it.trim() }
        inputs.property("localCompilerFingerprint", compilerFingerprint)
        outputs.file(layout.buildDirectory.file("native/libvulnerable_rop.so"))
        // Local up-to-date reuse only; a native library is not portable cached test evidence.
        outputs.cacheIf { false }
        commandLine("bash", "$rootDir/scripts/run_cet_demo.sh")
    }

val cliTestFilterArgs =
    gradle.startParameter.taskRequests
        .flatMap { it.args }
val hasCliTestsFilter = cliTestFilterArgs.any { it == "--tests" || it.startsWith("--tests=") }
val targetingCanonicalKernel =
    cliTestFilterArgs.any {
        it in setOf("integrationTest", ":enforcer:integrationTest", "freshJvmTest", ":enforcer:freshJvmTest", "confinedIntegrationTest", ":enforcer:confinedIntegrationTest")
    }
if (targetingCanonicalKernel && hasCliTestsFilter) {
    logger.warn(
        "[FILTER HINT] Filtered runs on canonical kernel tasks discard local UP-TO-DATE state. " +
            "Use :enforcer:integrationTestFocused / :enforcer:freshJvmTestFocused with --tests.",
    )
}

val mazewallKernelLane = resolveKernelLane()

fun Test.configureEnforcerSuite(suiteName: String) {
    val suite = sourceSets[suiteName]
    group = "verification"
    testClassesDirs = suite.output.classesDirs
    classpath = suite.runtimeClasspath
    if (System.getProperty("debug.disableSelfVerify") == "true") {
        jvmArgs("-Ddebug.disableSelfVerify=true")
    }
    if (System.getProperty("debug.enableSelfVerify") == "true") {
        jvmArgs("-Dio.mazewall.selfVerify=true")
    }
    // Temporary scoped opt-out for pre-existing :enforcer integration test pipe-stream GC rescues tracked in:
    // docs/internals/backlog/issue-20261223-013821-430-close-pre-existing-test-fixture-leaks-in-enforcer-test.md
    systemProperty("mazewall.leakAudit.gcRescues", "false")
}

tasks.register<ConfinedLaneFingerprintTask>("confinedLaneFingerprint") {
    description = "Writes a SHA-256 fingerprint of CONFINED kernel lane inputs for local hook reuse."
    group = "verification"
    testRuntimeClasspath.from(sourceSets["confinedIntegrationTest"].runtimeClasspath)
    rootDirectory.set(rootProject.layout.projectDirectory)
    laneInputs.from(
        rootProject.file("scripts/run_confined_helper_tests.sh"),
        rootProject.file("scripts/confined_build_lane.sh"),
        rootProject.file("scripts/verify_confined_helper_results.py"),
        rootProject.file("scripts/capture_confined_build_log.py"),
        rootProject.file("infra/dev/Containerfile"),
        rootProject.file("infra/dev/Containerfile.confined"),
        rootProject.file("scripts/confined_ci_image.sh"),
        rootProject.file("infra/dev/confined-helper-seccomp.json"),
        rootProject.file("gradle/wrapper/gradle-wrapper.properties"),
        layout.projectDirectory.file("src/confinedIntegrationTest/resources/fixture/Operation.java"),
    )
    kernelEnvironment.set(providers.of(KernelEnvironmentFingerprint::class.java) {})
    fingerprintFile.set(layout.buildDirectory.file("confined-lane/fingerprint.txt"))
}

val isCi =
    providers.environmentVariable("CI").orNull.equals("true", ignoreCase = true) ||
        providers.environmentVariable("GITHUB_ACTIONS").orNull.equals("true", ignoreCase = true)

fun Test.configureBaselineLane() {
    configureEnforcerSuite("integrationTest")
    inputs.property("mazewallKernelLane", mazewallKernelLane)
    if (mazewallKernelLane == "ALL") {
        doFirst(MapFilesAccessCheckAction())
    }
    description = "Kernel tests that do not install on the JUnit worker JVM"
    forkEvery = 0
    maxParallelForks =
        io.mazewall.build.BuildPolicy
            .adaptiveFreshJvmForks(
                isCi,
                Runtime.getRuntime().availableProcessors(),
                io.mazewall.build.BuildPolicy
                    .hostMemoryGiB(),
            )
}

fun Test.configureFreshJvmLane() {
    configureEnforcerSuite("freshJvmTest")
    inputs.property("mazewallKernelLane", mazewallKernelLane)
    description = "Kernel tests that install seccomp/USER_NOTIF on the worker JVM"
    forkEvery = 1
    // Process-wide supervisor daemons intentionally live for the forked JVM's lifetime in freshJvmTest.
    systemProperty("mazewall.leakAudit", "false")
}

val integrationTest =
    tasks.register<Test>("integrationTest") {
        configureBaselineLane()
    }

val freshJvmTest =
    tasks.register<Test>("freshJvmTest") {
        configureFreshJvmLane()
        mustRunAfter(integrationTest)
    }

val compileConfinedOperationFixture =
    tasks.register<JavaCompile>("compileConfinedOperationFixture") {
        source(layout.projectDirectory.file("src/confinedIntegrationTest/resources/fixture/Operation.java"))
        classpath = files()
        destinationDirectory.set(layout.buildDirectory.dir("classes/java/confinedOperationFixture"))
        options.release.set(io.mazewall.build.BuildPolicy.RELEASE_VERSION)
        javaCompiler.set(
            javaToolchains.compilerFor {
                languageVersion.set(JavaLanguageVersion.of(io.mazewall.build.BuildPolicy.TOOLCHAIN_VERSION))
            },
        )
    }

val confinedOperationFixtureJar =
    tasks.register<Jar>("confinedOperationFixtureJar") {
        dependsOn(compileConfinedOperationFixture)
        archiveClassifier.set("confined-operation-fixture")
        from(compileConfinedOperationFixture.flatMap { it.destinationDirectory })
    }

val confinedChildEffectsFixtureJar =
    tasks.register<Jar>("confinedChildEffectsFixtureJar") {
        dependsOn(tasks.named("compileConfinedIntegrationTestKotlin"))
        archiveClassifier.set("confined-child-effects-fixture")
        from(sourceSets["confinedIntegrationTest"].output.classesDirs)
    }

tasks.register<Test>("confinedIntegrationTest") {
    configureEnforcerSuite("confinedIntegrationTest")
    description = "Confined-helper kernel tests executed inside the dedicated CAP_CHECKPOINT_RESTORE container"
    dependsOn(tasks.named("jar"), confinedChildEffectsFixtureJar, confinedOperationFixtureJar)
    inputs.property("mazewallKernelLane", mazewallKernelLane)
    inputs
        .files(
            rootProject.file("infra/dev/confined-helper-seccomp.json"),
            rootProject.file("infra/dev/Containerfile.confined"),
            rootProject.file("scripts/run_confined_helper_tests.sh"),
        ).withPropertyName("confinedContainerPolicy")
        .withPathSensitivity(PathSensitivity.RELATIVE)
    doFirst(MapFilesAccessCheckAction())
    forkEvery = 0
    maxParallelForks = if (Runtime.getRuntime().availableProcessors() >= 4) 2 else 1
    jvmArgumentProviders.add(
        objects.newInstance(ConfinedFixtureClasspathArgumentProvider::class.java).also { fixtureArgs ->
            fixtureArgs.platformJar.from(resolvedPlatformJar)
            fixtureArgs.enforcerJar.set(tasks.named<Jar>("jar").flatMap { it.archiveFile })
            fixtureArgs.childEffectsFixtureJar.set(confinedChildEffectsFixtureJar.flatMap { it.archiveFile })
            fixtureArgs.operationFixtureJar.set(confinedOperationFixtureJar.flatMap { it.archiveFile })
            fixtureArgs.runtimeFiles.from(configurations.named("confinedIntegrationTestRuntimeClasspath"))
        },
    )
    mustRunAfter(freshJvmTest)
}

if (FocusedTestTasks.requested(gradle.startParameter)) {
    val integrationTestFocused =
        tasks.register<Test>("integrationTestFocused") {
            configureBaselineLane()
        }
    tasks.register<Test>("freshJvmTestFocused") {
        configureFreshJvmLane()
        mustRunAfter(integrationTestFocused)
    }
}

dependencies {
    api(project(":platform"))
    api(project(":sbob:schema"))
    compileOnly(libs.jetbrains.annotations)
    compileOnly(libs.kotlinxCoroutines)
    api(libs.kotlinxSerialization)
    testImplementation(project(":test-support:shared"))
    testImplementation(project(":test-support:native-fixtures"))
    testImplementation(project(":test-support:enforcer-fixtures"))
    testImplementation(kotlin("test"))
    testImplementation(libs.junit.jupiter.api)
    testImplementation(libs.junit.jupiter.params)
    testImplementation(libs.archunit.junit6)
    testImplementation(libs.kotest.property)
    testImplementation(libs.kotlinxCoroutines)
    testImplementation(libs.lincheck)
    testImplementation(libs.jazzer.junit) {
        exclude(group = "org.junit.jupiter")
        exclude(group = "org.junit.platform")
    }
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
    // Core security logic must have high mutation coverage
    targetClasses.set(
        setOf(
            "io.mazewall.enforcer.api.Policy",
            "io.mazewall.enforcer.api.Policy\$*",
            "io.mazewall.enforcer.api.PolicyKt",
            "io.mazewall.enforcer.api.PolicyArgumentRules*",
            "io.mazewall.enforcer.internal.seccomp.BpfFilter*",
            "io.mazewall.seccomp.SyscallInspector*",
            "io.mazewall.seccomp.ThreadCloneInspector*",
            "io.mazewall.seccomp.MmapExecInspector*",
            "io.mazewall.seccomp.UnsafePrctlInspector*",
            "io.mazewall.seccomp.Clone3Inspector*",
            "io.mazewall.seccomp.SocketAddressFamilyInspector*",
            "io.mazewall.seccomp.SeccompMonotonicInspector*",
            "io.mazewall.seccomp.PureJavaBpfEngine*",
            "io.mazewall.enforcer.api.SbobParser*",
            "io.mazewall.enforcer.engine.FilterInstallationPlanner*",
            "io.mazewall.enforcer.api.PolicyDefinition*",
            "io.mazewall.enforcer.internal.supervisor.SupervisorNotificationMachine*",
            "io.mazewall.enforcer.state.ContainmentStateRegistry*",
            "io.mazewall.landlock.LandlockRules*",
            "io.mazewall.seccomp.SubprocessSeccompComposer*",
            "io.mazewall.seccomp.SeccompComposerPrimitives*",
            "io.mazewall.enforcer.state.ContainerState*",
            "io.mazewall.enforcer.api.PolicyBuilder*",
            "io.mazewall.seccomp.ProcessFilterInstaller*",
            "io.mazewall.landlock.SubprocessLandlockComposer*",
            "io.mazewall.landlock.LandlockWriteAllowlist*",
            "io.mazewall.seccomp.SealedSpawnerSeccompComposer*",
        ),
    )

    // Only run unit tests (fast, no kernel interaction)
    // EXCLUDE property-based tests (like PolicyCombinePropertyTest) from mutation testing.
    // PBTs run hundreds of iterations per mutant, causing combinatorial explosion and minion timeouts.
    targetTests.set(
        setOf(
            "io.mazewall.enforcer.api.PolicyTest",
            "io.mazewall.seccomp.BpfFilterTest",
            "io.mazewall.seccomp.BpfSymbolicDifferentialTest",
            "io.mazewall.seccomp.PureJavaBpfEngineDowncallTest",
            "io.mazewall.enforcer.api.SbobParserTest",
            "io.mazewall.enforcer.api.SbobProjectorTest",
            "io.mazewall.enforcer.FilterInstallationPlannerTest",
            "io.mazewall.enforcer.internal.supervisor.SupervisorNotificationMachineTest",
            "io.mazewall.enforcer.ContainmentStateRegistryTest",
            "io.mazewall.landlock.LandlockAbiMatrixTest",
            "io.mazewall.landlock.LandlockWriteAllowlistTest",
            "io.mazewall.landlock.LandlockExceptionSafetyTest",
            "io.mazewall.seccomp.SubprocessSeccompComposerTest",
            "io.mazewall.enforcer.ContainerStateTest",
            "io.mazewall.enforcer.api.PolicyBuilderContractTest",
            "io.mazewall.seccomp.ProcessFilterInstallerTest",
            "io.mazewall.landlock.LandlockFailureModeTest",
            "io.mazewall.landlock.LandlockApplyResultTest",
            "io.mazewall.landlock.SubprocessLandlockComposerTest",
            "io.mazewall.landlock.CapturedLandlockBackendTest",
            "io.mazewall.seccomp.SealedSpawnerSeccompComposerTest",
            "io.mazewall.enforcer.PolicyFieldDifferentialWitnessTest",
            "io.mazewall.seccomp.StackedFilterDifferentialOracleTest",
        ),
    )

    timeoutConstInMillis.set(2000)
    timeoutFactor.set(BigDecimal.valueOf(1.25))

    // These are host-unit floors for the deterministic security-policy slice above.
    // They are intentionally not a substitute for kernelCheck's native contracts.
    coverageThreshold.set(89)
    mutationThreshold.set(68)
    testStrengthThreshold.set(79)
}

// Narrow, test-owned final-JAR component fixture; no test classes or helper copies enter production archives.
val managedLayoutFixtureJar =
    tasks.register<Jar>("managedLayoutFixtureJar") {
        dependsOn(tasks.named("testClasses"))
        archiveClassifier.set("managed-layout-fixture")
        from(sourceSets.test.get().output) {
            include("io/mazewall/ffi/internal/OwnedStackScopingPackagedFixture*.class")
            include("io/mazewall/ffi/internal/OwnedStackScopingPackagedWorkload.class")
            include("io/mazewall/ffi/internal/OwnedStackScopingPackagedBridge*.class")
        }
    }

tasks.named<Test>("test") {
    jvmArgs(
        "--add-opens=java.base/java.lang=ALL-UNNAMED",
        "--add-opens=java.base/java.util=ALL-UNNAMED",
        "-XX:+EnableDynamicAgentLoading",
        "-XX:-UseCompactObjectHeaders",
    )
    val probeParallelism =
        providers
            .gradleProperty("mazewall.test.probeParallelism")
            .orNull
            ?.toInt()
            ?: io.mazewall.build.BuildPolicy
                .adaptiveProbeParallelism(isCi, Runtime.getRuntime().availableProcessors())
    systemProperty("junit.jupiter.execution.parallel.enabled", "true")
    systemProperty("junit.jupiter.execution.parallel.mode.default", "same_thread")
    systemProperty("junit.jupiter.execution.parallel.mode.classes.default", "same_thread")
    systemProperty("junit.jupiter.execution.parallel.config.strategy", "fixed")
    // Temporary scoped opt-out for pre-existing :enforcer:test fixture leaks tracked in:
    // docs/internals/backlog/issue-20261223-013821-430-close-pre-existing-test-fixture-leaks-in-enforcer-test.md
    // NativeArena, NativeMapping, and descendant-process leak checks remain hard-fail here and all 6 gates stay hard-fail in other modules.
    systemProperty("mazewall.leakAudit.threads", "false")
    systemProperty("mazewall.leakAudit.fds", "false")
    systemProperty("mazewall.leakAudit.gcRescues", "false")
    jvmArgumentProviders.add(
        objects.newInstance(io.mazewall.build.ProbeParallelismArgumentProvider::class.java).also {
            it.parallelism.set(probeParallelism)
        },
    )
    filter {
        excludeTestsMatching("io.mazewall.ffi.internal.OwnedStackScopingPackagedAccessTest.managed t4 fixture proves checked original native ownership")
        excludeTestsMatching("io.mazewall.ffi.internal.OwnedStackScopingPackagedAccessTest.managed t4 fixture rejects invalid actual associations")
        excludeTestsMatching("io.mazewall.ffi.internal.OwnedStackScopingPackagedAccessTest.managed t4 fixture rejects duplicate nested helper class")
        excludeTestsMatching("io.mazewall.ffi.internal.OwnedStackScopingPackagedAccessTest.managed t4 fixture preserves checked helper history retirement")
    }
    dependsOn(tasks.named("jar"), managedLayoutFixtureJar)
    inputs
        .dir(rootProject.layout.projectDirectory.dir("profiler/jvm-enricher/internal/merge/testdata"))
        .withPropertyName("jvmEnricherSbobGoldenFixtures")
        .withPathSensitivity(PathSensitivity.RELATIVE)
    jvmArgumentProviders.add(
        objects.newInstance(io.mazewall.build.ManagedFixtureClasspathArgumentProvider::class.java).also { fixtureArgs ->
            fixtureArgs.platformJar.from(resolvedPlatformJar)
            fixtureArgs.enforcerJar.set(tasks.named<Jar>("jar").flatMap { it.archiveFile })
            fixtureArgs.fixtureJar.set(managedLayoutFixtureJar.flatMap { it.archiveFile })
            fixtureArgs.runtimeFiles.from(configurations.runtimeClasspath)
        },
    )
}

// Explicit fixture-only task. It is not wired into test, check, or production classpaths.
val managedT4FixtureEnabled =
    when (val value = providers.gradleProperty("mazewallManagedT4Fixture").orNull) {
        null, "false" -> false
        "true" -> true
        else -> error("mazewallManagedT4Fixture must be true or false; got '$value'")
    }

if (managedT4FixtureEnabled) {
    val managedT4PlatformFixture =
        configurations.create("managedT4PlatformFixture") {
            isCanBeConsumed = false
            isCanBeResolved = true
            isTransitive = false
            resolutionStrategy.deactivateDependencyLocking()
        }
    dependencies {
        add("managedT4PlatformFixture", project(mapOf("path" to ":platform", "configuration" to "managedT4FixtureElements")))
    }
    val managedT4FixtureFiles: FileCollection = files(managedT4PlatformFixture)
    val projectRootDir = layout.projectDirectory.asFile

    fun resolveT4Property(name: String): Provider<String> =
        providers.gradleProperty(name).map { raw ->
            projectRootDir
                .toPath()
                .resolve(raw)
                .toFile()
                .canonicalPath
        }

    val managedLayoutFixtureJarFile = managedLayoutFixtureJar.flatMap { it.archiveFile }

    tasks.register<Test>("managedT4FixtureTest") {
        group = "verification"
        description = "Runs the separately authorized synthetic managed t4 native fixture."
        dependsOn(tasks.named("testClasses"), tasks.named("jar"), managedLayoutFixtureJar)
        testClassesDirs = sourceSets["test"].output.classesDirs
        classpath = sourceSets["test"].runtimeClasspath
        filter {
            includeTestsMatching("io.mazewall.ffi.internal.OwnedStackScopingPackagedAccessTest.managed t4 fixture proves checked original native ownership")
            includeTestsMatching("io.mazewall.ffi.internal.OwnedStackScopingPackagedAccessTest.managed t4 fixture rejects invalid actual associations")
            includeTestsMatching("io.mazewall.ffi.internal.OwnedStackScopingPackagedAccessTest.managed t4 fixture rejects duplicate nested helper class")
            includeTestsMatching("io.mazewall.ffi.internal.OwnedStackScopingPackagedAccessTest.managed t4 fixture preserves checked helper history retirement")
        }
        jvmArgumentProviders.add(
            objects.newInstance(ManagedT4FixtureArgumentProvider::class.java).apply {
                fixtureFiles.from(managedT4FixtureFiles)
                enforcerJar.set(tasks.named<Jar>("jar").flatMap { it.archiveFile })
                managedLayoutFixtureJar.set(managedLayoutFixtureJarFile)
                runtimeFiles.from(configurations.named("runtimeClasspath"))
                expectedPath.set(resolveT4Property("mazewallT4Expected"))
                agentPath.set(resolveT4Property("mazewallT4Agent"))
                vmArgumentsPath.set(resolveT4Property("mazewallT4VmArguments"))
                supportManifestPath.set(resolveT4Property("mazewallT4SupportManifest"))
                applicationRootPath.set(resolveT4Property("mazewallT4ApplicationRoot"))
            },
        )
    }
}
