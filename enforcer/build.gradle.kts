import io.mazewall.build.ConfinedFixtureClasspathArgumentProvider
import io.mazewall.build.ConfinedLaneFingerprintTask
import io.mazewall.build.FocusedTestTasks
import io.mazewall.build.KernelEnvironmentFingerprint
import io.mazewall.build.MapFilesAccessCheckAction
import io.mazewall.build.configureJpmsModule
import io.mazewall.build.grantFriendAccess
import io.mazewall.build.resolveKernelLane
import org.gradle.api.specs.Specs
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
    abiValidation()
}

configureJpmsModule("io.mazewall.enforcer")

sourceSets {
    create("integrationTest") {
        kotlin.exclude("**/CetExploitDemoTest.kt")
        compileClasspath += main.get().output + test.get().output
        runtimeClasspath += main.get().output + test.get().output
    }
    create("freshJvmTest") {
        compileClasspath += main.get().output + test.get().output + sourceSets["integrationTest"].output
        runtimeClasspath += main.get().output + test.get().output + sourceSets["integrationTest"].output
    }
    create("confinedIntegrationTest") {
        compileClasspath += main.get().output + test.get().output + sourceSets["integrationTest"].output
        runtimeClasspath += main.get().output + test.get().output + sourceSets["integrationTest"].output
    }
}

val kotlinExtension = extensions.getByType<org.jetbrains.kotlin.gradle.dsl.KotlinJvmProjectExtension>()
val kotlinCompilations = kotlinExtension.target.compilations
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
for (suite in listOf("integrationTest", "freshJvmTest", "confinedIntegrationTest")) {
    kotlinCompilations.named(suite) {
        associateWith(kotlinCompilations.getByName("main"))
        associateWith(kotlinCompilations.getByName("test"))
        if (suite != "integrationTest") {
            associateWith(kotlinCompilations.getByName("integrationTest"))
        }
    }
    configurations.named("${suite}Implementation") {
        extendsFrom(configurations.testImplementation.get())
    }
    configurations.named("${suite}RuntimeOnly") {
        extendsFrom(configurations.testRuntimeOnly.get())
    }
}
grantFriendAccess(
    setOf("main", "test", "integrationTest", "freshJvmTest", "confinedIntegrationTest"),
    ":platform",
)
grantFriendAccess(
    setOf("test", "integrationTest", "freshJvmTest", "confinedIntegrationTest"),
    ":test-support:shared",
    ":test-support:native-fixtures",
    ":test-support:enforcer-fixtures",
)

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
        layout.projectDirectory.file("build.gradle.kts"),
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
            "io.mazewall.enforcer.internal.seccomp.BpfFilter*",
            "io.mazewall.enforcer.api.SbobParser*",
            "io.mazewall.enforcer.engine.FilterInstallationPlanner*",
            "io.mazewall.enforcer.api.PolicyDefinition*",
            "io.mazewall.enforcer.internal.supervisor.SupervisorNotificationMachine*",
            "io.mazewall.enforcer.state.ContainmentStateRegistry*",
        ),
    )

    // Only run unit tests (fast, no kernel interaction)
    // EXCLUDE property-based tests (like PolicyCombinePropertyTest) from mutation testing.
    // PBTs run hundreds of iterations per mutant, causing combinatorial explosion and minion timeouts.
    targetTests.set(
        setOf(
            "io.mazewall.enforcer.api.PolicyTest",
            "io.mazewall.seccomp.BpfFilterTest",
            "io.mazewall.enforcer.api.SbobParserTest",
            "io.mazewall.enforcer.FilterInstallationPlannerTest",
            "io.mazewall.enforcer.internal.supervisor.SupervisorNotificationMachineTest",
            "io.mazewall.enforcer.ContainmentStateRegistryTest",
        ),
    )

    timeoutConstInMillis.set(2000)
    timeoutFactor.set(BigDecimal.valueOf(1.25))

    // These are host-unit floors for the deterministic security-policy slice above.
    // They are intentionally not a substitute for kernelCheck's native contracts.
    coverageThreshold.set(89)
    mutationThreshold.set(61)
    testStrengthThreshold.set(76)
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
        inputs.files(
            managedT4FixtureFiles,
            tasks.named<Jar>("jar").flatMap { it.archiveFile },
            managedLayoutFixtureJar.flatMap { it.archiveFile },
            configurations.runtimeClasspath,
        )
        doFirst {
            val expected = providers.gradleProperty("mazewallT4Expected").orNull ?: error("fixture expectation manifest required")
            val agent = providers.gradleProperty("mazewallT4Agent").orNull ?: error("fixture agent path required")
            val vmArguments = providers.gradleProperty("mazewallT4VmArguments").orNull ?: error("fixture VM argument manifest required")
            val runtime = configurations.runtimeClasspath.get().files

            fun dependency(pattern: Regex) =
                runtime.singleOrNull { pattern.matches(it.name) }?.canonicalPath
                    ?: error("Expected exactly one runtime dependency matching ${pattern.pattern}")
            val ordered =
                listOf(
                    managedT4FixtureFiles.singleFile.canonicalPath,
                    tasks
                        .named<Jar>("jar")
                        .get()
                        .archiveFile
                        .get()
                        .asFile.canonicalPath,
                    dependency(Regex("""^kotlin-stdlib-[0-9].*\.jar$""")),
                    dependency(Regex("""^kotlinx-serialization-core-jvm-[0-9].*\.jar$""")),
                    dependency(Regex("""^kotlinx-serialization-json-jvm-[0-9].*\.jar$""")),
                    dependency(Regex("""^annotations-[0-9].*\.jar$""")),
                    managedLayoutFixtureJar
                        .get()
                        .archiveFile
                        .get()
                        .asFile.canonicalPath,
                )
            systemProperty("mazewall.managed.t4.fixture.classpath", ordered.joinToString(File.pathSeparator))
            systemProperty("mazewall.managed.t4.fixture.expected", file(expected).canonicalPath)
            systemProperty("mazewall.managed.t4.fixture.agent", file(agent).canonicalPath)
            systemProperty("mazewall.managed.t4.fixture.vmArguments", file(vmArguments).canonicalPath)
            providers.gradleProperty("mazewallT4SupportManifest").orNull?.let {
                systemProperty("mazewall.managed.t4.fixture.supportManifest", file(it).canonicalPath)
            }
            providers.gradleProperty("mazewallT4ApplicationRoot").orNull?.let {
                systemProperty("mazewall.managed.t4.fixture.applicationRoot", file(it).canonicalPath)
            }
        }
    }
}
