import org.gradle.api.specs.Specs
import java.io.File
import java.math.BigDecimal

plugins {
    id("mazewall.quality-conventions")
    id("info.solidsoft.pitest")
    alias(libs.plugins.kotlinPluginSerialization)
}

kotlin {
    jvmToolchain(25)
    explicitApi()
    @OptIn(org.jetbrains.kotlin.gradle.dsl.abi.ExperimentalAbiValidation::class)
    abiValidation()
}

sourceSets {
    create("integrationTest") {
        kotlin.exclude("**/CetExploitDemoTest.kt")
        compileClasspath += main.get().output + test.get().output
        runtimeClasspath += main.get().output + test.get().output
    }
}

// Associate integration tests with main and test to allow accessing internal members and test utilities
val kotlinExtension = extensions.getByType<org.jetbrains.kotlin.gradle.dsl.KotlinJvmProjectExtension>()
val kotlinCompilations = kotlinExtension.target.compilations
val platformJar = project(":platform").tasks.named<Jar>("jar").flatMap { it.archiveFile }
kotlinCompilations.matching { it.name in setOf("main", "test", "integrationTest") }.configureEach {
    compileTaskProvider.configure {
        dependsOn(platformJar)
        (this as org.jetbrains.kotlin.gradle.tasks.BaseKotlinCompile).friendPaths.from(platformJar)
    }
}
kotlinCompilations.named("integrationTest") {
    associateWith(kotlinCompilations.getByName("main"))
    associateWith(kotlinCompilations.getByName("test"))
}

configurations.named("integrationTestImplementation") {
    extendsFrom(configurations.testImplementation.get())
}

configurations.named("integrationTestRuntimeOnly") {
    extendsFrom(configurations.testRuntimeOnly.get())
}

configurations.named("integrationTestCompileClasspath") {
    attributes.attribute(
        org.gradle.api.attributes.LibraryElements.LIBRARY_ELEMENTS_ATTRIBUTE,
        objects.named(org.gradle.api.attributes.LibraryElements.JAR),
    )
}

val compileVulnerableRop =
    tasks.register<Exec>("compileVulnerableRop") {
        group = "build"
        description = "Compiles the vulnerable C library for CET testing"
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
        outputs.file(rootProject.file("libvulnerable_rop.so"))
        // Local up-to-date reuse only; a native library is not portable cached test evidence.
        outputs.cacheIf { false }
        commandLine("bash", "$rootDir/scripts/run_cet_demo.sh")
    }

// issue-20260823-172001: CLI --tests filters that match only 'needs-fresh-jvm' classes fail on
// :enforcer:integrationTest with "No tests found", silently hiding the correct task. Emit a
// routing hint at CONFIGURATION time (Gradle 9 does not expose CLI patterns to Test tasks).
val cliTestFilterArgs =
    gradle.startParameter.taskRequests
        .flatMap { it.args }

fun extractCliTestPatterns(args: List<String>): List<String> {
    val out = mutableListOf<String>()
    var i = 0
    while (i < args.size) {
        val a = args[i]
        when {
            a.startsWith("--tests=") -> out += a.substringAfter("=")
            a == "--tests" && i + 1 < args.size -> {
                out += args[i + 1]
                i++
            }
        }
        i++
    }
    return out.map { it.trim('*', ' ') }.filter { it.isNotBlank() }
}
val cliTestPatterns = extractCliTestPatterns(cliTestFilterArgs)

fun findMatchingTaggedClasses(
    patterns: List<String>,
    wantTag: Boolean,
): List<String> {
    if (patterns.isEmpty()) return emptyList()
    val hits = mutableListOf<String>()
    sourceSets["integrationTest"].output.classesDirs.forEach { dir ->
        if (!dir.isDirectory) return@forEach
        dir
            .walkTopDown()
            .filter { it.isFile && it.extension == "class" }
            .filter { cls ->
                val simple = cls.nameWithoutExtension.substringAfterLast('/')
                patterns.any { pat -> simple.contains(pat.substringAfterLast('.'), ignoreCase = true) }
            }.forEach { cls ->
                val bytes = String(cls.readBytes(), Charsets.ISO_8859_1)
                val tagged = bytes.contains("NeedsFreshJvm")
                if (tagged == wantTag) {
                    hits += cls.nameWithoutExtension.substringAfterLast('/')
                }
            }
    }
    return hits.distinct()
}

/**
 * Gradle's tag filter runs after class discovery. With forkEvery = 1 that
 * otherwise starts a fresh JVM for every untagged integration class. Select
 * tagged classes before forking, then let JUnit retain method-level tagging.
 */
val targetingEnforcerIntegration =
    cliTestFilterArgs.any {
        it == "integrationTest" ||
            it == ":enforcer:integrationTest" ||
            it == "integrationTestFocused" ||
            it == ":enforcer:integrationTestFocused"
    }
if (targetingEnforcerIntegration && cliTestPatterns.isNotEmpty()) {
    val freshOnly = findMatchingTaggedClasses(cliTestPatterns, wantTag = true)
    val plain = findMatchingTaggedClasses(cliTestPatterns, wantTag = false)
    if (plain.isEmpty() && freshOnly.isNotEmpty()) {
        logger.warn(
            "[FILTER HINT] ${freshOnly.joinToString()} are tagged 'needs-fresh-jvm' and will NOT run on " +
                ":enforcer:integrationTest. Use: ./gradlew :enforcer:integrationTestFreshJvmFocused --tests <pattern>",
        )
    }
}
val targetingCanonicalKernel =
    cliTestFilterArgs.any {
        it == "integrationTest" ||
            it == ":enforcer:integrationTest" ||
            it == "integrationTestFreshJvm" ||
            it == ":enforcer:integrationTestFreshJvm"
    }
if (targetingCanonicalKernel && cliTestPatterns.isNotEmpty()) {
    logger.warn(
        "[FILTER HINT] Filtered runs on canonical kernel tasks discard local UP-TO-DATE state. " +
            "Use :enforcer:integrationTestFocused / :enforcer:integrationTestFreshJvmFocused with --tests.",
    )
}

fun Test.configureEnforcerIntegrationPrerequisites() {
    group = "verification"
    testClassesDirs = sourceSets["integrationTest"].output.classesDirs
    classpath = sourceSets["integrationTest"].runtimeClasspath
    if (System.getProperty("debug.disableSelfVerify") == "true") {
        jvmArgs("-Ddebug.disableSelfVerify=true")
    }
    if (System.getProperty("debug.enableSelfVerify") == "true") {
        jvmArgs("-Dio.mazewall.selfVerify=true")
    }
    // issue-20260823-172001: routing hints are emitted at CONFIGURATION time (see
    // cliTestPatterns logic above) because CLI --tests patterns are not visible here.
}

// BEGIN confined helper CI routing
val mazewallKernelLane = providers.gradleProperty("mazewallKernelLane").orElse("ALL").get()
require(mazewallKernelLane in setOf("ALL", "BASELINE", "CONFINED")) {
    "Invalid mazewallKernelLane: $mazewallKernelLane"
}
val confinedHelperClasses =
    listOf(
        "io.mazewall.enforcer.api.execution.ConfinedHelperReadinessIntegrationTest",
        "io.mazewall.ffi.networking.ConfinedHelperProcessIntegrationTest",
        "io.mazewall.landlock.OwnedProcFdReopenKernelTest",
    )

fun Test.configureConfinedHelperLane() {
    inputs.property("mazewallKernelLane", mazewallKernelLane)
    when (mazewallKernelLane) {
        "BASELINE" -> filter { confinedHelperClasses.forEach { excludeTestsMatching(it) } }
        "CONFINED" -> {
            filter { confinedHelperClasses.forEach { includeTestsMatching(it) } }
            val confinedResults = layout.buildDirectory.dir("test-results/integrationTestConfined")
            reports.junitXml.outputLocation.set(confinedResults)
            binaryResultsDirectory.set(confinedResults.map { it.dir("binary") })
            reports.html.outputLocation.set(layout.buildDirectory.dir("reports/tests/integrationTestConfined"))
        }
    }
}

fun Test.rejectUnopenableAllLane() {
    if (mazewallKernelLane == "ALL") doFirst(io.mazewall.build.MapFilesAccessCheckAction())
}
// END confined helper CI routing

val integrationRuntimeNonTestClasses =
    sourceSets["integrationTest"].runtimeClasspath -
        sourceSets["integrationTest"].output.classesDirs -
        sourceSets["test"].output.classesDirs

val baselineLaneClasses =
    tasks.register<io.mazewall.build.IntegrationLaneClassesTask>("baselineLaneClasses") {
        integrationClassesDirs.from(sourceSets["integrationTest"].output.classesDirs)
        supportClassesDirs.from(sourceSets["test"].output.classesDirs)
        lane.set(if (mazewallKernelLane == "BASELINE") "BASELINE" else "ALL")
        confinedClasses.set(confinedHelperClasses)
        laneClassesDir.set(layout.buildDirectory.dir("sliced-test-classes/baseline/lane"))
        supportDir.set(layout.buildDirectory.dir("sliced-test-classes/baseline/support"))
    }

val freshJvmLaneClasses =
    tasks.register<io.mazewall.build.IntegrationLaneClassesTask>("freshJvmLaneClasses") {
        integrationClassesDirs.from(sourceSets["integrationTest"].output.classesDirs)
        supportClassesDirs.from(sourceSets["test"].output.classesDirs)
        lane.set("FRESH_JVM")
        confinedClasses.set(confinedHelperClasses)
        laneClassesDir.set(layout.buildDirectory.dir("sliced-test-classes/fresh-jvm/lane"))
        supportDir.set(layout.buildDirectory.dir("sliced-test-classes/fresh-jvm/support"))
    }

val confinedLaneClasses =
    tasks.register<io.mazewall.build.IntegrationLaneClassesTask>("confinedLaneClasses") {
        integrationClassesDirs.from(sourceSets["integrationTest"].output.classesDirs)
        supportClassesDirs.from(sourceSets["test"].output.classesDirs)
        lane.set("CONFINED")
        confinedClasses.set(confinedHelperClasses)
        laneClassesDir.set(layout.buildDirectory.dir("sliced-test-classes/confined/lane"))
        supportDir.set(layout.buildDirectory.dir("sliced-test-classes/confined/support"))
    }

fun Test.useLaneClasses(slice: TaskProvider<io.mazewall.build.IntegrationLaneClassesTask>) {
    testClassesDirs = files(slice.flatMap { it.laneClassesDir })
    classpath =
        files(
            slice.flatMap { it.laneClassesDir },
            slice.flatMap { it.supportDir },
        ) +
        integrationRuntimeNonTestClasses
}

tasks.register<io.mazewall.build.ConfinedLaneFingerprintTask>("confinedLaneFingerprint") {
    description = "Writes a SHA-256 fingerprint of CONFINED kernel lane inputs for local hook reuse."
    group = "verification"
    testRuntimeClasspath.from(
        confinedLaneClasses.flatMap { it.laneClassesDir },
        confinedLaneClasses.flatMap { it.supportDir },
        integrationRuntimeNonTestClasses,
    )
    rootDirectory.set(rootProject.layout.projectDirectory)
    laneInputs.from(
        rootProject.file("scripts/run_confined_helper_tests.sh"),
        rootProject.file("scripts/confined_build_lane.sh"),
        rootProject.file("scripts/verify_confined_helper_results.py"),
        rootProject.file("scripts/capture_confined_build_log.py"),
        rootProject.file("infra/dev/Containerfile"),
        rootProject.file("infra/dev/confined-helper-seccomp.json"),
        rootProject.file("gradle/wrapper/gradle-wrapper.properties"),
        layout.projectDirectory.file("build.gradle.kts"),
    )
    kernelEnvironment.set(providers.of(io.mazewall.build.KernelEnvironmentFingerprint::class.java) {})
    fingerprintFile.set(layout.buildDirectory.file("confined-lane/fingerprint.txt"))
}

fun Test.configureBaselineLane() {
    val confined = mazewallKernelLane == "CONFINED"
    configureEnforcerIntegrationPrerequisites()
    useLaneClasses(if (confined) confinedLaneClasses else baselineLaneClasses)
    configureConfinedHelperLane()
    if (confined) outputs.doNotCacheIf("The confined lane requires fresh kernel results", Specs.SATISFIES_ALL)
    rejectUnopenableAllLane()
    description = "Kernel tests that do not install on the JUnit worker JVM"
    useJUnitPlatform {
        excludeTags("needs-fresh-jvm")
    }
    forkEvery = 0
    maxParallelForks = 1
}

fun Test.configureFreshJvmLane() {
    configureEnforcerIntegrationPrerequisites()
    useLaneClasses(freshJvmLaneClasses)
    description = "Kernel tests that install seccomp/USER_NOTIF on the worker JVM"
    useJUnitPlatform {
        includeTags("needs-fresh-jvm")
    }
    forkEvery = 1
    doFirst(io.mazewall.build.FreshJvmClassFilterAction())
}

val integrationTest =
    tasks.register<Test>("integrationTest") {
        configureBaselineLane()
    }

if (mazewallKernelLane == "CONFINED") {
    tasks.register<Test>("integrationTestConfined") {
        configureEnforcerIntegrationPrerequisites()
        useLaneClasses(confinedLaneClasses)
        description = "Confined-helper kernel tests executed inside the dedicated CAP_CHECKPOINT_RESTORE container"
        filter { confinedHelperClasses.forEach { includeTestsMatching(it) } }
        val confinedResults = layout.buildDirectory.dir("test-results/integrationTestConfined")
        reports.junitXml.outputLocation.set(confinedResults)
        binaryResultsDirectory.set(confinedResults.map { it.dir("binary") })
        reports.html.outputLocation.set(layout.buildDirectory.dir("reports/tests/integrationTestConfined"))
        outputs.doNotCacheIf("The confined lane requires fresh kernel results", Specs.SATISFIES_ALL)
        useJUnitPlatform {
            excludeTags("needs-fresh-jvm")
        }
        forkEvery = 0
        maxParallelForks = 1
    }
}

val integrationTestFreshJvm =
    tasks.register<Test>("integrationTestFreshJvm") {
        configureFreshJvmLane()
        // Both kernel suites install restrictive filters. Running their worker processes concurrently
        // can deny HotSpot's post-install native-memory commits, so preserve fresh-JVM isolation
        // across the complete check graph as well as within this task.
        mustRunAfter(integrationTest)
    }

val focusedKernelRequested =
    io.mazewall.build.FocusedTestTasks
        .requested(gradle.startParameter)
if (focusedKernelRequested && mazewallKernelLane != "CONFINED") {
    val integrationTestFocused =
        tasks.register<Test>("integrationTestFocused") {
            configureBaselineLane()
        }
    tasks.register<Test>("integrationTestFreshJvmFocused") {
        configureFreshJvmLane()
        mustRunAfter(integrationTestFocused)
    }
}

tasks.test {
}

dependencies {
    api(project(":platform"))
    compileOnly(libs.kotlinxCoroutines)
    implementation(libs.kotlinxSerialization)
    testImplementation(kotlin("test"))
    testImplementation(libs.junit.jupiter.api)
    testImplementation(libs.junit.jupiter.params)
    testImplementation(libs.archunit.junit5)
    testImplementation(libs.kotest.assertions)
    testImplementation(libs.kotest.property)
    testImplementation(libs.kotest.runner)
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

tasks.register<JavaExec>("runScratch") {
    group = "application"
    classpath = sourceSets["test"].runtimeClasspath
    mainClass.set("io.mazewall.Scratch")
    jvmArgs("--enable-native-access=ALL-UNNAMED")
}

tasks.register<JavaExec>("runJvmFloor") {
    group = "verification"
    description = "Runs the synthetic JVM floor workload to exercise JIT, GC, Loom, and NIO subsystems."
    classpath = sourceSets["main"].runtimeClasspath
    mainClass.set("io.mazewall.enforcer.engine.JvmFloorWorkload")
    jvmArgs("--enable-native-access=ALL-UNNAMED")
}

pitest {
    junit5PluginVersion.set("1.2.1")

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

    // Exclude slow/fragile kernel tests and native bridges
    excludedClasses.set(
        setOf(
            "io.mazewall.LinuxNative*",
            "io.mazewall.RealNativeEngine*",
            "io.mazewall.IsolatedProcessTester*",
            "io.mazewall.MockNativeEngine*",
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

apply(from = rootProject.file("gradle/pitest-limits.gradle"))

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

val managedFixturePlatformJar = platformJar
tasks.named<Test>("test") {
    val isCi =
        providers.environmentVariable("CI").orNull.equals("true", ignoreCase = true) ||
            providers.environmentVariable("GITHUB_ACTIONS").orNull.equals("true", ignoreCase = true)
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
    systemProperty("junit.jupiter.execution.parallel.config.fixed.parallelism", probeParallelism.toString())
    filter {
        excludeTestsMatching("io.mazewall.ffi.internal.OwnedStackScopingPackagedAccessTest.managed t4 fixture proves checked original native ownership")
        excludeTestsMatching("io.mazewall.ffi.internal.OwnedStackScopingPackagedAccessTest.managed t4 fixture rejects invalid actual associations")
        excludeTestsMatching("io.mazewall.ffi.internal.OwnedStackScopingPackagedAccessTest.managed t4 fixture rejects duplicate nested helper class")
        excludeTestsMatching("io.mazewall.ffi.internal.OwnedStackScopingPackagedAccessTest.managed t4 fixture preserves checked helper history retirement")
    }
    dependsOn(platformJar, tasks.named("jar"), managedLayoutFixtureJar)
    jvmArgumentProviders.add(
        objects.newInstance(io.mazewall.build.ManagedFixtureClasspathArgumentProvider::class.java).apply {
            getPlatformJar().set(managedFixturePlatformJar)
            getEnforcerJar().set(tasks.named<Jar>("jar").flatMap { it.archiveFile })
            getFixtureJar().set(managedLayoutFixtureJar.flatMap { it.archiveFile })
            getRuntimeFiles().from(configurations.runtimeClasspath)
        },
    )
}

// Explicit fixture-only task. It is not wired into test, check, or production classpaths.
val managedT4PlatformFixtureJar =
    providers.provider {
        project(":platform")
            .tasks
            .named<Jar>("managedT4PlatformFixtureJar")
            .get()
            .archiveFile
            .get()
            .asFile
    }

val managedT4FixtureEnabled =
    when (val value = providers.gradleProperty("mazewallManagedT4Fixture").orNull) {
        null, "false" -> false
        "true" -> true
        else -> error("mazewallManagedT4Fixture must be true or false; got '$value'")
    }

if (managedT4FixtureEnabled) {
    tasks.register<Test>("managedT4FixtureTest") {
        group = "verification"
        description = "Runs the separately authorized synthetic managed t4 native fixture."
        dependsOn(tasks.named("testClasses"), tasks.named("jar"), managedLayoutFixtureJar, ":platform:managedT4PlatformFixtureJar")
        testClassesDirs = sourceSets["test"].output.classesDirs
        classpath = sourceSets["test"].runtimeClasspath
        filter {
            includeTestsMatching("io.mazewall.ffi.internal.OwnedStackScopingPackagedAccessTest.managed t4 fixture proves checked original native ownership")
            includeTestsMatching("io.mazewall.ffi.internal.OwnedStackScopingPackagedAccessTest.managed t4 fixture rejects invalid actual associations")
            includeTestsMatching("io.mazewall.ffi.internal.OwnedStackScopingPackagedAccessTest.managed t4 fixture rejects duplicate nested helper class")
            includeTestsMatching("io.mazewall.ffi.internal.OwnedStackScopingPackagedAccessTest.managed t4 fixture preserves checked helper history retirement")
        }
        inputs.files(managedT4PlatformFixtureJar, tasks.named<Jar>("jar").flatMap { it.archiveFile }, managedLayoutFixtureJar.flatMap { it.archiveFile }, configurations.runtimeClasspath)
        doFirst {
            val expected = providers.gradleProperty("mazewallT4Expected").orNull ?: error("fixture expectation manifest required")
            val agent = providers.gradleProperty("mazewallT4Agent").orNull ?: error("fixture agent path required")
            val vmArguments = providers.gradleProperty("mazewallT4VmArguments").orNull ?: error("fixture VM argument manifest required")
            val runtime = configurations.runtimeClasspath.get().files

            fun dependency(name: String) = runtime.single { it.name == name }.canonicalPath
            val ordered =
                listOf(
                    managedT4PlatformFixtureJar.get().canonicalPath,
                    tasks
                        .named<Jar>("jar")
                        .get()
                        .archiveFile
                        .get()
                        .asFile.canonicalPath,
                    dependency("kotlin-stdlib-2.4.21.jar"),
                    dependency("kotlinx-serialization-core-jvm-1.9.0.jar"),
                    dependency("kotlinx-serialization-json-jvm-1.9.0.jar"),
                    dependency("annotations-13.0.jar"),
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

// Records the isolated seven-JAR order before any child VM is started.
tasks.register("managedT4FixtureClasspath") {
    dependsOn(tasks.named("jar"), managedLayoutFixtureJar, ":platform:managedT4PlatformFixtureJar")
    val result = layout.buildDirectory.file("managed-t4-fixture/classpath.txt")
    outputs.file(result)
    doLast {
        val runtime = configurations.runtimeClasspath.get().files

        fun dependency(name: String) = runtime.single { it.name == name }.canonicalPath
        val ordered =
            listOf(
                managedT4PlatformFixtureJar.get().canonicalPath,
                tasks
                    .named<Jar>("jar")
                    .get()
                    .archiveFile
                    .get()
                    .asFile.canonicalPath,
                dependency("kotlin-stdlib-2.4.21.jar"),
                dependency("kotlinx-serialization-core-jvm-1.9.0.jar"),
                dependency("kotlinx-serialization-json-jvm-1.9.0.jar"),
                dependency("annotations-13.0.jar"),
                managedLayoutFixtureJar
                    .get()
                    .archiveFile
                    .get()
                    .asFile.canonicalPath,
            )
        val file = result.get().asFile
        file.parentFile.mkdirs()
        file.writeText(ordered.joinToString("\n", postfix = "\n"))
    }
}
