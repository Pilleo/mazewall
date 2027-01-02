import dev.mazewall.build.ConfinedFixtureClasspathArgumentProvider
import dev.mazewall.build.ConfinedLaneFingerprintTask
import dev.mazewall.build.ConfinedLiveStackNativeArgumentProvider
import dev.mazewall.build.ConformanceFixturesArgumentProvider
import dev.mazewall.build.FocusedTestTasks
import dev.mazewall.build.KernelEnvironmentFingerprint
import dev.mazewall.build.MapFilesAccessCheckAction
import dev.mazewall.build.configureJpmsModule
import dev.mazewall.build.registerKernelSourceSet
import dev.mazewall.build.resolveKernelLane
import org.gradle.api.specs.Specs
import org.gradle.api.tasks.PathSensitivity
import java.io.File
import java.io.RandomAccessFile
import java.math.BigDecimal
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.security.MessageDigest
import java.util.HexFormat

plugins {
    id("mazewall.quality-conventions")
    id("mazewall.publishing-conventions")
    id("mazewall.pitest-conventions")
}

kotlin {
    jvmToolchain(25)
    explicitApi()
    @OptIn(org.jetbrains.kotlin.gradle.dsl.abi.ExperimentalAbiValidation::class)
    abiValidation {
        filters {
            exclude {
                annotatedWith.add("dev.mazewall.platform.lifecycle.MazewallInternal")
                byNames.addAll(
                    "dev.mazewall.enforcer.internal.**",
                    "dev.mazewall.enforcer.subprocess.**",
                    "dev.mazewall.ffi.enforcer.**",
                    "dev.mazewall.landlock.**",
                    "dev.mazewall.seccomp.**",
                )
            }
        }
    }
}

configureJpmsModule("dev.mazewall.enforcer")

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
        jvmArgs("-Ddev.mazewall.selfVerify=true")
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
        layout.projectDirectory.file("src/confinedIntegrationTest/resources/fixture/Operation.java"),
        rootProject.fileTree("enforcer/native") {
            include("CMakeLists.txt")
            include("include/**")
            include("src/live_*")
            include("src/private_sha256*")
            include("tools/live_manifest_probe.cpp")
        },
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
        dev.mazewall.build.BuildPolicy.resolveFreshJvmForks(
            providers.gradleProperty("mazewall.freshJvm.maxParallelForks").orNull,
            isCi,
            Runtime.getRuntime().availableProcessors(),
            dev.mazewall.build.BuildPolicy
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
        options.release.set(dev.mazewall.build.BuildPolicy.RELEASE_VERSION)
        javaCompiler.set(
            javaToolchains.compilerFor {
                languageVersion.set(JavaLanguageVersion.of(dev.mazewall.build.BuildPolicy.TOOLCHAIN_VERSION))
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
        dependsOn(tasks.named(sourceSets["confinedIntegrationTest"].classesTaskName))
        archiveClassifier.set("confined-child-effects-fixture")
        from(sourceSets["confinedIntegrationTest"].output.classesDirs)
    }

val confinedNativeDir = layout.buildDirectory.dir("confined-native")
val confinedLiveAgentFile = layout.buildDirectory.file("confined-native/libmazewall_live_stack.so")
val confinedManifestProbeFile = layout.buildDirectory.file("confined-native/libmazewall_manifest_probe.so")
val confinedNativeCoreSources =
    listOf(
        "src/live_stack_context.cpp",
        "src/live_stack_jni.cpp",
        "src/live_stack_checked_projection.cpp",
        "src/private_sha256.cpp",
        "src/live_startup_binding.cpp",
        "src/live_distribution_manifest.cpp",
        "src/live_startup_capture.cpp",
        "src/live_java_observation.cpp",
    )

val compileConfinedLiveStackNative =
    tasks.register<Exec>("compileConfinedLiveStackNative") {
        group = "verification"
        description = "Compiles libmazewall_live_stack.so and libmazewall_manifest_probe.so with clang++ for confinedIntegrationTest."
        val nativeRoot = rootProject.layout.projectDirectory.dir("enforcer/native")
        val javaHome =
            javaToolchains
                .launcherFor {
                    languageVersion.set(JavaLanguageVersion.of(dev.mazewall.build.BuildPolicy.TOOLCHAIN_VERSION))
                }.map { it.metadata.installationPath.asFile.absolutePath }
        inputs.dir(nativeRoot.dir("include"))
        inputs.dir(nativeRoot.dir("src")).withPathSensitivity(PathSensitivity.RELATIVE)
        inputs.file(nativeRoot.file("src/live_stack_agent.cpp"))
        inputs.file(nativeRoot.file("tools/live_manifest_probe.cpp"))
        inputs.files(confinedNativeCoreSources.map { nativeRoot.file(it) })
        outputs.files(confinedLiveAgentFile, confinedManifestProbeFile)
        val outDirPath = confinedNativeDir.get().asFile.absolutePath
        val nativeRootPath = nativeRoot.asFile.absolutePath
        val coreArgs = confinedNativeCoreSources.joinToString(" ") { "$nativeRootPath/$it" }
        commandLine(
            "/bin/sh",
            "-c",
            """
            set -eu
            mkdir -p "$outDirPath"
            jdk_home="${'$'}1"
            clang++ -std=c++20 -O2 -fPIC -shared -fvisibility=hidden -fvisibility-inlines-hidden \
                -Wall -Wextra -Werror -Wl,--build-id=sha1 \
                -I"$nativeRootPath/include" -I"$nativeRootPath/src" \
                -I"${'$'}jdk_home/include" -I"${'$'}jdk_home/include/linux" \
                "$nativeRootPath/src/live_stack_agent.cpp" $coreArgs \
                -o "$outDirPath/libmazewall_live_stack.so"
            clang++ -std=c++20 -O2 -fPIC -shared \
                -Wall -Wextra -Werror -Wl,--build-id=sha1 \
                -I"$nativeRootPath/include" -I"$nativeRootPath/src" \
                -I"${'$'}jdk_home/include" -I"${'$'}jdk_home/include/linux" \
                "$nativeRootPath/tools/live_manifest_probe.cpp" "$nativeRootPath/src/private_sha256.cpp" \
                -ldl -o "$outDirPath/libmazewall_manifest_probe.so"
            """.trimIndent(),
            "compileConfinedLiveStackNative",
            javaHome.get(),
        )
    }

abstract class StageLiveCorridorNativeTask : DefaultTask() {
    @get:InputFile
    @get:PathSensitive(PathSensitivity.NAME_ONLY)
    abstract val liveAgent: RegularFileProperty

    @get:InputFile
    @get:PathSensitive(PathSensitivity.NAME_ONLY)
    abstract val manifestProbe: RegularFileProperty

    @get:OutputDirectory
    abstract val outputDir: DirectoryProperty

    @TaskAction
    fun stage() {
        val out = outputDir.get().asFile
        out.deleteRecursively()
        out.mkdirs()
        val files = listOf(liveAgent.get().asFile, manifestProbe.get().asFile)
        val checksums = StringBuilder()
        for (src in files) {
            val dst = out.resolve(src.name)
            Files.copy(
                src.toPath(),
                dst.toPath(),
                StandardCopyOption.REPLACE_EXISTING,
            )
            val digest = MessageDigest.getInstance("SHA-256")
            val hash =
                HexFormat
                    .of()
                    .formatHex(digest.digest(Files.readAllBytes(dst.toPath())))
            checksums
                .append(hash)
                .append("  ")
                .append(src.name)
                .append('\n')
        }
        out.resolve("SHA256SUMS").writeText(checksums.toString())
    }
}

val distLiveCorridorNative =
    tasks.register<StageLiveCorridorNativeTask>("distLiveCorridorNative") {
        group = "distribution"
        description = "Builds and stages libmazewall_live_stack.so, libmazewall_manifest_probe.so, and SHA256SUMS for Live Corridor."
        dependsOn(compileConfinedLiveStackNative)
        liveAgent.set(confinedLiveAgentFile)
        manifestProbe.set(confinedManifestProbeFile)
        outputDir.set(layout.buildDirectory.dir("distributions/live-corridor-native"))
    }

tasks.register<Tar>("packageLiveCorridorNativeTar") {
    group = "distribution"
    description = "Packages libmazewall_live_stack.so, libmazewall_manifest_probe.so, and SHA256SUMS into a reproducible tar.gz archive."
    dependsOn(distLiveCorridorNative)
    archiveBaseName.set("mazewall-enforcer")
    archiveClassifier.set("linux-x86_64-native")
    archiveExtension.set("tar.gz")
    destinationDirectory.set(layout.buildDirectory.dir("distributions"))
    compression = Compression.GZIP
    isPreserveFileTimestamps = false
    isReproducibleFileOrder = true
    dirPermissions { unix("0755") }
    filePermissions { unix("0755") }
    from(distLiveCorridorNative.flatMap { it.outputDir })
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

sourceSets.named("confinedIntegrationTest") {
    compileClasspath += conformanceWorkloadInput
}

tasks.register<Test>("confinedIntegrationTest") {
    configureEnforcerSuite("confinedIntegrationTest")
    description = "Confined-helper kernel tests executed inside the dedicated CAP_CHECKPOINT_RESTORE container"
    dependsOn(tasks.named("jar"), confinedChildEffectsFixtureJar, confinedOperationFixtureJar, compileConfinedLiveStackNative)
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
    jvmArgumentProviders.add(
        objects.newInstance(ConfinedLiveStackNativeArgumentProvider::class.java).also { nativeArgs ->
            nativeArgs.liveAgent.set(confinedLiveAgentFile)
            nativeArgs.manifestProbe.set(confinedManifestProbeFile)
        },
    )
    jvmArgumentProviders.add(
        objects.newInstance(ConformanceFixturesArgumentProvider::class.java).apply {
            workloadJar.from(conformanceWorkloadInput)
            retransformAgentJar.from(conformanceRetransformAgentInput)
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
    conformanceWorkloadInput(project(path = ":test-support:enforcer-fixtures", configuration = "conformanceWorkloadElements"))
    conformanceRetransformAgentInput(project(path = ":test-support:enforcer-fixtures", configuration = "conformanceRetransformAgentElements"))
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
            "dev.mazewall.enforcer.api.Policy",
            "dev.mazewall.enforcer.api.Policy\$*",
            "dev.mazewall.enforcer.api.PolicyKt",
            "dev.mazewall.enforcer.api.PolicyArgumentRules*",
            "dev.mazewall.enforcer.internal.seccomp.BpfFilter*",
            "dev.mazewall.seccomp.SyscallInspector*",
            "dev.mazewall.seccomp.ThreadCloneInspector*",
            "dev.mazewall.seccomp.MmapExecInspector*",
            "dev.mazewall.seccomp.UnsafePrctlInspector*",
            "dev.mazewall.seccomp.Clone3Inspector*",
            "dev.mazewall.seccomp.SocketAddressFamilyInspector*",
            "dev.mazewall.seccomp.SeccompMonotonicInspector*",
            "dev.mazewall.seccomp.PureJavaBpfEngine*",
            "dev.mazewall.enforcer.engine.FilterInstallationPlanner*",
            "dev.mazewall.enforcer.internal.supervisor.SupervisorNotificationRouter*",
            "dev.mazewall.enforcer.state.ContainmentStateRegistry*",
            "dev.mazewall.landlock.LandlockRules*",
            "dev.mazewall.landlock.LandlockAbiProfile*",
            "dev.mazewall.landlock.LandlockPlan*",
            "dev.mazewall.landlock.LandlockApplier*",
            "dev.mazewall.seccomp.BpfRuleCompiler*",
            "dev.mazewall.seccomp.DaemonSecurityAttestation*",
            "dev.mazewall.seccomp.SubprocessSeccompComposer*",
            "dev.mazewall.seccomp.SeccompComposerPrimitives*",
            "dev.mazewall.seccomp.ProcessFilterInstaller*",
            "dev.mazewall.landlock.SubprocessLandlockComposer*",
            "dev.mazewall.landlock.LandlockWriteAllowlist*",
            "dev.mazewall.seccomp.SealedSpawnerSeccompComposer*",
            "dev.mazewall.seccomp.BpfStaticVerifier*",
            "dev.mazewall.seccomp.PortalWorkerSeccompComposer*",
            "dev.mazewall.seccomp.UserNotifDaemonSeccompComposer*",
            "dev.mazewall.seccomp.InstallSelfVerifier*",
            "dev.mazewall.enforcer.internal.supervisor.TraceeAuthorityDecisionPolicy*",
            "dev.mazewall.enforcer.internal.supervisor.TraceeAuthorityProtocol*",
            "dev.mazewall.enforcer.internal.supervisor.SupervisorAdmission*",
            "dev.mazewall.enforcer.internal.supervisor.SupervisorOpenPlan*",
            "dev.mazewall.enforcer.internal.supervisor.SupervisorValidationDecoder*",
            "dev.mazewall.enforcer.subprocess.SealedSpawnerArgValidator*",
            "dev.mazewall.enforcer.subprocess.ImmutablePathVerifier*",
            "dev.mazewall.enforcer.api.PolicyDefinition*",
            "dev.mazewall.enforcer.api.InstallationReceipt*",
            "dev.mazewall.enforcer.state.ContainerState*",
            "dev.mazewall.enforcer.state.InstallationMachine*",
            "dev.mazewall.seccomp.SeccompInstallMode*",
            "dev.mazewall.landlock.LandlockCapabilityProbe*",
            "dev.mazewall.enforcer.api.PreExecLandlockLauncher*",
            "dev.mazewall.enforcer.internal.artifact.StrictArtifactJson*",
        ),
    )

    // Only run unit tests (fast, no kernel interaction)
    // EXCLUDE property-based tests (like PolicyCombinePropertyTest) from mutation testing.
    // PBTs run hundreds of iterations per mutant, causing combinatorial explosion and minion timeouts.
    targetTests.set(
        setOf(
            "dev.mazewall.enforcer.api.PolicyTest",
            "dev.mazewall.seccomp.BpfFilterTest",
            "dev.mazewall.seccomp.BpfSymbolicDifferentialTest",
            "dev.mazewall.seccomp.PureJavaBpfEngineDowncallTest",
            "dev.mazewall.seccomp.PureJavaBpfEngineBypassTest",
            "dev.mazewall.seccomp.PureJavaBpfEngineCascadingFailureTest",
            "dev.mazewall.seccomp.PureJavaBpfEngineReproductionTest",
            "dev.mazewall.seccomp.PureJavaBpfEngineThreadStateSynchronizationTest",
            "dev.mazewall.seccomp.SeccompEngineTest",
            "dev.mazewall.seccomp.BpfRuleCompilerAndHardeningTest",
            "dev.mazewall.seccomp.UnifiedBpfComposerMatrixTest",
            "dev.mazewall.seccomp.PortalWorkerSeccompComposerWxTest",
            "dev.mazewall.seccomp.SelfVerificationPlanTest",
            "dev.mazewall.seccomp.DaemonSecurityAttestationTest",
            "dev.mazewall.landlock.SubprocessLandlockComposerNetDenyTest",
            "dev.mazewall.enforcer.subprocess.SealedHelperPreparationAndCeilingTest",
            "dev.mazewall.enforcer.FilterInstallationPlannerTest",
            "dev.mazewall.enforcer.internal.supervisor.SupervisorNotificationRouterTest",
            "dev.mazewall.enforcer.ContainmentStateRegistryTest",
            "dev.mazewall.landlock.LandlockAbiMatrixTest",
            "dev.mazewall.landlock.LandlockWriteAllowlistTest",
            "dev.mazewall.landlock.LandlockExceptionSafetyTest",
            "dev.mazewall.seccomp.SubprocessSeccompComposerTest",
            "dev.mazewall.seccomp.ProcessFilterInstallerTest",
            "dev.mazewall.landlock.LandlockFailureModeTest",
            "dev.mazewall.landlock.LandlockApplyResultTest",
            "dev.mazewall.landlock.SubprocessLandlockComposerTest",
            "dev.mazewall.landlock.CapturedLandlockBackendTest",
            "dev.mazewall.seccomp.SealedSpawnerSeccompComposerTest",
            "dev.mazewall.enforcer.PolicyFieldDifferentialWitnessTest",
            "dev.mazewall.seccomp.StackedFilterDifferentialOracleTest",
            "dev.mazewall.seccomp.BpfStaticVerifierTest",
            "dev.mazewall.seccomp.PortalWorkerSeccompComposerTest",
            "dev.mazewall.seccomp.UserNotifDaemonSeccompComposerTest",
            "dev.mazewall.seccomp.InstallSelfVerifierTest",
            "dev.mazewall.enforcer.internal.supervisor.TraceeAuthorityDecisionTest",
            "dev.mazewall.enforcer.internal.supervisor.TraceeAuthorityProtocolTest",
            "dev.mazewall.enforcer.internal.supervisor.SupervisorAdmissionTest",
            "dev.mazewall.enforcer.internal.supervisor.SupervisedOpenTest",
            "dev.mazewall.enforcer.internal.supervisor.OpenAt2HowValidationTest",
            "dev.mazewall.enforcer.internal.supervisor.SupervisorValidationDecoderTest",
            "dev.mazewall.enforcer.subprocess.SealedSpawnerArgValidatorTest",
            "dev.mazewall.enforcer.subprocess.ImmutablePathVerifierTest",
            "dev.mazewall.enforcer.api.InstallationReceiptTest",
            "dev.mazewall.enforcer.api.RequiredInstallationReceiptTest",
            "dev.mazewall.enforcer.InstallationReceiptMatrixTest",
            "dev.mazewall.enforcer.ContainerStateTest",
            "dev.mazewall.enforcer.state.InstallationMachineTest",
            "dev.mazewall.landlock.LandlockCapabilityProbeTest",
            "dev.mazewall.enforcer.api.PreExecLandlockLauncherTest",
            "dev.mazewall.enforcer.internal.artifact.StrictArtifactJsonTest",
        ),
    )

    timeoutConstInMillis.set(2000)
    timeoutFactor.set(BigDecimal.valueOf(1.25))

    // These are host-unit floors for the deterministic security-policy slice above.
    // They are intentionally not a substitute for kernelCheck's native contracts.
    coverageThreshold.set(88)
    mutationThreshold.set(69)
    testStrengthThreshold.set(79)
}

// Narrow, test-owned final-JAR component fixture; no test classes or helper copies enter production archives.
val managedLayoutFixtureJar =
    tasks.register<Jar>("managedLayoutFixtureJar") {
        dependsOn(tasks.named("testClasses"))
        archiveClassifier.set("managed-layout-fixture")
        from(sourceSets.test.get().output) {
            include("dev/mazewall/ffi/internal/OwnedStackScopingPackagedFixture*.class")
            include("dev/mazewall/ffi/internal/OwnedStackScopingPackagedWorkload.class")
            include("dev/mazewall/ffi/internal/OwnedStackScopingPackagedBridge*.class")
            include("dev/mazewall/ffi/internal/ManagedLayoutTestVerifier*.class")
        }
    }

tasks.named<Test>("test") {
    maxParallelForks =
        providers
            .gradleProperty("mazewall.test.maxParallelForks")
            .orNull
            ?.toInt()
            ?: dev.mazewall.build.BuildPolicy.adaptiveEnforcerUnitTestForks(
                isCi,
                Runtime.getRuntime().availableProcessors(),
                dev.mazewall.build.BuildPolicy
                    .hostMemoryGiB(),
            )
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
            ?: dev.mazewall.build.BuildPolicy
                .adaptiveProbeParallelism(isCi, Runtime.getRuntime().availableProcessors())
    systemProperty("junit.jupiter.execution.parallel.enabled", "true")
    systemProperty("junit.jupiter.execution.parallel.mode.default", "same_thread")
    systemProperty("junit.jupiter.execution.parallel.mode.classes.default", "same_thread")
    systemProperty("junit.jupiter.execution.parallel.config.strategy", "fixed")
    jvmArgumentProviders.add(
        objects.newInstance(dev.mazewall.build.ProbeParallelismArgumentProvider::class.java).also {
            it.parallelism.set(probeParallelism)
        },
    )
    jvmArgumentProviders.add(
        objects.newInstance(dev.mazewall.build.ManagedFixtureClasspathArgumentProvider::class.java).also { fixtureArgs ->
            fixtureArgs.platformJar.from(resolvedPlatformJar)
            fixtureArgs.enforcerJar.set(tasks.named<Jar>("jar").flatMap { it.archiveFile })
            fixtureArgs.fixtureJar.set(managedLayoutFixtureJar.flatMap { it.archiveFile })
            fixtureArgs.runtimeFiles.from(configurations.runtimeClasspath)
        },
    )
}
