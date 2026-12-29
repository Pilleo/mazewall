import io.mazewall.build.ConfinedFixtureClasspathArgumentProvider
import io.mazewall.build.ConfinedLaneFingerprintTask
import io.mazewall.build.ConfinedLiveStackNativeArgumentProvider
import io.mazewall.build.ConformanceFixturesArgumentProvider
import io.mazewall.build.FocusedTestTasks
import io.mazewall.build.KernelEnvironmentFingerprint
import io.mazewall.build.MapFilesAccessCheckAction
import io.mazewall.build.configureJpmsModule
import io.mazewall.build.registerKernelSourceSet
import io.mazewall.build.resolveKernelLane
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
        io.mazewall.build.BuildPolicy.resolveFreshJvmForks(
            providers.gradleProperty("mazewall.freshJvm.maxParallelForks").orNull,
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
                    languageVersion.set(JavaLanguageVersion.of(io.mazewall.build.BuildPolicy.TOOLCHAIN_VERSION))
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
            "io.mazewall.enforcer.engine.FilterInstallationPlanner*",
            "io.mazewall.enforcer.internal.supervisor.SupervisorNotificationRouter*",
            "io.mazewall.enforcer.state.ContainmentStateRegistry*",
            "io.mazewall.landlock.LandlockRules*",
            "io.mazewall.landlock.LandlockAbiProfile*",
            "io.mazewall.landlock.LandlockPlan*",
            "io.mazewall.landlock.LandlockApplier*",
            "io.mazewall.seccomp.BpfRuleCompiler*",
            "io.mazewall.seccomp.DaemonSecurityAttestation*",
            "io.mazewall.seccomp.SubprocessSeccompComposer*",
            "io.mazewall.seccomp.SeccompComposerPrimitives*",
            "io.mazewall.seccomp.ProcessFilterInstaller*",
            "io.mazewall.landlock.SubprocessLandlockComposer*",
            "io.mazewall.landlock.LandlockWriteAllowlist*",
            "io.mazewall.seccomp.SealedSpawnerSeccompComposer*",
            "io.mazewall.seccomp.BpfStaticVerifier*",
            "io.mazewall.seccomp.PortalWorkerSeccompComposer*",
            "io.mazewall.seccomp.UserNotifDaemonSeccompComposer*",
            "io.mazewall.seccomp.InstallSelfVerifier*",
            "io.mazewall.enforcer.internal.supervisor.TraceeAuthorityDecisionPolicy*",
            "io.mazewall.enforcer.internal.supervisor.TraceeAuthorityProtocol*",
            "io.mazewall.enforcer.internal.supervisor.SupervisorAdmission*",
            "io.mazewall.enforcer.internal.supervisor.SupervisorOpenPlan*",
            "io.mazewall.enforcer.internal.supervisor.SupervisorValidationDecoder*",
            "io.mazewall.enforcer.subprocess.SealedSpawnerArgValidator*",
            "io.mazewall.enforcer.subprocess.ImmutablePathVerifier*",
            "io.mazewall.enforcer.internal.artifact.StrictArtifactJson*",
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
            "io.mazewall.seccomp.PureJavaBpfEngineBypassTest",
            "io.mazewall.seccomp.PureJavaBpfEngineCascadingFailureTest",
            "io.mazewall.seccomp.PureJavaBpfEngineReproductionTest",
            "io.mazewall.seccomp.PureJavaBpfEngineThreadStateSynchronizationTest",
            "io.mazewall.seccomp.SeccompEngineTest",
            "io.mazewall.seccomp.BpfRuleCompilerAndHardeningTest",
            "io.mazewall.seccomp.UnifiedBpfComposerMatrixTest",
            "io.mazewall.seccomp.PortalWorkerSeccompComposerWxTest",
            "io.mazewall.seccomp.SelfVerificationPlanTest",
            "io.mazewall.seccomp.DaemonSecurityAttestationTest",
            "io.mazewall.landlock.SubprocessLandlockComposerNetDenyTest",
            "io.mazewall.enforcer.subprocess.SealedHelperPreparationAndCeilingTest",
            "io.mazewall.enforcer.FilterInstallationPlannerTest",
            "io.mazewall.enforcer.internal.supervisor.SupervisorNotificationRouterTest",
            "io.mazewall.enforcer.ContainmentStateRegistryTest",
            "io.mazewall.landlock.LandlockAbiMatrixTest",
            "io.mazewall.landlock.LandlockWriteAllowlistTest",
            "io.mazewall.landlock.LandlockExceptionSafetyTest",
            "io.mazewall.seccomp.SubprocessSeccompComposerTest",
            "io.mazewall.seccomp.ProcessFilterInstallerTest",
            "io.mazewall.landlock.LandlockFailureModeTest",
            "io.mazewall.landlock.LandlockApplyResultTest",
            "io.mazewall.landlock.SubprocessLandlockComposerTest",
            "io.mazewall.landlock.CapturedLandlockBackendTest",
            "io.mazewall.seccomp.SealedSpawnerSeccompComposerTest",
            "io.mazewall.enforcer.PolicyFieldDifferentialWitnessTest",
            "io.mazewall.seccomp.StackedFilterDifferentialOracleTest",
            "io.mazewall.seccomp.BpfStaticVerifierTest",
            "io.mazewall.seccomp.PortalWorkerSeccompComposerTest",
            "io.mazewall.seccomp.UserNotifDaemonSeccompComposerTest",
            "io.mazewall.seccomp.InstallSelfVerifierTest",
            "io.mazewall.enforcer.internal.supervisor.TraceeAuthorityDecisionTest",
            "io.mazewall.enforcer.internal.supervisor.TraceeAuthorityProtocolTest",
            "io.mazewall.enforcer.internal.supervisor.SupervisorAdmissionTest",
            "io.mazewall.enforcer.internal.supervisor.SupervisedOpenTest",
            "io.mazewall.enforcer.internal.supervisor.OpenAt2HowValidationTest",
            "io.mazewall.enforcer.internal.supervisor.SupervisorValidationDecoderTest",
            "io.mazewall.enforcer.subprocess.SealedSpawnerArgValidatorTest",
            "io.mazewall.enforcer.subprocess.ImmutablePathVerifierTest",
            "io.mazewall.enforcer.internal.artifact.StrictArtifactJsonTest",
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
            include("io/mazewall/ffi/internal/OwnedStackScopingPackagedFixture*.class")
            include("io/mazewall/ffi/internal/OwnedStackScopingPackagedWorkload.class")
            include("io/mazewall/ffi/internal/OwnedStackScopingPackagedBridge*.class")
            include("io/mazewall/ffi/internal/ManagedLayoutTestVerifier*.class")
        }
    }

tasks.named<Test>("test") {
    maxParallelForks =
        providers
            .gradleProperty("mazewall.test.maxParallelForks")
            .orNull
            ?.toInt()
            ?: io.mazewall.build.BuildPolicy.adaptiveEnforcerUnitTestForks(
                isCi,
                Runtime.getRuntime().availableProcessors(),
                io.mazewall.build.BuildPolicy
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
    jvmArgumentProviders.add(
        objects.newInstance(io.mazewall.build.ManagedFixtureClasspathArgumentProvider::class.java).also { fixtureArgs ->
            fixtureArgs.platformJar.from(resolvedPlatformJar)
            fixtureArgs.enforcerJar.set(tasks.named<Jar>("jar").flatMap { it.archiveFile })
            fixtureArgs.fixtureJar.set(managedLayoutFixtureJar.flatMap { it.archiveFile })
            fixtureArgs.runtimeFiles.from(configurations.runtimeClasspath)
        },
    )
}
