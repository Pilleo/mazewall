import dev.mazewall.build.BuildPolicy
import dev.mazewall.build.FocusedTestTasks
import dev.mazewall.build.configureJpmsModule
import dev.mazewall.build.registerKernelSourceSet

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
            }
        }
    }
}

configureJpmsModule("dev.mazewall.kernelhound")

registerKernelSourceSet("integrationTest", extraSourceSets = listOf("test"))
registerKernelSourceSet("freshJvmTest", extraSourceSets = listOf("test", "integrationTest"))

fun Test.configureTestingSuite(suiteName: String) {
    val suite = sourceSets[suiteName]
    group = "verification"
    testClassesDirs = suite.output.classesDirs
    classpath = suite.runtimeClasspath
    val stressIters = providers.systemProperty("mazewall.vtStressIterations").orNull
    val timeoutOverride = providers.systemProperty("mazewall.kernelhound.testTimeout").orNull
    systemProperty("junit.jupiter.execution.timeout.thread.mode.default", "SAME_THREAD")
    when {
        timeoutOverride != null -> systemProperty("junit.jupiter.execution.timeout.testable.method.default", timeoutOverride)
        stressIters != null -> systemProperty("junit.jupiter.execution.timeout.mode", "disabled")
        else -> systemProperty("junit.jupiter.execution.timeout.testable.method.default", "120s")
    }
}

fun Test.configureTestingBaselineLane() {
    configureTestingSuite("integrationTest")
    description = "Kernel tests that do not install on the JUnit worker JVM"
    forkEvery = 0
    maxParallelForks = 1
}

val isCi =
    providers.environmentVariable("CI").orNull.equals("true", ignoreCase = true) ||
        providers.environmentVariable("GITHUB_ACTIONS").orNull.equals("true", ignoreCase = true)

fun Test.configureTestingFreshJvmLane() {
    configureTestingSuite("freshJvmTest")
    description = "Kernel tests that install seccomp/USER_NOTIF on the worker JVM"
    forkEvery = 1
    maxParallelForks =
        BuildPolicy.resolveFreshJvmForks(
            providers.gradleProperty("mazewall.freshJvm.maxParallelForks").orNull,
            isCi,
            Runtime.getRuntime().availableProcessors(),
            BuildPolicy.hostMemoryGiB(),
        )
    providers.systemProperty("mazewall.vtStressIterations").orNull?.let {
        systemProperty("mazewall.vtStressIterations", it)
    }
    providers.systemProperty("mazewall.testing.allowBpfOnlyDaemonWithoutLandlock").orNull?.let {
        systemProperty("mazewall.testing.allowBpfOnlyDaemonWithoutLandlock", it)
    }
}

val integrationTest =
    tasks.register<Test>("integrationTest") {
        configureTestingBaselineLane()
    }

val freshJvmTest =
    tasks.register<Test>("freshJvmTest") {
        configureTestingFreshJvmLane()
        mustRunAfter(integrationTest)
    }

if (FocusedTestTasks.requested(gradle.startParameter)) {
    val integrationTestFocused =
        tasks.register<Test>("integrationTestFocused") {
            configureTestingBaselineLane()
        }
    tasks.register<Test>("freshJvmTestFocused") {
        configureTestingFreshJvmLane()
        mustRunAfter(integrationTestFocused)
    }
}

tasks.check {
    dependsOn(integrationTest, freshJvmTest)
}

dependencies {
    api(project(":platform"))
    api(project(":enforcer"))
    compileOnly(project(":sbob:core"))
    compileOnly(project(":sbob:schema"))
    compileOnly(libs.jetbrains.annotations)
    compileOnly(libs.junit.platform.launcher)
    compileOnly(libs.kotlinxCoroutines)
    compileOnly(project(":portals:testing"))

    testImplementation(project(":test-support:shared"))
    testImplementation(project(":test-support:native-fixtures"))
    testImplementation(project(":test-support:enforcer-fixtures"))
    testImplementation(project(":test-support:containers"))
    testImplementation(project(":portals:testing"))
    testImplementation(project(":sbob:core"))
    testImplementation(project(":sbob:schema"))
    testImplementation(kotlin("test"))
    testImplementation(libs.junit.jupiter.api)
    testImplementation(libs.junit.jupiter.params)
    testImplementation(libs.junit.platform.launcher)
    testImplementation(libs.kotest.property)
    testImplementation(libs.kotlinxCoroutines)
    testImplementation(libs.lincheck)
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
            "dev.mazewall.kernelhound.internal.scoped.ProcNetTcpParser*",
            "dev.mazewall.kernelhound.internal.scoped.TcpConservationDiff*",
            "dev.mazewall.kernelhound.internal.scoped.HarnessExclusionDetector*",
            "dev.mazewall.kernelhound.internal.testing.AllowedWritePathGuard*",
            "dev.mazewall.kernelhound.internal.testing.JavaHomePathGuard*",
            "dev.mazewall.kernelhound.internal.testing.JdkRuntimeMetadataPaths*",
            "dev.mazewall.kernelhound.internal.testing.BlindSpotRules*",
            "dev.mazewall.kernelhound.internal.testing.FdDescriptorTable*",
            "dev.mazewall.kernelhound.internal.testing.IoBoundaryEvaluator*",
            "dev.mazewall.kernelhound.internal.testing.IoBoundaryEffectRules*",
            "dev.mazewall.kernelhound.internal.testing.NonBlockingPurityEvaluator*",
            "dev.mazewall.kernelhound.internal.testing.TestProfilerBpfFilter*",
            "dev.mazewall.kernelhound.internal.testing.TestProfilerHandshakeWire*",
            "dev.mazewall.kernelhound.internal.testing.TestSupervisorProtocol*",
            "dev.mazewall.kernelhound.internal.testing.StackTraceFormatter*",
            "dev.mazewall.kernelhound.internal.sbob.SbobReconciliationEnforcer*",
            "dev.mazewall.kernelhound.internal.testing.SessionLifecycleMachine*",
            "dev.mazewall.kernelhound.internal.testing.TsyncHandshakeMachine*",
            "dev.mazewall.kernelhound.internal.testing.SupervisorReactorMachine*",
            "dev.mazewall.kernelhound.internal.testing.InspectorBridgeMachine*",
            "dev.mazewall.kernelhound.internal.testing.ScopeCoordinatorMachine*",
            "dev.mazewall.kernelhound.internal.testing.SyscallBarrierMachine*",
            "dev.mazewall.kernelhound.internal.testing.SyscallFaultMachine*",
            "dev.mazewall.kernelhound.internal.testing.SamplerLifecycleMachine*",
            "dev.mazewall.kernelhound.internal.testing.ResilienceRecorderMachine*",
            "dev.mazewall.kernelhound.internal.testing.ResilienceSuiteRecorder*",
            "dev.mazewall.kernelhound.internal.testing.DescendantProcessInspector*",
            "dev.mazewall.kernelhound.internal.testing.ExecFdLeakScanner*",
            "dev.mazewall.kernelhound.internal.testing.NativeTaskSnapshot*",
            "dev.mazewall.kernelhound.internal.testing.ThreadLeakSnapshot*",
            "dev.mazewall.kernelhound.internal.testing.VirtualCandidatePicker*",
            "dev.mazewall.kernelhound.internal.scoped.JfrFenceFilter*",
        ),
    )

    targetTests.set(
        setOf(
            "dev.mazewall.kernelhound.internal.scoped.HarnessExclusionDetectorTest",
            "dev.mazewall.kernelhound.internal.scoped.TcpConservationDiffTest",
            "dev.mazewall.kernelhound.JvmEffectParityEvaluatorTest",
            "dev.mazewall.kernelhound.JvmEffectParityRegressionTest",
            "dev.mazewall.kernelhound.NegativeSockFdCapabilityProbeTest",
            "dev.mazewall.kernelhound.NativeTaskSnapshotTest",
            "dev.mazewall.kernelhound.PortalCapabilityBoundaryTest",
            "dev.mazewall.kernelhound.PortalTwoDomainBoundaryUnitTest",
            "dev.mazewall.kernelhound.ResilienceSuiteRecorderTest",
            "dev.mazewall.kernelhound.SbobReconciliationAndMapperParityTest",
            "dev.mazewall.kernelhound.internal.testing.StateMachineTransitionMatrixTest",
            "dev.mazewall.kernelhound.internal.testing.SingleFlightSessionStarterTest",
            "dev.mazewall.kernelhound.internal.testing.TestSupervisorDaemonMainTest",
            "dev.mazewall.kernelhound.internal.testing.TestSupervisorLauncherTest",
            "dev.mazewall.kernelhound.testing.AllowedWritePathGuardTest",
            "dev.mazewall.kernelhound.testing.BarrierControlAndConnectMatcherTest",
            "dev.mazewall.kernelhound.testing.Commit2PoolAndWireTest",
            "dev.mazewall.kernelhound.testing.Commit3BlindSpotTest",
            "dev.mazewall.kernelhound.testing.DescendantProcessInspectorTest",
            "dev.mazewall.kernelhound.testing.FdDescriptorTableTest",
            "dev.mazewall.kernelhound.testing.IoBoundaryEvaluatorTest",
            "dev.mazewall.kernelhound.testing.IoBoundaryHandleAndReadPrefixesTest",
            "dev.mazewall.kernelhound.testing.KernelHoundErgonomicsAndOraclesTest",
            "dev.mazewall.kernelhound.testing.LiveStackCorrelatorTest",
            "dev.mazewall.kernelhound.testing.NonBlockingPurityEvaluatorTest",
            "dev.mazewall.kernelhound.testing.StackTraceFormatterTest",
            "dev.mazewall.kernelhound.testing.SyscallBarrierCoordinatorTest",
            "dev.mazewall.kernelhound.testing.SyscallFaultCoordinatorTest",
            "dev.mazewall.kernelhound.testing.TestInspectorBridgeTest",
            "dev.mazewall.kernelhound.testing.TestProfilerBpfFilterTest",
            "dev.mazewall.kernelhound.testing.TestProfilerInspectionPipelineTest",
            "dev.mazewall.kernelhound.testing.TestProfilerRuntimeHardeningTest",
            "dev.mazewall.kernelhound.testing.TestProfilerRuntimeStateTest",
            "dev.mazewall.kernelhound.testing.TestSupervisorSessionTest",
            "dev.mazewall.kernelhound.testing.TwoStepTsyncInstallerTest",
            "dev.mazewall.kernelhound.testing.ViolationDiagnosticsTest",
            "dev.mazewall.kernelhound.testing.ZeroCopyAndBlindSpotUnitTest",
        ),
    )

    timeoutConstInMillis.set(2000)
    timeoutFactor.set(BigDecimal.valueOf(1.25))

    coverageThreshold.set(90)
    mutationThreshold.set(71)
    testStrengthThreshold.set(78)
}
