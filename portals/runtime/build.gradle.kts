import io.mazewall.build.FocusedTestTasks
import io.mazewall.build.configureJpmsModule
import io.mazewall.build.registerKernelSourceSet
import org.gradle.api.attributes.LibraryElements
import org.gradle.api.attributes.Usage
import org.gradle.api.specs.Specs
import java.math.BigDecimal

plugins {
    id("mazewall.quality-conventions")
    id("mazewall.publishing-conventions")
    id("mazewall.pitest-conventions")
}

publishing {
    publications {
        create<MavenPublication>("mavenJava") { from(components["java"]) }
    }
}

configureJpmsModule("io.mazewall.portal.runtime")

kotlin {
    explicitApi()
    jvmToolchain(25)
    @OptIn(org.jetbrains.kotlin.gradle.dsl.abi.ExperimentalAbiValidation::class)
    abiValidation {
        filters {
            exclude {
                annotatedWith.add("io.mazewall.platform.lifecycle.MazewallInternal")
            }
        }
    }
}

registerKernelSourceSet("integrationTest")

/**
 * Full runtime classpath for spawned portal workers (issue: worker JVM must load
 * PortalWorkerMain + :portals:runtime/:platform/:enforcer). Referencing the FileCollection directly
 * gives tasks automatic build dependencies on the producer classes; converting it to a String
 * inside a systemProperty MUST stay lazy (providers.provider) — eager resolution at
 * configuration time is forbidden by Gradle 9 and produced empty paths (CNFE in workers).
 */
val portalWorkerClasspath =
    configurations.create("portalWorkerClasspath") {
        isCanBeConsumed = false
        isCanBeResolved = true
        attributes.attribute(Usage.USAGE_ATTRIBUTE, objects.named(Usage.JAVA_RUNTIME))
        attributes.attribute(LibraryElements.LIBRARY_ELEMENTS_ATTRIBUTE, objects.named(LibraryElements.JAR))
    }

// Plain FileCollection view so task doFirst blocks don't capture the script object
// (configuration-cache requirement).
val portalWorkerCpFiles: FileCollection = portalWorkerClasspath

val portalWorkerCpArgProvider =
    objects.newInstance(io.mazewall.build.PortalWorkerClasspathArgProvider::class.java).apply {
        workerCp.from(portalWorkerCpFiles)
    }

fun Test.configurePortalIntegrationSuite() {
    group = "verification"
    description = "Process-portal kernel tests (spawn worker JVM)"
    val delegatedCgroupRoot = providers.environmentVariable("MAZEWALL_TEST_DELEGATED_CGROUP_ROOT")
    inputs.property("delegatedCgroupRoot", delegatedCgroupRoot.orElse(""))
    delegatedCgroupRoot.orNull?.let { environment("MAZEWALL_TEST_DELEGATED_CGROUP_ROOT", it) }
    val ioTestDevice = providers.environmentVariable("MAZEWALL_TEST_BLOCK_IO_DEVICE")
    inputs.property("ioTestDevice", ioTestDevice.orElse(""))
    ioTestDevice.orNull?.let { environment("MAZEWALL_TEST_BLOCK_IO_DEVICE", it) }
    val supervisorQualification = providers.environmentVariable("MAZEWALL_QUALIFY_PORTAL_SUPERVISOR").orElse("0").get()
    inputs.property("supervisorQualification", supervisorQualification)
    environment("MAZEWALL_QUALIFY_PORTAL_SUPERVISOR", supervisorQualification)
    val requiresFreshPortalQualification =
        delegatedCgroupRoot.orNull != null || ioTestDevice.orNull != null || supervisorQualification == "1"
    if (requiresFreshPortalQualification) {
        outputs.doNotCacheIf("Portal host qualification requires fresh cgroup, device, or supervisor observations", Specs.SATISFIES_ALL)
        outputs.upToDateWhen(Specs.SATISFIES_NONE)
    }
    testClassesDirs = sourceSets["integrationTest"].output.classesDirs
    classpath = sourceSets["integrationTest"].runtimeClasspath
    useJUnitPlatform()
    filter {
        excludeTestsMatching("io.mazewall.portal.PortalIsolatedLauncherQualificationTest")
    }
    jvmArgs(
        "--enable-native-access=ALL-UNNAMED",
        "-Xmx256m",
        "-Dfile.encoding=UTF-8",
    )
    // Temporary scoped opt-out for pre-existing portal worker GC-rescue leak (fds=true is now hard-fail) tracked in:
    // docs/internals/backlog/issue-20261223-013821-430-close-pre-existing-test-fixture-leaks-in-enforcer-test.md
    systemProperty("mazewall.leakAudit.gcRescues", "false")
    val isCi =
        providers.environmentVariable("CI").orNull.equals("true", ignoreCase = true) ||
            providers.environmentVariable("GITHUB_ACTIONS").orNull.equals("true", ignoreCase = true)
    forkEvery = if (requiresFreshPortalQualification) 1 else 0
    maxParallelForks =
        if (requiresFreshPortalQualification) {
            1
        } else {
            io.mazewall.build.BuildPolicy.adaptiveFreshJvmForks(
                isCi,
                Runtime.getRuntime().availableProcessors(),
                io.mazewall.build.BuildPolicy
                    .hostMemoryGiB(),
            )
        }
    jvmArgumentProviders.add(portalWorkerCpArgProvider)
}

val integrationTest =
    tasks.register<Test>("integrationTest") {
        configurePortalIntegrationSuite()
    }

if (FocusedTestTasks.requested(gradle.startParameter)) {
    tasks.register<Test>("integrationTestFocused") {
        configurePortalIntegrationSuite()
    }
}

tasks.register<Test>("isolatedLauncherQualification") {
    group = "verification"
    description =
        "Run the opt-in disposable-host root launcher, namespace, credential, procfs, and cleanup gate"
    val qualificationEnabled =
        providers
            .gradleProperty("mazewallPortalIsolatedLauncherQualification")
            .map(String::toBooleanStrict)
            .orElse(false)
    inputs.property("qualificationEnabled", qualificationEnabled)
    onlyIf("requires -PmazewallPortalIsolatedLauncherQualification=true on a disposable host") {
        qualificationEnabled.get()
    }
    testClassesDirs = sourceSets["integrationTest"].output.classesDirs
    classpath = sourceSets["integrationTest"].runtimeClasspath
    useJUnitPlatform()
    filter {
        includeTestsMatching("io.mazewall.portal.PortalIsolatedLauncherQualificationTest")
    }
    jvmArgs(
        "--enable-native-access=ALL-UNNAMED",
        "-Xmx256m",
        "-Dfile.encoding=UTF-8",
    )
    // Temporary scoped opt-out for pre-existing portal worker GC-rescue leak (fds=true is now hard-fail) tracked in:
    // docs/internals/backlog/issue-20261223-013821-430-close-pre-existing-test-fixture-leaks-in-enforcer-test.md
    systemProperty("mazewall.leakAudit.gcRescues", "false")
    jvmArgumentProviders.add(portalWorkerCpArgProvider)
    outputs.upToDateWhen { false }
    outputs.cacheIf { false }
}

tasks.test {
    useJUnitPlatform()
    jvmArgs("--enable-native-access=ALL-UNNAMED", "-XX:+EnableDynamicAgentLoading")
    jvmArgumentProviders.add(portalWorkerCpArgProvider)
}

dependencies {
    api(project(":platform"))
    api(project(":enforcer"))
    portalWorkerClasspath(project(":portals:worker"))
    testImplementation(project(":test-support:shared"))
    testImplementation(project(":test-support:native-fixtures"))
    testImplementation(project(":test-support:enforcer-fixtures"))
    testImplementation(kotlin("test"))
    testImplementation(libs.junit.jupiter.api)
    testImplementation(libs.junit.jupiter.params)
    testImplementation(libs.jazzer.junit) {
        exclude(group = "org.junit.jupiter")
        exclude(group = "org.junit.platform")
    }
    testRuntimeOnly(libs.junit.jupiter.engine)
    testRuntimeOnly(libs.slf4j.nop)
    add("integrationTestImplementation", kotlin("test"))
    add("integrationTestImplementation", libs.junit.jupiter.api)
    add("integrationTestRuntimeOnly", libs.junit.jupiter.engine)
}

pitest {
    targetClasses.set(
        setOf(
            "io.mazewall.portal.spi.PortalFrame*",
            "io.mazewall.portal.spi.PortalKind*",
            "io.mazewall.portal.wire.PortalMethod*",
            "io.mazewall.portal.wire.PortalCodec*",
            "io.mazewall.portal.internal.PortalBrokerCallMachine*",
            "io.mazewall.portal.internal.PortalIsolatedLauncherSessionMachine*",
            "io.mazewall.portal.spi.ProcessBrokerLifecycle*",
            "io.mazewall.portal.spi.PortalGrantTransfer*",
            "io.mazewall.portal.PortalGrantRoots*",
            "io.mazewall.portal.wire.PortalReplyBudget*",
            "io.mazewall.portal.internal.PortalRequestByteBudget*",
            "io.mazewall.portal.internal.PortalReplacementMachine*",
            "io.mazewall.portal.internal.PortalCallAdmission*",
            "io.mazewall.portal.internal.PortalStatefulInvocationGate*",
            "io.mazewall.portal.spi.PosixPathTrust*",
            "io.mazewall.portal.spi.WorkerBundleIntegrity*",
            "io.mazewall.portal.spi.RawPortalClasspathValidation*",
            "io.mazewall.portal.spi.PortalParentAuthorization*",
        ),
    )
    targetTests.set(
        setOf(
            "io.mazewall.portal.PortalFrameTest",
            "io.mazewall.portal.PortalCodecTest",
            "io.mazewall.portal.PortalBrokerCallMachineTest",
            "io.mazewall.portal.PortalIsolatedLauncherSessionMachineTest",
            "io.mazewall.portal.ProcessBrokerLifecycleMachineTest",
            "io.mazewall.portal.RawPortalTest",
            "io.mazewall.portal.PortalGrantRootsTest",
            "io.mazewall.portal.PortalCapabilitySubmissionTest",
            "io.mazewall.portal.PortalReplyBudgetTest",
            "io.mazewall.portal.PortalConfiguredTransportBoundsTest",
            "io.mazewall.portal.PortalReplacementMachineTest",
            "io.mazewall.portal.PortalRetirementAdmissionTest",
            "io.mazewall.portal.PortalParentAuthorizationTest",
            "io.mazewall.portal.WorkerBundleMaterializerTest",
            "io.mazewall.portal.PortalRuntimeClasspathTest",
            "io.mazewall.portal.PortalRuntimeLimitsTest",
            "io.mazewall.portal.PortalIsolatedLauncherAndCgroupUnitTest",
            "io.mazewall.portal.PortalDeclaredExceptionMapperTest",
        ),
    )
    timeoutConstInMillis.set(2000)
    timeoutFactor.set(BigDecimal.valueOf(1.25))
    coverageThreshold.set(87)
    mutationThreshold.set(70)
    testStrengthThreshold.set(78)
}
