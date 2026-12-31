import dev.mazewall.build.FocusedTestTasks
import dev.mazewall.build.configureJpmsModule
import dev.mazewall.build.registerKernelSourceSet
import org.gradle.api.attributes.LibraryElements
import org.gradle.api.attributes.Usage
import org.gradle.api.specs.Specs
import java.math.BigDecimal

plugins {
    id("mazewall.quality-conventions")
    id("mazewall.publishing-conventions")
    id("mazewall.pitest-conventions")
}

description = "Process-isolated JVM portal broker runtime, wire codecs, and zero-plugin Portals.isolate API"

base {
    archivesName.set("portals-${project.name}")
}

publishing {
    publications {
        create<MavenPublication>("mavenJava") {
            artifactId = "portals-${project.name}"
            from(components["java"])
        }
    }
}

configureJpmsModule("dev.mazewall.portal.runtime")

kotlin {
    explicitApi()
    jvmToolchain(25)
    @OptIn(org.jetbrains.kotlin.gradle.dsl.abi.ExperimentalAbiValidation::class)
    abiValidation {
        filters {
            exclude {
                annotatedWith.add("dev.mazewall.platform.lifecycle.MazewallInternal")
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
    objects.newInstance(dev.mazewall.build.PortalWorkerClasspathArgProvider::class.java).apply {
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
        excludeTestsMatching("dev.mazewall.portal.PortalIsolatedLauncherQualificationTest")
    }
    jvmArgs(
        "--enable-native-access=ALL-UNNAMED",
        "-Xmx256m",
        "-Dfile.encoding=UTF-8",
    )
    val isCi =
        providers.environmentVariable("CI").orNull.equals("true", ignoreCase = true) ||
            providers.environmentVariable("GITHUB_ACTIONS").orNull.equals("true", ignoreCase = true)
    forkEvery = if (requiresFreshPortalQualification) 1 else 0
    maxParallelForks =
        if (requiresFreshPortalQualification) {
            1
        } else {
            dev.mazewall.build.BuildPolicy.resolveFreshJvmForks(
                providers.gradleProperty("mazewall.freshJvm.maxParallelForks").orNull,
                isCi,
                Runtime.getRuntime().availableProcessors(),
                dev.mazewall.build.BuildPolicy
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
        includeTestsMatching("dev.mazewall.portal.PortalIsolatedLauncherQualificationTest")
    }
    jvmArgs(
        "--enable-native-access=ALL-UNNAMED",
        "-Xmx256m",
        "-Dfile.encoding=UTF-8",
    )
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
            "dev.mazewall.portal.spi.PortalFrame*",
            "dev.mazewall.portal.spi.PortalKind*",
            "dev.mazewall.portal.wire.PortalMethod*",
            "dev.mazewall.portal.wire.PortalCodec*",
            "dev.mazewall.portal.internal.PortalBrokerCallMachine*",
            "dev.mazewall.portal.internal.PortalIsolatedLauncherSessionMachine*",
            "dev.mazewall.portal.spi.ProcessBrokerLifecycle*",
            "dev.mazewall.portal.spi.PortalGrantTransfer*",
            "dev.mazewall.portal.PortalGrantRoots*",
            "dev.mazewall.portal.wire.PortalReplyBudget*",
            "dev.mazewall.portal.internal.PortalRequestByteBudget*",
            "dev.mazewall.portal.internal.RestartBudgetWindow*",
            "dev.mazewall.portal.internal.PortalCallAdmission*",
            "dev.mazewall.portal.internal.PortalStatefulInvocationGate*",
            "dev.mazewall.portal.spi.PosixPathTrust*",
            "dev.mazewall.portal.spi.WorkerBundleIntegrity*",
            "dev.mazewall.portal.spi.RawPortalClasspathValidation*",
            "dev.mazewall.portal.spi.PortalParentAuthorization*",
        ),
    )
    targetTests.set(
        setOf(
            "dev.mazewall.portal.*",
        ),
    )
    excludedTestClasses.set(
        setOf(
            "dev.mazewall.portal.fuzz.*",
            // Reads -Ddev.mazewall.portal.worker.classpath supplied only by tasks.test via CommandLineArgumentProvider.
            "dev.mazewall.portal.PortalPreExecLauncherTest",
        ),
    )
    timeoutConstInMillis.set(2000)
    timeoutFactor.set(BigDecimal.valueOf(1.25))
    coverageThreshold.set(87)
    mutationThreshold.set(70)
    testStrengthThreshold.set(78)
}
