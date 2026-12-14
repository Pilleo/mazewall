import io.mazewall.build.BuildPolicy
import io.mazewall.build.FocusedTestTasks
import io.mazewall.build.grantFriendAccess

plugins {
    id("mazewall.quality-conventions")
    id("mazewall.publishing-conventions")
}

publishing {
    publications {
        create<MavenPublication>("mavenJava") { from(components["java"]) }
    }
}

kotlin {
    jvmToolchain(25)
    @OptIn(org.jetbrains.kotlin.gradle.dsl.abi.ExperimentalAbiValidation::class)
    abiValidation {
        filters {
            exclude {
                byNames.addAll(
                    "io.mazewall.portal.Capability",
                    "io.mazewall.portal.Capability.Companion",
                    "io.mazewall.portal.MaterializedWorkerBundle",
                    "io.mazewall.portal.PortalChannelKt",
                    "io.mazewall.portal.PortalFrame",
                    "io.mazewall.portal.PortalFrame.**",
                    "io.mazewall.portal.PortalKind.**",
                    "io.mazewall.portal.PortalKind",
                    "io.mazewall.portal.PortalRemoteFailureCodec",
                    "io.mazewall.portal.PortalServiceManifestCatalog",
                    "io.mazewall.portal.PortalServiceManifestCodec",
                    "io.mazewall.portal.PortalServiceRegistry",
                    "io.mazewall.portal.PortalWorkerArtifactCatalog",
                    "io.mazewall.portal.PortalWorkerBundleFormat",
                    "io.mazewall.portal.WorkerBundleMaterializer",
                )
            }
        }
    }
}

sourceSets {
    create("integrationTest") {
        compileClasspath += main.get().output + test.get().output
        runtimeClasspath += main.get().output + test.get().output
    }
}

val kotlinExtension = extensions.getByType<org.jetbrains.kotlin.gradle.dsl.KotlinJvmProjectExtension>()
val kotlinCompilations = kotlinExtension.target.compilations
grantFriendAccess(setOf("main", "test", "integrationTest"), ":platform")
grantFriendAccess(setOf("test", "integrationTest"), ":test-support:native-fixtures")

kotlinCompilations.named("integrationTest") {
    associateWith(kotlinCompilations.getByName("main"))
    associateWith(kotlinCompilations.getByName("test"))
}

evaluationDependsOn(":portals:worker")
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
    }

// Plain FileCollection view so task doFirst blocks don't capture the script object
// (configuration-cache requirement).
val portalWorkerCpFiles: FileCollection = portalWorkerClasspath

/**
 * Carries the worker classpath as a JVM arg; @Classpath gives implicit producer deps and
 * CC-compatible fingerprinting. Resolution happens at execution time.
 */
abstract class PortalWorkerClasspathArgProvider
    @javax.inject.Inject
    constructor(
        @get:Classpath private val workerCp: FileCollection,
    ) : CommandLineArgumentProvider {
        override fun asArguments(): Iterable<String> = listOf("-Dio.mazewall.portal.worker.classpath=" + workerCp.asPath)
    }

val portalWorkerCpArgProvider =
    objects.newInstance(PortalWorkerClasspathArgProvider::class.java, portalWorkerCpFiles)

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
    outputs.doNotCacheIf("Portal supervisor qualification requires fresh process and cgroup observations") { supervisorQualification == "1" }
    outputs.upToDateWhen { supervisorQualification != "1" }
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
    systemProperty("kotest.framework.classpath.scanning.config.disable", "true")
    forkEvery = 1
    val isCi =
        providers.environmentVariable("CI").orNull.equals("true", ignoreCase = true) ||
            providers.environmentVariable("GITHUB_ACTIONS").orNull.equals("true", ignoreCase = true)
    maxParallelForks =
        if (delegatedCgroupRoot.isPresent || supervisorQualification == "1") {
            1
        } else {
            BuildPolicy
                .adaptiveFreshJvmForks(
                    isCi,
                    Runtime.getRuntime().availableProcessors(),
                    BuildPolicy
                        .hostMemoryGiB(),
                )
        }
    // Worker classpath resolution happens at EXECUTION time (Gradle 9 forbids eager
    // configuration-time resolution), so the producer must be built explicitly or the
    // resolved path is missing worker classes -> ClassNotFoundException in the worker JVM.
    dependsOn(":portals:worker:jar")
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
    systemProperty("kotest.framework.classpath.scanning.config.disable", "true")
    dependsOn(":portals:worker:jar")
    jvmArgumentProviders.add(portalWorkerCpArgProvider)
    outputs.upToDateWhen { false }
    outputs.cacheIf { false }
}

tasks.test {
    useJUnitPlatform()
    jvmArgs("--enable-native-access=ALL-UNNAMED")
    systemProperty("kotest.framework.classpath.scanning.config.disable", "true")
    dependsOn(":portals:worker:jar")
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
    testImplementation(libs.kotest.assertions)
    testRuntimeOnly(libs.junit.jupiter.engine)
    testRuntimeOnly(libs.slf4j.nop)
    add("integrationTestImplementation", kotlin("test"))
    add("integrationTestImplementation", libs.junit.jupiter.api)
    add("integrationTestRuntimeOnly", libs.junit.jupiter.engine)
}
