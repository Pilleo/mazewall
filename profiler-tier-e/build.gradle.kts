import io.mazewall.build.BuildPolicy
import io.mazewall.build.FocusedTestTasks
import io.mazewall.build.GenerateInvocationStateBtf
import io.mazewall.build.grantFriendAccess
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
    mainClass.set("io.mazewall.profiler.tierE.daemon.TierEKotlinDaemonMain")
    applicationName = "tier-e-daemon"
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
        clangVersion.set(providers.of(io.mazewall.build.ClangVersionValueSource::class.java) {})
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
    from(rootProject.file("profiler/native/tests/TierEAllTargetWorkload.java")) { into("tierE") }
}

val triageClasspath =
    configurations.create("triageClasspath") {
        isCanBeConsumed = false
        isCanBeResolved = true
    }

val toolingSourceSet =
    sourceSets.create("tooling") {
        compileClasspath += sourceSets.main.get().output + triageClasspath
        runtimeClasspath += sourceSets.main.get().output + triageClasspath
    }

sourceSets.test {
    compileClasspath += toolingSourceSet.output + triageClasspath
    runtimeClasspath += toolingSourceSet.output + triageClasspath
}

for (suite in listOf("integrationTest", "freshJvmTest", "rootfulContainerTest")) {
    sourceSets.named(suite) {
        compileClasspath += toolingSourceSet.output + triageClasspath
        runtimeClasspath += toolingSourceSet.output + triageClasspath
    }
    configurations.named("${suite}Implementation") {
        extendsFrom(configurations.testImplementation.get())
    }
    configurations.named("${suite}RuntimeOnly") {
        extendsFrom(configurations.testRuntimeOnly.get())
    }
}

dependencies {
    implementation(project(":platform"))
    implementation(project(":enforcer"))
    implementation(project(":profiler"))
    implementation(libs.kotlinxSerialization)
    implementation(libs.kotlinxCoroutines)
    compileOnly(libs.jetbrains.annotations)

    triageClasspath(project(mapOf("path" to ":profiler", "configuration" to "triageRuntimeElements")))
    "toolingImplementation"(project(":test-support:containers"))

    testImplementation(project(":test-support:shared"))
    testImplementation(project(":test-support:native-fixtures"))
    testImplementation(project(":test-support:enforcer-fixtures"))
    testImplementation(project(":test-support:containers"))
    testImplementation(kotlin("test"))
    testImplementation(libs.junit.jupiter.api)
    testImplementation(libs.junit.jupiter.params)
    testImplementation(libs.archunit.junit5)
    testRuntimeOnly(kotlin("reflect"))
    testRuntimeOnly(libs.junit.jupiter.engine)
    testRuntimeOnly(libs.slf4j.nop)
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

val triageJars =
    triageClasspath.incoming
        .artifactView {
            componentFilter { id ->
                id is ProjectComponentIdentifier && id.projectPath == ":profiler"
            }
        }.files

val tierEToolingJar =
    tasks.register<Jar>("tierEToolingJar") {
        archiveBaseName.set("tier-e-tools")
        from(toolingSourceSet.output)
        from(containerSupportJars.map { files -> files.map(::zipTree) })
    }

val tierEToolsStartScripts =
    tasks.register<org.gradle.jvm.application.tasks.CreateStartScripts>("tierEToolsStartScripts") {
        applicationName = "tier-e-tools"
        mainClass.set("io.mazewall.profiler.tierE.tools.TierEToolsMainKt")
        classpath = files(tierEToolingJar, triageJars, tasks.named("jar"), configurations.runtimeClasspath)
        defaultJvmOpts = application.applicationDefaultJvmArgs
        outputDir =
            layout.buildDirectory
                .dir("tier-e-tools-scripts")
                .get()
                .asFile
    }

val tierETargetHelperStartScripts =
    tasks.register<org.gradle.jvm.application.tasks.CreateStartScripts>("tierETargetHelperStartScripts") {
        applicationName = "tier-e-target-helper"
        mainClass.set("io.mazewall.profiler.tierE.daemon.TierETargetHelperKt")
        classpath = files(tasks.named("jar"), configurations.runtimeClasspath)
        defaultJvmOpts = application.applicationDefaultJvmArgs
        outputDir =
            layout.buildDirectory
                .dir("tier-e-target-helper-scripts")
                .get()
                .asFile
    }

distributions.main {
    contents {
        from(tierEToolingJar) { into("lib") }
        from(triageJars) { into("lib") }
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
    ":platform",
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
for (compilationName in listOf("tooling", "test", "integrationTest", "freshJvmTest", "rootfulContainerTest")) {
    kotlinCompilations.named(compilationName) {
        compileTaskProvider.configure {
            (this as org.jetbrains.kotlin.gradle.tasks.BaseKotlinCompile).friendPaths.from(triageJars)
        }
    }
}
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

fun Test.configureTierESuite(suiteName: String) {
    val suite = sourceSets[suiteName]
    group = "verification"
    testClassesDirs = suite.output.classesDirs
    classpath = suite.runtimeClasspath
    environment("TIER_E_A4_DIAGNOSTIC_ARM", "")
    environment("TIER_E_TEST_BOUNDARY_DIAGNOSTICS", "")
}

val integrationTest =
    tasks.register<Test>("integrationTest") {
        configureTierESuite("integrationTest")
        description = "Tier E integration tests that do not install on the JUnit worker JVM"
        outputs.cacheIf { false }
        forkEvery = 0
        maxParallelForks = 1
        dependsOn("rootfulContainerTest")
    }

val rootfulContainerTest =
    tasks.register<Test>("rootfulContainerTest") {
        configureTierESuite("rootfulContainerTest")
        description = "Short endpoint-gated Docker/Podman rootful Tier E tests"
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
                        .dir("tier-e-installed-qualification")
                        .get()
                        .asFile.absolutePath,
                ).get(),
        )
        outputs.cacheIf { false }
        forkEvery = 1
        maxParallelForks = 1
    }

fun Test.configureTierEFreshJvmLane() {
    configureTierESuite("freshJvmTest")
    description = "Tier E kernel tests that install seccomp/USER_NOTIF on the worker JVM"
    forkEvery = 1
    val isCi =
        providers.environmentVariable("CI").orNull.equals("true", ignoreCase = true) ||
            providers.environmentVariable("GITHUB_ACTIONS").orNull.equals("true", ignoreCase = true)
    maxParallelForks =
        BuildPolicy
            .adaptiveFreshJvmForks(
                isCi,
                Runtime.getRuntime().availableProcessors(),
                BuildPolicy
                    .hostMemoryGiB(),
            )
    outputs.cacheIf { false }
}

val freshJvmTest =
    tasks.register<Test>("freshJvmTest") {
        configureTierEFreshJvmLane()
        mustRunAfter(integrationTest)
    }

if (FocusedTestTasks.requested(gradle.startParameter)) {
    val integrationTestFocused =
        tasks.register<Test>("integrationTestFocused") {
            configureTierESuite("integrationTest")
        }
    tasks.register<Test>("freshJvmTestFocused") {
        configureTierEFreshJvmLane()
        mustRunAfter(integrationTestFocused)
    }
}

tasks.withType<Test>().configureEach {
    System.getProperty("tier.e.agent")?.let { systemProperty("tier.e.agent", it) }
    System.getProperty("tier.e.workloadClasspath")?.let { systemProperty("tier.e.workloadClasspath", it) }
}

tasks.check {
    dependsOn(integrationTest, freshJvmTest)
}

val installedDistributionTestClasses =
    listOf(
        "io.mazewall.profiler.tierE.tools.TierEInstalledLauncherTest",
        "io.mazewall.profiler.tierE.daemon.TierETargetHelperTest",
    )

tasks.test {
    filter {
        installedDistributionTestClasses.forEach { excludeTestsMatching(it) }
    }
}

val installedDistributionTest =
    tasks.register<Test>("installedDistributionTest") {
        description = "Runs Tier E tests that exercise the installed tier-e-daemon distribution."
        group = "verification"
        testClassesDirs = sourceSets["test"].output.classesDirs
        classpath = sourceSets["test"].runtimeClasspath
        dependsOn("installDist")
        inputs
            .dir(layout.buildDirectory.dir("install/tier-e-daemon"))
            .withPropertyName("installedTierEDistribution")
            .withPathSensitivity(PathSensitivity.RELATIVE)
        useJUnitPlatform()
        filter {
            installedDistributionTestClasses.forEach { includeTestsMatching(it) }
        }
    }

tasks.named("unitCheck") {
    dependsOn(installedDistributionTest)
}
