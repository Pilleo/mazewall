import io.mazewall.build.grantFriendAccess
import java.math.BigDecimal

plugins {
    id("mazewall.quality-conventions")
    id("mazewall.publishing-conventions")
    id("mazewall.pitest-conventions")
}

publishing {
    publications {
        create<MavenPublication>("mavenJava") {
            from(components["java"])
        }
    }
}

tasks.named<Jar>("jar") {
    manifest {
        attributes("Automatic-Module-Name" to "io.mazewall.platform")
    }
}

kotlin {
    jvmToolchain(25)
    explicitApi()
    @OptIn(org.jetbrains.kotlin.gradle.dsl.abi.ExperimentalAbiValidation::class)
    abiValidation()
}

sourceSets {
    create("integrationTest") {
        compileClasspath += main.get().output + test.get().output
        runtimeClasspath += main.get().output + test.get().output
    }
}

// Isolated synthetic helper; it is never added to the production or default test classpath.
val managedT4Fixture = sourceSets.create("managedT4Fixture")
val managedT4PlatformFixtureJar =
    tasks.register<Jar>("managedT4PlatformFixtureJar") {
        val mainJar = tasks.named<Jar>("jar")
        dependsOn(mainJar, managedT4Fixture.classesTaskName)
        archiveClassifier.set("managed-t4-fixture")
        duplicatesStrategy = DuplicatesStrategy.FAIL
        from(mainJar.flatMap { it.archiveFile }.map { zipTree(it) }) {
            exclude("META-INF/MANIFEST.MF")
            exclude("io/mazewall/ffi/internal/LiveStackBootstrap.class")
            exclude("io/mazewall/ffi/internal/LiveStackBootstrap\$*.class")
        }
        from(managedT4Fixture.output) {
            include("io/mazewall/ffi/internal/LiveStackBootstrap.class")
            include("io/mazewall/ffi/internal/LiveStackBootstrap\$*.class")
        }
    }
val managedT4FixtureElements =
    configurations.create("managedT4FixtureElements") {
        isCanBeConsumed = true
        isCanBeResolved = false
        outgoing.artifact(managedT4PlatformFixtureJar)
    }

val kotlinExtension = extensions.getByType<org.jetbrains.kotlin.gradle.dsl.KotlinJvmProjectExtension>()
val kotlinCompilations = kotlinExtension.target.compilations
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

val integrationTest =
    tasks.register<Test>("integrationTest") {
        group = "verification"
        testClassesDirs = sourceSets["integrationTest"].output.classesDirs
        classpath = sourceSets["integrationTest"].runtimeClasspath
        forkEvery = 1
    }

val cAbiOracle = layout.buildDirectory.file("abi-oracle/layout-oracle")
val cAbiOracleDirectory = layout.buildDirectory.dir("abi-oracle")

val compileCAbiOracle =
    tasks.register<Exec>("compileCAbiOracle") {
        group = "verification"
        description = "Compiles the host C-header ABI oracle used by Layouts tests."
        val sourceFile = layout.projectDirectory.file("src/test/resources/abi/layout_oracle.c")
        val includeDir = rootProject.layout.projectDirectory.dir("profiler/native/include")
        inputs.file(sourceFile)
        inputs.file(includeDir.file("live_stack_context_abi.h"))
        inputs.file(includeDir.file("live_stack_match_abi.h"))
        inputs.property(
            "preprocessedHostAbiFingerprint",
            providers.of(io.mazewall.build.CAbiOracleFingerprint::class.java) {
                parameters.sourceFile.set(sourceFile)
                parameters.includeDirectory.set(includeDir)
            },
        )
        outputs.file(cAbiOracle)
        outputs.doNotCacheIf("The oracle must use the current host compiler and headers") { true }
        commandLine(
            "/bin/sh",
            "-c",
            """
            set -eu
            mkdir -p "$1"
            temporary=${'$'}(mktemp -d "$1/.layout-oracle.XXXXXXXX")
            trap 'rm -rf -- "${'$'}temporary"' EXIT
            cc -std=c11 -Wall -Werror -I"$4" "$2" -o "${'$'}temporary/layout-oracle"
            mv -fT -- "${'$'}temporary/layout-oracle" "$3"
            """.trimIndent(),
            "compileCAbiOracle",
            cAbiOracleDirectory.get().asFile.absolutePath,
            layout.projectDirectory
                .file("src/test/resources/abi/layout_oracle.c")
                .asFile.absolutePath,
            cAbiOracle.get().asFile.absolutePath,
            rootProject.layout.projectDirectory
                .dir("profiler/native/include")
                .asFile.absolutePath,
        )
    }

tasks.register<Exec>("verifyCAbi") {
    group = "verification"
    description = "Runs the mandatory C-header ABI oracle."
    dependsOn(compileCAbiOracle)
    commandLine(cAbiOracle.get().asFile.absolutePath)
}

tasks.test {
    dependsOn(compileCAbiOracle)
    inputs.file(cAbiOracle).withPropertyName("cAbiOracle").withPathSensitivity(PathSensitivity.NONE)
}

grantFriendAccess(setOf("test", "integrationTest"), ":test-support:shared", ":test-support:native-fixtures")

dependencies {
    testImplementation(project(":test-support:shared"))
    testImplementation(project(":test-support:native-fixtures"))
    testImplementation(kotlin("test"))
    testImplementation(libs.junit.jupiter.api)
    testImplementation(libs.junit.jupiter.params)
    testImplementation(libs.kotest.assertions)
    testImplementation(libs.kotest.property)
    testImplementation(libs.kotest.runner)
    testImplementation(libs.kotlinxCoroutines)
    testRuntimeOnly(libs.junit.jupiter.engine)
    testRuntimeOnly(libs.slf4j.nop)
}

pitest {
    targetClasses.set(
        setOf(
            "io.mazewall.platform.syscall.SeccompAction*",
            "io.mazewall.platform.daemon.UnixListenDaemonMachine*",
            "io.mazewall.ffi.networking.SeccompConnectionMachine*",
            "io.mazewall.platform.syscall.PrctlCommand*",
            "io.mazewall.platform.syscall.NetworkSyscallMapper*",
        ),
    )
    excludedClasses.set(
        setOf(
            // ACT_KILL_THREAD's native code is the kernel's zero value, so PIT's
            // "replace return with zero" mutant is observationally equivalent.
            "io.mazewall.platform.syscall.SeccompAction${'$'}ACT_KILL_THREAD",
        ),
    )
    // Kotlin inserts this non-null check for AtomicReference.get(); stateRef's
    // generic contract makes a null result impossible, so removing it is also
    // observationally equivalent.
    excludedMethods.set(setOf("apply\\${'$'}io_mazewall_platform"))
    targetTests.set(
        setOf(
            "io.mazewall.platform.lifecycle.SeccompActionTest",
            "io.mazewall.platform.daemon.UnixListenDaemonMachineTest",
            "io.mazewall.ffi.networking.SeccompConnectionMachineTest",
            "io.mazewall.platform.lifecycle.PrctlCommandTest",
            "io.mazewall.platform.lifecycle.NetworkSyscallMapperTest",
        ),
    )
    timeoutConstInMillis.set(2000)
    timeoutFactor.set(BigDecimal.valueOf(1.25))

    // Host-unit floor for pure ABI values and protocol state machines.
    coverageThreshold.set(97)
    mutationThreshold.set(61)
    testStrengthThreshold.set(98)
}
