import io.mazewall.build.configureJpmsModule
import io.mazewall.build.registerKernelSourceSet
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

configureJpmsModule("io.mazewall.platform")

kotlin {
    jvmToolchain(25)
    explicitApi()
    @OptIn(org.jetbrains.kotlin.gradle.dsl.abi.ExperimentalAbiValidation::class)
    abiValidation {
        filters {
            exclude {
                annotatedWith.add("io.mazewall.platform.lifecycle.MazewallInternal")
                byNames.addAll(
                    "io.mazewall.ffi.**",
                    "io.mazewall.platform.engine.**",
                    "io.mazewall.platform.socket.**",
                    "io.mazewall.platform.daemon.**",
                    "io.mazewall.platform.seccomp.**",
                    "io.mazewall.platform.subprocess.**",
                )
            }
        }
    }
}

registerKernelSourceSet("integrationTest")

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
        val includeDir = rootProject.layout.projectDirectory.dir("enforcer/native/include")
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
            cc -std=c11 -Wall -Werror -Wl,--build-id=none -I"$4" "$2" -o "${'$'}temporary/layout-oracle"
            mv -fT -- "${'$'}temporary/layout-oracle" "$3"
            """.trimIndent(),
            "compileCAbiOracle",
            cAbiOracleDirectory.get().asFile.absolutePath,
            layout.projectDirectory
                .file("src/test/resources/abi/layout_oracle.c")
                .asFile.absolutePath,
            cAbiOracle.get().asFile.absolutePath,
            rootProject.layout.projectDirectory
                .dir("enforcer/native/include")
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
    jvmArgs(
        "--add-opens=java.base/java.lang=ALL-UNNAMED",
        "--add-opens=java.base/java.util=ALL-UNNAMED",
        "-XX:+EnableDynamicAgentLoading",
        "-XX:-UseCompactObjectHeaders",
    )
}

dependencies {
    testImplementation(project(":test-support:shared"))
    testImplementation(project(":test-support:native-fixtures"))
    testImplementation(kotlin("test"))
    testImplementation(libs.junit.jupiter.api)
    testImplementation(libs.junit.jupiter.params)
    testImplementation(libs.kotest.property)
    testImplementation(libs.kotlinxCoroutines)
    testImplementation(libs.lincheck)
    testRuntimeOnly(kotlin("reflect"))
    testRuntimeOnly(libs.junit.jupiter.engine)
    testRuntimeOnly(libs.slf4j.nop)
}

pitest {
    targetClasses.set(
        setOf(
            "io.mazewall.platform.daemon.UnixListenDaemonMachine*",
            "io.mazewall.ffi.networking.SeccompConnectionMachine*",
            "io.mazewall.platform.fd.ResourceRetirement*",
            "io.mazewall.platform.seccomp.BpfSimulator*",
            "io.mazewall.platform.seccomp.UserNotifValidation*",
            "io.mazewall.platform.seccomp.UserNotifReply*",
            "io.mazewall.platform.socket.BoundedWireReader*",
            "io.mazewall.platform.socket.BoundedWireWriter*",
            "io.mazewall.platform.socket.StrictUtf8*",
            "io.mazewall.platform.lifecycle.PathNormalizer*",
            "io.mazewall.platform.lifecycle.SandboxedPath*",
            "io.mazewall.platform.subprocess.ElfInterpreterParser*",
            "io.mazewall.platform.subprocess.SubprocessFileActionsPlan*",
            "io.mazewall.ffi.internal.LiveStackProtocolCodec*",
        ),
    )
    // Kotlin inserts this non-null check for AtomicReference.get(); stateRef's
    // generic contract makes a null result impossible, so removing it is also
    // observationally equivalent.
    // Unit-returning cleanup/rollback lambdas discard their return value, so
    // PIT's "replace return value with null" mutant is observationally equivalent.
    excludedMethods.addAll(
        "apply\\${'$'}io_mazewall_platform",
        "*applyOrClose*lambda*1",
        "*applyOrRetire*lambda*1",
        "*runWithRollback*lambda*0",
        "*runWithFailureRollback*lambda*0",
        "*runWithCleanup*lambda*",
    )
    targetTests.set(
        setOf(
            "io.mazewall.platform.daemon.UnixListenDaemonMachineTest",
            "io.mazewall.ffi.networking.SeccompConnectionMachineTest",
            "io.mazewall.platform.fd.ResourceRetirementTest",
            "io.mazewall.platform.seccomp.BpfSimulatorTest",
            "io.mazewall.platform.seccomp.UserNotifValidationTest",
            "io.mazewall.platform.seccomp.UserNotifSharedTest",
            "io.mazewall.platform.socket.BoundedWireCodecTest",
            "io.mazewall.platform.lifecycle.PathNormalizerSymlinkTest",
            "io.mazewall.platform.lifecycle.PathNormalizerToctouTest",
            "io.mazewall.platform.lifecycle.SandboxedPathContainmentTest",
            "io.mazewall.platform.subprocess.ElfInterpreterParserTest",
            "io.mazewall.platform.subprocess.SubprocessFdPlanTest",
            "io.mazewall.ffi.internal.LiveStackProtocolCodecTest",
            "io.mazewall.ffi.internal.LiveStackProtocolCodecPitestTest",
        ),
    )
    timeoutConstInMillis.set(2000)
    timeoutFactor.set(BigDecimal.valueOf(1.25))

    // Host-unit floor for Zone 0 validators, codecs, path normalizers, and protocol state machines.
    coverageThreshold.set(92)
    mutationThreshold.set(82)
    testStrengthThreshold.set(87)
}
