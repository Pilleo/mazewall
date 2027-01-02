import dev.mazewall.build.configureJpmsModule
import dev.mazewall.build.registerKernelSourceSet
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

configureJpmsModule("dev.mazewall.platform")

kotlin {
    jvmToolchain(25)
    explicitApi()
    @OptIn(org.jetbrains.kotlin.gradle.dsl.abi.ExperimentalAbiValidation::class)
    abiValidation {
        filters {
            exclude {
                annotatedWith.add("dev.mazewall.platform.lifecycle.MazewallInternal")
                byNames.addAll(
                    "dev.mazewall.ffi.**",
                    "dev.mazewall.platform.engine.**",
                    "dev.mazewall.platform.socket.**",
                    "dev.mazewall.platform.daemon.**",
                    "dev.mazewall.platform.seccomp.**",
                    "dev.mazewall.platform.subprocess.**",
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
            providers.of(dev.mazewall.build.CAbiOracleFingerprint::class.java) {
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
            "dev.mazewall.platform.daemon.UnixListenDaemonMachine*",
            "dev.mazewall.ffi.networking.SeccompConnectionMachine*",
            "dev.mazewall.platform.fd.ResourceRetirement*",
            "dev.mazewall.platform.seccomp.BpfSimulator*",
            "dev.mazewall.platform.seccomp.SupervisedSyscall*",
            "dev.mazewall.platform.seccomp.UserNotifValidation*",
            "dev.mazewall.platform.seccomp.UserNotifReply*",
            "dev.mazewall.platform.socket.BoundedWireReader*",
            "dev.mazewall.platform.socket.BoundedWireWriter*",
            "dev.mazewall.platform.socket.OpenHowFlagDecoder*",
            "dev.mazewall.platform.socket.SockaddrDecoder*",
            "dev.mazewall.platform.socket.StrictUtf8*",
            "dev.mazewall.platform.process.ProcStatParser*",
            "dev.mazewall.ffi.DecodedOpenFlags*",
            "dev.mazewall.ffi.UnixFileType*",
            "dev.mazewall.ffi.PollReadiness*",
            "dev.mazewall.ffi.LandlockAbi*",
            "dev.mazewall.ffi.SocketFamily*",
            "dev.mazewall.ffi.SocketSemantics*",
            "dev.mazewall.ffi.DecodedSocketType*",
            "dev.mazewall.platform.lifecycle.PathNormalizer*",
            "dev.mazewall.platform.lifecycle.SandboxedPath*",
            "dev.mazewall.platform.subprocess.ElfInterpreterParser*",
            "dev.mazewall.platform.subprocess.SubprocessFileActionsPlan*",
            "dev.mazewall.ffi.internal.LiveStackProtocolCodec*",
        ),
    )
    // Kotlin inserts this non-null check for AtomicReference.get(); stateRef's
    // generic contract makes a null result impossible, so removing it is also
    // observationally equivalent.
    // Unit-returning cleanup/rollback lambdas discard their return value, so
    // PIT's "replace return value with null" mutant is observationally equivalent.
    excludedMethods.addAll(
        "apply\\${'$'}dev_mazewall_platform",
        "*applyOrClose*lambda*1",
        "*applyOrRetire*lambda*1",
        "*runWithRollback*lambda*0",
        "*runWithFailureRollback*lambda*0",
        "*runWithCleanup*lambda*",
    )
    targetTests.set(
        setOf(
            "dev.mazewall.platform.daemon.UnixListenDaemonMachineTest",
            "dev.mazewall.ffi.networking.SeccompConnectionMachineTest",
            "dev.mazewall.platform.fd.ResourceRetirementTest",
            "dev.mazewall.platform.seccomp.BpfSimulatorTest",
            "dev.mazewall.platform.seccomp.SupervisedSyscallTest",
            "dev.mazewall.platform.seccomp.UserNotifValidationTest",
            "dev.mazewall.platform.seccomp.UserNotifSharedTest",
            "dev.mazewall.platform.socket.BoundedWireCodecTest",
            "dev.mazewall.platform.socket.OpenHowFlagDecoderTest",
            "dev.mazewall.platform.socket.SockaddrDecoderTest",
            "dev.mazewall.platform.process.ProcStatParserTest",
            "dev.mazewall.ffi.LinuxUapiTypesTest",
            "dev.mazewall.platform.lifecycle.PathNormalizerSymlinkTest",
            "dev.mazewall.platform.lifecycle.PathNormalizerToctouTest",
            "dev.mazewall.platform.lifecycle.SandboxedPathContainmentTest",
            "dev.mazewall.platform.subprocess.ElfInterpreterParserTest",
            "dev.mazewall.platform.subprocess.SubprocessFdPlanTest",
            "dev.mazewall.ffi.internal.LiveStackProtocolCodecTest",
            "dev.mazewall.ffi.internal.LiveStackProtocolCodecPitestTest",
        ),
    )
    timeoutConstInMillis.set(2000)
    timeoutFactor.set(BigDecimal.valueOf(1.25))

    // Host-unit floor for Zone 0 validators, codecs, path normalizers, and protocol state machines.
    coverageThreshold.set(92)
    mutationThreshold.set(82)
    testStrengthThreshold.set(87)
}
