package io.mazewall.enforcer.api.execution

import io.mazewall.enforcer.supervisor.ConfinedFixtureSupport
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.File
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.util.concurrent.TimeUnit
import kotlin.test.assertEquals
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue

/**
 * End-to-end real-kernel Mode B (`libmazewall_manifest_probe.so` + `libmazewall_live_stack.so`
 * + Manifest v2 + `/proc/self/map_files`) verification inside the confined helper container.
 */
class LiveStackModeBConfinedIntegrationTest {
    @TempDir
    lateinit var tempDir: Path

    private val liveDir = Path.of("/etc/mazewall/live")
    private val manifestFile = liveDir.resolve("distribution.v1")
    private val bindingFile = liveDir.resolve("startup-binding.v1")

    private val coreWitnesses =
        listOf(
            "io.mazewall.ffi.internal.LiveStackBootstrap" to "helper",
            "io.mazewall.ffi.internal.ProductionDeploymentVerifier" to "helper",
            "io.mazewall.ffi.internal.RealNativeStackContexts" to "helper",
            "io.mazewall.ffi.enforcer.internal.OwnedStackScopingBootstrap" to "enforcer",
            "io.mazewall.ffi.enforcer.internal.OwnedStackScopingBootstrapKt" to "enforcer",
        )

    private val cpRoles =
        listOf("helper", "enforcer", "kotlin_stdlib", "coroutines_core", "slf4j_api", "app_fixture")

    @Test
    fun `Manifest v2 probe and Mode B agent verify map_files and refuse tampered jar`() {
        cleanLiveDir()
        try {
            val work = tempDir.toRealPath()
            val stagedAgent = copyRequired(System.getProperty("mazewall.confined.live.agent"), work.resolve("libmazewall_live_stack.so"))
            val stagedProbe = copyRequired(System.getProperty("mazewall.confined.live.probe"), work.resolve("libmazewall_manifest_probe.so"))
            val appDir = Files.createDirectories(work.resolve("app")).toRealPath()
            Files.writeString(appDir.resolve("allowed.txt"), "mode-b-ok")
            val outsideFile = Files.writeString(work.resolve("outside.txt"), "forbidden").toRealPath()
            Files.createSymbolicLink(appDir.resolve("escape.txt"), outsideFile)

            val originalCp = checkNotNull(ConfinedFixtureSupport.prebuiltHelperClasspath(includeChildEffects = true))
            val stagedCp =
                originalCp.mapIndexed { idx, src ->
                    val role = cpRoles.getOrElse(idx) { "cp_jar_$idx" }
                    val dst = work.resolve("$role.jar")
                    Files.copy(src, dst, StandardCopyOption.REPLACE_EXISTING)
                    dst.toRealPath()
                }
            val cpString = stagedCp.joinToString(File.pathSeparator)

            val javaBin = Path.of(System.getProperty("java.home"), "bin/java").toString()
            val baseVmArgs =
                listOf(
                    "-XX:+DisableAttachMechanism",
                    "-XX:-EnableDynamicAgentLoading",
                    "-Xshare:off",
                    "-XX:+UnlockExperimentalVMOptions",
                    "-XX:-EnableJVMCI",
                    "--enable-native-access=ALL-UNNAMED",
                )

            val specConf = work.resolve("spec.conf")
            val specLines =
                buildList {
                    add("out_dir=$liveDir")
                    add("target_agent=$stagedAgent")
                    add("source=confined:mode-b-e2e")
                    add("dump_class=io/mazewall/ffi/internal/LiveStackModeBProbeDriver")
                    add("target_main=io.mazewall.ffi.internal.LiveStackModeBChild")
                    add("target_arg=$stagedAgent")
                    add("target_arg=$appDir")
                    add("target_arg=$outsideFile")
                    stagedCp.indices.forEach { idx ->
                        val role = cpRoles.getOrElse(idx) { "cp_jar_$idx" }
                        add("cp_role=$idx:$role")
                    }
                    coreWitnesses.forEach { (cls, role) -> add("witness=$cls:$role") }
                }
            Files.write(specConf, specLines)

            val probeCmd =
                buildList {
                    add(javaBin)
                    addAll(baseVmArgs)
                    add("-agentpath:$stagedProbe=$specConf")
                    add("-cp")
                    add(cpString)
                    add("io.mazewall.ffi.internal.LiveStackModeBProbeDriver")
                    coreWitnesses.forEach { (cls, _) -> add(cls) }
                }
            val probeResult = runChild(probeCmd, work)
            assertEquals(0, probeResult.exitCode, "probe JVM failed: ${probeResult.output}")
            assertTrue(Files.isRegularFile(manifestFile), "distribution.v1 was not generated")
            assertTrue(Files.isRegularFile(bindingFile), "startup-binding.v1 was not generated")

            // 1. Happy path: Mode B verifies Manifest v2, /proc/self/map_files, 4 concurrent workers, ADDFD reads, denials, and clean drain.
            val targetCmd =
                buildList {
                    add(javaBin)
                    addAll(baseVmArgs)
                    add("-agentpath:$stagedAgent=live-stack=only")
                    add("-cp")
                    add(cpString)
                    add("io.mazewall.ffi.internal.LiveStackModeBChild")
                    add(stagedAgent.toString())
                    add(appDir.toString())
                    add(outsideFile.toString())
                }
            val validResult = runChild(targetCmd, work)
            assertEquals(0, validResult.exitCode, "Mode B child failed: ${validResult.output}")
            assertTrue(validResult.output.contains("MODE_B_CONFINED_ADDFD_OK"), validResult.output)
            assertTrue(validResult.output.contains("MODE_B_CONFINED_OK"), validResult.output)

            // 2. Negative path: flipping 1 byte in a staged JAR must fail closed on startup.
            val appJar = stagedCp.last()
            val bytes = Files.readAllBytes(appJar)
            bytes[bytes.size - 1] = (bytes[bytes.size - 1].toInt() xor 0xFF).toByte()
            Files.write(appJar, bytes)
            val tamperedResult = runChild(targetCmd, work)
            assertNotEquals(0, tamperedResult.exitCode, "Tampered JAR must be refused: ${tamperedResult.output}")
        } finally {
            cleanLiveDir()
        }
    }

    private fun copyRequired(
        propertyValue: String?,
        destination: Path,
    ): Path {
        val source = Path.of(requireNotNull(propertyValue) { "missing confined native property for $destination" }).toRealPath()
        Files.copy(source, destination, StandardCopyOption.REPLACE_EXISTING)
        return destination.toRealPath()
    }

    private fun cleanLiveDir() {
        Files.deleteIfExists(manifestFile)
        Files.deleteIfExists(bindingFile)
    }

    private fun runChild(
        command: List<String>,
        workDir: Path,
    ): ChildResult {
        val process =
            ProcessBuilder(command)
                .directory(workDir.toFile())
                .redirectErrorStream(true)
                .start()
        val reader =
            java.util.concurrent.CompletableFuture.supplyAsync {
                process.inputStream.bufferedReader().readText()
            }
        val finished = process.waitFor(45, TimeUnit.SECONDS)
        if (!finished) {
            process.descendants().forEach { it.destroyForcibly() }
            process.destroyForcibly()
            process.waitFor(5, TimeUnit.SECONDS)
            val partial = runCatching { reader.get(5, TimeUnit.SECONDS) }.getOrDefault("<stdout-drain-timeout>")
            error("Child JVM timed out: $command\n$partial")
        }
        val output = reader.get(10, TimeUnit.SECONDS)
        return ChildResult(process.exitValue(), output)
    }

    private data class ChildResult(
        val exitCode: Int,
        val output: String,
    )
}
