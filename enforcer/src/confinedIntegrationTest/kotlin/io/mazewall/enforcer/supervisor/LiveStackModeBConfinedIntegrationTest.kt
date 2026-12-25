package io.mazewall.enforcer.api.execution

import io.mazewall.enforcer.supervisor.ConfinedFixtureSupport
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.File
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.nio.file.attribute.PosixFilePermissions
import java.util.concurrent.TimeUnit
import java.util.jar.JarEntry
import java.util.jar.JarFile
import java.util.jar.JarOutputStream
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue

/**
 * End-to-end real-kernel Mode B (`libmazewall_manifest_probe.so` + `libmazewall_live_stack.so`
 * + Manifest v2 + JPMS `--module-path` + `/proc/self/map_files`) verification inside the confined
 * helper container.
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

    private val mpRoles =
        listOf("helper", "enforcer", "kotlin_stdlib")

    @Test
    fun `Manifest v2 probe and Mode B agent verify module-path boundaries and refuse tampered jars`() {
        cleanLiveDir()
        try {
            val work = tempDir.toRealPath()
            val stagedAgent = copyRequired(System.getProperty("mazewall.confined.live.agent"), work.resolve("libmazewall_live_stack.so"))
            val stagedProbe = copyRequired(System.getProperty("mazewall.confined.live.probe"), work.resolve("libmazewall_manifest_probe.so"))
            val appDir = Files.createDirectories(work.resolve("app")).toRealPath()
            Files.writeString(appDir.resolve("allowed.txt"), "mode-b-ok")
            val outsideFile = Files.writeString(work.resolve("outside.txt"), "forbidden").toRealPath()
            Files.createSymbolicLink(appDir.resolve("escape.txt"), outsideFile)

            val staged = stageModularJars(work)
            val mpString = staged.modulePathJars.joinToString(File.pathSeparator)
            val cpString = staged.appJar.toString()

            val javaBin = Path.of(System.getProperty("java.home"), "bin/java").toString()
            val baseVmArgs =
                listOf(
                    "-XX:+DisableAttachMechanism",
                    "-XX:-EnableDynamicAgentLoading",
                    "-Xshare:off",
                    "-XX:+UnlockExperimentalVMOptions",
                    "-XX:-EnableJVMCI",
                    "-XX:+UseG1GC",
                    "-XX:MaxRAMPercentage=75.0",
                    "-Xlog:gc=info:stdout:time,level,tags",
                    "-Dapp.env=confined",
                    "--enable-native-access=io.mazewall.platform",
                    "--illegal-native-access=deny",
                    "--sun-misc-unsafe-memory-access=deny",
                    "--add-modules=io.mazewall.enforcer",
                    "--module-path=$mpString",
                )

            val specConf = work.resolve("spec.conf")
            val specLines =
                buildList {
                    add("out_dir=$liveDir")
                    add("target_agent=$stagedAgent")
                    add("source=confined:mode-b-e2e")
                    add("dump_class=com/example/mazewall/confined/LiveStackModeBProbeDriver")
                    add("target_main=com.example.mazewall.confined.LiveStackModeBChild")
                    add("target_arg=$stagedAgent")
                    add("target_arg=$appDir")
                    add("target_arg=$outsideFile")
                    mpRoles.forEachIndexed { idx, role -> add("mp_role=$idx:$role") }
                    add("cp_role=0:app_fixture")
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
                    add("com.example.mazewall.confined.LiveStackModeBProbeDriver")
                    coreWitnesses.forEach { (cls, _) -> add(cls) }
                }
            val probeResult = runChild(probeCmd, work)
            assertEquals(0, probeResult.exitCode, "probe JVM failed: ${probeResult.output}")
            assertTrue(Files.isRegularFile(manifestFile), "distribution.v1 was not generated")
            assertTrue(Files.isRegularFile(bindingFile), "startup-binding.v1 was not generated")

            // 1. Happy path: Mode B verifies Manifest v2, JPMS isolation, FFM denial, /proc/self/map_files, 4 workers, ADDFD reads, denials, and clean drain.
            val targetCmd =
                buildList {
                    add(javaBin)
                    addAll(baseVmArgs)
                    add("-agentpath:$stagedAgent=live-stack=only")
                    add("-cp")
                    add(cpString)
                    add("com.example.mazewall.confined.LiveStackModeBChild")
                    add(stagedAgent.toString())
                    add(appDir.toString())
                    add(outsideFile.toString())
                }
            val validResult = runChild(targetCmd, work)
            assertEquals(0, validResult.exitCode, "Mode B child failed: ${validResult.output}")
            assertTrue(validResult.output.contains("MODE_B_JPMS_FFM_BOUNDARY_OK"), validResult.output)
            assertTrue(validResult.output.contains("MODE_B_CONFINED_ADDFD_OK"), validResult.output)
            assertTrue(validResult.output.contains("MODE_B_CONFINED_OK"), validResult.output)

            // 2. Negative path A: flipping 1 byte in classpath app_fixture.jar must fail closed on startup.
            val appBytes = Files.readAllBytes(staged.appJar)
            val origAppBytes = appBytes.copyOf()
            appBytes[appBytes.size - 1] = (appBytes[appBytes.size - 1].toInt() xor 0xFF).toByte()
            Files.write(staged.appJar, appBytes)
            val tamperedAppResult = runChild(targetCmd, work)
            assertNotEquals(0, tamperedAppResult.exitCode, "Tampered classpath JAR must be refused: ${tamperedAppResult.output}")
            Files.write(staged.appJar, origAppBytes)

            // 3. Negative path B: flipping 1 byte in module-path enforcer.jar must fail closed on startup.
            val enforcerJar = staged.modulePathJars[1]
            val enforcerBytes = Files.readAllBytes(enforcerJar)
            enforcerBytes[enforcerBytes.size - 1] = (enforcerBytes[enforcerBytes.size - 1].toInt() xor 0xFF).toByte()
            Files.write(enforcerJar, enforcerBytes)
            val tamperedModResult = runChild(targetCmd, work)
            assertNotEquals(0, tamperedModResult.exitCode, "Tampered module-path JAR must be refused: ${tamperedModResult.output}")
        } finally {
            cleanLiveDir()
        }
    }

    @Test
    fun `configurable live-dir enforces directory permissions, symlinks, binding match, and works end-to-end`() {
        cleanLiveDir()
        val work = tempDir.toRealPath()
        val customLiveDir = Files.createDirectories(work.resolve("custom-live")).toRealPath()
        Files.setPosixFilePermissions(customLiveDir, PosixFilePermissions.fromString("rwxr-xr-x"))
        val stagedAgent = copyRequired(System.getProperty("mazewall.confined.live.agent"), work.resolve("libmazewall_live_stack.so"))
        val stagedProbe = copyRequired(System.getProperty("mazewall.confined.live.probe"), work.resolve("libmazewall_manifest_probe.so"))
        val appDir = Files.createDirectories(work.resolve("app")).toRealPath()
        Files.writeString(appDir.resolve("allowed.txt"), "mode-b-ok")
        val outsideFile = Files.writeString(work.resolve("outside.txt"), "forbidden").toRealPath()
        Files.createSymbolicLink(appDir.resolve("escape.txt"), outsideFile)

        val staged = stageModularJars(work)
        val mpString = staged.modulePathJars.joinToString(File.pathSeparator)
        val cpString = staged.appJar.toString()

        val javaBin = Path.of(System.getProperty("java.home"), "bin/java").toString()
        val baseVmArgs =
            listOf(
                "-XX:+DisableAttachMechanism",
                "-XX:-EnableDynamicAgentLoading",
                "-Xshare:off",
                "-XX:+UnlockExperimentalVMOptions",
                "-XX:-EnableJVMCI",
                "--enable-native-access=io.mazewall.platform",
                "--illegal-native-access=deny",
                "--sun-misc-unsafe-memory-access=deny",
                "--add-modules=io.mazewall.enforcer",
                "--module-path=$mpString",
            )

        val specConf = work.resolve("spec-custom.conf")
        val specLines =
            buildList {
                add("out_dir=$customLiveDir")
                add("live_dir=$customLiveDir")
                add("target_agent=$stagedAgent")
                add("source=confined:mode-b-custom-live-dir")
                add("dump_class=com/example/mazewall/confined/LiveStackModeBProbeDriver")
                add("target_main=com.example.mazewall.confined.LiveStackModeBChild")
                add("target_arg=$stagedAgent")
                add("target_arg=$appDir")
                add("target_arg=$outsideFile")
            }
        Files.write(specConf, specLines)

        val probeCmd =
            buildList {
                add(javaBin)
                addAll(baseVmArgs)
                add("-agentpath:$stagedProbe=$specConf")
                add("-cp")
                add(cpString)
                add("com.example.mazewall.confined.LiveStackModeBProbeDriver")
                coreWitnesses.forEach { (cls, _) -> add(cls) }
            }
        val probeResult = runChild(probeCmd, work)
        assertEquals(0, probeResult.exitCode, "probe JVM failed: ${probeResult.output}")
        val customManifest = customLiveDir.resolve("distribution.v1")
        val customBinding = customLiveDir.resolve("startup-binding.v1")
        assertTrue(Files.isRegularFile(customManifest), "custom distribution.v1 was not generated")
        assertTrue(Files.isRegularFile(customBinding), "custom startup-binding.v1 was not generated")
        assertFalse(Files.exists(manifestFile), "default distribution.v1 should not be created")
        assertFalse(Files.exists(bindingFile), "default startup-binding.v1 should not be created")
        Files.setPosixFilePermissions(customManifest, PosixFilePermissions.fromString("rw-r--r--"))
        Files.setPosixFilePermissions(customBinding, PosixFilePermissions.fromString("rw-r--r--"))

        fun targetCmdFor(dir: Path): List<String> =
            buildList {
                add(javaBin)
                addAll(baseVmArgs)
                add("-agentpath:$stagedAgent=live-stack=only,live-dir=$dir")
                add("-cp")
                add(cpString)
                add("com.example.mazewall.confined.LiveStackModeBChild")
                add(stagedAgent.toString())
                add(appDir.toString())
                add(outsideFile.toString())
            }

        // Happy path with custom live-dir.
        val validResult = runChild(targetCmdFor(customLiveDir), work)
        assertEquals(0, validResult.exitCode, "Mode B custom live-dir child failed: ${validResult.output}")
        assertTrue(validResult.output.contains("MODE_B_JPMS_FFM_BOUNDARY_OK"), validResult.output)
        assertTrue(validResult.output.contains("MODE_B_CONFINED_ADDFD_OK"), validResult.output)
        assertTrue(validResult.output.contains("MODE_B_CONFINED_OK"), validResult.output)

        // Negative 1: missing explicit live-dir.
        val missingDir = work.resolve("missing-live")
        assertNotEquals(0, runChild(targetCmdFor(missingDir), work).exitCode, "missing explicit live-dir must fail")

        // Negative 2: symlink live-dir.
        val symlinkDir = work.resolve("symlink-live")
        Files.createSymbolicLink(symlinkDir, customLiveDir)
        assertNotEquals(0, runChild(targetCmdFor(symlinkDir), work).exitCode, "symlink live-dir must fail")

        // Negative 3: group-writable and world-writable live-dir.
        try {
            Files.setPosixFilePermissions(customLiveDir, PosixFilePermissions.fromString("rwxrwxr-x"))
            assertNotEquals(0, runChild(targetCmdFor(customLiveDir), work).exitCode, "group-writable live-dir must fail")
            Files.setPosixFilePermissions(customLiveDir, PosixFilePermissions.fromString("rwxrwxrwx"))
            assertNotEquals(0, runChild(targetCmdFor(customLiveDir), work).exitCode, "world-writable live-dir must fail")
        } finally {
            Files.setPosixFilePermissions(customLiveDir, PosixFilePermissions.fromString("rwxr-xr-x"))
        }

        // Negative 4: copied binding+manifest at a different path.
        val otherLiveDir = Files.createDirectories(work.resolve("other-live")).toRealPath()
        Files.setPosixFilePermissions(otherLiveDir, PosixFilePermissions.fromString("rwxr-xr-x"))
        Files.copy(customManifest, otherLiveDir.resolve("distribution.v1"), StandardCopyOption.REPLACE_EXISTING)
        Files.copy(customBinding, otherLiveDir.resolve("startup-binding.v1"), StandardCopyOption.REPLACE_EXISTING)
        Files.setPosixFilePermissions(otherLiveDir.resolve("distribution.v1"), PosixFilePermissions.fromString("rw-r--r--"))
        Files.setPosixFilePermissions(otherLiveDir.resolve("startup-binding.v1"), PosixFilePermissions.fromString("rw-r--r--"))
        assertNotEquals(0, runChild(targetCmdFor(otherLiveDir), work).exitCode, "mismatched live-dir binding must fail")

        // Negative 5: group-writable startup-binding.v1.
        try {
            Files.setPosixFilePermissions(customBinding, PosixFilePermissions.fromString("rw-rw-r--"))
            assertNotEquals(0, runChild(targetCmdFor(customLiveDir), work).exitCode, "group-writable binding must fail")
        } finally {
            Files.setPosixFilePermissions(customBinding, PosixFilePermissions.fromString("rw-r--r--"))
        }
    }

    private data class StagedModularJars(
        val modulePathJars: List<Path>,
        val appJar: Path,
    )

    private fun stageModularJars(work: Path): StagedModularJars {
        val originalCp = checkNotNull(ConfinedFixtureSupport.prebuiltHelperClasspath(includeChildEffects = true))
        val modulePathJars =
            mpRoles.mapIndexed { idx, role ->
                val dst = work.resolve("$role.jar")
                Files.copy(originalCp[idx], dst, StandardCopyOption.REPLACE_EXISTING)
                dst.toRealPath()
            }
        val appJar = work.resolve("app_fixture.jar")
        extractPackageJar(originalCp.last(), "com/example/mazewall/confined/", appJar)
        return StagedModularJars(modulePathJars, appJar.toRealPath())
    }

    private fun extractPackageJar(
        sourceJar: Path,
        entryPrefix: String,
        destJar: Path,
    ) {
        var count = 0
        JarFile(sourceJar.toFile()).use { src ->
            JarOutputStream(Files.newOutputStream(destJar)).use { out ->
                val entries = src.entries()
                while (entries.hasMoreElements()) {
                    val entry = entries.nextElement()
                    if (entry.isDirectory || !entry.name.startsWith(entryPrefix) || !entry.name.endsWith(".class")) continue
                    out.putNextEntry(JarEntry(entry.name))
                    src.getInputStream(entry).use { it.copyTo(out) }
                    out.closeEntry()
                    count++
                }
            }
        }
        check(count > 0) { "no classes found under $entryPrefix in $sourceJar" }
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
