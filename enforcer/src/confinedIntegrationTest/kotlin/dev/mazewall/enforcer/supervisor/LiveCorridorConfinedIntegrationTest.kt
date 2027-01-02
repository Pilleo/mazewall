@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.enforcer.api.execution

import dev.mazewall.enforcer.supervisor.ConfinedFixtureSupport
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.File
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.nio.file.attribute.PosixFilePermissions
import java.security.MessageDigest
import java.util.HexFormat
import java.util.concurrent.TimeUnit
import java.util.jar.JarEntry
import java.util.jar.JarFile
import java.util.jar.JarOutputStream
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue

/**
 * End-to-end real-kernel Live Corridor (`libmazewall_manifest_probe.so` + `libmazewall_live_stack.so`
 * + Manifest v2 + JPMS `--module-path` + `LiveCorridorPlan` v1 + `O_NOFOLLOW` + `/proc/self/map_files`)
 * verification inside the confined helper container.
 */
class LiveCorridorConfinedIntegrationTest {
    @TempDir
    lateinit var tempDir: Path

    private val liveDir = Path.of("/etc/mazewall/live")
    private val manifestFile = liveDir.resolve("distribution.v1")
    private val bindingFile = liveDir.resolve("startup-binding.v1")

    private val coreWitnesses =
        listOf(
            "dev.mazewall.ffi.internal.LiveStackBootstrap" to "helper",
            "dev.mazewall.ffi.internal.ProductionDeploymentVerifier" to "helper",
            "dev.mazewall.ffi.internal.RealNativeStackContexts" to "helper",
            "dev.mazewall.ffi.enforcer.internal.OwnedStackScopingBootstrap" to "enforcer",
            "dev.mazewall.ffi.enforcer.internal.OwnedStackScopingBootstrapKt" to "enforcer",
        )

    private val mpRoles =
        listOf("helper", "enforcer", "kotlin_stdlib")

    @Test
    fun `Manifest v2 probe and Live Corridor agent verify module-path boundaries, plan v1, and refuse tampered jars or plan`() {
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
            val planFile = work.resolve("live-corridors.json")
            val plan = buildCorridorPlan(staged.workloadJar)
            val planJson = plan.toJson()
            val planSha256 = plan.sha256()
            Files.writeString(planFile, planJson)

            val mpString = staged.modulePathJars.joinToString(File.pathSeparator)
            val cpString = listOf(staged.appJar, staged.workloadJar).joinToString(File.pathSeparator)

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
                    "--enable-native-access=dev.mazewall.platform",
                    "--illegal-native-access=deny",
                    "--sun-misc-unsafe-memory-access=deny",
                    "--add-modules=dev.mazewall.enforcer",
                    "--module-path=$mpString",
                )

            val specConf = work.resolve("spec.conf")
            val specLines =
                buildList {
                    add("out_dir=$liveDir")
                    add("target_agent=$stagedAgent")
                    add("corridor_plan=$planFile")
                    add("source=confined:mode-b-e2e")
                    add("dump_class=dev/mazewall/enforcer/api/execution/LiveCorridorProbeMain")
                    add("target_main=com.example.mazewall.confined.LiveCorridorConfinedChild")
                    add("target_arg=$stagedAgent")
                    add("target_arg=$appDir")
                    add("target_arg=$outsideFile")
                    mpRoles.forEachIndexed { idx, role -> add("mp_role=$idx:$role") }
                    add("cp_role=0:app_fixture")
                    add("cp_role=1:workload_fixture")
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
                    add("dev.mazewall.enforcer.api.execution.LiveCorridorProbeMain")
                    coreWitnesses.forEach { (cls, _) -> add(cls) }
                }
            val probeResult = runChild(probeCmd, work)
            assertEquals(0, probeResult.exitCode, "probe JVM failed: ${probeResult.output}")
            assertTrue(Files.isRegularFile(manifestFile), "distribution.v1 was not generated")
            assertTrue(Files.isRegularFile(bindingFile), "startup-binding.v1 was not generated")
            assertTrue(
                Files.readAllLines(manifestFile).any { line ->
                    val cols = line.split('\t')
                    cols.size == 8 && cols[0] == "ARTIFACT" && cols[2] == "corridor_plan" && cols[3] == "file" && cols[5] == planSha256
                },
                "distribution.v1 must pin corridor_plan artifact with sha256=$planSha256",
            )

            // 1. Happy path: Manifest v2, JPMS isolation, FFM denial, LiveCorridorPlan v1, O_NOFOLLOW, 4 workers, ADDFD_SEND, denials, and clean drain.
            val targetCmd =
                buildList {
                    add(javaBin)
                    addAll(baseVmArgs)
                    add("-agentpath:$stagedAgent=live-stack=only")
                    add("-cp")
                    add(cpString)
                    add("com.example.mazewall.confined.LiveCorridorConfinedChild")
                    add(stagedAgent.toString())
                    add(appDir.toString())
                    add(outsideFile.toString())
                }
            val validResult = runChild(targetCmd, work)
            assertEquals(0, validResult.exitCode, "Live Corridor child failed: ${validResult.output}")
            assertTrue(validResult.output.contains("MODE_B_JPMS_FFM_BOUNDARY_OK"), validResult.output)
            assertTrue(validResult.output.contains("MODE_B_NOFOLLOW_OK"), validResult.output)
            assertTrue(validResult.output.contains("MODE_B_CONFINED_ADDFD_OK"), validResult.output)
            assertTrue(validResult.output.contains("MODE_B_CONFINED_OK"), validResult.output)

            // 2. Negative path A: tampered live-corridors.json must fail closed against pinned SHA-256.
            Files.writeString(planFile, "$planJson ")
            val tamperedPlanResult = runChild(targetCmd, work)
            assertNotEquals(0, tamperedPlanResult.exitCode, "Tampered LiveCorridorPlan JSON must be refused: ${tamperedPlanResult.output}")
            Files.writeString(planFile, planJson)

            // 3. Negative path B: flipping 1 byte in classpath app_fixture.jar must fail closed on startup.
            val appBytes = Files.readAllBytes(staged.appJar)
            val origAppBytes = appBytes.copyOf()
            appBytes[appBytes.size - 1] = (appBytes[appBytes.size - 1].toInt() xor 0xFF).toByte()
            Files.write(staged.appJar, appBytes)
            val tamperedAppResult = runChild(targetCmd, work)
            assertNotEquals(0, tamperedAppResult.exitCode, "Tampered classpath JAR must be refused: ${tamperedAppResult.output}")
            Files.write(staged.appJar, origAppBytes)

            // 4. Negative path C: flipping 1 byte in module-path enforcer.jar must fail closed on startup.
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
        val planFile = work.resolve("live-corridors.json")
        val plan = buildCorridorPlan(staged.workloadJar)
        val planSha256 = plan.sha256()
        Files.writeString(planFile, plan.toJson())

        val mpString = staged.modulePathJars.joinToString(File.pathSeparator)
        val cpString = listOf(staged.appJar, staged.workloadJar).joinToString(File.pathSeparator)

        val javaBin = Path.of(System.getProperty("java.home"), "bin/java").toString()
        val baseVmArgs =
            listOf(
                "-XX:+DisableAttachMechanism",
                "-XX:-EnableDynamicAgentLoading",
                "-Xshare:off",
                "-XX:+UnlockExperimentalVMOptions",
                "-XX:-EnableJVMCI",
                "--enable-native-access=dev.mazewall.platform",
                "--illegal-native-access=deny",
                "--sun-misc-unsafe-memory-access=deny",
                "--add-modules=dev.mazewall.enforcer",
                "--module-path=$mpString",
            )

        val specConf = work.resolve("spec-custom.conf")
        val specLines =
            buildList {
                add("out_dir=$customLiveDir")
                add("live_dir=$customLiveDir")
                add("target_agent=$stagedAgent")
                add("corridor_plan=$planFile")
                add("source=confined:mode-b-custom-live-dir")
                add("dump_class=dev/mazewall/enforcer/api/execution/LiveCorridorProbeMain")
                add("target_main=com.example.mazewall.confined.LiveCorridorConfinedChild")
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
                add("dev.mazewall.enforcer.api.execution.LiveCorridorProbeMain")
                coreWitnesses.forEach { (cls, _) -> add(cls) }
            }
        val probeResult = runChild(probeCmd, work)
        assertEquals(0, probeResult.exitCode, "probe JVM failed: ${probeResult.output}")
        val customManifest = customLiveDir.resolve("distribution.v1")
        val customBinding = customLiveDir.resolve("startup-binding.v1")
        assertTrue(Files.isRegularFile(customManifest), "custom distribution.v1 was not generated")
        assertTrue(Files.isRegularFile(customBinding), "custom startup-binding.v1 was not generated")
        assertTrue(
            Files.readAllLines(customManifest).any { line ->
                val cols = line.split('\t')
                cols.size == 8 && cols[0] == "ARTIFACT" && cols[2] == "corridor_plan" && cols[3] == "file" && cols[5] == planSha256
            },
            "custom distribution.v1 must pin corridor_plan artifact with sha256=$planSha256",
        )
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
                add("com.example.mazewall.confined.LiveCorridorConfinedChild")
                add(stagedAgent.toString())
                add(appDir.toString())
                add(outsideFile.toString())
            }

        // Happy path with custom live-dir.
        val validResult = runChild(targetCmdFor(customLiveDir), work)
        assertEquals(0, validResult.exitCode, "Live Corridor custom live-dir child failed: ${validResult.output}")
        assertTrue(validResult.output.contains("MODE_B_JPMS_FFM_BOUNDARY_OK"), validResult.output)
        assertTrue(validResult.output.contains("MODE_B_NOFOLLOW_OK"), validResult.output)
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

    @Test
    fun `full file-open parity permits FIS RAF reads under readRoot and NIO FOS RAF writes under writeRoot while denying escapes`() {
        cleanLiveDir()
        try {
            val work = tempDir.toRealPath()
            val stagedAgent = copyRequired(System.getProperty("mazewall.confined.live.agent"), work.resolve("libmazewall_live_stack.so"))
            val stagedProbe = copyRequired(System.getProperty("mazewall.confined.live.probe"), work.resolve("libmazewall_manifest_probe.so"))
            val readRoot = Files.createDirectories(work.resolve("read-root")).toRealPath()
            val writeRoot = Files.createDirectories(work.resolve("write-root")).toRealPath()
            Files.writeString(readRoot.resolve("allowed.txt"), "mode-b-ok")
            Files.writeString(readRoot.resolve("nonbmp-\uD83D\uDD12.txt"), "nonbmp-ok")
            val outsideFile = Files.writeString(work.resolve("outside.txt"), "forbidden").toRealPath()
            Files.createSymbolicLink(writeRoot.resolve("escape.txt"), outsideFile)

            val staged = stageModularJars(work)
            val planFile = work.resolve("live-corridors-parity.json")
            val plan = buildWriteParityCorridorPlan(staged.appJar)
            Files.writeString(planFile, plan.toJson())

            val mpString = staged.modulePathJars.joinToString(File.pathSeparator)
            val cpString = listOf(staged.appJar, staged.workloadJar).joinToString(File.pathSeparator)
            val javaBin = Path.of(System.getProperty("java.home"), "bin/java").toString()
            val baseVmArgs =
                listOf(
                    "-XX:+DisableAttachMechanism",
                    "-XX:-EnableDynamicAgentLoading",
                    "-Xshare:off",
                    "-XX:+UnlockExperimentalVMOptions",
                    "-XX:-EnableJVMCI",
                    "--enable-native-access=dev.mazewall.platform",
                    "--illegal-native-access=deny",
                    "--sun-misc-unsafe-memory-access=deny",
                    "--add-modules=dev.mazewall.enforcer",
                    "--module-path=$mpString",
                )

            val specConf = work.resolve("spec-parity.conf")
            val specLines =
                buildList {
                    add("out_dir=$liveDir")
                    add("target_agent=$stagedAgent")
                    add("corridor_plan=$planFile")
                    add("source=confined:mode-b-write-parity")
                    add("dump_class=dev/mazewall/enforcer/api/execution/LiveCorridorProbeMain")
                    add("target_main=com.example.mazewall.confined.LiveCorridorWriteParityChild")
                    add("target_arg=$stagedAgent")
                    add("target_arg=$readRoot")
                    add("target_arg=$writeRoot")
                    add("target_arg=$outsideFile")
                    mpRoles.forEachIndexed { idx, role -> add("mp_role=$idx:$role") }
                    add("cp_role=0:app_fixture")
                    add("cp_role=1:workload_fixture")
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
                    add("dev.mazewall.enforcer.api.execution.LiveCorridorProbeMain")
                    coreWitnesses.forEach { (cls, _) -> add(cls) }
                }
            val probeResult = runChild(probeCmd, work)
            assertEquals(0, probeResult.exitCode, "parity probe JVM failed: ${probeResult.output}")

            val targetCmd =
                buildList {
                    add(javaBin)
                    addAll(baseVmArgs)
                    add("-agentpath:$stagedAgent=live-stack=only")
                    add("-cp")
                    add(cpString)
                    add("com.example.mazewall.confined.LiveCorridorWriteParityChild")
                    add(stagedAgent.toString())
                    add(readRoot.toString())
                    add(writeRoot.toString())
                    add(outsideFile.toString())
                }
            val result = runChild(targetCmd, work)
            assertEquals(0, result.exitCode, "Live Corridor write parity child failed: ${result.output}")
            assertTrue(result.output.contains("MODE_B_PARITY_POSITIVE_OK"), result.output)
            assertTrue(result.output.contains("MODE_B_PARITY_CONCURRENT_OK"), result.output)
            assertTrue(result.output.contains("MODE_B_PARITY_NEGATIVE_OK"), result.output)
            assertTrue(result.output.contains("MODE_B_PARITY_FILES_VERIFIED_OK"), result.output)
            assertTrue(result.output.contains("MODE_B_PARITY_OK"), result.output)
            assertEquals("nio-ok", Files.readString(writeRoot.resolve("nio.txt")))
            assertEquals("fos-ok", Files.readString(writeRoot.resolve("fos.txt")))
            assertEquals("raf-ok", Files.readString(writeRoot.resolve("raf.txt")))
            assertEquals("first:second", Files.readString(writeRoot.resolve("fos-append.txt")))
            assertEquals("rws-ok", Files.readString(writeRoot.resolve("raf-rws.txt")))
            assertEquals("rwd-ok", Files.readString(writeRoot.resolve("raf-rwd.txt")))
            assertEquals("nonbmp-nio-ok", Files.readString(writeRoot.resolve("nonbmp-nio-\uD83D\uDD12.txt")))
            val expectedLines =
                (0 until 4)
                    .flatMap { w -> (0 until 4).map { r -> "w$w-r$r" } }
                    .sorted()
            val actualLines =
                Files
                    .readAllLines(writeRoot.resolve("concurrent-append.txt"))
                    .filter { it.isNotEmpty() }
                    .sorted()
            assertEquals(expectedLines, actualLines)
            for (w in 0 until 4) {
                for (r in 0 until 4) {
                    val tag = "w$w-r$r"
                    assertEquals("rws-$tag", Files.readString(writeRoot.resolve("concurrent-rws-$tag.txt")))
                    assertEquals("rwd-$tag", Files.readString(writeRoot.resolve("concurrent-rwd-$tag.txt")))
                    assertEquals("nio-$tag", Files.readString(writeRoot.resolve("concurrent-nio-$tag.txt")))
                }
            }
            assertEquals("forbidden", Files.readString(outsideFile))
            assertFalse(Files.exists(writeRoot.resolve("bad-read-write.txt")))
            assertFalse(Files.exists(writeRoot.resolve("unenrolled.txt")))
        } finally {
            cleanLiveDir()
        }
    }

    @Test
    fun `prefixed READ and APPEND_ONLY corridors isolate prefixes block RuntimeSupport and deny truncate`() {
        cleanLiveDir()
        try {
            val work = tempDir.toRealPath()
            val stagedAgent = copyRequired(System.getProperty("mazewall.confined.live.agent"), work.resolve("libmazewall_live_stack.so"))
            val stagedProbe = copyRequired(System.getProperty("mazewall.confined.live.probe"), work.resolve("libmazewall_manifest_probe.so"))
            val readRoot = Files.createDirectories(work.resolve("scope-read")).toRealPath()
            val writeRoot = Files.createDirectories(work.resolve("scope-write")).toRealPath()
            Files.createDirectories(readRoot.resolve("templates"))
            Files.createDirectories(readRoot.resolve("secrets"))
            Files.createDirectories(readRoot.resolve("templates-evil"))
            Files.writeString(readRoot.resolve("templates/ok.txt"), "tpl-ok")
            Files.writeString(readRoot.resolve("secrets/secret.txt"), "top-secret")
            Files.writeString(readRoot.resolve("templates-evil/x.txt"), "evil")
            Files.createDirectories(writeRoot.resolve("logs"))
            Files.createDirectories(writeRoot.resolve("other"))

            val staged = stageModularJars(work)
            val planFile = work.resolve("live-corridors-scope.json")
            val plan = buildCapabilityScopeCorridorPlan(staged.appJar)
            Files.writeString(planFile, plan.toJson())

            val mpString = staged.modulePathJars.joinToString(File.pathSeparator)
            val cpString = listOf(staged.appJar, staged.workloadJar).joinToString(File.pathSeparator)
            val javaBin = Path.of(System.getProperty("java.home"), "bin/java").toString()
            val baseVmArgs =
                listOf(
                    "-XX:+DisableAttachMechanism",
                    "-XX:-EnableDynamicAgentLoading",
                    "-Xshare:off",
                    "-XX:+UnlockExperimentalVMOptions",
                    "-XX:-EnableJVMCI",
                    "--enable-native-access=dev.mazewall.platform",
                    "--illegal-native-access=deny",
                    "--sun-misc-unsafe-memory-access=deny",
                    "--add-modules=dev.mazewall.enforcer",
                    "--module-path=$mpString",
                )

            val specConf = work.resolve("spec-scope.conf")
            val specLines =
                buildList {
                    add("out_dir=$liveDir")
                    add("target_agent=$stagedAgent")
                    add("corridor_plan=$planFile")
                    add("source=confined:mode-b-capability-scope")
                    add("dump_class=dev/mazewall/enforcer/api/execution/LiveCorridorProbeMain")
                    add("target_main=com.example.mazewall.confined.LiveCorridorCapabilityScopeChild")
                    add("target_arg=$stagedAgent")
                    add("target_arg=$readRoot")
                    add("target_arg=$writeRoot")
                    add("target_arg=${staged.workloadJar}")
                    mpRoles.forEachIndexed { idx, role -> add("mp_role=$idx:$role") }
                    add("cp_role=0:app_fixture")
                    add("cp_role=1:workload_fixture")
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
                    add("dev.mazewall.enforcer.api.execution.LiveCorridorProbeMain")
                    coreWitnesses.forEach { (cls, _) -> add(cls) }
                }
            val probeResult = runChild(probeCmd, work)
            assertEquals(0, probeResult.exitCode, "capability scope probe JVM failed: ${probeResult.output}")

            val targetCmd =
                buildList {
                    add(javaBin)
                    addAll(baseVmArgs)
                    add("-agentpath:$stagedAgent=live-stack=only")
                    add("-cp")
                    add(cpString)
                    add("com.example.mazewall.confined.LiveCorridorCapabilityScopeChild")
                    add(stagedAgent.toString())
                    add(readRoot.toString())
                    add(writeRoot.toString())
                    add(staged.workloadJar.toString())
                }
            val result = runChild(targetCmd, work)
            assertEquals(0, result.exitCode, "Live Corridor capability scope child failed: ${result.output}")
            assertTrue(result.output.contains("CAPABILITY_SCOPE_POSITIVE_OK"), result.output)
            assertTrue(result.output.contains("CAPABILITY_SCOPE_NEGATIVE_OK"), result.output)
            assertTrue(result.output.contains("CAPABILITY_SCOPE_OK"), result.output)
            assertEquals("a:b", Files.readString(writeRoot.resolve("logs/app.log")))
            assertFalse(Files.exists(writeRoot.resolve("logs/trunc.log")))
            assertFalse(Files.exists(writeRoot.resolve("other/bad.log")))
        } finally {
            cleanLiveDir()
        }
    }

    private fun buildCapabilityScopeCorridorPlan(appJar: Path): LiveCorridorPlan {
        val opOwner = "com.example.mazewall.confined.LiveCorridorCapabilityScopeChild\$ScopeOperation"
        val entry = LiveCorridorFrame(opOwner, "call", "()Ljava/lang/Object;")
        val callString = LiveCorridorFrame(opOwner, "call", "()Ljava/lang/String;")
        val fisTemplate =
            LiveCorridorEntry(
                LiveCorridorRoute.FIS_OPEN0,
                listOf(
                    LiveCorridorRoute.FIS_OPEN0.boundaryFrame(),
                    LiveCorridorFrame("java.io.FileInputStream", "open", "(Ljava/lang/String;)V"),
                    LiveCorridorFrame("java.io.FileInputStream", "<init>", "(Ljava/io/File;)V"),
                    LiveCorridorFrame(opOwner, "readTemplate", "(Ljava/nio/file/Path;)Ljava/lang/String;"),
                    callString,
                    entry,
                ),
                LiveCorridorAccess.READ,
                listOf("templates/"),
            )
        val fosAppend =
            LiveCorridorEntry(
                LiveCorridorRoute.FOS_OPEN0,
                listOf(
                    LiveCorridorRoute.FOS_OPEN0.boundaryFrame(),
                    LiveCorridorFrame("java.io.FileOutputStream", "open", "(Ljava/lang/String;Z)V"),
                    LiveCorridorFrame("java.io.FileOutputStream", "<init>", "(Ljava/io/File;Z)V"),
                    LiveCorridorFrame(opOwner, "appendLog", "(Ljava/nio/file/Path;Ljava/lang/String;)Ljava/lang/String;"),
                    callString,
                    entry,
                ),
                LiveCorridorAccess.APPEND_ONLY,
                listOf("logs/"),
            )
        val fosTrunc =
            LiveCorridorEntry(
                LiveCorridorRoute.FOS_OPEN0,
                listOf(
                    LiveCorridorRoute.FOS_OPEN0.boundaryFrame(),
                    LiveCorridorFrame("java.io.FileOutputStream", "open", "(Ljava/lang/String;Z)V"),
                    LiveCorridorFrame("java.io.FileOutputStream", "<init>", "(Ljava/io/File;Z)V"),
                    LiveCorridorFrame(opOwner, "truncLog", "(Ljava/nio/file/Path;Ljava/lang/String;)Ljava/lang/String;"),
                    callString,
                    entry,
                ),
                LiveCorridorAccess.APPEND_ONLY,
                listOf("logs/"),
            )
        val fosAppendTrunc =
            LiveCorridorEntry(
                LiveCorridorRoute.FOS_OPEN0,
                listOf(
                    LiveCorridorRoute.FOS_OPEN0.boundaryFrame(),
                    LiveCorridorFrame("java.io.FileOutputStream", "open", "(Ljava/lang/String;Z)V"),
                    LiveCorridorFrame("java.io.FileOutputStream", "<init>", "(Ljava/io/File;Z)V"),
                    LiveCorridorFrame(opOwner, "appendAndTruncate", "(Ljava/nio/file/Path;)Ljava/lang/String;"),
                    callString,
                    entry,
                ),
                LiveCorridorAccess.APPEND_ONLY,
                listOf("logs/"),
            )
        val appSha = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(appJar)))
        return LiveCorridorPlan(
            provenance = LiveCorridorProvenance("confined-capability-scope", "operator-reviewed; raw observational telemetry is never authorizing"),
            entry = entry,
            pinnedArtifacts = listOf(PinnedPlanArtifact("app_fixture", appSha, appJar.toRealPath().toString())),
            corridors = listOf(fisTemplate, fosAppend, fosTrunc, fosAppendTrunc),
        )
    }

    private fun buildWriteParityCorridorPlan(appJar: Path): LiveCorridorPlan {
        val opOwner = "com.example.mazewall.confined.LiveCorridorWriteParityChild\$ParityOperation"
        val entry = LiveCorridorFrame(opOwner, "call", "()Ljava/lang/Object;")
        val callString = LiveCorridorFrame(opOwner, "call", "()Ljava/lang/String;")
        val open0Tail =
            listOf(
                LiveCorridorRoute.OPEN0.boundaryFrame(),
                LiveCorridorFrame("sun.nio.fs.UnixNativeDispatcher", "open", "(Lsun/nio/fs/UnixPath;II)I"),
                LiveCorridorFrame(
                    "sun.nio.fs.UnixChannelFactory",
                    "open",
                    "(ILsun/nio/fs/UnixPath;Lsun/nio/fs/UnixChannelFactory\$Flags;I)Ljava/io/FileDescriptor;",
                ),
                LiveCorridorFrame(
                    "sun.nio.fs.UnixChannelFactory",
                    "newFileChannel",
                    "(ILsun/nio/fs/UnixPath;Ljava/util/Set;I)Ljava/nio/channels/FileChannel;",
                ),
                LiveCorridorFrame(
                    "sun.nio.fs.UnixChannelFactory",
                    "newFileChannel",
                    "(Lsun/nio/fs/UnixPath;Ljava/util/Set;I)Ljava/nio/channels/FileChannel;",
                ),
                LiveCorridorFrame(
                    "sun.nio.fs.UnixFileSystemProvider",
                    "newFileChannel",
                    "(Ljava/nio/file/Path;Ljava/util/Set;[Ljava/nio/file/attribute/FileAttribute;)Ljava/nio/channels/FileChannel;",
                ),
                LiveCorridorFrame(
                    "java.nio.channels.FileChannel",
                    "open",
                    "(Ljava/nio/file/Path;Ljava/util/Set;[Ljava/nio/file/attribute/FileAttribute;)Ljava/nio/channels/FileChannel;",
                ),
                LiveCorridorFrame(
                    "java.nio.channels.FileChannel",
                    "open",
                    "(Ljava/nio/file/Path;[Ljava/nio/file/OpenOption;)Ljava/nio/channels/FileChannel;",
                ),
            )
        val fisRead =
            LiveCorridorEntry(
                LiveCorridorRoute.FIS_OPEN0,
                listOf(
                    LiveCorridorRoute.FIS_OPEN0.boundaryFrame(),
                    LiveCorridorFrame("java.io.FileInputStream", "open", "(Ljava/lang/String;)V"),
                    LiveCorridorFrame("java.io.FileInputStream", "<init>", "(Ljava/io/File;)V"),
                    LiveCorridorFrame(opOwner, "readWithFis", "(Ljava/nio/file/Path;)Ljava/lang/String;"),
                    callString,
                    entry,
                ),
                LiveCorridorAccess.READ,
            )
        val rafRead = rafCorridorEntry(opOwner, "readWithRaf", "(Ljava/nio/file/Path;)Ljava/lang/String;", LiveCorridorAccess.READ, callString, entry)
        val rafWrite =
            rafCorridorEntry(
                opOwner,
                "writeWithRaf",
                "(Ljava/nio/file/Path;Ljava/lang/String;)Ljava/lang/String;",
                LiveCorridorAccess.WRITE,
                callString,
                entry,
            )
        val rafRws =
            rafCorridorEntry(
                opOwner,
                "writeWithRafSync",
                "(Ljava/nio/file/Path;Ljava/lang/String;)Ljava/lang/String;",
                LiveCorridorAccess.WRITE,
                callString,
                entry,
            )
        val rafRwd =
            rafCorridorEntry(
                opOwner,
                "writeWithRafDsync",
                "(Ljava/nio/file/Path;Ljava/lang/String;)Ljava/lang/String;",
                LiveCorridorAccess.WRITE,
                callString,
                entry,
            )
        val fosWrite = fosCorridorEntry(opOwner, "writeWithFos", callString, entry)
        val fosAppend = fosCorridorEntry(opOwner, "appendWithFos", callString, entry)
        val nioWrite =
            LiveCorridorEntry(
                LiveCorridorRoute.OPEN0,
                open0Tail +
                    listOf(
                        LiveCorridorFrame(opOwner, "writeWithNio", "(Ljava/nio/file/Path;Ljava/lang/String;)Ljava/lang/String;"),
                        callString,
                        entry,
                    ),
                LiveCorridorAccess.WRITE,
            )
        val readCorridorAttemptingWrite =
            LiveCorridorEntry(
                LiveCorridorRoute.OPEN0,
                open0Tail +
                    listOf(
                        LiveCorridorFrame(opOwner, "readOnlyOpenForWrite", "(Ljava/nio/file/Path;Z)Ljava/lang/String;"),
                        callString,
                        entry,
                    ),
                LiveCorridorAccess.READ,
            )
        val appSha = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(appJar)))
        return LiveCorridorPlan(
            provenance = LiveCorridorProvenance("confined-write-parity", "operator-reviewed; raw observational telemetry is never authorizing"),
            entry = entry,
            pinnedArtifacts = listOf(PinnedPlanArtifact("app_fixture", appSha, appJar.toRealPath().toString())),
            corridors = listOf(fisRead, rafRead, rafWrite, rafRws, rafRwd, fosWrite, fosAppend, nioWrite, readCorridorAttemptingWrite),
        )
    }

    private fun rafCorridorEntry(
        opOwner: String,
        methodName: String,
        descriptor: String,
        access: LiveCorridorAccess,
        callString: LiveCorridorFrame,
        entry: LiveCorridorFrame,
    ): LiveCorridorEntry =
        LiveCorridorEntry(
            LiveCorridorRoute.RAF_OPEN0,
            listOf(
                LiveCorridorRoute.RAF_OPEN0.boundaryFrame(),
                LiveCorridorFrame("java.io.RandomAccessFile", "open", "(Ljava/lang/String;I)V"),
                LiveCorridorFrame("java.io.RandomAccessFile", "<init>", "(Ljava/io/File;Ljava/lang/String;Z)V"),
                LiveCorridorFrame("java.io.RandomAccessFile", "<init>", "(Ljava/io/File;Ljava/lang/String;)V"),
                LiveCorridorFrame(opOwner, methodName, descriptor),
                callString,
                entry,
            ),
            access,
        )

    private fun fosCorridorEntry(
        opOwner: String,
        methodName: String,
        callString: LiveCorridorFrame,
        entry: LiveCorridorFrame,
    ): LiveCorridorEntry =
        LiveCorridorEntry(
            LiveCorridorRoute.FOS_OPEN0,
            listOf(
                LiveCorridorRoute.FOS_OPEN0.boundaryFrame(),
                LiveCorridorFrame("java.io.FileOutputStream", "open", "(Ljava/lang/String;Z)V"),
                LiveCorridorFrame("java.io.FileOutputStream", "<init>", "(Ljava/io/File;Z)V"),
                LiveCorridorFrame(opOwner, methodName, "(Ljava/nio/file/Path;Ljava/lang/String;)Ljava/lang/String;"),
                callString,
                entry,
            ),
            LiveCorridorAccess.WRITE,
        )

    private fun buildCorridorPlan(workloadJar: Path): LiveCorridorPlan {
        val entry =
            LiveCorridorFrame(
                "com.example.mazewall.conformance.CanonicalCorridorWorkload\$EnrolledOperation",
                "call",
                "()Ljava/lang/Object;",
            )
        val factoryOpen =
            LiveCorridorFrame(
                "sun.nio.fs.UnixChannelFactory",
                "open",
                "(ILsun/nio/fs/UnixPath;Lsun/nio/fs/UnixChannelFactory\$Flags;I)Ljava/io/FileDescriptor;",
            )
        val factoryNew4 =
            LiveCorridorFrame(
                "sun.nio.fs.UnixChannelFactory",
                "newFileChannel",
                "(ILsun/nio/fs/UnixPath;Ljava/util/Set;I)Ljava/nio/channels/FileChannel;",
            )
        val open0Tail =
            listOf(
                LiveCorridorRoute.OPEN0.boundaryFrame(),
                LiveCorridorFrame("sun.nio.fs.UnixNativeDispatcher", "open", "(Lsun/nio/fs/UnixPath;II)I"),
                factoryOpen,
                factoryNew4,
                LiveCorridorFrame(
                    "sun.nio.fs.UnixChannelFactory",
                    "newFileChannel",
                    "(Lsun/nio/fs/UnixPath;Ljava/util/Set;I)Ljava/nio/channels/FileChannel;",
                ),
                LiveCorridorFrame(
                    "sun.nio.fs.UnixFileSystemProvider",
                    "newFileChannel",
                    "(Ljava/nio/file/Path;Ljava/util/Set;[Ljava/nio/file/attribute/FileAttribute;)Ljava/nio/channels/FileChannel;",
                ),
                LiveCorridorFrame(
                    "java.nio.channels.FileChannel",
                    "open",
                    "(Ljava/nio/file/Path;Ljava/util/Set;[Ljava/nio/file/attribute/FileAttribute;)Ljava/nio/channels/FileChannel;",
                ),
                LiveCorridorFrame(
                    "java.nio.channels.FileChannel",
                    "open",
                    "(Ljava/nio/file/Path;[Ljava/nio/file/OpenOption;)Ljava/nio/channels/FileChannel;",
                ),
            )
        val open0Corridor =
            LiveCorridorEntry(
                LiveCorridorRoute.OPEN0,
                open0Tail +
                    listOf(
                        LiveCorridorFrame(
                            "com.example.mazewall.conformance.CanonicalCorridorWorkload",
                            "readAllowed",
                            "(Ljava/nio/file/Path;)Ljava/lang/String;",
                        ),
                        entry,
                    ),
            )
        val open0NoFollowCorridor =
            LiveCorridorEntry(
                LiveCorridorRoute.OPEN0,
                open0Tail +
                    listOf(
                        LiveCorridorFrame(
                            "com.example.mazewall.conformance.CanonicalCorridorWorkload",
                            "readAllowedNoFollow",
                            "(Ljava/nio/file/Path;)Ljava/lang/String;",
                        ),
                        entry,
                    ),
            )
        val openat0Corridor =
            LiveCorridorEntry(
                LiveCorridorRoute.OPENAT0,
                listOf(
                    LiveCorridorRoute.OPENAT0.boundaryFrame(),
                    LiveCorridorFrame("sun.nio.fs.UnixNativeDispatcher", "openat", "(I[BII)I"),
                    factoryOpen,
                    factoryNew4,
                    LiveCorridorFrame(
                        "sun.nio.fs.UnixSecureDirectoryStream",
                        "newByteChannel",
                        "(Ljava/nio/file/Path;Ljava/util/Set;[Ljava/nio/file/attribute/FileAttribute;)Ljava/nio/channels/SeekableByteChannel;",
                    ),
                    LiveCorridorFrame(
                        "sun.nio.fs.UnixSecureDirectoryStream",
                        "newByteChannel",
                        "(Ljava/lang/Object;Ljava/util/Set;[Ljava/nio/file/attribute/FileAttribute;)Ljava/nio/channels/SeekableByteChannel;",
                    ),
                    LiveCorridorFrame(
                        "com.example.mazewall.conformance.CanonicalCorridorWorkload",
                        "readViaOpenat",
                        "(Ljava/nio/file/Path;Ljava/nio/file/Path;)Ljava/lang/String;",
                    ),
                    entry,
                ),
            )
        val workloadSha = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(workloadJar)))
        return LiveCorridorPlan(
            provenance = LiveCorridorProvenance("confined-e2e-fixture", "operator-reviewed; raw observational telemetry is never authorizing"),
            entry = entry,
            pinnedArtifacts = listOf(PinnedPlanArtifact("workload_fixture", workloadSha, workloadJar.toRealPath().toString())),
            corridors = listOf(open0Corridor, open0NoFollowCorridor, openat0Corridor),
        )
    }

    private data class StagedModularJars(
        val modulePathJars: List<Path>,
        val appJar: Path,
        val workloadJar: Path,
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
        val workloadJar = copyRequired(System.getProperty("mazewall.conformance.workloadJar"), work.resolve("workload_fixture.jar"))
        return StagedModularJars(modulePathJars, appJar.toRealPath(), workloadJar)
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
