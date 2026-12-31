@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.profiler.jvmtiebpf

import dev.mazewall.enforcer.api.ProcessLockdown
import dev.mazewall.platform.subprocess.NoFollowTreeDelete
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.profiler.api.ArtifactsLockCommand
import dev.mazewall.profiler.api.CorridorPlanCommand
import dev.mazewall.profiler.api.CorridorSealCommand
import dev.mazewall.profiler.api.CorridorSeedCommand
import dev.mazewall.profiler.jvmtiebpf.testing.EnabledIfTierERootfulAvailable
import dev.mazewall.testing.containers.ContainerCommandResult
import dev.mazewall.testing.containers.ContainerEndpoint
import dev.mazewall.testing.containers.ContainerEndpointDiscovery
import dev.mazewall.testing.containers.ContainerEngine
import dev.mazewall.testing.containers.EndpointConfig
import dev.mazewall.testing.containers.EndpointSelection
import dev.mazewall.testing.containers.runContainerCommand
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.Tag
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.Timeout
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.PrintStream
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.nio.file.attribute.PosixFilePermissions
import java.security.MessageDigest
import java.time.Duration
import java.util.HexFormat
import java.util.Locale
import java.util.concurrent.TimeUnit
import java.util.jar.JarEntry
import java.util.jar.JarFile
import java.util.jar.JarOutputStream

/**
 * End-to-end real-kernel test verifying the zero-eBPF Architecture B write-corridor workflow:
 * `artifacts-lock (--read-root + --write-root) -> corridor-seed (--module-path --seed-only) ->
 * corridor-plan (--artifacts --no-canonical-path) -> corridor-seal (--approve-review) ->
 * confined mazewall-confined-ci enforcement -> tampered-plan refusal`.
 */
@EnabledIfTierERootfulAvailable
@Tag("rootful-container")
@Tag("conformance:jvmti_ebpf")
class LiveCorridorWriteSeedToEnforceIntegrationTest {
    @Test
    @Timeout(value = 4, unit = TimeUnit.MINUTES)
    fun `zero-eBPF Arch B corridor-seed under module-path exports WRITE corridors enforced inside mazewall-confined-ci`() {
        val endpoint = discoverEndpoint()
        val repoRoot = Path.of("").toAbsolutePath().parent
        val stackSlotAgent = resolveStackSlotAgent()
        val liveAgentSource = repoRoot.resolve("enforcer/build/confined-native/libmazewall_live_stack.so")
        val liveProbeSource = repoRoot.resolve("enforcer/build/confined-native/libmazewall_manifest_probe.so")
        val fixtureJarSource = resolveConfinedFixtureJar(repoRoot)
        val seccompProfile = repoRoot.resolve("infra/dev/confined-helper-seccomp.json")
        requireOrAssume(stackSlotAgent != null && Files.isRegularFile(stackSlotAgent), "libmazewall_stack_slot.so not built")
        requireOrAssume(Files.isRegularFile(liveAgentSource), "Live Corridor agent not built: $liveAgentSource")
        requireOrAssume(Files.isRegularFile(liveProbeSource), "Manifest probe not built: $liveProbeSource")
        requireOrAssume(
            fixtureJarSource != null && Files.isRegularFile(fixtureJarSource),
            "Confined fixture JAR not built under ${repoRoot.resolve("enforcer/build/libs")}",
        )
        requireOrAssume(Files.isRegularFile(seccompProfile), "Confined seccomp profile missing: $seccompProfile")
        assertEquals(CONFINED_SECCOMP_SHA256, sha256Hex(seccompProfile), "Unexpected confined-helper-seccomp.json SHA-256")
        val image = discoverConfinedImage(endpoint)

        val work = Files.createTempDirectory(Files.createDirectories(repoRoot.resolve("build/scratch")), "seed-write-e2e-").toRealPath()
        try {
            runWriteSeedToEnforce(
                endpoint = endpoint,
                image = image,
                stackSlotAgent = checkNotNull(stackSlotAgent),
                liveAgentSource = liveAgentSource,
                liveProbeSource = liveProbeSource,
                fixtureJarSource = checkNotNull(fixtureJarSource),
                seccompProfile = seccompProfile,
                work = work,
            )
        } finally {
            NoFollowTreeDelete.deleteRecursively(work)
        }
    }

    private fun runWriteSeedToEnforce(
        endpoint: ContainerEndpoint,
        image: String,
        stackSlotAgent: Path,
        liveAgentSource: Path,
        liveProbeSource: Path,
        fixtureJarSource: Path,
        seccompProfile: Path,
        work: Path,
    ) {
        Files.setPosixFilePermissions(work, PosixFilePermissions.fromString("rwxr-xr-x"))
        val stagedAgent = copyRequired(liveAgentSource, work.resolve("libmazewall_live_stack.so"))
        val stagedProbe = copyRequired(liveProbeSource, work.resolve("libmazewall_manifest_probe.so"))
        val readRoot = Files.createDirectories(work.resolve("read-root")).toRealPath()
        val writeRoot = Files.createDirectories(work.resolve("write-root")).toRealPath()
        Files.setPosixFilePermissions(readRoot, PosixFilePermissions.fromString("rwxr-xr-x"))
        Files.setPosixFilePermissions(writeRoot, PosixFilePermissions.fromString("rwxr-xr-x"))
        Files.writeString(readRoot.resolve("allowed.txt"), "mode-b-ok")
        Files.writeString(readRoot.resolve("nonbmp-\uD83D\uDD12.txt"), "nonbmp-ok")
        val outsideFile = Files.writeString(work.resolve("outside.txt"), "forbidden").toRealPath()
        val staged = stageModularJars(work, fixtureJarSource)

        val artifactsFile = work.resolve("pinned-artifacts.json")
        val profilePath = work.resolve("write-seeded-profile.json")
        lockAndSeedWriteProfile(artifactsFile, profilePath, readRoot, writeRoot, outsideFile, staged, stackSlotAgent)

        val planFile = work.resolve("live-corridors-write.json")
        val reviewSha256 = exportAndVerifyWritePlan(artifactsFile, profilePath, planFile)

        val containerWork = Path.of("/tmp/seed-work")
        val cAgent = containerWork.resolve(stagedAgent.fileName)
        val cProbe = containerWork.resolve(stagedProbe.fileName)
        val cReadRoot = containerWork.resolve("read-root")
        val cWriteRoot = containerWork.resolve("write-root")
        val cOutside = containerWork.resolve("outside.txt")
        val cClasspath = containerWork.resolve("app_fixture.jar").toString()
        val cMpString = staged.modulePathJars.joinToString(File.pathSeparator) { containerWork.resolve(it.fileName).toString() }
        val cSpecConf = containerWork.resolve("spec.conf")

        sealDryRunSpec(
            work = work,
            containerWork = containerWork,
            artifactsFile = artifactsFile,
            planFile = planFile,
            reviewSha256 = reviewSha256,
            stagedAgent = stagedAgent,
            stagedProbe = stagedProbe,
            targetArgs = listOf(cAgent, cReadRoot, cWriteRoot, cOutside),
        )

        val validRun =
            runInConfinedContainer(
                endpoint = endpoint,
                image = image,
                seccompProfile = seccompProfile,
                work = work,
                containerWork = containerWork,
                stagedProbe = cProbe,
                stagedAgent = cAgent,
                mpString = cMpString,
                cpString = cClasspath,
                specConf = cSpecConf,
                targetArgs = listOf(cAgent, cReadRoot, cWriteRoot, cOutside),
            )
        assertEquals(0, validRun.exitCode, "Confined write Live Corridor run failed:\n${validRun.output}")
        assertTrue(validRun.output.contains("MODE_B_PARITY_POSITIVE_OK"), validRun.output)
        assertTrue(validRun.output.contains("MODE_B_PARITY_CONCURRENT_OK"), validRun.output)
        assertTrue(validRun.output.contains("MODE_B_PARITY_NEGATIVE_OK"), validRun.output)
        assertTrue(validRun.output.contains("MODE_B_PARITY_FILES_VERIFIED_OK"), validRun.output)
        assertTrue(validRun.output.contains("MODE_B_PARITY_OK"), validRun.output)

        val tamperedRun =
            runInConfinedContainer(
                endpoint = endpoint,
                image = image,
                seccompProfile = seccompProfile,
                work = work,
                containerWork = containerWork,
                stagedProbe = cProbe,
                stagedAgent = cAgent,
                mpString = cMpString,
                cpString = cClasspath,
                specConf = cSpecConf,
                targetArgs = listOf(cAgent, cReadRoot, cWriteRoot, cOutside),
                tamperPlanAfterProbe = true,
            )
        assertNotEquals(0, tamperedRun.exitCode, "Tampered write LiveCorridorPlan must be refused:\n${tamperedRun.output}")
        assertTrue(
            !tamperedRun.output.contains("MODE_B_PARITY_POSITIVE_OK") && !tamperedRun.output.contains("MODE_B_PARITY_OK"),
            "Tampered write LiveCorridorPlan must not execute parity workload:\n${tamperedRun.output}",
        )
    }

    private fun lockAndSeedWriteProfile(
        artifactsFile: Path,
        profilePath: Path,
        readRoot: Path,
        writeRoot: Path,
        outsideFile: Path,
        staged: StagedModularJars,
        stackSlotAgent: Path,
    ) {
        val lockOut = ByteArrayOutputStream()
        val lockArgs =
            buildList {
                add("--entry")
                add(WRITE_PARITY_ENTRY_SPEC)
                add("--read-root")
                add(readRoot.toString())
                add("--write-root")
                add(writeRoot.toString())
                add("--live-dir")
                add(LIVE_DIR)
                MP_ROLES.zip(staged.modulePathJars).forEach { (role, jar) ->
                    add("--module-jar")
                    add("$role=$jar")
                }
                add("--class-jar")
                add("app_fixture=${staged.appJar}")
                add("--out")
                add(artifactsFile.toString())
            }
        val lockExit = ArtifactsLockCommand.execute(lockArgs, PrintStream(lockOut, true, StandardCharsets.UTF_8))
        assertEquals(0, lockExit, "artifacts-lock failed:\n$lockOut")

        val javaBin = Path.of(System.getProperty("java.home"), "bin/java").toString()
        val hostMpString = staged.modulePathJars.joinToString(File.pathSeparator)
        val seedStdout = ByteArrayOutputStream()
        val seedStderr = ByteArrayOutputStream()
        val seedExit =
            CorridorSeedCommand.execute(
                listOf(
                    "--agent",
                    stackSlotAgent.toString(),
                    "--artifacts",
                    artifactsFile.toString(),
                    "--out",
                    profilePath.toString(),
                    "--",
                    javaBin,
                    "--module-path",
                    hostMpString,
                    "--add-modules",
                    "dev.mazewall.enforcer",
                    "-cp",
                    staged.appJar.toString(),
                    WRITE_PARITY_MAIN,
                    "--seed-only",
                    readRoot.toString(),
                    writeRoot.toString(),
                ),
                stdout = PrintStream(seedStdout, true, StandardCharsets.UTF_8),
                stderr = PrintStream(seedStderr, true, StandardCharsets.UTF_8),
            )
        assertEquals(0, seedExit, "corridor-seed --seed-only failed:\n$seedStderr\n$seedStdout")

        // Recreate clean empty writeRoot with relative symlink trap before staging into confined container.
        NoFollowTreeDelete.deleteRecursively(writeRoot)
        Files.createDirectories(writeRoot)
        Files.setPosixFilePermissions(writeRoot, PosixFilePermissions.fromString("rwxr-xr-x"))
        Files.createSymbolicLink(writeRoot.resolve("escape.txt"), writeRoot.relativize(outsideFile))
    }

    private fun exportAndVerifyWritePlan(
        artifactsFile: Path,
        profilePath: Path,
        planFile: Path,
    ): String {
        val planReviewFile = planFile.resolveSibling("${planFile.fileName}.review.txt")
        val exportStdout = ByteArrayOutputStream()
        val exportStderr = ByteArrayOutputStream()
        val exportExit =
            CorridorPlanCommand.execute(
                listOf(
                    "--artifacts",
                    artifactsFile.toString(),
                    "--profile",
                    profilePath.toString(),
                    "--no-canonical-path",
                    "--out",
                    planFile.toString(),
                ),
                stdout = PrintStream(exportStdout, true, StandardCharsets.UTF_8),
                stderr = PrintStream(exportStderr, true, StandardCharsets.UTF_8),
            )
        assertEquals(0, exportExit, "corridor-plan write export failed:\n$exportStderr\n$exportStdout")
        assertTrue(Files.isRegularFile(planFile.resolveSibling("${planFile.fileName}.sha256")), "missing .sha256 sidecar")
        assertTrue(Files.isRegularFile(planReviewFile), "missing .review.txt receipt")
        val reviewText = Files.readString(planReviewFile)
        assertTrue(reviewText.contains("[WRITE]"), "review report must highlight [WRITE] corridors:\n$reviewText")
        assertTrue(reviewText.contains("exported_corridors (9):"), "review report must export all 9 corridors:\n$reviewText")
        val writeCount =
            reviewText
                .lineSequence()
                .firstOrNull { it.startsWith("write_corridors: ") }
                ?.removePrefix("write_corridors: ")
                ?.trim()
                ?.toIntOrNull()
                ?: 0
        assertEquals(6, writeCount, "expected exactly 6 write corridors in review report, got $writeCount:\n$reviewText")
        val reviewSha256 =
            reviewText
                .lineSequence()
                .lastOrNull { it.startsWith("review_sha256=") }
                ?.removePrefix("review_sha256=")
                ?: error("Missing review_sha256= in $planReviewFile")

        val verifyStdout = ByteArrayOutputStream()
        val verifyStderr = ByteArrayOutputStream()
        val verifyExit =
            CorridorPlanCommand.execute(
                listOf(
                    "--verify",
                    planFile.toString(),
                    "--artifacts",
                    artifactsFile.toString(),
                    "--verify-review",
                ),
                stdout = PrintStream(verifyStdout, true, StandardCharsets.UTF_8),
                stderr = PrintStream(verifyStderr, true, StandardCharsets.UTF_8),
            )
        assertEquals(0, verifyExit, "corridor-plan --verify --verify-review failed:\n$verifyStderr\n$verifyStdout")
        return reviewSha256
    }

    private fun sealDryRunSpec(
        work: Path,
        containerWork: Path,
        artifactsFile: Path,
        planFile: Path,
        reviewSha256: String,
        stagedAgent: Path,
        stagedProbe: Path,
        targetArgs: List<Path>,
    ) {
        val sealStdout = ByteArrayOutputStream()
        val sealStderr = ByteArrayOutputStream()
        val sealArgs =
            buildList {
                add("--artifacts")
                add(artifactsFile.toString())
                add("--plan")
                add(planFile.toString())
                add("--approve-review")
                add(reviewSha256)
                add("--target-main")
                add(WRITE_PARITY_MAIN)
                add("--target-agent")
                add(stagedAgent.toString())
                add("--probe-agent")
                add(stagedProbe.toString())
                add("--out-dir")
                add(LIVE_DIR)
                add("--source")
                add("confined:write-seed-to-enforce-e2e")
                targetArgs.forEach { arg ->
                    add("--target-arg")
                    add(arg.toString())
                }
                CORE_WITNESSES.forEach { (cls, role) ->
                    add("--witness")
                    add("$cls=$role")
                }
                add("--dry-run")
            }
        val sealExit =
            CorridorSealCommand.execute(
                sealArgs,
                stdout = PrintStream(sealStdout, true, StandardCharsets.UTF_8),
                stderr = PrintStream(sealStderr, true, StandardCharsets.UTF_8),
            )
        assertEquals(0, sealExit, "corridor-seal --approve-review --dry-run failed:\n$sealStderr\n$sealStdout")
        val renderedSpec = extractSpecFromDryRun(sealStdout.toString(StandardCharsets.UTF_8))
        Files.writeString(work.resolve("spec.conf"), renderedSpec.replace(work.toString(), containerWork.toString()))
    }

    private fun extractSpecFromDryRun(output: String): String {
        val startMarker = "=== DRY RUN: spec.conf ==="
        val endMarker = "=== CANONICAL PRODUCTION LAUNCH COMMAND ==="
        val start = output.indexOf(startMarker)
        val end = output.indexOf(endMarker)
        require(start >= 0 && end > start) { "Unexpected corridor-seal --dry-run output:\n$output" }
        return output.substring(start + startMarker.length, end).trimStart('\r', '\n')
    }

    private fun runInConfinedContainer(
        endpoint: ContainerEndpoint,
        image: String,
        seccompProfile: Path,
        work: Path,
        containerWork: Path,
        stagedProbe: Path,
        stagedAgent: Path,
        mpString: String,
        cpString: String,
        specConf: Path,
        targetArgs: List<Path>,
        tamperPlanAfterProbe: Boolean = false,
    ): ContainerCommandResult {
        val uid = currentNumericId("-u")
        val gid = currentNumericId("-g")
        val vmArgs =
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
            ).joinToString(" ")
        val witnesses = CORE_WITNESSES.joinToString(" ") { (cls, _) -> cls }
        val tamperStep =
            if (tamperPlanAfterProbe) {
                "printf \" \" >> $containerWork/live-corridors-write.json; "
            } else {
                ""
            }
        val innerScript =
            "set -eu; " +
                "mkdir -p $containerWork; cp -a $work/. $containerWork/; cd $containerWork; " +
                "/opt/java/openjdk/bin/java $vmArgs -agentpath:$stagedProbe=$specConf -cp $cpString " +
                "dev.mazewall.enforcer.api.execution.LiveCorridorProbeMain $witnesses; " +
                tamperStep +
                "/opt/java/openjdk/bin/java $vmArgs -agentpath:$stagedAgent=live-stack=only,live-dir=$LIVE_DIR -cp $cpString " +
                "$WRITE_PARITY_MAIN ${targetArgs.joinToString(" ")}"
        val outerScript =
            "set -eu; " +
                "exec setpriv --reuid=$uid --regid=$gid --clear-groups " +
                "--bounding-set=-all,+checkpoint_restore --inh-caps=-all,+checkpoint_restore " +
                "--ambient-caps=-all,+checkpoint_restore --no-new-privs " +
                "/bin/sh -c '$innerScript'"
        return runContainerCommand(
            endpoint.command(
                "run",
                "--rm",
                "--pull=never",
                "--init",
                "--userns=host",
                "--network",
                "bridge",
                "--read-only",
                "--cap-drop",
                "ALL",
                "--cap-add",
                "CHECKPOINT_RESTORE",
                "--cap-add",
                "SETUID",
                "--cap-add",
                "SETGID",
                "--cap-add",
                "SETPCAP",
                "--security-opt",
                "no-new-privileges",
                "--security-opt",
                "seccomp=$seccompProfile",
                "--user",
                "0:0",
                "--pids-limit",
                "1024",
                "--memory",
                "8g",
                "--ulimit",
                "core=0:0",
                "--tmpfs",
                "/tmp:rw,nosuid,nodev,exec,size=1g",
                "--tmpfs",
                "$LIVE_DIR:rw,nosuid,nodev,noexec,size=4m,mode=0755,uid=$uid,gid=$gid",
                "--env",
                "HOME=/tmp",
                "--env",
                "JAVA_HOME=/opt/java/openjdk",
                "--env",
                "LANG=C.UTF-8",
                "--env",
                "LC_ALL=C.UTF-8",
                "--mount",
                "type=bind,source=$work,target=$work",
                "--workdir",
                work.toString(),
                "--entrypoint",
                "/bin/sh",
                image,
                "-c",
                outerScript,
            ),
            Duration.ofMinutes(2),
            outputFile = work.resolve("container.log"),
        ).let { result ->
            val logFile = work.resolve("container.log")
            val full = if (Files.isRegularFile(logFile)) Files.readString(logFile) else result.output
            result.copy(output = full)
        }
    }

    private data class StagedModularJars(
        val modulePathJars: List<Path>,
        val appJar: Path,
    )

    private fun stageModularJars(
        work: Path,
        fixtureJarSource: Path,
    ): StagedModularJars {
        val sources =
            listOf(
                jarOfClass(Arch::class.java),
                jarOfClass(ProcessLockdown::class.java),
                jarOfClass(Unit::class.java),
            )
        val modulePathJars =
            MP_ROLES.mapIndexed { idx, role ->
                copyRequired(sources[idx], work.resolve("$role.jar"))
            }
        val appJar = work.resolve("app_fixture.jar")
        extractPackageJar(fixtureJarSource, "com/example/mazewall/confined/", appJar)
        Files.setPosixFilePermissions(appJar, PosixFilePermissions.fromString("rw-r--r--"))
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

    private fun jarOfClass(type: Class<*>): Path =
        Path
            .of(
                type.protectionDomain.codeSource.location
                    .toURI(),
            ).toRealPath()

    private fun copyRequired(
        source: Path,
        destination: Path,
    ): Path {
        Files.copy(source.toRealPath(), destination, StandardCopyOption.REPLACE_EXISTING)
        val mode = if (destination.toString().endsWith(".so")) "rwxr-xr-x" else "rw-r--r--"
        Files.setPosixFilePermissions(destination, PosixFilePermissions.fromString(mode))
        return destination.toRealPath()
    }

    private fun sha256Hex(path: Path): String =
        HexFormat
            .of()
            .formatHex(MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(path)))

    private fun currentNumericId(flag: String): String {
        val process = ProcessBuilder("id", flag).start()
        val output =
            process
                .inputStream
                .bufferedReader()
                .readText()
                .trim()
        assertEquals(0, process.waitFor(), "failed to read id $flag")
        return output
    }

    private fun discoverConfinedImage(endpoint: ContainerEndpoint): String {
        val explicit = System.getenv("TIER_E_CONFINED_IMAGE")?.takeIf { it.isNotBlank() }
        if (explicit != null) {
            requireOrAssume(runContainerCommand(endpoint.command("image", "inspect", explicit)).exitCode == 0, "Confined image not present: $explicit")
            return explicit
        }
        val listed =
            runContainerCommand(
                endpoint.command("image", "ls", "--format", "{{.Repository}}:{{.Tag}}", "mazewall-confined-ci"),
                Duration.ofSeconds(15),
            )
        val discovered =
            listed.output
                .lineSequence()
                .map(String::trim)
                .firstOrNull { it.startsWith("mazewall-confined-ci:") }
        requireOrAssume(listed.exitCode == 0 && discovered != null, "Local mazewall-confined-ci image not present")
        return checkNotNull(discovered)
    }

    private fun env(
        name: String,
        default: String,
    ): String = System.getenv(name)?.takeIf { it.isNotBlank() } ?: default

    private fun discoverEndpoint(): ContainerEndpoint {
        val engine = ContainerEngine.valueOf(env("TIER_E_CONTAINER_ENGINE", "docker").uppercase(Locale.ROOT))
        val uri =
            if (engine == ContainerEngine.PODMAN) {
                System.getenv("MAZEWALL_CONTAINER_HOST")?.takeIf { it.isNotBlank() }
            } else {
                env("MAZEWALL_DOCKER_HOST", "unix:///var/run/docker.sock")
            }
        return when (val selected = ContainerEndpointDiscovery().discover(EndpointConfig(engine, uri))) {
            is EndpointSelection.Ready -> selected.endpoint
            is EndpointSelection.Skipped -> {
                requireOrAssume(false, "Rootful container endpoint unavailable: ${selected.reason}")
                error("unreachable")
            }
        }
    }

    private fun resolveStackSlotAgent(): Path? =
        System
            .getProperty("tier.e.stackSlotAgent")
            ?.takeIf { it.isNotBlank() }
            ?.let(Path::of)
            ?.takeIf(Files::isRegularFile)

    private fun resolveConfinedFixtureJar(repoRoot: Path): Path? {
        val explicit = System.getProperty("enforcer.confinedFixtureJar")?.takeIf { it.isNotBlank() }?.let(Path::of)
        if (explicit != null) {
            return explicit.takeIf(Files::isRegularFile)
        }
        val libsDir = repoRoot.resolve("enforcer/build/libs")
        if (!Files.isDirectory(libsDir)) return null
        return Files.list(libsDir).use { entries ->
            entries
                .filter { path ->
                    val name = path.fileName.toString()
                    Files.isRegularFile(path) &&
                        name.startsWith("enforcer-") &&
                        name.endsWith("-confined-child-effects-fixture.jar")
                }.sorted()
                .findFirst()
                .orElse(null)
        }
    }

    private fun requireOrAssume(
        condition: Boolean,
        message: String,
    ) {
        if (System.getProperty("tier.e.rootfulRequired") == "true") {
            if (!condition) throw AssertionError(message)
        } else {
            assumeTrue(condition, message)
        }
    }

    private companion object {
        const val LIVE_DIR = "/etc/mazewall/live"
        const val CONFINED_SECCOMP_SHA256 = "94b42d4064fc993773f44488ea55406017ab1ef5a0ee5ccc3e5fd19859763136"
        const val WRITE_PARITY_MAIN = "com.example.mazewall.confined.LiveCorridorWriteParityChild"
        const val WRITE_PARITY_ENTRY_SPEC = "com.example.mazewall.confined.LiveCorridorWriteParityChild\$ParityOperation#call()Ljava/lang/Object;"
        val MP_ROLES = listOf("helper", "enforcer", "kotlin_stdlib")
        val CORE_WITNESSES =
            listOf(
                "dev.mazewall.ffi.internal.LiveStackBootstrap" to "helper",
                "dev.mazewall.ffi.internal.ProductionDeploymentVerifier" to "helper",
                "dev.mazewall.ffi.internal.RealNativeStackContexts" to "helper",
                "dev.mazewall.ffi.enforcer.internal.OwnedStackScopingBootstrap" to "enforcer",
                "dev.mazewall.ffi.enforcer.internal.OwnedStackScopingBootstrapKt" to "enforcer",
            )
    }
}
