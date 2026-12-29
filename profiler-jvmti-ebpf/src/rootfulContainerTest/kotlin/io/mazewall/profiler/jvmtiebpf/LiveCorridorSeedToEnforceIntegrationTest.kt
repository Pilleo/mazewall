@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.profiler.jvmtiebpf

import io.mazewall.enforcer.api.ProcessLockdown
import io.mazewall.enforcer.api.execution.LiveCorridorBootstrap
import io.mazewall.enforcer.api.execution.LiveCorridorFrame
import io.mazewall.enforcer.api.execution.PinnedArtifactsManifest
import io.mazewall.enforcer.api.execution.PinnedManifestEntry
import io.mazewall.platform.subprocess.NoFollowTreeDelete
import io.mazewall.platform.syscall.Arch
import io.mazewall.profiler.api.IncompleteProfileException
import io.mazewall.profiler.api.ProfileDocument
import io.mazewall.profiler.jvmtiebpf.api.AgentCollectionMode
import io.mazewall.profiler.jvmtiebpf.api.AgentOptions
import io.mazewall.profiler.jvmtiebpf.api.JvmtiEbpfProfiler
import io.mazewall.profiler.jvmtiebpf.testing.EnabledIfTierERootfulAvailable
import io.mazewall.profiler.jvmtiebpf.tools.CorridorPlanCommand
import io.mazewall.testing.containers.ContainerEndpoint
import io.mazewall.testing.containers.ContainerEndpointDiscovery
import io.mazewall.testing.containers.ContainerEngine
import io.mazewall.testing.containers.EndpointConfig
import io.mazewall.testing.containers.EndpointSelection
import io.mazewall.testing.containers.runContainerCommand
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.Tag
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.Timeout
import org.junit.jupiter.api.io.TempDir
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
import javax.tools.ToolProvider

/**
 * Non-circular real-kernel seed-to-enforce E2E test chaining unprivileged `JVMTI_ONLY` seeding,
 * `corridor-plan` export + `--verify`, and confined `mazewall-confined-ci` Live Corridor enforcement.
 */
@EnabledIfTierERootfulAvailable
@Tag("rootful-container")
class LiveCorridorSeedToEnforceIntegrationTest {
    @TempDir
    lateinit var tempDir: Path

    @Test
    @Timeout(value = 4, unit = TimeUnit.MINUTES)
    fun `unprivileged JVMTI_ONLY profile exports reviewed LiveCorridorPlan enforced inside mazewall-confined-ci`() {
        val endpoint = discoverEndpoint()
        val repoRoot = Path.of("").toAbsolutePath().parent
        val jvmtiAgent = Path.of("").toAbsolutePath().resolve("native/build/libmazewall_jvmti_ebpf_profiler.so")
        val liveAgentSource = repoRoot.resolve("enforcer/build/confined-native/libmazewall_live_stack.so")
        val liveProbeSource = repoRoot.resolve("enforcer/build/confined-native/libmazewall_manifest_probe.so")
        val fixtureJarSource = resolveConfinedFixtureJar(repoRoot)
        val seccompProfile = repoRoot.resolve("infra/dev/confined-helper-seccomp.json")
        requireOrAssume(Files.isRegularFile(jvmtiAgent), "JVMTI profiler agent not built: $jvmtiAgent")
        requireOrAssume(Files.isRegularFile(liveAgentSource), "Live Corridor agent not built: $liveAgentSource")
        requireOrAssume(Files.isRegularFile(liveProbeSource), "Manifest probe not built: $liveProbeSource")
        requireOrAssume(fixtureJarSource != null && Files.isRegularFile(fixtureJarSource), "Confined fixture JAR not built under ${repoRoot.resolve("enforcer/build/libs")}")
        requireOrAssume(Files.isRegularFile(seccompProfile), "Confined seccomp profile missing: $seccompProfile")
        val resolvedFixtureJar = checkNotNull(fixtureJarSource)
        assertEquals(CONFINED_SECCOMP_SHA256, sha256Hex(seccompProfile), "Unexpected confined-helper-seccomp.json SHA-256")
        val image = discoverConfinedImage(endpoint)

        val work = Files.createTempDirectory(Files.createDirectories(repoRoot.resolve("build/scratch")), "seed-e2e-").toRealPath()
        try {
            runSeedToEnforce(endpoint, image, jvmtiAgent, liveAgentSource, liveProbeSource, resolvedFixtureJar, seccompProfile, work)
        } finally {
            NoFollowTreeDelete.deleteRecursively(work)
        }
    }

    private fun runSeedToEnforce(
        endpoint: ContainerEndpoint,
        image: String,
        jvmtiAgent: Path,
        liveAgentSource: Path,
        liveProbeSource: Path,
        fixtureJarSource: Path,
        seccompProfile: Path,
        work: Path,
    ) {
        Files.setPosixFilePermissions(work, PosixFilePermissions.fromString("rwxr-xr-x"))
        val stagedAgent = copyRequired(liveAgentSource, work.resolve("libmazewall_live_stack.so"))
        val stagedProbe = copyRequired(liveProbeSource, work.resolve("libmazewall_manifest_probe.so"))
        val appDir = Files.createDirectories(work.resolve("app")).toRealPath()
        Files.writeString(appDir.resolve("allowed.txt"), "mode-b-ok")
        val outsideFile = Files.writeString(work.resolve("outside.txt"), "forbidden").toRealPath()
        Files.createSymbolicLink(appDir.resolve("escape.txt"), outsideFile)
        val staged = stageModularJars(work, fixtureJarSource)

        // 1. Seed strictly in unprivileged JVMTI_ONLY mode (zero CAP_BPF).
        val seedClasses = compileSeedWorkload(work, staged.appJar)
        val profilePath = work.resolve("seeded-profile.json")
        val javaBin = Path.of(System.getProperty("java.home"), "bin/java").toString()
        val seedResult =
            JvmtiEbpfProfiler
                .open(
                    AgentOptions(
                        agentLibrary = jvmtiAgent,
                        classpathEntries = listOf(staged.appJar),
                        captureProfile = "full",
                        collectionMode = AgentCollectionMode.JVMTI_ONLY,
                    ),
                ).use { profiler ->
                    profiler.profileCommand(
                        listOf(
                            javaBin,
                            "-cp",
                            listOf(seedClasses, staged.appJar).joinToString(File.pathSeparator),
                            "SeedRunner",
                            appDir.toString(),
                            outsideFile.toString(),
                        ),
                    )
                }
        assertEquals(0, seedResult.value, "JVMTI_ONLY seed workload failed")
        assertFalse(seedResult.coverage.complete, "JVMTI_ONLY seed profile must remain incomplete")
        assertThrows(IncompleteProfileException::class.java) { seedResult.toPolicy() }
        val profileJson = seedResult.toProfileDocumentJson()
        Files.writeString(profilePath, profileJson)
        assertFalse(ProfileDocument.fromJson(profileJson).coverage.complete, "Deserialized seed profile must remain incomplete")

        // 2. Write pinned-artifacts.json (mazewall-artifacts/v1), export canonical LiveCorridorPlan v1 via
        // CorridorPlanCommand --artifacts (emitting live-corridors.json.sha256), and verify via --verify --artifacts.
        val artifactsFile = work.resolve("pinned-artifacts.json")
        val manifest =
            PinnedArtifactsManifest(
                entry = LiveCorridorFrame.parse(ENTRY_SPEC),
                modulePath =
                    MP_ROLES.zip(staged.modulePathJars).map { (role, jar) ->
                        PinnedManifestEntry(role = role, path = jar, sha256 = sha256Hex(jar))
                    },
                classPath =
                    listOf(
                        PinnedManifestEntry(role = "app_fixture", path = staged.appJar, sha256 = sha256Hex(staged.appJar)),
                    ),
            )
        Files.writeString(artifactsFile, manifest.toJson())
        val planFile = work.resolve("live-corridors.json")
        val planShaFile = work.resolve("live-corridors.json.sha256")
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
        assertEquals(0, exportExit, "corridor-plan --artifacts export failed:\n$exportStderr\n$exportStdout")
        assertTrue(Files.isRegularFile(planShaFile), "corridor-plan --artifacts did not write .sha256 sidecar")
        val planJson = Files.readString(planFile)
        val planSha256 = sha256Hex(planFile)
        val verifyStdout = ByteArrayOutputStream()
        val verifyStderr = ByteArrayOutputStream()
        val verifyExit =
            CorridorPlanCommand.execute(
                listOf(
                    "--verify",
                    planFile.toString(),
                    "--artifacts",
                    artifactsFile.toString(),
                ),
                stdout = PrintStream(verifyStdout, true, StandardCharsets.UTF_8),
                stderr = PrintStream(verifyStderr, true, StandardCharsets.UTF_8),
            )
        assertEquals(0, verifyExit, "corridor-plan --verify --artifacts failed:\n$verifyStderr\n$verifyStdout")

        // 3. Enforce the exported plan inside mazewall-confined-ci (same caps/seccomp/setpriv as run_confined_helper_tests.sh).
        // Stage all mapped JARs, native agents, and fixture data onto container-local tmpfs /tmp/seed-work.
        val containerWork = Path.of("/tmp/seed-work")
        val cAgent = containerWork.resolve(stagedAgent.fileName)
        val cProbe = containerWork.resolve(stagedProbe.fileName)
        val cAppDir = containerWork.resolve("app")
        val cOutside = containerWork.resolve("outside.txt")
        val cPlan = containerWork.resolve("live-corridors.json")
        val cAppJar = containerWork.resolve("app_fixture.jar")
        val cMpString = staged.modulePathJars.joinToString(File.pathSeparator) { containerWork.resolve(it.fileName).toString() }
        val cSpecConf = containerWork.resolve("spec.conf")
        val specConf = work.resolve("spec.conf")
        val renderedSpec =
            LiveCorridorBootstrap.renderProbeSpec(
                manifest = manifest,
                targetAgent = stagedAgent,
                source = "confined:seed-to-enforce-e2e",
                dumpClass = "com/example/mazewall/confined/LiveCorridorProbeDriver",
                targetMain = "com.example.mazewall.confined.LiveCorridorConfinedChild",
                targetArgs = listOf(cAgent.toString(), cAppDir.toString(), cOutside.toString(), cPlan.toString(), planSha256),
                witnesses = CORE_WITNESSES,
            )
        Files.writeString(specConf, renderedSpec.replace(work.toString(), containerWork.toString()))

        val validRun = runInConfinedContainer(endpoint, image, seccompProfile, work, containerWork, cProbe, cAgent, cMpString, cAppJar, cSpecConf, cAppDir, cOutside, cPlan, planSha256)
        assertEquals(0, validRun.exitCode, "Confined Live Corridor run failed:\n${validRun.output}")
        assertTrue(validRun.output.contains("MODE_B_JPMS_FFM_BOUNDARY_OK"), validRun.output)
        assertTrue(validRun.output.contains("MODE_B_NOFOLLOW_OK"), validRun.output)
        assertTrue(validRun.output.contains("MODE_B_CONFINED_ADDFD_OK"), validRun.output)
        assertTrue(validRun.output.contains("MODE_B_CONFINED_OK"), validRun.output)

        // 4. Negative path: tampered exported plan must fail closed against pinned SHA-256.
        Files.writeString(planFile, "$planJson ")
        val tamperedRun = runInConfinedContainer(endpoint, image, seccompProfile, work, containerWork, cProbe, cAgent, cMpString, cAppJar, cSpecConf, cAppDir, cOutside, cPlan, planSha256)
        assertNotEquals(0, tamperedRun.exitCode, "Tampered LiveCorridorPlan must be refused:\n${tamperedRun.output}")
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
        appJar: Path,
        specConf: Path,
        appDir: Path,
        outsideFile: Path,
        planFile: Path,
        planSha256: String,
    ): io.mazewall.testing.containers.ContainerCommandResult {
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
                "--enable-native-access=io.mazewall.platform",
                "--illegal-native-access=deny",
                "--sun-misc-unsafe-memory-access=deny",
                "--add-modules=io.mazewall.enforcer",
                "--module-path=$mpString",
            ).joinToString(" ")
        val witnesses = CORE_WITNESSES.joinToString(" ") { (cls, _) -> cls }
        val innerScript =
            "set -eu; " +
                "mkdir -p $containerWork; cp -a $work/. $containerWork/; cd $containerWork; " +
                "/opt/java/openjdk/bin/java $vmArgs -agentpath:$stagedProbe=$specConf -cp $appJar " +
                "com.example.mazewall.confined.LiveCorridorProbeDriver $witnesses; " +
                "/opt/java/openjdk/bin/java $vmArgs -agentpath:$stagedAgent=live-stack=only -cp $appJar " +
                "com.example.mazewall.confined.LiveCorridorConfinedChild $stagedAgent $appDir $outsideFile $planFile $planSha256"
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

    private fun compileSeedWorkload(
        work: Path,
        appJar: Path,
    ): Path {
        val compiler = ToolProvider.getSystemJavaCompiler()
        requireOrAssume(compiler != null, "A JDK compiler is required to build SeedRunner")
        val source = Files.createDirectories(work.resolve("seed-src")).resolve("SeedRunner.java")
        Files.writeString(source, SEED_RUNNER_SOURCE)
        val classes = Files.createDirectories(work.resolve("seed-classes"))
        assertEquals(
            0,
            compiler.run(null, null, null, "-cp", appJar.toString(), "-d", classes.toString(), source.toString()),
            "SeedRunner compilation failed",
        )
        return classes.toRealPath()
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

    private fun jarOfClass(type: Class<*>): Path =
        Path
            .of(
                type.protectionDomain.codeSource.location
                    .toURI(),
            ).toRealPath()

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
        const val ENTRY_SPEC = "com.example.mazewall.confined.LiveCorridorProbeDriver\$EnrolledOperation#call()Ljava/lang/Object;"
        val MP_ROLES = listOf("helper", "enforcer", "kotlin_stdlib")
        val CORE_WITNESSES =
            listOf(
                "io.mazewall.ffi.internal.LiveStackBootstrap" to "helper",
                "io.mazewall.ffi.internal.ProductionDeploymentVerifier" to "helper",
                "io.mazewall.ffi.internal.RealNativeStackContexts" to "helper",
                "io.mazewall.ffi.enforcer.internal.OwnedStackScopingBootstrap" to "enforcer",
                "io.mazewall.ffi.enforcer.internal.OwnedStackScopingBootstrapKt" to "enforcer",
            )
        const val SEED_RUNNER_SOURCE = """
            import com.example.mazewall.confined.LiveCorridorProbeDriver;
            import java.nio.file.Path;

            public class SeedRunner {
                public static void main(String[] args) throws Exception {
                    Path appDir = Path.of(args[0]);
                    Path outside = Path.of(args[1]);
                    var open0 = new LiveCorridorProbeDriver.EnrolledOperation(
                        new LiveCorridorProbeDriver.Request(LiveCorridorProbeDriver.Mode.OPEN0_ALLOWED, appDir, outside),
                        null
                    );
                    if (!"mode-b-ok".equals(open0.call())) {
                        throw new IllegalStateException("unexpected open0 seed read result");
                    }
                    var openat0 = new LiveCorridorProbeDriver.EnrolledOperation(
                        new LiveCorridorProbeDriver.Request(LiveCorridorProbeDriver.Mode.OPENAT0_DFD_DENIED, appDir, outside),
                        null
                    );
                    if (!"UNEXPECTED_ALLOW".equals(openat0.call())) {
                        throw new IllegalStateException("expected uncontained openat0 seed read to succeed");
                    }
                }
            }
        """
    }
}
