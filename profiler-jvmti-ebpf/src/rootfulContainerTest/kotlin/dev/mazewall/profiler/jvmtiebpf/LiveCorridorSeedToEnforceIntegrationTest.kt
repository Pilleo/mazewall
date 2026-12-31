@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.profiler.jvmtiebpf

import dev.mazewall.enforcer.api.ProcessLockdown
import dev.mazewall.enforcer.api.execution.LiveCorridorPlan
import dev.mazewall.platform.subprocess.NoFollowTreeDelete
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.profiler.api.IncompleteProfileException
import dev.mazewall.profiler.api.MazewallProfiler
import dev.mazewall.profiler.api.ProfileDocument
import dev.mazewall.profiler.api.ProfileOptions
import dev.mazewall.profiler.api.ProfileStrategy
import dev.mazewall.profiler.compiler.LiveCorridorExportOptions
import dev.mazewall.profiler.compiler.LiveCorridorExportResult
import dev.mazewall.profiler.compiler.LiveCorridorPlanExporter
import dev.mazewall.profiler.compiler.PinnedJarSpec
import dev.mazewall.profiler.conformance.FullBobParityExpectations
import dev.mazewall.profiler.conformance.ProfilerFlavourContract
import dev.mazewall.profiler.conformance.assertFourWayJavaWorkloadParity
import dev.mazewall.profiler.conformance.assertProvenanceTruthful
import dev.mazewall.profiler.conformance.assertStructuralParity
import dev.mazewall.profiler.conformance.verifyCoverage
import dev.mazewall.profiler.conformance.verifyPolicyRefusal
import dev.mazewall.profiler.jvmtiebpf.api.AgentCollectionMode
import dev.mazewall.profiler.jvmtiebpf.api.AgentOptions
import dev.mazewall.profiler.jvmtiebpf.api.JvmtiEbpfProfiler
import dev.mazewall.profiler.jvmtiebpf.testing.EnabledIfTierERootfulAvailable
import dev.mazewall.profiler.jvmtiebpf.tools.ArtifactsLockCommand
import dev.mazewall.profiler.jvmtiebpf.tools.CorridorPlanCommand
import dev.mazewall.profiler.jvmtiebpf.tools.CorridorSealCommand
import dev.mazewall.testing.conformance.CanonicalScenarioCatalog
import dev.mazewall.testing.containers.ContainerCommandResult
import dev.mazewall.testing.containers.ContainerEndpoint
import dev.mazewall.testing.containers.ContainerEndpointDiscovery
import dev.mazewall.testing.containers.ContainerEngine
import dev.mazewall.testing.containers.EndpointConfig
import dev.mazewall.testing.containers.EndpointSelection
import dev.mazewall.testing.containers.runContainerCommand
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
import java.net.URLClassLoader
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
 * Non-circular real-kernel seed-to-enforce E2E test chaining the real operator CLI pipeline
 * (`artifacts-lock -> corridor-plan -> corridor-seal --approve-review -> LiveCorridorProbeMain`)
 * using the shared `conformanceWorkloadJar`, 4-way differential seed parity
 * (`USER_NOTIF` / `Arch B` / `JVMTI_ONLY` / `JVMTI_EBPF`), and confined `mazewall-confined-ci`
 * Live Corridor enforcement.
 */
@EnabledIfTierERootfulAvailable
@Tag("rootful-container")
@Tag("conformance:jvmti_ebpf")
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
        val workloadJarSource = resolveWorkloadJar()
        val seccompProfile = repoRoot.resolve("infra/dev/confined-helper-seccomp.json")
        requireOrAssume(Files.isRegularFile(jvmtiAgent), "JVMTI profiler agent not built: $jvmtiAgent")
        requireOrAssume(Files.isRegularFile(liveAgentSource), "Live Corridor agent not built: $liveAgentSource")
        requireOrAssume(Files.isRegularFile(liveProbeSource), "Manifest probe not built: $liveProbeSource")
        requireOrAssume(fixtureJarSource != null && Files.isRegularFile(fixtureJarSource), "Confined fixture JAR not built under ${repoRoot.resolve("enforcer/build/libs")}")
        requireOrAssume(workloadJarSource != null && Files.isRegularFile(workloadJarSource), "conformanceWorkloadJar not supplied")
        requireOrAssume(Files.isRegularFile(seccompProfile), "Confined seccomp profile missing: $seccompProfile")
        val resolvedFixtureJar = checkNotNull(fixtureJarSource)
        val resolvedWorkloadJar = checkNotNull(workloadJarSource)
        assertEquals(CONFINED_SECCOMP_SHA256, sha256Hex(seccompProfile), "Unexpected confined-helper-seccomp.json SHA-256")
        val image = discoverConfinedImage(endpoint)

        val work = Files.createTempDirectory(Files.createDirectories(repoRoot.resolve("build/scratch")), "seed-e2e-").toRealPath()
        try {
            runSeedToEnforce(
                endpoint = endpoint,
                image = image,
                jvmtiAgent = jvmtiAgent,
                liveAgentSource = liveAgentSource,
                liveProbeSource = liveProbeSource,
                fixtureJarSource = resolvedFixtureJar,
                workloadJarSource = resolvedWorkloadJar,
                seccompProfile = seccompProfile,
                work = work,
            )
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
        workloadJarSource: Path,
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
        val staged = stageModularJars(work, fixtureJarSource, workloadJarSource)

        // 1. Seed strictly in unprivileged JVMTI_ONLY mode using shared conformanceWorkloadJar (zero inline SeedRunner).
        val profilePath = work.resolve("seeded-profile.json")
        val javaBin = Path.of(System.getProperty("java.home"), "bin/java").toString()
        val seedCommand =
            listOf(
                javaBin,
                "-cp",
                staged.workloadJar.toString(),
                CanonicalScenarioCatalog.WORKLOAD_MAIN_CLASS,
                "enrolled-core",
                appDir.toString(),
                outsideFile.toString(),
            )
        val jvmtiOnlyDoc =
            JvmtiEbpfProfiler
                .open(
                    AgentOptions(
                        agentLibrary = jvmtiAgent,
                        classpathEntries = listOf(staged.workloadJar),
                        captureProfile = "full",
                        collectionMode = AgentCollectionMode.JVMTI_ONLY,
                    ),
                ).use { profiler ->
                    val seedResult = profiler.profileCommand(seedCommand)
                    assertEquals(0, seedResult.value, "JVMTI_ONLY seed workload failed")
                    assertFalse(seedResult.coverage.complete, "JVMTI_ONLY seed profile must remain incomplete")
                    verifyPolicyRefusal(ProfilerFlavourContract.JvmtiOnly) { seedResult.toPolicy() }
                    assertThrows(IncompleteProfileException::class.java) { seedResult.toPolicy() }
                    val json = seedResult.toProfileDocumentJson()
                    Files.writeString(profilePath, json)
                    ProfileDocument.fromJson(json)
                }
        assertFalse(jvmtiOnlyDoc.coverage.complete, "Deserialized seed profile must remain incomplete")

        // 1b. Differential seed parity across available flavours (JVMTI_ONLY, Arch B, USER_NOTIF, JVMTI_EBPF).
        verifyFourWaySeedParity(
            endpoint = endpoint,
            jvmtiAgent = jvmtiAgent,
            workloadJar = staged.workloadJar,
            appDir = appDir,
            outsideFile = outsideFile,
            seedCommand = seedCommand,
            jvmtiOnlyDoc = jvmtiOnlyDoc,
            work = work,
        )

        // 1c. S11 full-bob-parity differential check (JVMTI_EBPF vs JVMTI_ONLY / Arch B).
        verifyFullBobParity(
            endpoint = endpoint,
            jvmtiAgent = jvmtiAgent,
            workloadJar = staged.workloadJar,
            work = work,
        )

        // 2. Real CLI pipeline: artifacts-lock -> corridor-plan -> corridor-seal --approve-review.
        val containerWork = Path.of("/tmp/seed-work")
        val cAgent = containerWork.resolve(stagedAgent.fileName)
        val cProbe = containerWork.resolve(stagedProbe.fileName)
        val cAppDir = containerWork.resolve("app")
        val cOutside = containerWork.resolve("outside.txt")
        val cClasspath = listOf(containerWork.resolve("app_fixture.jar"), containerWork.resolve("workload_fixture.jar")).joinToString(File.pathSeparator)
        val cMpString = staged.modulePathJars.joinToString(File.pathSeparator) { containerWork.resolve(it.fileName).toString() }
        val cSpecConf = containerWork.resolve("spec.conf")

        val sealed =
            runCliLockPlanSeal(
                work = work,
                containerWork = containerWork,
                staged = staged,
                stagedAgent = stagedAgent,
                stagedProbe = stagedProbe,
                profilePath = profilePath,
                cAgent = cAgent,
                cAppDir = cAppDir,
                cOutside = cOutside,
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
                appDir = cAppDir,
                outsideFile = cOutside,
            )
        assertEquals(0, validRun.exitCode, "Confined Live Corridor run failed:\n${validRun.output}")
        assertTrue(validRun.output.contains("MODE_B_JPMS_FFM_BOUNDARY_OK"), validRun.output)
        assertTrue(validRun.output.contains("MODE_B_NOFOLLOW_OK"), validRun.output)
        assertTrue(validRun.output.contains("MODE_B_CONFINED_ADDFD_OK"), validRun.output)
        assertTrue(validRun.output.contains("MODE_B_CONFINED_OK"), validRun.output)

        // 4. Negative path: tampered exported plan must fail closed against pinned SHA-256.
        Files.writeString(sealed.planFile, "${sealed.planJson} ")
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
                appDir = cAppDir,
                outsideFile = cOutside,
            )
        assertNotEquals(0, tamperedRun.exitCode, "Tampered LiveCorridorPlan must be refused:\n${tamperedRun.output}")
    }

    private data class SealedCliArtifacts(
        val planFile: Path,
        val planJson: String,
    )

    private fun runCliLockPlanSeal(
        work: Path,
        containerWork: Path,
        staged: StagedModularJars,
        stagedAgent: Path,
        stagedProbe: Path,
        profilePath: Path,
        cAgent: Path,
        cAppDir: Path,
        cOutside: Path,
    ): SealedCliArtifacts {
        val artifactsFile = work.resolve("pinned-artifacts.json")
        val lockOut = ByteArrayOutputStream()
        val lockArgs =
            buildList {
                add("--entry")
                add(ENTRY_SPEC)
                add("--live-dir")
                add(LIVE_DIR)
                MP_ROLES.zip(staged.modulePathJars).forEach { (role, jar) ->
                    add("--module-jar")
                    add("$role=$jar")
                }
                add("--class-jar")
                add("app_fixture=${staged.appJar}")
                add("--class-jar")
                add("workload_fixture=${staged.workloadJar}")
                add("--out")
                add(artifactsFile.toString())
            }
        val lockExit = ArtifactsLockCommand.execute(lockArgs, PrintStream(lockOut, true, StandardCharsets.UTF_8))
        assertEquals(0, lockExit, "artifacts-lock failed:\n$lockOut")

        val planFile = work.resolve("live-corridors.json")
        val planShaFile = work.resolve("live-corridors.json.sha256")
        val planReviewFile = work.resolve("live-corridors.json.review.txt")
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
        assertTrue(Files.isRegularFile(planReviewFile), "corridor-plan --artifacts did not write .review.txt receipt")
        val planJson = Files.readString(planFile)
        val reviewSha256 =
            Files
                .readAllLines(planReviewFile)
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
        assertEquals(0, verifyExit, "corridor-plan --verify --artifacts failed:\n$verifyStderr\n$verifyStdout")

        // Seal via real CorridorSealCommand (--approve-review + --dry-run to capture exact spec.conf for container tmpfs).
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
                add("com.example.mazewall.confined.LiveCorridorConfinedChild")
                add("--target-agent")
                add(stagedAgent.toString())
                add("--probe-agent")
                add(stagedProbe.toString())
                add("--out-dir")
                add(LIVE_DIR)
                add("--source")
                add("confined:seed-to-enforce-e2e")
                listOf(cAgent.toString(), cAppDir.toString(), cOutside.toString()).forEach { arg ->
                    add("--target-arg")
                    add(arg)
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
        assertTrue(
            renderedSpec.contains("dump_class=dev/mazewall/enforcer/api/execution/LiveCorridorProbeMain"),
            "corridor-seal spec.conf must target LiveCorridorProbeMain:\n$renderedSpec",
        )
        assertTrue(
            renderedSpec.contains("corridor_plan=$planFile"),
            "corridor-seal spec.conf must pin corridor_plan:\n$renderedSpec",
        )
        Files.writeString(work.resolve("spec.conf"), renderedSpec.replace(work.toString(), containerWork.toString()))
        return SealedCliArtifacts(planFile, planJson)
    }

    private fun verifyFourWaySeedParity(
        endpoint: ContainerEndpoint,
        jvmtiAgent: Path,
        workloadJar: Path,
        appDir: Path,
        outsideFile: Path,
        seedCommand: List<String>,
        jvmtiOnlyDoc: ProfileDocument,
        work: Path,
    ) {
        val ranFlavours = mutableListOf<String>()
        val skippedFlavours = mutableListOf<String>()

        val jvmtiOnlyPlan = exportCanonicalPlan("JVMTI_ONLY", jvmtiOnlyDoc, workloadJar)
        assertProvenanceTruthful(ProfilerFlavourContract.JvmtiOnly, jvmtiOnlyPlan)
        ranFlavours.add("jvmti_only")

        // Arch B (JVMTI_USER_NOTIF) parity
        val stackSlotAgent = resolveStackSlotAgent()
        org.junit.jupiter.api.Assumptions.assumeTrue(
            stackSlotAgent != null,
            "libmazewall_stack_slot.so not available for Arch B S11 parity",
        )
        if (stackSlotAgent != null) {
            val archBDoc =
                JvmtiEbpfProfiler
                    .open(
                        AgentOptions(
                            agentLibrary = stackSlotAgent,
                            classpathEntries = listOf(workloadJar),
                            collectionMode = AgentCollectionMode.JVMTI_USER_NOTIF,
                        ),
                    ).use { profiler ->
                        val result = profiler.profileCommand(seedCommand)
                        assertEquals(0, result.value, "Arch B JVMTI_USER_NOTIF seed workload failed")
                        ProfileDocument.fromJson(result.toProfileDocumentJson())
                    }
            verifyCoverage(ProfilerFlavourContract.ArchBStackSlot, archBDoc)
            val archBPlan = exportCanonicalPlan("ArchB", archBDoc, workloadJar)
            assertStructuralParity("JVMTI_ONLY", jvmtiOnlyPlan, "ArchB", archBPlan)
            assertProvenanceTruthful(ProfilerFlavourContract.ArchBStackSlot, archBPlan)
            ranFlavours.add("arch_b_stack_slot")
        } else {
            skippedFlavours.add("arch_b_stack_slot")
        }

        // In-process USER_NOTIF parity
        val userNotifDoc = runInProcessUserNotifSeed(workloadJar, appDir, outsideFile)
        val userNotifPlan = exportCanonicalPlan("USER_NOTIF", userNotifDoc, workloadJar)
        assertStructuralParity("JVMTI_ONLY", jvmtiOnlyPlan, "USER_NOTIF", userNotifPlan)
        assertProvenanceTruthful(ProfilerFlavourContract.UserNotifInProcess, userNotifPlan)
        ranFlavours.add("user_notif_in_process")

        // JVMTI_EBPF parity inside privileged rootful container when image + installed tools are present.
        val rootfulImage = System.getenv("TIER_E_DOCKER_IMAGE")?.takeIf { it.isNotBlank() } ?: "mazewall-tier-e-rootful:latest"
        val installed = Path.of("").toAbsolutePath().resolve("build/install/jvmti-ebpf-daemon")
        val hasRootfulImage = runContainerCommand(endpoint.command("image", "inspect", rootfulImage)).exitCode == 0
        if (hasRootfulImage && Files.isExecutable(installed.resolve("bin/jvmti-ebpf-tools"))) {
            val ebpfReport = work.resolve("ebpf-seed-profile.json")
            val script =
                "/installed/bin/jvmti-ebpf-tools agent-run --agent /agent/libmazewall_jvmti_ebpf_profiler.so " +
                    "--mode ebpf --capture-profile full --classpath \"\$WORKLOAD\" --out \"\$REPORT\" -- " +
                    "java -cp \"\$WORKLOAD\" ${CanonicalScenarioCatalog.WORKLOAD_MAIN_CLASS} enrolled-core \"\$APP\" \"\$OUTSIDE\"; " +
                    "rc=\$?; chmod a+rw \"\$REPORT\" 2>/dev/null || true; exit \$rc"
            val ebpfRun =
                runContainerCommand(
                    endpoint.command(
                        "run",
                        "--rm",
                        "--privileged",
                        "--pid=host",
                        "--mount",
                        "type=bind,source=$jvmtiAgent,target=/agent/libmazewall_jvmti_ebpf_profiler.so,readonly",
                        "--mount",
                        "type=bind,source=$installed,target=/installed,readonly",
                        "--mount",
                        "type=bind,source=$work,target=$work",
                        "--env",
                        "WORKLOAD=$workloadJar",
                        "--env",
                        "REPORT=$ebpfReport",
                        "--env",
                        "APP=$appDir",
                        "--env",
                        "OUTSIDE=$outsideFile",
                        "--entrypoint",
                        "sh",
                        rootfulImage,
                        "-c",
                        script,
                    ),
                    Duration.ofMinutes(2),
                )
            assertEquals(0, ebpfRun.exitCode, "JVMTI_EBPF seed workload failed:\n${ebpfRun.output}")
            val ebpfDoc = ProfileDocument.fromJson(Files.readString(ebpfReport))
            verifyCoverage(ProfilerFlavourContract.JvmtiEbpf, ebpfDoc)
            val ebpfPlan = exportCanonicalPlan("JVMTI_EBPF", ebpfDoc, workloadJar)
            assertStructuralParity("JVMTI_ONLY", jvmtiOnlyPlan, "JVMTI_EBPF", ebpfPlan)
            assertProvenanceTruthful(ProfilerFlavourContract.JvmtiEbpf, ebpfPlan)
            ranFlavours.add("jvmti_ebpf")
        } else {
            skippedFlavours.add("jvmti_ebpf")
        }

        println("4-way seed parity ranFlavours=$ranFlavours skippedFlavours=$skippedFlavours")
        assertTrue(
            "jvmti_only" in ranFlavours && "user_notif_in_process" in ranFlavours,
            "Expected at least jvmti_only and user_notif_in_process to run; ran=$ranFlavours skipped=$skippedFlavours",
        )
    }

    private fun verifyFullBobParity(
        endpoint: ContainerEndpoint,
        jvmtiAgent: Path,
        workloadJar: Path,
        work: Path,
    ) {
        val rootfulImage = System.getenv("TIER_E_DOCKER_IMAGE")?.takeIf { it.isNotBlank() } ?: "mazewall-tier-e-rootful:latest"
        val installed = Path.of("").toAbsolutePath().resolve("build/install/jvmti-ebpf-daemon")
        val hasRootfulImage = runContainerCommand(endpoint.command("image", "inspect", rootfulImage)).exitCode == 0
        org.junit.jupiter.api.Assumptions.assumeTrue(
            hasRootfulImage && Files.isExecutable(installed.resolve("bin/jvmti-ebpf-tools")),
            "rootful image $rootfulImage or jvmti-ebpf-tools not available for S11 parity",
        )

        val scratchDir = Files.createDirectories(work.resolve("s11-parity")).toRealPath()
        Files.setPosixFilePermissions(scratchDir, PosixFilePermissions.fromString("rwxr-xr-x"))
        val nioRead = Files.writeString(scratchDir.resolve("nio-read.txt"), "nio-read-ok").toRealPath()
        val fisRead = Files.writeString(scratchDir.resolve("fis-read.txt"), "fis-read-ok").toRealPath()
        val rafRead = Files.writeString(scratchDir.resolve("raf-read.txt"), "raf-read-ok").toRealPath()
        val nioWrite = scratchDir.resolve("nio-write.txt").toAbsolutePath().normalize()
        val fosWrite = scratchDir.resolve("fos-write.txt").toAbsolutePath().normalize()
        val rafWrite = scratchDir.resolve("raf-write.txt").toAbsolutePath().normalize()
        val unixSocket = scratchDir.resolve("s11.sock").toAbsolutePath().normalize()
        val expectations =
            FullBobParityExpectations(
                readFiles = setOf(nioRead.toString(), fisRead.toString(), rafRead.toString()),
                writeFiles = setOf(nioWrite.toString(), fosWrite.toString(), rafWrite.toString()),
                unixSocketPath = unixSocket.toString(),
                execPath = "/bin/true",
                execArgs = listOf("mw-arg-alpha", "mw-arg-beta"),
                expectExactDescriptors = true,
            )

        val javaBin = Path.of(System.getProperty("java.home"), "bin/java").toString()
        val command =
            listOf(
                javaBin,
                "-cp",
                workloadJar.toString(),
                CanonicalScenarioCatalog.WORKLOAD_MAIN_CLASS,
                CanonicalScenarioCatalog.MODE_FULL_BOB_PARITY,
                scratchDir.toString(),
            )
        val jvmtiOnlyDoc =
            JvmtiEbpfProfiler
                .open(
                    AgentOptions(
                        agentLibrary = jvmtiAgent,
                        classpathEntries = listOf(workloadJar),
                        captureProfile = "full",
                        collectionMode = AgentCollectionMode.JVMTI_ONLY,
                    ),
                ).use { profiler ->
                    val result = profiler.profileCommand(command)
                    assertEquals(0, result.value, "JVMTI_ONLY S11 full-bob-parity workload failed")
                    ProfileDocument.fromJson(result.toProfileDocumentJson())
                }
        verifyCoverage(ProfilerFlavourContract.JvmtiOnly, jvmtiOnlyDoc)

        Files.deleteIfExists(unixSocket)
        val ebpfReport = work.resolve("ebpf-s11-profile.json")
        val script =
            "/installed/bin/jvmti-ebpf-tools agent-run --agent /agent/libmazewall_jvmti_ebpf_profiler.so " +
                "--mode ebpf --capture-profile full --classpath \"\$WORKLOAD\" --out \"\$REPORT\" -- " +
                "java -cp \"\$WORKLOAD\" ${CanonicalScenarioCatalog.WORKLOAD_MAIN_CLASS} " +
                "${CanonicalScenarioCatalog.MODE_FULL_BOB_PARITY} \"\$SCRATCH\"; " +
                "rc=\$?; chmod a+rw \"\$REPORT\" 2>/dev/null || true; exit \$rc"
        val ebpfRun =
            runContainerCommand(
                endpoint.command(
                    "run",
                    "--rm",
                    "--privileged",
                    "--pid=host",
                    "--mount",
                    "type=bind,source=$jvmtiAgent,target=/agent/libmazewall_jvmti_ebpf_profiler.so,readonly",
                    "--mount",
                    "type=bind,source=$installed,target=/installed,readonly",
                    "--mount",
                    "type=bind,source=$work,target=$work",
                    "--env",
                    "WORKLOAD=$workloadJar",
                    "--env",
                    "REPORT=$ebpfReport",
                    "--env",
                    "SCRATCH=$scratchDir",
                    "--entrypoint",
                    "sh",
                    rootfulImage,
                    "-c",
                    script,
                ),
                Duration.ofMinutes(2),
            )
        assertEquals(0, ebpfRun.exitCode, "JVMTI_EBPF S11 full-bob-parity workload failed:\n${ebpfRun.output}")
        val ebpfDoc = ProfileDocument.fromJson(Files.readString(ebpfReport))
        verifyCoverage(ProfilerFlavourContract.JvmtiEbpf, ebpfDoc)
        assertFourWayJavaWorkloadParity(
            referenceContract = ProfilerFlavourContract.JvmtiOnly,
            referenceDoc = jvmtiOnlyDoc,
            candidateContract = ProfilerFlavourContract.JvmtiEbpf,
            candidateDoc = ebpfDoc,
            expectations = expectations,
        )

        val stackSlotAgent = resolveStackSlotAgent()
        org.junit.jupiter.api.Assumptions.assumeTrue(
            stackSlotAgent != null,
            "libmazewall_stack_slot.so not available for Arch B S11 parity",
        )
        if (stackSlotAgent != null) {
            Files.deleteIfExists(unixSocket)
            val archBDoc =
                JvmtiEbpfProfiler
                    .open(
                        AgentOptions(
                            agentLibrary = stackSlotAgent,
                            classpathEntries = listOf(workloadJar),
                            collectionMode = AgentCollectionMode.JVMTI_USER_NOTIF,
                        ),
                    ).use { profiler ->
                        val result = profiler.profileCommand(command)
                        assertEquals(0, result.value, "Arch B JVMTI_USER_NOTIF S11 full-bob-parity workload failed")
                        ProfileDocument.fromJson(result.toProfileDocumentJson())
                    }
            verifyCoverage(ProfilerFlavourContract.ArchBStackSlot, archBDoc)
            assertFourWayJavaWorkloadParity(
                referenceContract = ProfilerFlavourContract.ArchBStackSlot,
                referenceDoc = archBDoc,
                candidateContract = ProfilerFlavourContract.JvmtiEbpf,
                candidateDoc = ebpfDoc,
                expectations = expectations,
            )
        }
    }

    private fun runInProcessUserNotifSeed(
        workloadJar: Path,
        appDir: Path,
        outsideFile: Path,
    ): ProfileDocument {
        val result =
            MazewallProfiler
                .open(ProfileOptions(strategy = ProfileStrategy.USER_NOTIF, captureStacks = true))
                .use { profiler ->
                    profiler.profile {
                        URLClassLoader(arrayOf(workloadJar.toUri().toURL()), ClassLoader.getPlatformClassLoader()).use { loader ->
                            val workloadClass = loader.loadClass(CanonicalScenarioCatalog.WORKLOAD_MAIN_CLASS)
                            val mainMethod = workloadClass.getMethod("main", Array<String>::class.java)
                            mainMethod.invoke(null, arrayOf("enrolled-core", appDir.toString(), outsideFile.toString()))
                        }
                    }
                }
        return ProfileDocument.from(result)
    }

    private fun exportCanonicalPlan(
        label: String,
        document: ProfileDocument,
        workloadJar: Path,
    ): LiveCorridorPlan {
        val options =
            LiveCorridorExportOptions(
                entry = LiveCorridorPlanExporter.parseCorridorEntry(ENTRY_SPEC),
                pinnedJars = listOf(PinnedJarSpec("workload_fixture", workloadJar, includeCanonicalPath = false)),
            )
        return when (val result = LiveCorridorPlanExporter.export(document, options)) {
            is LiveCorridorExportResult.Success -> result.plan
            is LiveCorridorExportResult.NoEligibleCorridors ->
                throw AssertionError(
                    "$label exported no eligible corridors for $ENTRY_SPEC:\n" +
                        result.review.formatReviewReport(planSha256 = null),
                )
        }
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
        appDir: Path,
        outsideFile: Path,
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
        val innerScript =
            "set -eu; " +
                "mkdir -p $containerWork; cp -a $work/. $containerWork/; cd $containerWork; " +
                "/opt/java/openjdk/bin/java $vmArgs -agentpath:$stagedProbe=$specConf -cp $cpString " +
                "dev.mazewall.enforcer.api.execution.LiveCorridorProbeMain $witnesses; " +
                "/opt/java/openjdk/bin/java $vmArgs -agentpath:$stagedAgent=live-stack=only -cp $cpString " +
                "com.example.mazewall.confined.LiveCorridorConfinedChild $stagedAgent $appDir $outsideFile"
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
        val workloadJar: Path,
    )

    private fun stageModularJars(
        work: Path,
        fixtureJarSource: Path,
        workloadJarSource: Path,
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
        val workloadJar = copyRequired(workloadJarSource, work.resolve("workload_fixture.jar"))
        return StagedModularJars(modulePathJars, appJar.toRealPath(), workloadJar)
    }

    private fun resolveWorkloadJar(): Path? =
        System
            .getProperty("mazewall.conformance.workloadJar")
            ?.takeIf { it.isNotBlank() }
            ?.let(Path::of)
            ?.takeIf(Files::isRegularFile)

    private fun resolveStackSlotAgent(): Path? =
        System
            .getProperty("tier.e.stackSlotAgent")
            ?.takeIf { it.isNotBlank() }
            ?.let(Path::of)
            ?.takeIf(Files::isRegularFile)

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
        const val ENTRY_SPEC = "com.example.mazewall.conformance.CanonicalCorridorWorkload\$EnrolledOperation#call()Ljava/lang/Object;"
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
