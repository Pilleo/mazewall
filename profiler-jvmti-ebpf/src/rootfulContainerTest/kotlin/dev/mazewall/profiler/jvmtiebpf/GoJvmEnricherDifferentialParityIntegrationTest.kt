@file:OptIn(
    dev.mazewall.enforcer.api.MazewallExperimental::class,
    dev.mazewall.platform.lifecycle.MazewallInternal::class,
)

package dev.mazewall.profiler.jvmtiebpf

import dev.mazewall.platform.subprocess.NoFollowTreeDelete
import dev.mazewall.profiler.api.IncompleteProfileException
import dev.mazewall.profiler.api.ProfileDocument
import dev.mazewall.profiler.conformance.CoreScenarioPaths
import dev.mazewall.profiler.conformance.FullBobParityExpectations
import dev.mazewall.profiler.conformance.GoJvmEnricherReportAdapter
import dev.mazewall.profiler.conformance.ProfilerFlavourContract
import dev.mazewall.profiler.conformance.assertFourWayJavaWorkloadParity
import dev.mazewall.profiler.conformance.verifyCoverage
import dev.mazewall.profiler.conformance.verifyLegacyIo
import dev.mazewall.profiler.conformance.verifyPolicyRefusal
import dev.mazewall.profiler.conformance.verifyRawFfm
import dev.mazewall.profiler.conformance.verifyRetransform
import dev.mazewall.profiler.conformance.verifyVirtualThread
import dev.mazewall.profiler.internal.decoder.ConnectResolution
import dev.mazewall.profiler.jvmtiebpf.api.AgentCollectionMode
import dev.mazewall.profiler.jvmtiebpf.api.AgentOptions
import dev.mazewall.profiler.jvmtiebpf.api.JvmtiEbpfProfiler
import dev.mazewall.testing.conformance.CanonicalScenarioCatalog
import dev.mazewall.testing.containers.ContainerEndpoint
import dev.mazewall.testing.containers.ContainerEndpointDiscovery
import dev.mazewall.testing.containers.ContainerEngine
import dev.mazewall.testing.containers.EndpointConfig
import dev.mazewall.testing.containers.EndpointSelection
import dev.mazewall.testing.containers.runContainerCommand
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.Tag
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.Timeout
import org.junit.jupiter.api.io.TempDir
import java.io.File
import java.nio.file.Files
import java.nio.file.Path
import java.time.Duration
import java.util.Locale
import java.util.UUID
import java.util.concurrent.TimeUnit

/**
 * Live-kernel differential parity test for the standalone Go eBPF enricher (`mw-jvm-enricher`)
 * against Mazewall's [ProfilerFlavourContract.GoJvmEnricher] contract and [JvmtiOnly] /
 * [ArchBStackSlot] baselines using [CanonicalCorridorWorkload].
 *
 * Uses `docker create` + `docker start --attach` + `docker cp` so zero `:rw` host bind mounts
 * or root-owned host files are created.
 */
@Tag("rootful-container")
@Tag("conformance:go_jvm_enricher")
class GoJvmEnricherDifferentialParityIntegrationTest {
    @TempDir
    lateinit var tempDir: Path

    @Test
    @Timeout(value = 5, unit = TimeUnit.MINUTES)
    fun `GoJvmEnricher empirical parity across S1-S4 and S6-S10`() {
        val env = resolveEnvironmentOrSkip()
        val results = linkedMapOf<String, String>()
        val failures = mutableListOf<String>()

        fun recordScenario(
            id: String,
            block: () -> String,
        ) {
            try {
                val evidence = block()
                results[id] = "PASS: $evidence"
                println("[go_jvm_enricher][$id] PASS: $evidence")
            } catch (t: Throwable) {
                val msg = "${t::class.simpleName}: ${t.message}"
                results[id] = "FAIL: $msg"
                failures.add("$id -> $msg")
                println("[go_jvm_enricher][$id] FAIL: $msg")
            }
        }

        runCoreAndOverloadScenarios(env, ::recordScenario)
        runAdvancedScenarios(env, ::recordScenario)

        println("=== GoJvmEnricher S1-S10 EMPIRICAL SUMMARY ===")
        for ((k, v) in results) {
            println("  $k -> $v")
        }
        assertTrue(failures.isEmpty(), "GoJvmEnricher empirical parity failures:\n${failures.joinToString("\n")}")
    }

    private fun runCoreAndOverloadScenarios(
        env: GoParityEnv,
        recordScenario: (String, () -> String) -> Unit,
    ) {
        // S1/S2: core
        recordScenario("S1-S2_core") {
            val appDir = "/tmp/mw-go-core/app"
            val allowedFile = "$appDir/allowed.txt"
            val doc =
                runGoEnricherScenario(
                    env = env,
                    label = "core",
                    setupScript = "mkdir -p $appDir && printf 'core-ok' > $allowedFile",
                    workloadArgs = listOf(CanonicalScenarioCatalog.MODE_CORE, allowedFile, appDir),
                )
            verifyCoverage(ProfilerFlavourContract.GoJvmEnricher, doc)
            verifyPolicyRefusal(ProfilerFlavourContract.GoJvmEnricher) {
                doc.behavior.toPolicy(coverage = doc.coverage)
            }
            assertThrows(IncompleteProfileException::class.java) {
                doc.behavior.toPolicy(coverage = doc.coverage)
            }
            assertTrue(allowedFile in doc.behavior.opens, "missing allowedFile in opens=${doc.behavior.opens}")
            val hasReadAllowed =
                hasFrameForPath(doc, allowedFile, CanonicalScenarioCatalog.WORKLOAD_MAIN_CLASS, "readAllowed")
            val descriptors =
                collectDescriptorsForMethod(doc, allowedFile, CanonicalScenarioCatalog.WORKLOAD_MAIN_CLASS, "readAllowed")
            assertTrue(hasReadAllowed, "missing readAllowed frame for $allowedFile")
            assertTrue(descriptors.isNotEmpty(), "missing JVM method descriptors for readAllowed on $allowedFile")
            "opens=${doc.behavior.opens.count { it == allowedFile }} hasReadAllowed=$hasReadAllowed descriptors=$descriptors"
        }

        // S3: legacy-io
        recordScenario("S3_legacy_io") {
            val dir = "/tmp/mw-go-legacy"
            val readFile = "$dir/legacy-read.txt"
            val writeFile = "$dir/legacy-write.txt"
            val doc =
                runGoEnricherScenario(
                    env = env,
                    label = "legacy-io",
                    setupScript = "mkdir -p $dir && printf 'legacy-read-ok' > $readFile",
                    workloadArgs = listOf(CanonicalScenarioCatalog.MODE_LEGACY_IO, readFile, writeFile),
                )
            verifyCoverage(ProfilerFlavourContract.GoJvmEnricher, doc)
            verifyLegacyIo(
                ProfilerFlavourContract.GoJvmEnricher,
                doc,
                CoreScenarioPaths(
                    allowedFile = readFile,
                    fisFile = readFile,
                    fosFile = writeFile,
                    rafFile = readFile,
                ),
            )
            "fis+fos+raf observed; opens=${readFile in doc.behavior.opens}, writes=${writeFile in doc.behavior.fsWritePaths}"
        }

        // S4a: overload-distinct
        recordScenario("S4a_overload_distinct") {
            val file = "/tmp/mw-go-s4a/overload.txt"
            val doc =
                runGoEnricherScenario(
                    env = env,
                    label = "overload-distinct",
                    setupScript = "mkdir -p /tmp/mw-go-s4a && printf 'overload-ok' > $file",
                    workloadArgs = listOf(CanonicalScenarioCatalog.MODE_OVERLOAD_DISTINCT, file),
                )
            verifyCoverage(ProfilerFlavourContract.GoJvmEnricher, doc)
            val descriptors =
                collectDescriptorsForMethod(doc, file, CanonicalScenarioCatalog.WORKLOAD_MAIN_CLASS, "openShared")
            assertTrue("(Ljava/nio/file/Path;)Ljava/lang/String;" in descriptors, "missing 1-arg openShared: $descriptors")
            assertTrue("(Ljava/nio/file/Path;I)Ljava/lang/String;" in descriptors, "missing 2-arg openShared: $descriptors")
            "descriptors=$descriptors"
        }

        // S4b: overload-nodebug (-g:none)
        recordScenario("S4b_overload_nodebug") {
            val file = "/tmp/mw-go-s4b/overload-nodebug.txt"
            val doc =
                runGoEnricherScenario(
                    env = env,
                    label = "overload-nodebug",
                    setupScript = "mkdir -p /tmp/mw-go-s4b && printf 'overload-nodebug-ok' > $file",
                    workloadArgs = listOf(CanonicalScenarioCatalog.MODE_OVERLOAD_NODEBUG, file),
                )
            verifyCoverage(ProfilerFlavourContract.GoJvmEnricher, doc)
            val descriptors =
                collectDescriptorsForMethod(
                    doc,
                    file,
                    "com.example.mazewall.conformance.OverloadStrippedWorkload",
                    "openStripped",
                )
            assertTrue(file in doc.behavior.opens, "missing $file in opens")
            assertTrue(descriptors.size >= 2, "expected >=2 stripped overload descriptors, got $descriptors")
            "descriptors=$descriptors"
        }
    }

    private fun runAdvancedScenarios(
        env: GoParityEnv,
        recordScenario: (String, () -> String) -> Unit,
    ) {
        // S6: raw-ffm
        recordScenario("S6_raw_ffm") {
            val file = "/tmp/mw-go-s6/raw-ffm.txt"
            val doc =
                runGoEnricherScenario(
                    env = env,
                    label = "raw-ffm",
                    setupScript = "mkdir -p /tmp/mw-go-s6 && printf 'raw-ok' > $file",
                    workloadArgs = listOf(CanonicalScenarioCatalog.MODE_RAW_FFM, file),
                    extraJvmArgs = listOf("--enable-native-access=ALL-UNNAMED"),
                )
            verifyCoverage(ProfilerFlavourContract.GoJvmEnricher, doc)
            verifyRawFfm(ProfilerFlavourContract.GoJvmEnricher, doc, file)
            val frames =
                doc.behavior.stackProfile.entries
                    .filter { (ev, _) -> file in ev.paths }
                    .flatMap { it.value }
                    .flatMap { trace -> trace.map { "${it.className}.${it.methodName}" } }
                    .distinct()
            "raw-ffm captured; frames=$frames"
        }

        // S7: vthread
        recordScenario("S7_vthread") {
            val file = "/tmp/mw-go-s7/vthread.txt"
            val doc =
                runGoEnricherScenario(
                    env = env,
                    label = "vthread",
                    setupScript = "mkdir -p /tmp/mw-go-s7 && printf 'vthread-ok' > $file",
                    workloadArgs = listOf(CanonicalScenarioCatalog.MODE_VTHREAD, file),
                )
            verifyCoverage(ProfilerFlavourContract.GoJvmEnricher, doc)
            val frames =
                doc.behavior.stackProfile.entries
                    .filter { (ev, _) -> file in ev.paths }
                    .flatMap { it.value }
                    .flatMap { trace -> trace.map { "${it.className}.${it.methodName}" } }
                    .distinct()
            println("[go_jvm_enricher][S7_vthread] observed frames=$frames")
            verifyVirtualThread(ProfilerFlavourContract.GoJvmEnricher, doc, file)
            "carrier frames visible unfiltered (VirtualThreadContract.CARRIER_FRAMES_VISIBLE_UNFILTERED); frames=${frames.size}"
        }

        // S8: retransform
        recordScenario("S8_retransform") {
            val dir = "/tmp/mw-go-s8"
            val beforeFile = "$dir/retransform-before.txt"
            val afterFile = "$dir/retransform-after.txt"
            val doc =
                runGoEnricherScenario(
                    env = env,
                    label = "retransform",
                    setupScript = "mkdir -p $dir && printf 'before-ok' > $beforeFile && printf 'after-ok' > $afterFile",
                    workloadArgs = listOf(CanonicalScenarioCatalog.MODE_RETRANSFORM, beforeFile, afterFile),
                    extraClasspath = listOf("/mw/retransform-agent.jar"),
                    extraJvmArgs = listOf("-javaagent:/mw/retransform-agent.jar"),
                )
            verifyCoverage(ProfilerFlavourContract.GoJvmEnricher, doc)
            assertTrue(beforeFile in doc.behavior.opens, "missing beforeFile in opens")
            assertTrue(afterFile in doc.behavior.opens, "missing afterFile in opens")
            verifyRetransform(ProfilerFlavourContract.GoJvmEnricher, afterFile, doc)
            val afterFrames =
                doc.behavior.stackProfile.entries
                    .filter { (ev, _) -> afterFile in ev.paths }
                    .flatMap { it.value }
                    .flatMap { trace -> trace.map { "${it.className}.${it.methodName}" } }
                    .distinct()
            "before+after captured; afterFrames=$afterFrames"
        }

        // S9: multi-primitive
        recordScenario("S9_multi_primitive") {
            val scratch = "/tmp/mw-go-s9"
            val doc =
                runGoEnricherScenario(
                    env = env,
                    label = "multi-primitive",
                    setupScript = "mkdir -p $scratch",
                    workloadArgs = listOf(CanonicalScenarioCatalog.MODE_MULTI_PRIMITIVE, scratch),
                )
            verifyCoverage(ProfilerFlavourContract.GoJvmEnricher, doc)
            val hasFs =
                doc.behavior.stackProfile.entries.any { (event, traces) ->
                    event.paths.any { it.startsWith(scratch) } &&
                        traces.any { frames ->
                            frames.any {
                                it.className == CanonicalScenarioCatalog.WORKLOAD_MAIN_CLASS &&
                                    it.methodName == "runMultiPrimitive"
                            }
                        }
                }
            val hasConnect =
                doc.behavior.stackProfile.entries.any { (event, traces) ->
                    event.connectResolution is ConnectResolution.Resolved &&
                        traces.any { frames ->
                            frames.any {
                                it.className == CanonicalScenarioCatalog.WORKLOAD_MAIN_CLASS &&
                                    it.methodName == "connectLoopback"
                            }
                        }
                }
            val hasExec =
                doc.behavior.stackProfile.entries.any { (event, traces) ->
                    "/bin/true" in event.paths &&
                        traces.any { frames ->
                            frames.any {
                                it.className == CanonicalScenarioCatalog.WORKLOAD_MAIN_CLASS &&
                                    it.methodName == "runTrue"
                            }
                        }
                }
            assertTrue(hasFs, "missing attributed fs event under $scratch")
            assertTrue(hasConnect, "missing attributed loopback connect event")
            assertTrue(hasExec, "missing attributed /bin/true exec event")
            "fs+connect+exec attributed"
        }

        // S10: contention
        recordScenario("S10_contention") {
            val dir = "/tmp/mw-go-s10c"
            val pFile = "$dir/contention-platform.txt"
            val vFile = "$dir/contention-vthread.txt"
            val doc =
                runGoEnricherScenario(
                    env = env,
                    label = "contention",
                    setupScript = "mkdir -p $dir && printf 'platform-ok' > $pFile && printf 'vthread-ok' > $vFile",
                    workloadArgs = listOf(CanonicalScenarioCatalog.MODE_CONTENTION, pFile, vFile),
                )
            verifyCoverage(ProfilerFlavourContract.GoJvmEnricher, doc)
            assertTrue(pFile in doc.behavior.opens, "missing platform file in opens")
            assertTrue(vFile in doc.behavior.opens, "missing vthread file in opens")
            "platform+vthread opens observed"
        }

        // S10: enoent
        recordScenario("S10_enoent") {
            val missing = "/tmp/mw-go-s10e/missing-enoent.txt"
            val doc =
                runGoEnricherScenario(
                    env = env,
                    label = "enoent",
                    setupScript = "mkdir -p /tmp/mw-go-s10e",
                    workloadArgs = listOf(CanonicalScenarioCatalog.MODE_ENOENT, missing),
                )
            verifyCoverage(ProfilerFlavourContract.GoJvmEnricher, doc)
            "enoent completed cleanly; missingInOpens=${missing in doc.behavior.opens}"
        }
    }

    @Test
    @Timeout(value = 4, unit = TimeUnit.MINUTES)
    fun `S11_FULL_BOB_PARITY GoJvmEnricher vs JvmtiOnly and ArchBStackSlot`() {
        val env = resolveEnvironmentOrSkip()
        val jvmtiAgent = resolveJvmtiAgentOrSkip()
        val scratchPath = Path.of("/tmp/mw-s11-parity-${UUID.randomUUID().toString().take(8)}")
        Files.createDirectories(scratchPath)
        try {
            val nioRead = scratchPath.resolve("nio-read.txt")
            val fisRead = scratchPath.resolve("fis-read.txt")
            val rafRead = scratchPath.resolve("raf-read.txt")
            val nioWrite = scratchPath.resolve("nio-write.txt")
            val fosWrite = scratchPath.resolve("fos-write.txt")
            val rafWrite = scratchPath.resolve("raf-write.txt")
            val unixSocket = scratchPath.resolve("s11.sock")
            Files.writeString(nioRead, "nio-read-ok")
            Files.writeString(fisRead, "fis-read-ok")
            Files.writeString(rafRead, "raf-read-ok")

            val expectations =
                FullBobParityExpectations(
                    readFiles = setOf(nioRead.toString(), fisRead.toString(), rafRead.toString()),
                    writeFiles = setOf(nioWrite.toString(), fosWrite.toString(), rafWrite.toString()),
                    unixSocketPath = unixSocket.toString(),
                    execPath = "/bin/true",
                    execArgs = listOf("mw-arg-alpha", "mw-arg-beta"),
                    expectExactDescriptors = true,
                )

            val setupScript =
                "mkdir -p $scratchPath && " +
                    "printf 'nio-read-ok' > $nioRead && " +
                    "printf 'fis-read-ok' > $fisRead && " +
                    "printf 'raf-read-ok' > $rafRead"
            val goDoc =
                runGoEnricherScenario(
                    env = env,
                    label = "s11-full-bob-parity",
                    setupScript = setupScript,
                    workloadArgs = listOf(CanonicalScenarioCatalog.MODE_FULL_BOB_PARITY, scratchPath.toString()),
                )
            verifyCoverage(ProfilerFlavourContract.GoJvmEnricher, goDoc)

            val javaBin = Path.of(System.getProperty("java.home"), "bin/java").toString()
            val command =
                listOf(
                    javaBin,
                    "-cp",
                    env.workloadJar.toString(),
                    CanonicalScenarioCatalog.WORKLOAD_MAIN_CLASS,
                    CanonicalScenarioCatalog.MODE_FULL_BOB_PARITY,
                    scratchPath.toString(),
                )

            Files.deleteIfExists(unixSocket)
            val jvmtiOnlyDoc =
                JvmtiEbpfProfiler
                    .open(
                        AgentOptions(
                            agentLibrary = jvmtiAgent,
                            classpathEntries = listOf(env.workloadJar),
                            captureProfile = "full",
                            collectionMode = AgentCollectionMode.JVMTI_ONLY,
                        ),
                    ).use { profiler ->
                        val result = profiler.profileCommand(command)
                        assertEquals(0, result.value, "JVMTI_ONLY S11 full-bob-parity workload failed")
                        ProfileDocument.fromJson(result.toProfileDocumentJson())
                    }
            verifyCoverage(ProfilerFlavourContract.JvmtiOnly, jvmtiOnlyDoc)

            assertFourWayJavaWorkloadParity(
                referenceContract = ProfilerFlavourContract.JvmtiOnly,
                referenceDoc = jvmtiOnlyDoc,
                candidateContract = ProfilerFlavourContract.GoJvmEnricher,
                candidateDoc = goDoc,
                expectations = expectations,
            )
            println("[go_jvm_enricher][S11_FULL_BOB_PARITY] PASS vs JvmtiOnly (exact descriptors)")

            val stackSlotAgent = resolveStackSlotAgentOrNull()
            if (stackSlotAgent != null) {
                Files.deleteIfExists(unixSocket)
                val archBDoc =
                    JvmtiEbpfProfiler
                        .open(
                            AgentOptions(
                                agentLibrary = stackSlotAgent,
                                classpathEntries = listOf(env.workloadJar),
                                collectionMode = AgentCollectionMode.JVMTI_USER_NOTIF,
                            ),
                        ).use { profiler ->
                            val result = profiler.profileCommand(command)
                            assertEquals(0, result.value, "Arch B S11 full-bob-parity workload failed")
                            ProfileDocument.fromJson(result.toProfileDocumentJson())
                        }
                verifyCoverage(ProfilerFlavourContract.ArchBStackSlot, archBDoc)
                assertFourWayJavaWorkloadParity(
                    referenceContract = ProfilerFlavourContract.ArchBStackSlot,
                    referenceDoc = archBDoc,
                    candidateContract = ProfilerFlavourContract.GoJvmEnricher,
                    candidateDoc = goDoc,
                    expectations = expectations,
                )
                println("[go_jvm_enricher][S11_FULL_BOB_PARITY] PASS vs ArchBStackSlot (exact descriptors)")
            } else {
                println("[go_jvm_enricher][S11_FULL_BOB_PARITY] SKIPPED ArchBStackSlot (libmazewall_stack_slot.so unavailable)")
            }
        } finally {
            NoFollowTreeDelete.deleteRecursively(scratchPath)
        }
    }

    private data class GoParityEnv(
        val endpoint: ContainerEndpoint,
        val image: String,
        val mwJvmEnricher: Path,
        val mwPinJvm: Path,
        val javaHome: Path,
        val workloadJar: Path,
        val retransformAgentJar: Path,
    )

    private fun runGoEnricherScenario(
        env: GoParityEnv,
        label: String,
        setupScript: String,
        workloadArgs: List<String>,
        extraClasspath: List<String> = emptyList(),
        extraJvmArgs: List<String> = emptyList(),
    ): ProfileDocument {
        val outDir = Files.createTempDirectory(tempDir, "go-$label-")
        val classpath = (extraClasspath + listOf("/mw/workload.jar")).joinToString(File.pathSeparator)
        val jvmArgsStr = extraJvmArgs.joinToString(" ")
        val workloadArgsStr = workloadArgs.joinToString(" ") { shellQuote(it) }
        val collectorScript =
            """
            set -eu
            mkdir -p /mw-out
            JDK_HOME="${'$'}{JAVA_HOME:-/opt/java/openjdk}"
            /mw/mw-pin-jvm generate --path "${'$'}JDK_HOME" --output /tmp/jvm-allowlist.json
            exec /mw/mw-jvm-enricher \
              --discover \
              --jvm-allowlist /tmp/jvm-allowlist.json \
              --cooldown-ms=0 \
              --capture-argv \
              --duration=30s \
              --output=/mw-out/report.json
            """.trimIndent()
        val workloadScript =
            """
            set -eu
            JDK_HOME="${'$'}{JAVA_HOME:-/opt/java/openjdk}"
            $setupScript
            cat > /tmp/MwGoRunner.java <<'JAVA'
            public class MwGoRunner {
                public static void main(String[] args) throws Exception {
                    Thread.sleep(2500);
                    java.nio.file.Files.readString(java.nio.file.Path.of("/etc/hostname"));
                    Thread.sleep(500);
                    com.example.mazewall.conformance.CanonicalCorridorWorkload.main(args);
                    Thread.sleep(1500);
                }
            }
            JAVA
            "${'$'}JDK_HOME/bin/java" $jvmArgsStr -cp ${shellQuote(classpath)} /tmp/MwGoRunner.java $workloadArgsStr
            """.trimIndent()

        val collectorCreate =
            runContainerCommand(
                env.endpoint.command(
                    "create",
                    "--privileged",
                    "--pid=host",
                    "--cgroupns=host",
                    "--network=none",
                    "--mount",
                    "type=bind,source=/sys/fs/cgroup,target=/sys/fs/cgroup,readonly",
                    "--mount",
                    "type=bind,source=/sys/kernel/btf,target=/sys/kernel/btf,readonly",
                    "--mount",
                    "type=bind,source=/sys/kernel/tracing,target=/sys/kernel/tracing,readonly",
                    "--mount",
                    "type=bind,source=${env.mwJvmEnricher},target=/mw/mw-jvm-enricher,readonly",
                    "--mount",
                    "type=bind,source=${env.mwPinJvm},target=/mw/mw-pin-jvm,readonly",
                    "--entrypoint",
                    "/bin/bash",
                    env.image,
                    "-c",
                    collectorScript,
                ),
                Duration.ofSeconds(30),
            )
        assertEquals(0, collectorCreate.exitCode, "collector create failed for $label:\n${collectorCreate.output}")
        val collectorCid =
            collectorCreate.output
                .trim()
                .lines()
                .last()
                .trim()
        try {
            val collectorStart =
                runContainerCommand(
                    env.endpoint.command("start", collectorCid),
                    Duration.ofSeconds(30),
                )
            assertEquals(0, collectorStart.exitCode, "collector start failed for $label:\n${collectorStart.output}")

            Thread.sleep(2000)

            val workloadRes =
                runContainerCommand(
                    env.endpoint.command(
                        "run",
                        "--rm",
                        "--mount",
                        "type=bind,source=${env.workloadJar},target=/mw/workload.jar,readonly",
                        "--mount",
                        "type=bind,source=${env.retransformAgentJar},target=/mw/retransform-agent.jar,readonly",
                        "--entrypoint",
                        "/bin/bash",
                        env.image,
                        "-c",
                        workloadScript,
                    ),
                    Duration.ofSeconds(60),
                )

            Thread.sleep(2000)
            runContainerCommand(env.endpoint.command("kill", "--signal=TERM", collectorCid), Duration.ofSeconds(15))
            runContainerCommand(env.endpoint.command("wait", collectorCid), Duration.ofSeconds(30))
            val logsRes = runContainerCommand(env.endpoint.command("logs", collectorCid), Duration.ofSeconds(15))
            val cpRes =
                runContainerCommand(
                    env.endpoint.command("cp", "$collectorCid:/mw-out/.", outDir.toString()),
                    Duration.ofSeconds(30),
                )
            assertEquals(
                0,
                workloadRes.exitCode,
                "workload failed for '$label' (exit=${workloadRes.exitCode}):\n${workloadRes.output}\n--- collector logs ---\n${logsRes.output}",
            )
            assertEquals(0, cpRes.exitCode, "docker cp failed for $label:\n${cpRes.output}\n--- collector logs ---\n${logsRes.output}")
            val reportFile = outDir.resolve("report.json")
            assertTrue(Files.isRegularFile(reportFile), "missing report.json for $label\n--- collector logs ---\n${logsRes.output}")
            val reportJson = Files.readString(reportFile)
            val doc = GoJvmEnricherReportAdapter.fromJson(reportJson)
            println(
                "[go_jvm_enricher][$label] report stats: opens=${doc.behavior.opens.size} " +
                    "writes=${doc.behavior.fsWritePaths.size} connects=${doc.behavior.connects.size} " +
                    "execs=${doc.behavior.execs.size} stackKeys=${doc.behavior.stackProfile.size} " +
                    "warnings=${doc.coverage.warnings}",
            )
            if (doc.behavior.opens.isEmpty() && doc.behavior.stackProfile.isEmpty()) {
                println("[go_jvm_enricher][$label] raw report preview: ${reportJson.take(800)}")
            }
            return doc
        } finally {
            runContainerCommand(env.endpoint.command("rm", "-f", collectorCid), Duration.ofSeconds(15))
        }
    }

    private fun hasFrameForPath(
        document: ProfileDocument,
        targetPath: String,
        className: String,
        methodName: String,
    ): Boolean =
        document.behavior.stackProfile.entries.any { (event, traces) ->
            targetPath in event.paths &&
                traces.any { frames ->
                    frames.any { it.className == className && it.methodName == methodName }
                }
        }

    private fun collectDescriptorsForMethod(
        document: ProfileDocument,
        targetPath: String,
        className: String,
        methodName: String,
    ): Set<String> =
        document.behavior.stackProfile.entries
            .filter { (event, _) -> targetPath in event.paths }
            .flatMap { (event, traces) ->
                val details = event.stackFrameDetails.orEmpty()
                traces.flatMap { frames ->
                    frames.mapIndexedNotNull { idx, frame ->
                        if (frame.className == className && frame.methodName == methodName) {
                            details.getOrNull(idx)?.descriptor
                        } else {
                            null
                        }
                    }
                }
            }.toSet()

    private fun shellQuote(value: String): String = "'${value.replace("'", "'\\''")}'"

    private fun resolveEnvironmentOrSkip(): GoParityEnv {
        val repoRoot = Path.of("").toAbsolutePath().parent
        val mwJvmEnricher = repoRoot.resolve("profiler/jvm-enricher/build/mw-jvm-enricher")
        val mwPinJvm = repoRoot.resolve("profiler/jvm-enricher/build/mw-pin-jvm")
        val workloadJar =
            System
                .getProperty("mazewall.conformance.workloadJar")
                ?.takeIf { it.isNotBlank() }
                ?.let(Path::of)
        val retransformAgentJar =
            System
                .getProperty("mazewall.conformance.retransformAgentJar")
                ?.takeIf { it.isNotBlank() }
                ?.let(Path::of)
        val javaHome = Path.of(System.getProperty("java.home")).toRealPath()

        requireOrAssume(Files.isExecutable(mwJvmEnricher), "mw-jvm-enricher not built: $mwJvmEnricher")
        requireOrAssume(Files.isExecutable(mwPinJvm), "mw-pin-jvm not built: $mwPinJvm")
        requireOrAssume(workloadJar != null && Files.isRegularFile(workloadJar), "conformance workload JAR missing")
        requireOrAssume(
            retransformAgentJar != null && Files.isRegularFile(retransformAgentJar),
            "conformance retransform agent JAR missing",
        )

        val engine =
            ContainerEngine.valueOf(
                (System.getenv("TIER_E_CONTAINER_ENGINE")?.takeIf { it.isNotBlank() } ?: "docker").uppercase(Locale.ROOT),
            )
        val uri =
            if (engine == ContainerEngine.PODMAN) {
                System.getenv("MAZEWALL_CONTAINER_HOST")?.takeIf { it.isNotBlank() }
            } else {
                System.getenv("MAZEWALL_DOCKER_HOST")?.takeIf { it.isNotBlank() } ?: "unix:///var/run/docker.sock"
            }
        val endpoint =
            when (val selected = ContainerEndpointDiscovery().discover(EndpointConfig(engine, uri))) {
                is EndpointSelection.Ready -> selected.endpoint
                is EndpointSelection.Skipped -> {
                    requireOrAssume(false, "Container endpoint unavailable: ${selected.reason}")
                    error("unreachable")
                }
            }
        val image =
            System.getenv("GO_PARITY_CONTAINER_IMAGE")?.takeIf { it.isNotBlank() }
                ?: "eclipse-temurin:25-jdk"
        val hasImage = runContainerCommand(endpoint.command("image", "inspect", image)).exitCode == 0
        requireOrAssume(hasImage, "Container image not found: $image")

        return GoParityEnv(
            endpoint = endpoint,
            image = image,
            mwJvmEnricher = mwJvmEnricher.toRealPath(),
            mwPinJvm = mwPinJvm.toRealPath(),
            javaHome = javaHome,
            workloadJar = checkNotNull(workloadJar).toRealPath(),
            retransformAgentJar = checkNotNull(retransformAgentJar).toRealPath(),
        )
    }

    private fun resolveJvmtiAgentOrSkip(): Path {
        val candidate = Path.of("").toAbsolutePath().resolve("native/build/libmazewall_jvmti_ebpf_profiler.so")
        requireOrAssume(Files.isRegularFile(candidate), "JVMTI agent missing: $candidate")
        return candidate.toRealPath()
    }

    private fun resolveStackSlotAgentOrNull(): Path? {
        val explicit = System.getProperty("tier.e.stackSlotAgent")?.takeIf { it.isNotBlank() }?.let(Path::of)
        if (explicit != null && Files.isRegularFile(explicit)) return explicit.toRealPath()
        val repoRoot = Path.of("").toAbsolutePath().parent
        val fallback = repoRoot.resolve("profiler/build/distributions/stack-slot-native/libmazewall_stack_slot.so")
        return fallback.takeIf(Files::isRegularFile)?.toRealPath()
    }

    private fun requireOrAssume(
        condition: Boolean,
        message: String,
    ) {
        if (System.getProperty("tier.e.nativeTestsRequired") == "true") {
            if (!condition) throw AssertionError(message)
        } else {
            assumeTrue(condition, message)
        }
    }
}
