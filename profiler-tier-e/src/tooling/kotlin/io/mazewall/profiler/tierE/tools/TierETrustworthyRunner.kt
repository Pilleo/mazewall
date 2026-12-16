package io.mazewall.profiler.tierE.tools

import io.mazewall.testing.containers.ContainerEndpoint
import io.mazewall.testing.containers.ContainerEngine
import io.mazewall.testing.containers.runContainerCommand
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import java.nio.file.Files
import java.nio.file.Path
import java.security.MessageDigest
import java.time.Duration
import java.util.Locale
import java.util.UUID

/** Local-rootful benchmark controller; native build and measured execution use separate containers. */
public object TierETrustworthyRunner {
    private val topologyTimeout: Duration = Duration.ofSeconds(15)
    private val dockerControlTimeout: Duration = Duration.ofSeconds(30)
    private val builderTimeout: Duration = Duration.ofMinutes(20)
    private val verificationTimeout: Duration = Duration.ofMinutes(10)
    private val guestBenchmarkTimeout: Duration = Duration.ofMinutes(120)
    private val analysisTimeout: Duration = Duration.ofMinutes(6)
    private val cleanupTimeout: Duration = Duration.ofSeconds(15)

    private data class RunContext(
        val runId: String,
        val settings: TierETrustworthySettings,
        val endpoint: ContainerEndpoint,
        val repository: Path,
        val artifacts: Path,
        val image: String,
        val imageId: String,
        val cpuSet: String,
        val workloadCpu: String,
        val collectorCpu: String,
        val uid: Int,
        val revision: String,
        val sourceState: JsonObject,
        val sourceBefore: JsonObject,
    ) {
        fun command(
            vararg arguments: String,
            timeout: Duration = dockerControlTimeout,
            log: Path? = null,
        ): String {
            val result = runContainerCommand(endpoint.command(*arguments), timeout, outputFile = log)
            check(result.exitCode == 0) { "Tier E Docker command failed: ${arguments.take(3)} (${result.exitCode}): ${result.output}" }
            return result.output.trim()
        }
    }

    public fun run(
        settings: TierETrustworthySettings,
        endpoint: ContainerEndpoint,
        root: Path,
        output: Path,
        image: String,
        requestedCpus: String? = null,
    ) {
        runPrepared(settings, endpoint, root, output, image, requestedCpus, null)
    }

    public fun runWithNativePackage(
        settings: TierETrustworthySettings,
        endpoint: ContainerEndpoint,
        root: Path,
        output: Path,
        image: String,
        requestedCpus: String?,
        nativePackage: Path,
    ) {
        runPrepared(settings, endpoint, root, output, image, requestedCpus, nativePackage)
    }

    private fun runPrepared(
        settings: TierETrustworthySettings,
        endpoint: ContainerEndpoint,
        root: Path,
        output: Path,
        image: String,
        requestedCpus: String?,
        nativePackage: Path?,
    ) {
        require(endpoint.engine == ContainerEngine.DOCKER && endpoint.resolvedUri?.startsWith("unix://") == true) {
            "Tier E trustworthy benchmark requires verified local rootful Docker"
        }
        Files.createDirectories(output)
        require(Files.isDirectory(root) && Files.getAttribute(root, "unix:uid") == Files.getAttribute(output, "unix:uid")) {
            "Tier E checkout and artifacts must be caller-owned"
        }
        require(Files.list(output).use { it.findAny().isEmpty }) { "Tier E benchmark requires fresh artifacts" }
        val repository = root.toRealPath()
        val artifacts = output.toRealPath()
        val runId = "tier-e-trustworthy-${UUID.randomUUID()}"
        val preGateRequired = settings.rawSysEnterAudit &&
            settings.exactAdmissionAudit &&
            settings.attachmentShape == "main-plus-audit" &&
            settings.attachmentBackend != "perf-tracepoint-compat"
        val owner = TierETrustworthyContainerOwner(endpoint, runId, artifacts, verifyExport = { result ->
            TierETrustworthyResultVerifier.verify(
                result.resolve("results.jsonl"),
                preGateRequired,
                comparisonRequired = "-Dmazewall.tier-e.sustained-comparison=true" in settings.benchmarkJavaOptions,
            )
        })

        TierEMatrixTerminal.run(artifacts) {
            val sourceBefore = TierESourceFingerprint.read(repository, null)
            val sourceState = TierETrustworthySourceState.read(repository)
            Files.writeString(artifacts.resolve("source-state-before.json"), "$sourceBefore\n")
            val cpuPair = resolveCpuPair(requestedCpus)
            val imageIdResult = runContainerCommand(
                endpoint.command("image", "inspect", image, "--format", "{{.Id}}"),
                dockerControlTimeout,
            )
            check(imageIdResult.exitCode == 0) { "Tier E Docker image inspect failed (${imageIdResult.exitCode}): ${imageIdResult.output}" }
            val imageId = imageIdResult.output.trim()
            require(imageId.startsWith("sha256:")) { "Tier E image identity unavailable" }
            val ctx = RunContext(
                runId = runId,
                settings = settings,
                endpoint = endpoint,
                repository = repository,
                artifacts = artifacts,
                image = image,
                imageId = imageId,
                cpuSet = cpuPair.joinToString(","),
                workloadCpu = cpuPair[0],
                collectorCpu = cpuPair[1],
                uid = Files.getAttribute(repository, "unix:uid") as Int,
                revision = readGitRevision(repository),
                sourceState = sourceState,
                sourceBefore = sourceBefore,
            )
            val expectedNative = verifyExpectedNativePackage(ctx, nativePackage)
            val bundle = artifacts.resolve("bundle")
            buildAndVerifyBundle(ctx, bundle, nativePackage, expectedNative)
            TierEBenchmarkBundleManifest.verify(bundle)
            val sourceFingerprint = readBundleFingerprint(bundle)
            writeInitialManifest(ctx, bundle, sourceFingerprint)
            executeAndSettleBenchmark(ctx, owner, bundle, sourceFingerprint)
        }
    }

    private fun resolveCpuPair(requestedCpus: String?): List<String> {
        val cpuPair = if (requestedCpus != null) {
            requestedCpus.split(',')
        } else {
            val topology = runContainerCommand(listOf("lscpu", "-p=CPU,CORE,SOCKET"), topologyTimeout).output
            topology
                .lineSequence()
                .filter { !it.startsWith('#') && it.isNotBlank() }
                .map { it.split(',') }
                .filter { it.size == 3 }
                .distinctBy { "${it[1]},${it[2]}" }
                .take(2)
                .map { it[0] }
                .toList()
        }
        require(cpuPair.size == 2 && cpuPair.all { it.toIntOrNull()?.let { cpu -> cpu >= 0 } == true } && cpuPair[0] != cpuPair[1]) {
            "Tier E benchmark needs two distinct physical CPUs"
        }
        return cpuPair
    }

    private fun verifyExpectedNativePackage(
        ctx: RunContext,
        nativePackage: Path?,
    ): TierENativeArtifactPackage.Expected? =
        nativePackage?.let { packageRoot ->
            val compiler = ctx.command("run", "--rm", "--entrypoint", "c++", ctx.image, "--version").lineSequence().first()
            val java = ctx.command("run", "--rm", "--entrypoint", "java", ctx.image, "-version")
            val cmake = ctx.command("run", "--rm", "--entrypoint", "cmake", ctx.image, "--version").lineSequence().first()
            val architecture = ctx.command("image", "inspect", ctx.image, "--format", "{{.Architecture}}")
            val selected = TierENativeArtifactPackage.Expected(
                ctx.imageId,
                ctx.settings.nativeBuildType,
                System.getProperty("os.arch") in setOf("amd64", "x86_64"),
                compiler,
                java,
                cmake,
                architecture,
            )
            TierENativeArtifactPackage.verify(packageRoot, ctx.repository.resolve("profiler/native"), selected)
            selected
        }

    private fun buildAndVerifyBundle(
        ctx: RunContext,
        bundle: Path,
        nativePackage: Path?,
        expectedNative: TierENativeArtifactPackage.Expected?,
    ) {
        val workspaceVolume = "${ctx.runId}-workspace"
        val cacheVolume = TierETrustworthyContainerCommands.cacheVolumeName(
            ctx.uid,
            ctx.repository.resolve("gradle/wrapper/gradle-wrapper.properties"),
            ctx.imageId,
        )
        check(runContainerCommand(ctx.endpoint.command("volume", "inspect", workspaceVolume)).exitCode != 0) {
            "Refusing to reuse Tier E workspace volume"
        }
        ctx.command("volume", "create", workspaceVolume)
        var primary: Throwable? = null
        try {
            ctx.command("volume", "create", cacheVolume)
            TierETrustworthyContainerCommands.stageWorkspace(ctx.endpoint, ctx.runId, workspaceVolume, ctx.repository, ctx.image)
            runUnprivilegedBuilder(
                ctx,
                TierETrustworthyContainerCommands.BuilderSpec(
                    containerName = "${ctx.runId}-builder",
                    workspaceVolume = workspaceVolume,
                    cacheVolume = cacheVolume,
                    cpuSet = ctx.cpuSet,
                    image = ctx.image,
                    nativeBuildType = ctx.settings.nativeBuildType,
                    nativePackage = nativePackage,
                    expectedNativeImageId = expectedNative?.imageId,
                    expectedNativeArchitecture = expectedNative?.architecture,
                ),
                bundle,
            )
            if (ctx.settings.verifyBuild) {
                runBuildVerification(ctx, "${ctx.runId}-build-check", workspaceVolume, cacheVolume)
            }
        } catch (
            @Suppress("TooGenericExceptionCaught")
            error: Throwable,
        ) {
            primary = error
            throw error
        } finally {
            val removed = runContainerCommand(ctx.endpoint.command("volume", "rm", workspaceVolume), cleanupTimeout)
            if (removed.exitCode != 0) {
                val msg = "Tier E workspace volume retained: $workspaceVolume"
                if (primary != null) primary.addSuppressed(IllegalStateException(msg)) else error(msg)
            }
        }
    }

    private fun runUnprivilegedBuilder(
        ctx: RunContext,
        spec: TierETrustworthyContainerCommands.BuilderSpec,
        bundle: Path,
    ) {
        val isX86 = System.getProperty("os.arch") in setOf("amd64", "x86_64")
        withRemovedContainer(ctx, spec.containerName, "Tier E builder container retained: ${spec.containerName}") { markCreated ->
            ctx.command(*TierETrustworthyContainerCommands.builderCreateArgs(spec, isX86).toTypedArray())
            markCreated()
            ctx.command("start", "-a", spec.containerName, timeout = builderTimeout, log = ctx.artifacts.resolve("build.log"))
            check(ctx.command("inspect", "-f", "{{.State.ExitCode}}", spec.containerName) == "0") {
                "Tier E bundle build failed"
            }
            TierETrustworthyContainerCommands.exportContainerBundle(ctx.endpoint, spec.containerName, ctx.artifacts, bundle)
        }
    }

    private fun runBuildVerification(
        ctx: RunContext,
        containerName: String,
        workspaceVolume: String,
        cacheVolume: String,
    ) {
        withRemovedContainer(ctx, containerName, "Tier E verification container retained: $containerName") { markCreated ->
            val args = TierETrustworthyContainerCommands.verificationCreateArgs(containerName, workspaceVolume, cacheVolume, ctx.image)
            ctx.command(*args.toTypedArray())
            markCreated()
            ctx.command("start", "-a", containerName, timeout = verificationTimeout, log = ctx.artifacts.resolve("build-verification.log"))
            check(ctx.command("inspect", "-f", "{{.State.ExitCode}}", containerName) == "0") {
                "Tier E build verification failed"
            }
        }
    }

    private fun readBundleFingerprint(bundle: Path): String {
        val sourceFingerprint = Json
            .parseToJsonElement(Files.readString(bundle.resolve("manifest.json")))
            .jsonObject
            .getValue("input_fingerprint")
            .jsonPrimitive.content
        require(sourceFingerprint.matches(Regex("[a-f0-9]{64}"))) { "Bundle lacks a valid input fingerprint" }
        return sourceFingerprint
    }

    private fun readGitRevision(repository: Path): String {
        val revisionResult = runContainerCommand(listOf("git", "-C", repository.toString(), "rev-parse", "HEAD"))
        check(revisionResult.exitCode == 0) { "Tier E source revision unavailable" }
        return revisionResult.output.trim()
    }

    private fun writeInitialManifest(
        ctx: RunContext,
        bundle: Path,
        sourceFingerprint: String,
    ) {
        val sha = MessageDigest.getInstance("SHA-256")

        fun hash(file: Path) = sha.digest(Files.readAllBytes(file)).joinToString("") { "%02x".format(Locale.ROOT, it) }
        Files.writeString(
            ctx.artifacts.resolve("manifest.json"),
            buildJsonObject {
                put("schema_version", 2)
                put("run_id", ctx.runId)
                put("source_revision", ctx.revision)
                put("source_dirty_count", ctx.sourceState.getValue("all_dirty_count"))
                put("source_benchmark_input_dirty_count", ctx.sourceState.getValue("benchmark_input_dirty_count"))
                put("source_fingerprint", sourceFingerprint)
                put("source_digest", ctx.sourceBefore.getValue("source_digest"))
                put("image", ctx.image)
                put("image_id", ctx.imageId)
                put("agent_sha256", hash(bundle.resolve("libmazewall_stack_agent.so")))
                put("bundle_manifest_sha256", hash(bundle.resolve("manifest.json")))
                put("cpu_set", ctx.cpuSet)
                put("workload_cpu", ctx.workloadCpu)
                put("collector_cpu", ctx.collectorCpu)
                put("bundle", "bundle")
                put("results", "results.jsonl")
                put("benchmark_log", "benchmark.log")
                put("configuration", ctx.settings.resolvedJson())
                put("policy_eligibility", false)
            }.toString() +
                "\n",
        )
    }

    private fun executeAndSettleBenchmark(
        ctx: RunContext,
        owner: TierETrustworthyContainerOwner,
        bundle: Path,
        sourceFingerprint: String,
    ) {
        var failure: Throwable? = null
        try {
            check(runContainerCommand(ctx.endpoint.command("volume", "inspect", owner.volume)).exitCode != 0) {
                "Refusing to reuse Tier E artifact volume"
            }
            ctx.command("volume", "create", owner.volume)
            owner.ownVolume()
            val provenanceEnv = mapOf(
                "MAZEWALL_BENCHMARK_SOURCE_REVISION" to ctx.revision,
                "MAZEWALL_BENCHMARK_SOURCE_DIRTY" to ctx.sourceState.getValue("all_dirty_count").toString(),
                "MAZEWALL_BENCHMARK_IMAGE_ID" to ctx.imageId,
            )
            val envArgs = (
                ctx.settings.guestEnvironment() +
                    provenanceEnv +
                    if (ctx.settings.allocationRecord) mapOf("TIER_E_ALLOCATION_PROBE_RUN_ID" to ctx.runId) else emptyMap()
                ).flatMap { (key, value) -> listOf("-e", "$key=$value") }
            val guestCommand = buildList {
                addAll(
                    listOf(
                        "create",
                        "--name",
                        owner.runner,
                        "--privileged",
                        "--pid=host",
                        "--userns=host",
                        "--cpuset-cpus=${ctx.cpuSet}",
                        "--security-opt",
                        "seccomp=unconfined",
                        "-e",
                        "WORKLOAD_CPU=${ctx.workloadCpu}",
                        "-e",
                        "COLLECTOR_CPU=${ctx.collectorCpu}",
                    ),
                )
                addAll(envArgs)
                addAll(
                    listOf(
                        "-v",
                        "$bundle:/bundle:ro",
                        "-v",
                        "${owner.volume}:/artifacts",
                        "-w",
                        "/tmp",
                        ctx.image,
                        "java",
                        "-cp",
                        "/bundle/runtime/*",
                        "io.mazewall.profiler.tierE.tools.TierETrustworthyGuestMainKt",
                    ),
                )
            }
            ctx.command(*guestCommand.toTypedArray())
            owner.ownRunner()
            ctx.command("start", "-a", owner.runner, timeout = guestBenchmarkTimeout)
            check(ctx.command("inspect", "-f", "{{.State.ExitCode}}", owner.runner) == "0") {
                "Tier E guest benchmark failed"
            }
            if (ctx.settings.perfRecord || ctx.settings.allocationRecord) {
                runGuestAnalysis(ctx, owner, bundle)
            }
        } catch (
            @Suppress("TooGenericExceptionCaught")
            error: Throwable,
        ) {
            // Pass any execution Throwable to TierETrustworthySettlement for export and recovery.
            failure = error
        }
        TierETrustworthySettlement.settle(owner, failure) {
            verifyExportedArtifacts(ctx, bundle, sourceFingerprint)
        }
    }

    private fun runGuestAnalysis(
        ctx: RunContext,
        owner: TierETrustworthyContainerOwner,
        bundle: Path,
    ) {
        val analysis = "${ctx.runId}-analysis"
        withRemovedContainer(ctx, analysis, "Tier E analysis container retained: $analysis") { markCreated ->
            val privilege = if (ctx.settings.allocationRecord) listOf("--privileged", "--security-opt", "seccomp=unconfined") else emptyList()
            val allocationOwner = if (ctx.settings.allocationRecord) listOf("-e", "TIER_E_ALLOCATION_PROBE_RUN_ID=${ctx.runId}") else emptyList()
            val args = buildList {
                addAll(listOf("create", "--name", analysis))
                addAll(privilege)
                addAll(allocationOwner)
                addAll(
                    listOf(
                        "-v",
                        "$bundle:/bundle:ro",
                        "-v",
                        "${owner.volume}:/artifacts",
                        ctx.image,
                        "java",
                        "-cp",
                        "/bundle/runtime/*",
                        "io.mazewall.profiler.tierE.tools.TierEPerfGuestMain",
                        if (ctx.settings.perfRecord) "perf" else "allocation",
                    ),
                )
            }
            ctx.command(*args.toTypedArray())
            markCreated()
            ctx.command("start", "-a", analysis, timeout = analysisTimeout)
            check(ctx.command("inspect", "-f", "{{.State.ExitCode}}", analysis) == "0") {
                "Tier E perf analysis failed"
            }
        }
    }

    private fun withRemovedContainer(
        ctx: RunContext,
        containerName: String,
        retainedMessage: String,
        block: (markCreated: () -> Unit) -> Unit,
    ) {
        var created = false
        var primary: Throwable? = null
        try {
            block { created = true }
        } catch (
            @Suppress("TooGenericExceptionCaught")
            error: Throwable,
        ) {
            primary = error
            throw error
        } finally {
            val removed = runContainerCommand(ctx.endpoint.command("rm", "-f", containerName), cleanupTimeout)
            if (created && (removed.exitCode != 0)) {
                if (primary != null) primary.addSuppressed(IllegalStateException(retainedMessage)) else error(retainedMessage)
            }
        }
    }

    private fun verifyExportedArtifacts(
        ctx: RunContext,
        bundle: Path,
        sourceFingerprint: String,
    ) {
        if (ctx.settings.perfRecord) TierETrustworthyPerfEvidence.write(ctx.artifacts, ctx.settings.perfJitMap)
        if (ctx.settings.allocationRecord) TierETrustworthyAllocationEvidence.write(ctx.artifacts)
        val metadata = Files
            .readAllLines(ctx.artifacts.resolve("results.jsonl"))
            .map { Json.parseToJsonElement(it).jsonObject }
            .firstOrNull { it["kind"]?.jsonPrimitive?.content == "metadata" }
            ?: error("Benchmark metadata record is missing")
        val manifest = Json.parseToJsonElement(Files.readString(ctx.artifacts.resolve("manifest.json"))).jsonObject
        Files.writeString(
            ctx.artifacts.resolve("manifest.json"),
            buildJsonObject {
                for ((key, value) in manifest) put(key, value)
                put("selected_iterations", metadata["iterations"] ?: error("Benchmark selected iterations missing"))
                put("calibration_target", metadata["calibration_target"] ?: error("Benchmark calibration target missing"))
            }.toString() +
                "\n",
        )
        val after = TierESourceFingerprint.read(ctx.repository, ctx.sourceBefore)
        Files.writeString(ctx.artifacts.resolve("source-state-after.json"), "$after\n")
        TierEBenchmarkBundleManifest.verify(bundle, sourceFingerprint)
        check(
            (after["unchanged"]?.toString() == "true") &&
                (ctx.command("image", "inspect", ctx.image, "--format", "{{.Id}}") == ctx.imageId),
        ) {
            "Tier E benchmark inputs changed during measurement"
        }
    }
}
