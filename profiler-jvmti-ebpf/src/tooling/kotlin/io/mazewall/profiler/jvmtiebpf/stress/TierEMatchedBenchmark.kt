package io.mazewall.profiler.jvmtiebpf.stress

import io.mazewall.profiler.jvmtiebpf.attribution.TierECaptureBinding
import io.mazewall.profiler.jvmtiebpf.attribution.TierECaptureProfile
import io.mazewall.profiler.jvmtiebpf.attribution.TierECaptureProfilePreset
import io.mazewall.profiler.jvmtiebpf.attribution.TierEOptions
import io.mazewall.profiler.jvmtiebpf.stress.TierEMatchedMeasurements.median
import io.mazewall.profiler.jvmtiebpf.stress.TierEMatchedReport.append
import io.mazewall.profiler.jvmtiebpf.stress.TierEMatchedReport.escape
import io.mazewall.profiler.jvmtiebpf.stress.TierEMatchedReport.forkJson
import io.mazewall.profiler.jvmtiebpf.stress.TierEMatchedReport.metadata
import io.mazewall.profiler.jvmtiebpf.stress.TierEMatchedReport.sampleJson
import io.mazewall.profiler.jvmtiebpf.stress.TierEMatchedReport.summary
import io.mazewall.profiler.jvmtiebpf.stress.TierEMatchedReport.terminal
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.TimeUnit
import kotlin.io.path.createDirectories

/** Privileged matched benchmark with warmed, in-process batches and fork-level rotation. */
internal object TierEMatchedBenchmark {
    private const val COMMON_WORKLOAD = "common-file-workload"
    private const val WRITE_ORACLE_WORKLOAD = "write-oracle-workload"
    private val allModes = listOf(
        Mode.BASELINE,
        Mode.FULL_STREAM,
        Mode.UNIQUE_EDGE,
        Mode.INLINE_FULL_STREAM,
        Mode.INLINE_UNIQUE_EDGE,
        Mode.USER_NOTIF_NO_STACK,
        Mode.USER_NOTIF,
    )

    @JvmStatic
    @Suppress("TooGenericExceptionCaught")
    fun main(args: Array<String>) {
        require(args.size in 1..8) {
            "usage: <agent.so> [iterations] [warmups] [batches] [forks] [workload-cpu] [collector-cpu] [results.jsonl]"
        }
        val scope = Scope.fromProperty(System.getProperty("mazewall.tier-e.benchmark-scope", "full"))
        val rawAuditFlag = System.getProperty("mazewall.tier-e.benchmark-raw-sys-enter-audit", "false").toBooleanStrictOrNull()
            ?: error("mazewall.tier-e.benchmark-raw-sys-enter-audit must be true or false")
        val exactAuditFlag = System.getProperty("mazewall.tier-e.benchmark-exact-admission-audit", "false").toBooleanStrictOrNull()
            ?: error("mazewall.tier-e.benchmark-exact-admission-audit must be true or false")
        val (invocationWitness, sustainedComparison) = TierESustainedComparisonMode.select(
            scope.jsonName,
            rawAuditFlag,
            exactAuditFlag,
            System.getProperty("mazewall.tier-e.benchmark-invocation-id-witness", "false"),
            System.getProperty("mazewall.tier-e.sustained-comparison", "false"),
        )
        val requestedConfig = Config(
            agent = Path.of(args[0]).toAbsolutePath(),
            iterations = args.getOrElse(1) { "100" }.toInt(),
            warmups = args.getOrElse(2) { "3" }.toInt(),
            batches = args.getOrElse(3) { "10" }.toInt(),
            forks = args.getOrElse(4) { "5" }.toInt(),
            workloadCpu = args.getOrElse(5) { "0" },
            collectorCpu = args.getOrElse(6) { "1" },
            artifact = Path.of(args.getOrElse(7) { "build/tier-e-matched-benchmark/results.jsonl" }).toAbsolutePath(),
            scope = scope,
            workload = Workload.fromProperty(System.getProperty("mazewall.tier-e.benchmark-workload", "oracle")),
            lifecycleScenario = System.getProperty("mazewall.tier-e.lifecycle-scenario", "normal"),
            dumpPerfMapAtExit = System.getProperty("mazewall.tier-e.dump-perf-map", "false").toBooleanStrictOrNull()
                ?: error("mazewall.tier-e.dump-perf-map must be true or false"),
            childTimeoutSeconds = System.getProperty("mazewall.tier-e.child-timeout-seconds", "180").toLong(),
            childTerminationAfterMillis = System.getProperty("mazewall.tier-e.fixture-child-termination-after-millis", "0").toLong(),
            userNotifWorkerTimeoutSeconds = System.getProperty("mazewall.tier-e.user-notif-worker-timeout-seconds", "480").toLong(),
            userNotifChildTimeoutSeconds = System.getProperty("mazewall.tier-e.user-notif-child-timeout-seconds", "540").toLong(),
            calibrationEnabled = System.getProperty("mazewall.tier-e.calibration", "false").toBooleanStrictOrNull()
                ?: error("mazewall.tier-e.calibration must be true or false"),
            runLevel = System.getProperty("mazewall.tier-e.run-level", "custom"),
            sustainedLoad = TierESustainedCollectorDecision.Load.fromProperty(
                System.getProperty("mazewall.tier-e.sustained-load", "below_capacity"),
            ),
            sustainedRatePerSecond = System.getProperty(TierESharedOpenatOracleWorkload.RATE_PER_SECOND_PROPERTY, "0").toLong(),
            rawSysEnterAudit = AuditOptions.rawAuditRequested(scope.jsonName, rawAuditFlag),
            exactAdmissionAudit = AuditOptions.exactAdmissionAuditRequested(scope.jsonName, exactAuditFlag),
            invocationWitness = invocationWitness,
            sustainedComparison = sustainedComparison,
        )
        Startup.validate(requestedConfig)
        requestedConfig.artifact.parent?.createDirectories()
        val calibration = if (requestedConfig.calibrationEnabled) calibrate(requestedConfig) else null
        val config = requestedConfig.copy(iterations = calibration?.selection?.operations ?: requestedConfig.iterations)
        Files.deleteIfExists(config.artifact)
        append(config.artifact, metadata(config, calibration))
        try {
            val forks = buildList {
                val total = selectedRunVariants(config.scope, 0).size * config.forks
                var completed = 0
                repeat(config.forks) { fork ->
                    selectedRunVariants(config.scope, fork).forEach { variant ->
                        val result = run(variant, fork + 1, config)
                        add(result)
                        completed += 1
                        println(
                            progressLine(
                                completed = completed,
                                total = total,
                                fork = result.fork,
                                variant = result.variant.jsonName(result.scope),
                                workloadCorrectness = result.verdict.workloadCorrectness,
                                wholeSessionEvidence = result.verdict.wholeSessionEvidence,
                            ),
                        )
                    }
                }
            }
            verify(forks, config)
            append(config.artifact, summary(forks, config))
            append(config.artifact, terminal(success = true, message = "completed"))
            val profiledForks = forks.filter {
                it.variant.mode != Mode.BASELINE && !it.variant.isBenchmarkControl
            }
            val correctness = when {
                profiledForks.any { it.verdict.workloadCorrectness == TierEBenchmarkContract.CorrectnessState.FAILED } -> "FAILED"
                profiledForks.isNotEmpty() && profiledForks.all { it.verdict.workloadCorrectness == TierEBenchmarkContract.CorrectnessState.PASS } -> "PASS"
                else -> "UNVERIFIED"
            }
            println("tier-e-matched-benchmark: artifact=${config.artifact} forks=${config.forks} workload_correctness=$correctness")
        } catch (failure: Throwable) {
            append(config.artifact, terminal(success = false, message = failure.message ?: failure::class.java.name))
            throw failure
        }
    }

    internal object AuditOptions {
        internal fun rawAuditRequested(
            scopeName: String,
            requested: Boolean,
        ): Boolean {
            require(!requested || scopeName in setOf("tier-e-sustained-collector", "tier-e-attachment-diagnostic")) {
                "Raw sys_enter audit is restricted to explicit sustained or attachment diagnostics"
            }
            return requested || scopeName == "tier-e-attachment-diagnostic"
        }

        internal fun exactAdmissionAuditRequested(
            scopeName: String,
            requested: Boolean,
        ): Boolean {
            require(!requested || scopeName in setOf("tier-e-sustained-collector", "tier-e-attachment-diagnostic")) {
                "Exact admission audit is restricted to explicit sustained or attachment diagnostics"
            }
            return requested
        }
    }

    private object Startup {
        fun validate(requestedConfig: Config) {
            if (requestedConfig.scope == Scope.TIER_E_COVERAGE_DISCOVERY) {
                require(requestedConfig.workload == Workload.ORACLE && !requestedConfig.calibrationEnabled)
                TierECoverageOracle.schedule(Math.multiplyExact(requestedConfig.batches, requestedConfig.iterations), 1L)
            }
            require(Files.isRegularFile(requestedConfig.agent)) { "missing agent: ${requestedConfig.agent}" }
            require(
                requestedConfig.iterations > 0 &&
                    requestedConfig.warmups >= 0 &&
                    requestedConfig.batches > 0 &&
                    requestedConfig.forks > 0 &&
                    requestedConfig.childTimeoutSeconds > 0 &&
                    requestedConfig.childTerminationAfterMillis >= 0 &&
                    requestedConfig.userNotifWorkerTimeoutSeconds > 0 &&
                    requestedConfig.userNotifChildTimeoutSeconds > requestedConfig.userNotifWorkerTimeoutSeconds,
            ) {
                "benchmark dimensions and deadlines must be positive; USER_NOTIF child timeout must exceed its worker timeout"
            }
            require(requestedConfig.sustainedRatePerSecond >= 0L) {
                "${TierESharedOpenatOracleWorkload.RATE_PER_SECOND_PROPERTY} must be non-negative"
            }
            require(requestedConfig.scope != Scope.TIER_E_SUSTAINED_COLLECTOR || requestedConfig.sustainedRatePerSecond > 0L) {
                "tier-e-sustained-collector requires a positive ${TierESharedOpenatOracleWorkload.RATE_PER_SECOND_PROPERTY}"
            }
        }
        }

    private fun calibrate(config: Config): CalibrationOutcome {
        val artifact = config.artifact.resolveSibling("calibration-results.jsonl")
        Files.deleteIfExists(artifact)
        val pilot = config.copy(
            iterations = TierEBenchmarkCalibration.START_OPERATIONS,
            warmups = 3,
            batches = 3,
            forks = 1,
            artifact = artifact,
            calibrationEnabled = false,
        )
        append(artifact, "{\"kind\":\"calibration-start\",\"operations\":${pilot.iterations}}")
        val pilotResults = variants(config.scope, 0).map { run(it, 0, pilot) }
        requireCalibrationCorrectness(pilotResults)
        var selection = TierEBenchmarkCalibration.select(
            observations = calibrationObservations(pilotResults, pilot),
            targetSessionBatches = config.warmups + config.batches,
        )
        var verification: List<ForkResult>? = null
        val verifiedOperations = TierEBenchmarkCalibration.firstSafeAtOrBelow(selection.operations) { operations ->
            val candidate = runCatching {
                if (operations == pilot.iterations) pilotResults else runCalibrationVerification(config, artifact, operations)
            }
            val safe = candidate.getOrNull()?.let { results ->
                runCatching { requireCalibrationCorrectness(results) }.isSuccess && calibrationWithinSafetyLimits(results)
            } == true
            if (safe) {
                verification = candidate.getOrThrow()
            } else {
                val reason = candidate.exceptionOrNull()?.message ?: "correctness or retention safety gate failed"
                append(
                    artifact,
                    "{\"kind\":\"calibration-candidate-rejected\",\"operations\":$operations," +
                        "\"reason\":\"${escape(reason)}\"}",
                )
            }
            safe
        }
        if (verifiedOperations != selection.operations) {
            selection = selection.copy(operations = verifiedOperations, targetMet = false, status = "unmet")
        }
        val verified = checkNotNull(verification)
        val fastest = verified.minOf { median(it.batches.map(Batch::workloadNanos)) }
        val targetMet = fastest >= TierEBenchmarkCalibration.TARGET_FASTEST_BATCH_NANOS && selection.targetMet
        selection = selection.copy(targetMet = targetMet, status = if (targetMet) "met" else "unmet")
        append(
            artifact,
            "{\"kind\":\"calibration-terminal\",\"success\":true,\"selected_operations\":${selection.operations}," +
                "\"target\":\"${selection.status}\",\"fastest_batch_ns\":$fastest}",
        )
        return CalibrationOutcome(selection, artifact.fileName.toString())
    }

    private fun runCalibrationVerification(
        config: Config,
        artifact: Path,
        operations: Int,
    ): List<ForkResult> {
        val verification = config.copy(
            iterations = operations,
            warmups = 3,
            batches = 3,
            forks = 1,
            artifact = artifact,
            calibrationEnabled = false,
        )
        return variants(config.scope, 0).map { run(it, -operations, verification) }
    }

    private fun calibrationObservations(
        results: List<ForkResult>,
        config: Config,
    ): List<TierEBenchmarkCalibration.Observation> =
        results.map { result ->
        TierEBenchmarkCalibration.Observation(
            variant = result.variant.jsonName(result.scope),
            operations = config.iterations,
            measuredBatchNanos = median(result.batches.map(Batch::workloadNanos)),
            peakRetainedBytes = maxOf(result.evidence.phases.peakRetainedBytes, result.evidence.phases.nativeRetainedBytes),
            retainedRecords = result.evidence.observations,
            totalSessionBatches = config.warmups + config.batches,
        )
    }

    private fun requireCalibrationCorrectness(results: List<ForkResult>) {
        check(results.all { it.verdict.workloadCorrectness == TierEBenchmarkContract.CorrectnessState.PASS }) {
            "calibration workload correctness failed"
        }
        check(
            results.filter { it.variant.mode != Mode.BASELINE }.all {
            it.verdict.wholeSessionEvidence == TierEBenchmarkContract.EvidenceState.COMPLETE
        },
        ) { "calibration produced incomplete profiler evidence" }
    }

    private fun calibrationWithinSafetyLimits(results: List<ForkResult>): Boolean =
        results.maxOf { median(it.batches.map(Batch::workloadNanos)) } <= TierEBenchmarkCalibration.MAX_SLOWEST_BATCH_NANOS &&
            results.maxOf { maxOf(it.evidence.phases.peakRetainedBytes, it.evidence.phases.nativeRetainedBytes) } <=
            TierEBenchmarkCalibration.RETAINED_LIMIT_BYTES &&
            results.maxOf { it.evidence.observations } <= TierEBenchmarkCalibration.RETAINED_RECORD_LIMIT

    private fun run(
        variant: Variant,
        fork: Int,
        config: Config,
    ): ForkResult {
        val mode = variant.mode
        val captureProfile = captureProfileFor(variant)
        val java = Path.of(System.getProperty("java.home"), "bin", "java").toString()
        val classpath = System.getProperty("java.class.path")
        val canonicalCache = System.getProperty("mazewall.tier-e.canonical-cache", "enabled")
        val collectorReceiptClock = System.getProperty("mazewall.tier-e.collector-receipt-clock", "disabled")
        val attachmentReadyFile = System.getProperty("mazewall.tier-e.attachment-ready-file", "")
        val preGateEvidenceFile = config.artifact.parent.resolve("pre-gate-${variant.jsonName(config.scope)}-fork-$fork.tsv")
        val declaredIdEvidenceFile = config.artifact.parent.resolve("declared-ids-${variant.jsonName(config.scope)}-fork-$fork.manifest")
        val invocationFdEvidenceFile = config.artifact.parent.resolve("invocation-fd-${variant.jsonName(config.scope)}-fork-$fork.mzif")
        val invocationWitnessEvidenceFile = config.artifact.parent.resolve("invocation-witness-${variant.jsonName(config.scope)}-fork-$fork.tsv")
        val coverageDiscovery = config.scope == Scope.TIER_E_COVERAGE_DISCOVERY
        val coverageManifest = config.artifact.parent
            .resolve("coverage-manifests")
            .resolve("${variant.jsonName(config.scope)}-fork-$fork.txt")
        if (coverageDiscovery) Files.createDirectories(coverageManifest.parent)
        val childJvmPrefix = listOf(
            java,
            "-Dmazewall.tier-e.benchmark-scope=${config.scope.jsonName}",
            "-Dmazewall.tier-e.sustained-comparison=${config.sustainedComparison}",
            "-D${TierECoverageOracle.ENABLED_PROPERTY}=$coverageDiscovery",
            "-D${TierECoverageOracle.SEED_PROPERTY}=$fork",
            "-Dmazewall.tier-e.coverage-collector-cpu=${config.collectorCpu}",
            "-Dmazewall.tier-e.coverage-manifest-output=${if (coverageDiscovery) coverageManifest else ""}",
        ) +
            if (config.dumpPerfMapAtExit) {
                listOf("-XX:+UnlockDiagnosticVMOptions", "-XX:+DumpPerfMapAtExit")
            } else {
                emptyList()
            }
        val ringSubmission = ringSubmissionFor(variant)
        val ownedArguments = ownedArgumentsFor(variant)
        val definitions = Files.createTempFile("tier-e-matched-${mode.jsonName}-", ".mzsd")
        val captureYield = if (mode.tierE) Files.createTempFile("tier-e-matched-${mode.jsonName}-", ".mzcy") else null
        Files.deleteIfExists(definitions)
        captureYield?.let(Files::deleteIfExists)
        val command = when (mode) {
            Mode.BASELINE ->
                childJvmPrefix +
                listOf(
                "--add-opens=java.base/sun.nio.fs=ALL-UNNAMED",
                "-D${TierESharedOpenatOracleWorkload.PROFILE_PROPERTY}=${config.workload.profile.wireName}",
                "-D${TierECommonFileWorkload.APPLICATION_KIND_PROPERTY}=${config.workload.applicationKind.wireName}",
                "-D${TierESharedOpenatOracleWorkload.RATE_PER_SECOND_PROPERTY}=${config.sustainedRatePerSecond}",
                "-cp",
                classpath,
                config.workload.className,
                "benchmark",
                "0",
                "platform",
                config.warmups.toString(),
                config.batches.toString(),
                config.iterations.toString(),
            )
            Mode.FULL_STREAM, Mode.UNIQUE_EDGE, Mode.INLINE_FULL_STREAM, Mode.INLINE_UNIQUE_EDGE ->
                childJvmPrefix +
                listOf(
                "-Dmazewall.tier-e.canonical-cache=${variant.cacheMode ?: canonicalCache}",
                "-Dmazewall.tier-e.capture-profile=${captureProfileProperty(captureProfile)}",
                "-Dmazewall.tier-e.native-phase-timing=${nativePhaseTimingFor(variant).enabled}",
                "-Dmazewall.tier-e.benchmark-allocation-accounting=${config.scope in setOf(
                    Scope.TIER_E_RING_DECODE,
                    Scope.TIER_E_COLLECTOR_APPEND,
                    Scope.TIER_E_RING_ARGUMENT_VIEW,
                    Scope.TIER_E_TASK_IDENTITY,
                    Scope.TIER_E_KNOWN_JOIN,
                    Scope.TIER_E_UNIQUE_EDGE_OBSERVER,
                )}",
                "-Dmazewall.tier-e.ring-decode=${ringDecodeFor(variant).wireName}",
                "-Dmazewall.tier-e.ring-argument-list=${ringArgumentListFor(variant).wireName}",
                "-Dmazewall.tier-e.ring-argument-view=${ringArgumentViewFor(variant).wireName}",
                "-Dmazewall.tier-e.task-identity=${taskIdentityFor(variant).wireName}",
                "-Dmazewall.tier-e.known-join=${knownJoinFor(variant).wireName}",
                "-Dmazewall.tier-e.ring-submission=${ringSubmission.wireName}",
                "-Dmazewall.tier-e.owned-arguments=${ownedArguments.wireName}",
                "-Dmazewall.tier-e.ready-transfer=${readyTransferFor(variant).wireName}",
                "-Dmazewall.tier-e.collector-result=${collectorResultFor(variant).wireName}",
                "-Dmazewall.tier-e.unique-edge-observer=${uniqueEdgeObserverFor(variant).enabled}",
                "-Dmazewall.tier-e.idle-poll-backoff-nanos=${pollBackoffFor(variant)}",
                "-Dmazewall.tier-e.idle-poll-policy=${pollPolicyFor(variant)}",
                "-Dmazewall.tier-e.idle-poll-max-backoff-nanos=${maxPollBackoffFor(variant)}",
                "-Dmazewall.tier-e.collector-receipt-clock=$collectorReceiptClock",
                "-Dmazewall.tier-e.attachment-diagnostic=${config.scope == Scope.TIER_E_ATTACHMENT_DIAGNOSTIC}",
                "-Dmazewall.tier-e.benchmark-raw-sys-enter-audit=${config.rawSysEnterAudit}",
                "-Dmazewall.tier-e.benchmark-exact-admission-audit=${config.exactAdmissionAudit}",
                "-Dmazewall.tier-e.benchmark-invocation-id-witness=${config.invocationWitness}",
                "-Dmazewall.tier-e.invocation-fd-file=$invocationFdEvidenceFile",
                "-Dmazewall.tier-e.invocation-witness-evidence-file=$invocationWitnessEvidenceFile",
                "-Dmazewall.tier-e.pre-gate-evidence-file=$preGateEvidenceFile",
                "-Dmazewall.tier-e.declared-id-evidence-file=$declaredIdEvidenceFile",
                "-Dmazewall.tier-e.attachment-ready-file=$attachmentReadyFile",
                "-Dmazewall.tier-e.marker-transport=${markerTransportFor(variant).wireName}",
                "-Dmazewall.tier-e.live-publication=${variant.publication == Publication.LIVE}",
                "-Dmazewall.tier-e.expect-retention-exhaustion=${config.scope == Scope.TIER_E_RETENTION_EXHAUSTION}",
                "-Dmazewall.tier-e.lifecycle-scenario=${config.lifecycleScenario}",
                "-Dmazewall.tier-e.capture-yield=${captureYield ?: "disabled"}",
                "-Dmazewall.tier-e.ring-capacity-bytes=${configuredBenchmarkRingCapacity()}",
                "-Dmazewall.tier-e.max-retained-records=${if (coverageDiscovery) {
                    Math.multiplyExact(
                        Math.multiplyExact(config.warmups + config.batches, config.iterations),
                        4,
                    )
                } else {
                    configuredBenchmarkMaxRetainedRecords()
                }}",
                "-D${TierESharedOpenatOracleWorkload.PROFILE_PROPERTY}=${config.workload.profile.wireName}",
                "-D${TierECommonFileWorkload.APPLICATION_KIND_PROPERTY}=${config.workload.applicationKind.wireName}",
                "-D${TierESharedOpenatOracleWorkload.RATE_PER_SECOND_PROPERTY}=${config.sustainedRatePerSecond}",
                "--enable-native-access=ALL-UNNAMED",
                "-cp",
                classpath,
                TierEKernelSmoke::class.java.name,
                config.agent.toString(),
                "auto",
                classpath,
                definitions.toString(),
                "platform",
                config.iterations.toString(),
                config.workloadCpu,
                mode.emissionMode,
                mode.stackTransport,
                config.workload.kernelArgument,
                "benchmark",
                config.warmups.toString(),
                config.batches.toString(),
            )
            Mode.USER_NOTIF, Mode.USER_NOTIF_NO_STACK ->
                childJvmPrefix +
                listOf(
                "--enable-native-access=ALL-UNNAMED",
                "--add-opens=java.base/sun.nio.fs=ALL-UNNAMED",
                "-D${TierESharedOpenatOracleWorkload.PROFILE_PROPERTY}=${config.workload.profile.wireName}",
                "-D${TierECommonFileWorkload.APPLICATION_KIND_PROPERTY}=${config.workload.applicationKind.wireName}",
                "-D${TierESharedOpenatOracleWorkload.RATE_PER_SECOND_PROPERTY}=${config.sustainedRatePerSecond}",
                "-cp",
                classpath,
                UserNotifOracleSmoke::class.java.name,
                "benchmark",
                config.warmups.toString(),
                config.batches.toString(),
                config.iterations.toString(),
                mode.userNotifStackOption,
                config.workload.userNotifArgument,
                config.userNotifWorkerTimeoutSeconds.toString(),
            )
        }
        val cpu = if (coverageDiscovery && mode.tierE) {
            "${config.collectorCpu},${config.workloadCpu}"
        } else if (mode.tierE) {
            config.collectorCpu
        } else {
            config.workloadCpu
        }
        append(config.artifact, "{\"kind\":\"fork-start\",\"variant\":\"${variant.jsonName(config.scope)}\",\"fork\":$fork}")
        val childLogs = config.artifact.resolveSibling("child-logs")
        childLogs.createDirectories()
        val outputFile = childLogs.resolve("${variant.jsonName(config.scope)}-fork-$fork.log")
        Files.deleteIfExists(outputFile)
        val started = System.nanoTime()
        val process = ProcessBuilder(listOf("taskset", "-c", cpu) + command)
            .redirectErrorStream(true)
            .redirectOutput(outputFile.toFile())
            .start()
        val injectedChildTermination = shouldTerminateChildAfterStart(config.childTerminationAfterMillis, mode.tierE)
        if (injectedChildTermination) {
            Thread.sleep(config.childTerminationAfterMillis)
            process.destroyForcibly()
        }
        val childTimeoutSeconds = if (mode.userNotif) {
            config.userNotifChildTimeoutSeconds
        } else {
            config.childTimeoutSeconds
        }
        val telemetry = awaitProcess(process, childTimeoutSeconds)
        val completed = telemetry.completed
        if (!completed) {
            process.destroyForcibly()
            process.waitFor(10, TimeUnit.SECONDS)
        }
        val output = Files.readString(outputFile)
        val elapsedNanos = System.nanoTime() - started
        if (!completed || process.exitValue() != 0) {
            val classifiedFailure = classifiedChildFailure(output, injectedChildTermination)
            val failureClassJson = classifiedFailure?.let { ",\"failure_class\":\"$it\"" }.orEmpty()
            append(
                config.artifact,
                "{\"kind\":\"failure\",\"variant\":\"${variant.jsonName(
                    config.scope,
                )}\",\"fork\":$fork,\"timed_out\":${!completed}$failureClassJson,\"output_path\":\"child-logs/${outputFile.fileName}\",\"output\":\"${escape(output)}\"}",
            )
            error("${variant.jsonName(config.scope)} fork $fork ${if (completed) "failed" else "timed out"}:\n$output")
        }
        if (config.invocationWitness && mode.tierE) {
            TierEInvocationWitnessCpuEvidence.requireComplete(output, config.workloadCpu, config.iterations)
        }
        val batches = BATCH_PATTERN
            .findAll(output)
            .filter { it.groupValues[1] == "measured" }
            .map { match ->
            Batch(match.groupValues[2].toInt(), match.groupValues[3].toLong(), match.groupValues[4].toLong(), match.groupValues[5].toLong())
        }.toList()
        val execLifecycleFixture = config.lifecycleScenario == "exec_transition" &&
            variant.mode !in setOf(Mode.BASELINE, Mode.USER_NOTIF_NO_STACK, Mode.USER_NOTIF)
        check(batches.size == config.batches || (execLifecycleFixture && batches.isEmpty())) {
            "${mode.jsonName} fork $fork emitted ${batches.size} measured batches"
        }
        val operationOracle = TierEBenchmarkContract.OperationOracle(
            available = output.contains("operation_oracle_available=true"),
            expected = metricOrZero(output, "expected_operations"),
            matched = metricOrZero(output, "matched_operations"),
            representativeOnly = output.contains("operation_oracle_expectation=unique_representative"),
            candidates = metricOrZero(output, "candidate_operations"),
            acknowledged = metricOrZero(output, "acknowledged_operations"),
            suppressed = metricOrZero(output, "suppressed_representatives"),
            unresolved = metricOrZero(output, "unresolved_operations"),
            missing = metricOrZero(output, "missing_operations"),
            duplicates = metricOrZero(output, "duplicate_operations"),
            wrong = metricOrZero(output, "wrong_operations"),
            unclassified = metricOrZero(output, "unclassified_operations"),
        )
        val operationOracleComplete = operationOracleSupportsCompleteEvidence(operationOracle)
        val captureProfileBoundaries = captureProfileBoundaryMetrics(output)
        val evidence = Evidence(
            metricOrZero(output, "observations"),
            metricOrZero(output, "resolved"),
            metricOrZero(output, "workload_resolved"),
            metricOrZero(output, "workload_unlinks_resolved"),
            config.workload.applicationKind != TierECommonFileWorkload.ApplicationKind.LOOPBACK_SOCKET,
            metricOrZero(output, "unknown_no_active"),
            metricOrZero(output, "ambient_inactive"),
            metricOrZero(output, "unknown_other"),
            metricOrZero(output, "wrong"),
            metricOrZero(output, "lost"),
            metricOrZero(output, "failures"),
            metricOrZero(output, "dropped"),
            metricOrZero(output, "reconciliation_admitted_invocations"),
            metricOrZero(output, "reconciliation_exact_invocations"),
            metricOrZero(output, "reconciliation_failed_invocations"),
            metricOrZero(output, "reconciliation_kernel_active_observations"),
            output.contains("workloadFrames=true"),
            (output.contains("evidence_complete=true") || output.contains("evidenceComplete=true")) && operationOracleComplete,
            output.contains("producer_closed=true"),
            selectedMarkerTransport(output),
            (mode == Mode.BASELINE || output.contains("unique_edge_observer_enabled=false")) &&
                batches.all { it.operations == config.iterations.toLong() },
            output.contains("operation_oracle_expectation=detached_inactive"),
            output.contains("operation_oracle_expectation=terminal_incomplete"),
            output.contains("operation_oracle_expectation=capture_failure_unknown"),
            config.lifecycleScenario == "exec_transition" && mode.tierE,
            output.contains("operation_oracle_expectation=callback_suppressed_outer"),
            metricOrZero(output, "callback_probe_resolved"),
            output.contains("unique_edge_observer_enabled=false"),
            output.contains("profile_semantic_stack_complete=true"),
            semanticStackDigest(output),
            captureProfileBoundaries,
            operationOracle,
            phaseMetrics(output),
            CaptureYieldMetrics(
                metricOrZero(output, "capture_yield_records"),
                metricOrZero(output, "capture_yield_captured"),
                metricOrZero(output, "capture_yield_capture_failed"),
                metricOrZero(output, "capture_yield_admission_failed"),
                metricOrZero(output, "capture_yield_excluded"),
                metricOrZero(output, "capture_yield_exact_joined"),
                metricOrZero(output, "capture_yield_missing_definition"),
                metricOrZero(output, "capture_yield_outcome_mismatch"),
                metricOrZero(output, "capture_yield_unrecorded_definitions"),
                captureYieldBindings(output),
            ),
            UserNotifPhaseMetrics(
                metricOrZero(output, "user_notif_timed_operations"),
                metricOrZero(output, "user_notif_operation_ns"),
                metricOrZero(output, "user_notif_blocked_before_listener_ns"),
                metricOrZero(output, "user_notif_listener_to_ack_ns"),
                metricOrZero(output, "user_notif_stack_capture_ns"),
                metricOrZero(output, "user_notif_queue_ns"),
                metricOrZero(output, "user_notif_ack_to_return_ns"),
            ),
            metricOrZero(output, "configured_ring_capacity_bytes"),
            metricOrZero(output, "configured_max_retained_records"),
        )
        val contractEvidence = evidence.contractEvidence()
        val applicationSemanticFrames =
            applicationWorkloadRequiresSemanticFrames(config.workload.jsonName) && contractEvidence.workloadFrames
        val evaluatedVerdict = TierEBenchmarkContract.evaluate(
            mode.tierE,
            mode.userNotif,
            mode.requiresWorkloadFrames || applicationSemanticFrames,
            if (applicationSemanticFrames) {
                contractEvidence.copy(controlledWorkloadVerified = true)
            } else {
                contractEvidence
            },
            requiresOperationOracle = mode.userNotif && userNotifOperationOracleRequired(config.workload.jsonName),
        )
        val verdict = if (variant.isBenchmarkControl || config.scope == Scope.TIER_E_ATTACHMENT_DIAGNOSTIC) {
            TierEBenchmarkContract.Verdict(
                workloadCorrectness = TierEBenchmarkContract.CorrectnessState.UNVERIFIED,
                wholeSessionEvidence = TierEBenchmarkContract.EvidenceState.INCOMPLETE,
                failures = if (variant.isBenchmarkControl) listOf("benchmark_ring_submission_disabled") else emptyList(),
            )
        } else {
            evaluatedVerdict
        }
        val captureEfficiency = captureEfficiency(
            executedOperations = if (mode.tierE) (config.warmups + config.batches).toLong() * config.iterations else 0,
            exactCaptures = evidence.captureYield.captured,
            resolvedSyscalls = evidence.captureYield.bindings.values
                .sumOf { it.resolvedSyscalls },
            productiveCaptures = evidence.captureYield.bindings.values
                .sumOf { it.resolvedInvocations },
            getStackTraceNanos = evidence.phases.getStackTraceNanos,
            fullStream = mode.emissionMode == "full-stream",
            exactJoinComplete = admittedCapturesJoined(
                captured = evidence.captureYield.captured,
                captureFailed = evidence.captureYield.captureFailed,
                admissionFailed = evidence.captureYield.admissionFailed,
                exactJoined = evidence.captureYield.exactJoined,
                outcomeMismatch = evidence.captureYield.outcomeMismatch,
                unrecordedDefinitions = evidence.captureYield.unrecordedDefinitions,
            ),
            evidenceComplete = evidence.evidenceComplete,
            observedLosses = evidence.lost,
            attributionFailures = evidence.attributionFailures,
        )
        val result = ForkResult(
            config.scope,
            config.lifecycleScenario,
            config.sustainedLoad,
            config.sustainedRatePerSecond,
            variant,
            config.workload.profile,
            fork,
            batches,
            evidence,
            captureEfficiency,
            verdict,
            elapsedNanos,
            telemetry.targetPid,
            telemetry.cpuNanos,
            telemetry.peakRssBytes,
        )
        append(config.artifact, forkJson(result, output))
        if (coverageDiscovery && mode.tierE) {
            val coverage = output
                .lineSequence()
                .singleOrNull { it.startsWith("tier-e-coverage: ") }
                ?.removePrefix("tier-e-coverage: ") ?: error("coverage child did not emit a coverage verdict")
            append(config.artifact, "{\"kind\":\"coverage\",\"variant\":\"${variant.jsonName(config.scope)}\",\"fork\":$fork,\"seed\":$fork,\"report\":$coverage}")
        }
        batches.forEach { batch -> append(config.artifact, sampleJson(variant, config.scope, config.workload.profile, fork, batch)) }
        Files.deleteIfExists(definitions)
        captureYield?.let(Files::deleteIfExists)
        return result
    }

    private fun verify(
        forks: List<ForkResult>,
        config: Config,
    ) {
        val expectedForks = expectedSelectedForkCount(selectedRunVariants(config.scope, 0).size, config.forks)
        check(forks.size == expectedForks) { "expected $expectedForks forks, received ${forks.size}" }
        // The shared-file workload checksum includes a fresh temporary path per JVM. Its child-local
        // verification is authoritative; cross-process benchmark comparison uses declared operation counts.
        forks.forEach { result ->
            val execLifecycleFixture = config.lifecycleScenario == "exec_transition" && result.variant.mode.tierE
            check(result.batches.size == config.batches || (execLifecycleFixture && result.batches.isEmpty())) {
                "${result.variant.mode.jsonName} has incomplete batches"
            }
            result.batches.forEach { batch ->
                check(batch.operations == config.iterations.toLong()) { "${result.variant.mode.jsonName} operation mismatch" }
            }
            if (result.variant.isBenchmarkControl) {
                check(result.verdict.workloadCorrectness == TierEBenchmarkContract.CorrectnessState.UNVERIFIED) {
                    "${result.variant.jsonName(config.scope)} ring control must remain unverified"
                }
                check(result.verdict.wholeSessionEvidence == TierEBenchmarkContract.EvidenceState.INCOMPLETE) {
                    "${result.variant.jsonName(config.scope)} ring control must remain incomplete"
                }
                check(result.evidence.operationOracle.expected > 0L && result.evidence.operationOracle.matched == 0L) {
                    "${result.variant.jsonName(config.scope)} ring control unexpectedly retained observations"
                }
                return@forEach
            }
            if (config.scope == Scope.TIER_E_ATTACHMENT_DIAGNOSTIC) {
                check(result.verdict.workloadCorrectness == TierEBenchmarkContract.CorrectnessState.UNVERIFIED) {
                    "${result.variant.jsonName(config.scope)} diagnostic must not claim attribution correctness"
                }
                check(result.verdict.wholeSessionEvidence == TierEBenchmarkContract.EvidenceState.INCOMPLETE) {
                    "${result.variant.jsonName(config.scope)} diagnostic must remain policy-ineligible"
                }
                return@forEach
            }
            if (config.scope == Scope.TIER_E_COVERAGE_DISCOVERY) return@forEach
            if (config.scope == Scope.TIER_E_RETENTION_EXHAUSTION) {
                check(result.verdict.wholeSessionEvidence == TierEBenchmarkContract.EvidenceState.INCOMPLETE) {
                    "${result.variant.jsonName(config.scope)} must expose bounded-retention incompleteness"
                }
                check(result.evidence.lost > 0L && result.evidence.resolved > 0L) {
                    "${result.variant.jsonName(config.scope)} did not exercise partial bounded retention"
                }
                check(result.evidence.operationOracle.wrong == 0L && result.evidence.operationOracle.duplicates == 0L) {
                    "${result.variant.jsonName(config.scope)} corrupted retained operation evidence: ${result.evidence.operationOracle}"
                }
                return@forEach
            }
            check(result.verdict.workloadCorrectness != TierEBenchmarkContract.CorrectnessState.FAILED) {
                "${result.variant.jsonName(config.scope)} workload failure: ${result.verdict.failures}"
            }
            if (config.scope == Scope.TIER_E_PRODUCTION_SELECTION && result.variant.markerTransport == MarkerTransport.AUTO) {
                check(result.evidence.selectedMarkerTransport == MarkerTransport.USDT.wireName) {
                    "AUTO must select validated USDT, got ${result.evidence.selectedMarkerTransport ?: "no selected transport"}"
                }
            }
        }
    }

    internal fun progressLine(
        completed: Int,
        total: Int,
        fork: Int,
        variant: String,
        workloadCorrectness: TierEBenchmarkContract.CorrectnessState,
        wholeSessionEvidence: TierEBenchmarkContract.EvidenceState,
    ): String =
        "tier-e-matched-benchmark: progress=$completed/$total fork=$fork variant=$variant " +
            "workload_correctness=$workloadCorrectness whole_session_evidence=$wholeSessionEvidence"

    /** Classifies native fail-closed publication outcomes without treating them as usable evidence. */
    internal fun failureClass(output: String): String? =
        when {
        output.contains("definition_publication_failure=encoded_snapshot_exceeds_retained_limit") -> "inline_snapshot_exceeds_retained_limit"
        else -> null
        }

    internal fun classifiedChildFailure(
        output: String,
        injectedTermination: Boolean,
    ): String? = if (injectedTermination) "injected_child_termination" else failureClass(output)

    internal fun selectedMarkerTransport(output: String): String? = Regex("tier-e-kernel-smoke: marker_transport=([^\\s]+)").find(output)?.groupValues?.get(1)

    internal fun semanticStackDigest(output: String): String? = Regex("profile_semantic_stack_digest=([0-9a-f]{64})").find(output)?.groupValues?.get(1)

    internal fun captureProfileBoundaryMetrics(output: String): CaptureProfileBoundaryMetrics =
        CAPTURE_PROFILE_BINDING_PATTERN
            .findAll(output)
            .fold(CaptureProfileBoundaryMetrics()) { totals, match ->
                CaptureProfileBoundaryMetrics(
                    admitted = totals.admitted + match.groupValues[1].toLong(),
                    rejected = totals.rejected + match.groupValues[2].toLong(),
                )
            }

    internal fun performanceEvidence(
        workloadCorrectness: TierEBenchmarkContract.CorrectnessState,
        wholeSessionEvidence: TierEBenchmarkContract.EvidenceState,
    ): String =
        when {
        wholeSessionEvidence == TierEBenchmarkContract.EvidenceState.COMPLETE -> "COMPLETE"
        workloadCorrectness == TierEBenchmarkContract.CorrectnessState.PASS &&
            wholeSessionEvidence == TierEBenchmarkContract.EvidenceState.NOT_APPLICABLE -> "BASELINE_VERIFIED"
        else -> "INCOMPLETE"
    }

    internal fun phaseMetrics(output: String): PhaseMetrics =
        PhaseMetrics(
            metricOrZero(output, "get_stack_trace_ns"),
            metricOrZero(output, "raw_key_ns"),
            metricOrZero(output, "raw_hash_ns"),
            metricOrZero(output, "raw_equality_ns"),
            metricOrZero(output, "generation_validation_ns"),
            metricOrZero(output, "guard_validation_ns"),
            metricOrZero(output, "canonical_cache_lock_wait_ns"),
            metricOrZero(output, "logical_metadata_ns"),
            metricOrZero(output, "marker_set_ns"),
            metricOrZero(output, "marker_clear_ns"),
            metricOrZero(output, "marker_admission_clear_ns"),
            metricOrZero(output, "marker_exact_set_ns"),
            metricOrZero(output, "marker_exit_clear_ns"),
            metricOrZero(output, "marker_admission_clear_count"),
            metricOrZero(output, "marker_exact_set_count"),
            metricOrZero(output, "marker_exit_clear_count"),
            metricOrZero(output, "ring_drain_ns"),
            metricOrZero(output, "ring_scan_ns"),
            metricOrZero(output, "ring_payload_slice_ns"),
            metricOrZero(output, "ring_decode_ns"),
            metricOrZero(output, "ring_append_ns"),
            metricOrZero(output, "ring_consumer_publish_ns"),
            metricOrZero(output, "ring_scanned_records"),
            metricOrZero(output, "ring_ready_records"),
            metricOrZero(output, "ring_reader_initialization_ns"),
            metricOrZero(output, "collector_join_ns"),
            metricOrZero(output, "allocation_measurement_available"),
            metricOrZero(output, "ring_drain_allocated_bytes"),
            metricOrZero(output, "collector_join_allocated_bytes"),
            metricOrZero(output, "observation_conversion_allocated_bytes"),
            metricOrZero(output, "collector_resolution_allocated_bytes"),
            metricOrZero(output, "resolved_evidence_allocated_bytes"),
            metricOrZero(output, "joiner_enqueue_allocated_bytes"),
            metricOrZero(output, "joiner_take_ready_allocated_bytes"),
            metricOrZero(output, "unique_edge_gate_allocated_bytes"),
            metricOrZero(output, "unique_edge_suppression_diagnostic_allocated_bytes"),
            metricOrZero(output, "unique_edge_candidate_ownership_allocated_bytes"),
            metricOrZero(output, "unique_edge_candidate_diagnostic_allocated_bytes"),
            metricOrZero(output, "batch_freeze_allocated_bytes"),
            metricOrZero(output, "collector_polls"),
            metricOrZero(output, "collector_loop_active_polls"),
            metricOrZero(output, "collector_loop_idle_polls"),
            metricOrZero(output, "collector_loop_parks"),
            metricOrZero(output, "collector_loop_parked_ns"),
            metricOrZero(output, "collector_loop_max_consecutive_idle_polls"),
            metricOrZero(output, "collector_readiness_waits"),
            metricOrZero(output, "collector_readiness_wakeups"),
            metricOrZero(output, "collector_readiness_timeouts"),
            metricOrZero(output, "collector_readiness_spurious_wakeups"),
            metricOrZero(output, "collector_readiness_waited_ns"),
            metricOrZero(output, "collector_receipt_samples"),
            metricOrZero(output, "collector_receipt_min_ns"),
            metricOrZero(output, "collector_receipt_mean_ns"),
            metricOrZero(output, "collector_receipt_max_ns"),
            metricOrZero(output, "collector_receipt_p50_upper_ns"),
            metricOrZero(output, "collector_receipt_p95_upper_ns"),
            metricOrZero(output, "collector_receipt_p99_upper_ns"),
            metricOrZero(output, "ring_records_copied"),
            metricOrZero(output, "ring_bytes_copied"),
            metricOrZero(output, "ring_busy_records"),
            metricOrZero(output, "ring_discarded_records"),
            metricOrZero(output, "ring_scan_passes"),
            metricOrZero(output, "ring_batches"),
            metricOrZero(output, "ring_max_batch_records"),
            metricOrZero(output, "records_per_drain_p50_upper"),
            metricOrZero(output, "records_per_drain_p95_upper"),
            metricOrZero(output, "records_per_drain_p99_upper"),
            metricOrZero(output, "serialization_ns"),
            metricOrZero(output, "publication_bytes"),
            metricOrZero(output, "publication_latency_ns"),
            metricOrZero(output, "lock_wait_ns"),
            metricOrZero(output, "peak_retained_bytes"),
            metricOrZero(output, "native_retained_bytes"),
            metricOrZero(output, "native_retention_exhaustions"),
            metricOrZero(output, "publication_count"),
            metricOrZero(output, "coalesced_publications"),
            metricOrZero(output, "failed_publications"),
            metricOrZero(output, "cache_hits"),
            metricOrZero(output, "cache_misses"),
            metricOrZero(output, "kernel_ring_loss"),
            metricOrZero(output, "retained_result_drops"),
            metricOrZero(output, "pending_observation_budget_drops"),
            metricOrZero(output, "pending_observation_queue_drops"),
            metricOrZero(output, "kernel_exact_admissions"),
            metricOrZero(output, "kernel_marker_detached"),
            metricOrZero(output, "kernel_task_storage_unavailable"),
            metricOrZero(output, "kernel_stale_marker_generation"),
        )

    /** An independent operation oracle may narrow, but never widen, profiler completeness. */
    internal fun operationOracleSupportsCompleteEvidence(oracle: TierEBenchmarkContract.OperationOracle): Boolean =
        !oracle.available ||
            (
                oracle.expected == oracle.matched &&
                    oracle.missing == 0L &&
                    oracle.unresolved == 0L &&
                    oracle.duplicates == 0L &&
                    oracle.wrong == 0L &&
                    oracle.unclassified == 0L
                )

    internal fun captureEfficiency(
        executedOperations: Long,
        exactCaptures: Long,
        resolvedSyscalls: Long,
        productiveCaptures: Long,
        getStackTraceNanos: Long,
        fullStream: Boolean,
        exactJoinComplete: Boolean,
        evidenceComplete: Boolean,
        observedLosses: Long,
        attributionFailures: Long,
    ): CaptureEfficiencyMetrics =
        CaptureEfficiencyMetrics(
            executedOperations,
            exactCaptures,
            resolvedSyscalls,
            productiveCaptures,
            getStackTraceNanos,
            fullStream &&
                exactJoinComplete &&
                evidenceComplete &&
                observedLosses == 0L &&
                attributionFailures == 0L &&
                executedOperations > 0L &&
                exactCaptures > 0L,
        )

    internal fun captureYieldBindings(output: String): Map<Int, CaptureYieldBindingMetrics> {
        val encoded = CAPTURE_YIELD_BINDINGS_PATTERN
            .find(output)
            ?.groupValues
            ?.get(1)
            .orEmpty()
        if (encoded.isEmpty()) return emptyMap()
        return encoded.split(",").associate { entry ->
            val values = entry.split(":")
            require(values.size == 8) { "invalid capture-yield binding: $entry" }
            values[0].toInt() to CaptureYieldBindingMetrics(
                values[1].toLong(),
                values[2].toLong(),
                values[3].toLong(),
                values[4].toLong(),
                values[5].toLong(),
                values[6].toLong(),
                values[7].toLong(),
            )
        }
    }

    internal fun admittedCapturesJoined(
        captured: Long,
        captureFailed: Long,
        admissionFailed: Long,
        exactJoined: Long,
        outcomeMismatch: Long,
        unrecordedDefinitions: Long,
    ): Boolean =
        captured == exactJoined &&
            captureFailed == 0L &&
            admissionFailed == 0L &&
            outcomeMismatch == 0L &&
            unrecordedDefinitions == 0L

    internal fun captureProfilePairExclusionReasons(
        fullWorkloadCorrect: Boolean,
        fullEvidenceComplete: Boolean,
        fullCaptureEfficiencyValid: Boolean,
        fullSemanticStackComplete: Boolean,
        narrowedWorkloadCorrect: Boolean,
        narrowedEvidenceComplete: Boolean,
        narrowedCaptureEfficiencyValid: Boolean,
        narrowedSemanticStackComplete: Boolean,
        semanticStacksEquivalent: Boolean,
    ): List<String> =
        buildList {
        if (!fullWorkloadCorrect) add("full_workload_correctness")
        if (!fullEvidenceComplete) add("full_evidence_integrity")
        if (!fullCaptureEfficiencyValid) add("full_capture_efficiency")
        if (!fullSemanticStackComplete) add("full_logical_stack_content")
        if (!narrowedWorkloadCorrect) add("narrowed_workload_correctness")
        if (!narrowedEvidenceComplete) add("narrowed_evidence_integrity")
        if (!narrowedCaptureEfficiencyValid) add("narrowed_capture_efficiency")
        if (!narrowedSemanticStackComplete) add("narrowed_logical_stack_content")
        if (!semanticStacksEquivalent) add("logical_stack_content_mismatch")
    }

    private fun awaitProcess(
        process: Process,
        timeoutSeconds: Long,
    ): ProcessTelemetry {
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(timeoutSeconds)
        var peakRssBytes = 0L
        var cpuNanos: Long? = null
        while (process.isAlive && System.nanoTime() < deadline) {
            peakRssBytes = maxOf(peakRssBytes, readPeakRssBytes(process.pid()))
            process.toHandle().info().totalCpuDuration().ifPresent { duration ->
                cpuNanos = maxOf(cpuNanos ?: 0L, duration.toNanos())
            }
            process.waitFor(100, TimeUnit.MILLISECONDS)
        }
        peakRssBytes = maxOf(peakRssBytes, readPeakRssBytes(process.pid()))
        process.toHandle().info().totalCpuDuration().ifPresent { duration ->
            cpuNanos = maxOf(cpuNanos ?: 0L, duration.toNanos())
        }
        return ProcessTelemetry(!process.isAlive, process.pid(), cpuNanos, peakRssBytes)
    }

    private fun readPeakRssBytes(pid: Long): Long =
        runCatching {
            Files
                .readAllLines(Path.of("/proc/$pid/status"))
                .first { it.startsWith("VmHWM:") }
                .trim()
                .split(Regex("\\s+"))[1]
                .toLong() *
                1024L
        }.getOrDefault(0L)

    internal fun fullMatrixPairExclusionReasons(
        baselineWorkloadCorrect: Boolean,
        candidateWorkloadCorrect: Boolean,
        candidateEvidenceComplete: Boolean,
    ): List<String> =
        buildList {
            if (!baselineWorkloadCorrect) add("baseline_workload_correctness")
            if (!candidateWorkloadCorrect) add("candidate_workload_correctness")
            if (!candidateEvidenceComplete) add("candidate_evidence_integrity")
        }

    private fun metricOrZero(
        output: String,
        name: String,
    ): Long =
        Regex("(?:^|\\s)$name=(-?\\d+)")
        .find(output)
        ?.groupValues
        ?.get(1)
        ?.toLong() ?: 0L

    internal enum class Mode(
        val jsonName: String,
        val emissionMode: String = "",
        val stackTransport: String = "none",
        val tierE: Boolean = false,
        val userNotif: Boolean = false,
        val userNotifStackOption: String = "",
        val requiresWorkloadFrames: Boolean = false,
    ) {
        BASELINE("baseline"),
        FULL_STREAM("dictionary_full_stream", "full-stream", "dictionary", true),
        UNIQUE_EDGE("dictionary_unique_edge", "unique-stack-syscall", "dictionary", true),
        INLINE_FULL_STREAM("inline_full_stream", "full-stream", "inline-per-invocation", true),
        INLINE_UNIQUE_EDGE("inline_unique_edge", "unique-stack-syscall", "inline-per-invocation", true),
        USER_NOTIF_NO_STACK("user_notif_no_stack", userNotif = true, userNotifStackOption = "no-stack"),
        USER_NOTIF("user_notif", userNotif = true, requiresWorkloadFrames = true),
    }

    internal enum class Scope(
        val jsonName: String,
    ) {
        FULL("full"),
        TIER_E_COMPARABLE("tier-e-comparable"),
        TIER_E_CALIBRATION("tier-e-calibration"),
        TIER_E_CACHE_AB("tier-e-cache-ab"),
        TIER_E_CACHE_PAIRED("tier-e-cache-paired"),
        TIER_E_PUBLICATION("tier-e-publication"),
        TIER_E_DICTIONARY_PUBLICATION("tier-e-dictionary-publication"),
        TIER_E_CAPTURE_PROFILE("tier-e-capture-profile"),
        TIER_E_CAPTURE_TIMING("tier-e-capture-timing"),
        TIER_E_RING_DECODE("tier-e-ring-decode"),
        TIER_E_READINESS("tier-e-readiness"),
        TIER_E_POLL_BACKOFF("tier-e-poll-backoff"),
        TIER_E_RING_ARGUMENT_LIST("tier-e-ring-argument-list"),
        TIER_E_RING_ARGUMENT_VIEW("tier-e-ring-argument-view"),
        TIER_E_TASK_IDENTITY("tier-e-task-identity"),
        TIER_E_KNOWN_JOIN("tier-e-known-join"),
        TIER_E_RING_SUBMISSION_CONTROL("tier-e-ring-submission-control"),
        TIER_E_RETENTION_EXHAUSTION("tier-e-retention-exhaustion"),
        TIER_E_OWNED_ARGUMENTS("tier-e-owned-arguments"),
        TIER_E_READY_TRANSFER("tier-e-ready-transfer"),
        TIER_E_COLLECTOR_APPEND("tier-e-collector-append"),
        TIER_E_UNIQUE_EDGE_OBSERVER("tier-e-unique-edge-observer"),
        TIER_E_MARKER_TRANSPORT("tier-e-marker-transport"),
        TIER_E_MARKER_TRANSPORT_COMPARABLE("tier-e-marker-transport-comparable"),
        TIER_E_LIFECYCLE("tier-e-lifecycle"),
        TIER_E_PRODUCTION_SELECTION("tier-e-production-selection"),
        TIER_E_SUSTAINED_COLLECTOR("tier-e-sustained-collector"),
        TIER_E_ATTACHMENT_DIAGNOSTIC("tier-e-attachment-diagnostic"),
        TIER_E_COVERAGE_DISCOVERY("tier-e-coverage-discovery"),
        ;

        companion object {
            fun fromProperty(value: String): Scope =
                entries.singleOrNull { it.jsonName == value }
                ?: error("unknown Tier E benchmark scope: $value")
        }
    }

    internal enum class Publication(
        val jsonName: String,
    ) {
        TERMINAL("terminal"),
        LIVE("live"),
    }

    internal enum class UniqueEdgeObserver(
        val wireName: String,
        val enabled: Boolean,
    ) {
        ORACLE("oracle", true),
        PRODUCTION("production", false),
    }

    internal enum class NativePhaseTiming(
        val wireName: String,
        val enabled: Boolean,
    ) {
        ENABLED("enabled", true),
        DISABLED("disabled", false),
    }

    internal enum class RingDecode(
        val wireName: String,
    ) {
        DIRECT("direct"),
        LEGACY("legacy"),
    }

    internal enum class RingArgumentList(
        val wireName: String,
    ) {
        IMMUTABLE_FACTORY("immutable-factory"),
        LAMBDA_COPY("lambda-copy"),
    }

    internal enum class RingArgumentView(
        val wireName: String,
    ) {
        LAZY("lazy"),
        EAGER_CONTROL("eager-control"),
    }

    internal enum class TaskIdentity(
        val wireName: String,
    ) {
        PER_EVENT("per-event"),
        REUSE_CONSECUTIVE("reuse-consecutive"),
    }

    internal enum class KnownJoin(
        val wireName: String,
    ) {
        QUEUED_CONTROL("queued-control"),
        DIRECT_KNOWN("direct-known"),
    }

    internal enum class RingSubmission(
        val wireName: String,
    ) {
        ENABLED("enabled"),
        DISABLED("benchmark-disabled"),
    }

    internal enum class OwnedArguments(
        val wireName: String,
    ) {
        OWNED("owned"),
        BOXED_CONTROL("boxed-control"),
    }

    internal enum class ReadyTransfer(
        val wireName: String,
    ) {
        READ_ONLY("read-only"),
        COPY_CONTROL("copy-control"),
    }

    internal enum class CollectorResult(
        val wireName: String,
    ) {
        TEMPORARY_LIST("temporary-list"),
        APPEND_TARGET("append-target"),
    }

    internal enum class PollBackoff(
        val nanos: Long,
        val wireName: String,
        val policy: String,
        val maxNanos: Long,
    ) {
        NONE(0L, "none", "continuous", 0L),
        MICROS_50(50_000L, "50us", "fixed", 50_000L),
        MICROS_250(250_000L, "250us", "fixed", 250_000L),
        ADAPTIVE_1_TO_50(1_000L, "adaptive_1us_to_50us", "adaptive", 50_000L),
        READINESS(0L, "readiness_10ms", "readiness", 0L),
    }

    internal enum class MarkerTransport(
        val wireName: String,
    ) {
        AUTO("auto"),
        UPROBE("uprobe"),
        USDT("usdt"),
    }

    internal enum class Workload(
        val jsonName: String,
        val kernelArgument: String,
        val userNotifArgument: String,
        val className: String,
        val profile: TierESharedOpenatOracleWorkload.Profile,
        val applicationKind: TierECommonFileWorkload.ApplicationKind = TierECommonFileWorkload.ApplicationKind.BUFFERED_FILE_IO,
    ) {
        APPLICATION("application", COMMON_WORKLOAD, "common-file", TierECommonFileWorkload::class.java.name, TierESharedOpenatOracleWorkload.Profile.SYSCALL_DENSE),
        FILESYSTEM_METADATA(
            "filesystem_metadata",
            COMMON_WORKLOAD,
            "common-file",
            TierECommonFileWorkload::class.java.name,
            TierESharedOpenatOracleWorkload.Profile.SYSCALL_DENSE,
            TierECommonFileWorkload.ApplicationKind.FILESYSTEM_METADATA,
        ),
        BUFFERED_FILE_IO(
            "buffered_file_io",
            COMMON_WORKLOAD,
            "common-file",
            TierECommonFileWorkload::class.java.name,
            TierESharedOpenatOracleWorkload.Profile.SYSCALL_DENSE,
            TierECommonFileWorkload.ApplicationKind.BUFFERED_FILE_IO,
        ),
        LOOPBACK_SOCKET(
            "loopback_socket",
            COMMON_WORKLOAD,
            "common-file",
            TierECommonFileWorkload::class.java.name,
            TierESharedOpenatOracleWorkload.Profile.SYSCALL_DENSE,
            TierECommonFileWorkload.ApplicationKind.LOOPBACK_SOCKET,
        ),
        ORACLE("oracle", "shared-openat-oracle-workload", "shared-openat-oracle", TierESharedOpenatOracleWorkload::class.java.name, TierESharedOpenatOracleWorkload.Profile.SYSCALL_DENSE),
        SYSCALL_DENSE(
            "syscall_dense",
            "shared-openat-oracle-workload",
            "shared-openat-oracle",
            TierESharedOpenatOracleWorkload::class.java.name,
            TierESharedOpenatOracleWorkload.Profile.SYSCALL_DENSE,
        ),
        MIXED_CPU_IO("mixed_cpu_io", "shared-openat-oracle-workload", "shared-openat-oracle", TierESharedOpenatOracleWorkload::class.java.name, TierESharedOpenatOracleWorkload.Profile.MIXED_CPU_IO),
        BURSTY_IO("bursty_io", "shared-openat-oracle-workload", "shared-openat-oracle", TierESharedOpenatOracleWorkload::class.java.name, TierESharedOpenatOracleWorkload.Profile.BURSTY_IO),
        CALIBRATION_CPU(
            "calibration_cpu",
            "shared-openat-oracle-workload",
            "shared-openat-oracle",
            TierESharedOpenatOracleWorkload::class.java.name,
            TierESharedOpenatOracleWorkload.Profile.CALIBRATION_CPU,
        ),
        STACK_DIVERSE(
            "stack_diverse",
            "shared-openat-oracle-workload",
            "shared-openat-oracle",
            TierESharedOpenatOracleWorkload::class.java.name,
            TierESharedOpenatOracleWorkload.Profile.STACK_DIVERSE,
        ),
        CLASS_CHURN(
            "class_churn",
            "shared-openat-oracle-workload",
            "shared-openat-oracle",
            TierESharedOpenatOracleWorkload::class.java.name,
            TierESharedOpenatOracleWorkload.Profile.CLASS_CHURN,
        ),
        ;

        companion object {
            fun fromProperty(value: String): Workload = entries.singleOrNull { it.jsonName == value } ?: error("unknown Tier E benchmark workload: $value")
        }
    }

    internal data class Variant(
        val mode: Mode,
        val cacheMode: String? = null,
        val publication: Publication = Publication.TERMINAL,
        val captureProfile: TierECaptureProfile? = null,
        val nativePhaseTiming: NativePhaseTiming? = null,
        val ringDecode: RingDecode? = null,
        val ringArgumentList: RingArgumentList? = null,
        val ringArgumentView: RingArgumentView? = null,
        val taskIdentity: TaskIdentity? = null,
        val knownJoin: KnownJoin? = null,
        val ringSubmission: RingSubmission? = null,
        val ownedArguments: OwnedArguments? = null,
        val readyTransfer: ReadyTransfer? = null,
        val collectorResult: CollectorResult? = null,
        val uniqueEdgeObserver: UniqueEdgeObserver? = null,
        val pollBackoff: PollBackoff? = null,
        val markerTransport: MarkerTransport? = null,
    ) {
        val isBenchmarkControl: Boolean
            get() = ringSubmission == RingSubmission.DISABLED

        fun jsonName(scope: Scope): String =
            when (scope) {
            Scope.FULL, Scope.TIER_E_COVERAGE_DISCOVERY, Scope.TIER_E_COMPARABLE, Scope.TIER_E_CALIBRATION, Scope.TIER_E_CACHE_AB -> mode.jsonName
            Scope.TIER_E_CACHE_PAIRED -> if (mode.tierE) "${mode.jsonName}_cache_${cacheMode ?: "none"}" else mode.jsonName
            Scope.TIER_E_PUBLICATION, Scope.TIER_E_DICTIONARY_PUBLICATION -> if (mode.tierE) "${mode.jsonName}_publication_${publication.jsonName}" else mode.jsonName
            Scope.TIER_E_CAPTURE_PROFILE ->
                if (mode.tierE) {
                    "${mode.jsonName}_profile_${requireNotNull(captureProfile).wireName.replace('-', '_')}"
                } else {
                    mode.jsonName
                }
            Scope.TIER_E_CAPTURE_TIMING ->
                if (mode.tierE) "${mode.jsonName}_native_timing_${requireNotNull(nativePhaseTiming).wireName}" else mode.jsonName
            Scope.TIER_E_RING_DECODE ->
                if (mode.tierE) "${mode.jsonName}_ring_decode_${ringDecode?.wireName ?: RingDecode.DIRECT.wireName}" else mode.jsonName
            Scope.TIER_E_POLL_BACKOFF -> if (mode.tierE) "${mode.jsonName}_poll_backoff_${requireNotNull(pollBackoff).wireName}" else mode.jsonName
            Scope.TIER_E_READINESS -> if (mode.tierE) "${mode.jsonName}_collector_${requireNotNull(pollBackoff).wireName}" else mode.jsonName
            Scope.TIER_E_SUSTAINED_COLLECTOR ->
                "${mode.jsonName}_collector_${requireNotNull(pollBackoff).takeIf { it != PollBackoff.NONE }?.wireName ?: "continuous"}"
            Scope.TIER_E_ATTACHMENT_DIAGNOSTIC -> "${mode.jsonName}_attachment_diagnostic"
            Scope.TIER_E_RING_ARGUMENT_LIST ->
                if (mode.tierE) "${mode.jsonName}_ring_arguments_${ringArgumentList?.wireName?.replace('-', '_') ?: RingArgumentList.IMMUTABLE_FACTORY.wireName.replace('-', '_')}" else mode.jsonName
            Scope.TIER_E_RING_ARGUMENT_VIEW ->
                if (mode.tierE) "${mode.jsonName}_ring_argument_view_${ringArgumentView?.wireName?.replace('-', '_') ?: RingArgumentView.LAZY.wireName}" else mode.jsonName
            Scope.TIER_E_TASK_IDENTITY ->
                if (mode.tierE) "${mode.jsonName}_task_identity_${taskIdentity?.wireName?.replace('-', '_') ?: TaskIdentity.PER_EVENT.wireName.replace('-', '_')}" else mode.jsonName
            Scope.TIER_E_KNOWN_JOIN ->
                if (mode.tierE) "${mode.jsonName}_known_join_${knownJoin?.wireName?.replace('-', '_') ?: KnownJoin.QUEUED_CONTROL.wireName.replace('-', '_')}" else mode.jsonName
            Scope.TIER_E_RING_SUBMISSION_CONTROL ->
                "${mode.jsonName}_ring_submission_${ringSubmission?.wireName?.replace('-', '_') ?: RingSubmission.ENABLED.wireName}"
            Scope.TIER_E_RETENTION_EXHAUSTION -> "${mode.jsonName}_retention_exhaustion"
            Scope.TIER_E_OWNED_ARGUMENTS ->
                "${mode.jsonName}_owned_arguments_${ownedArguments?.wireName?.replace('-', '_') ?: OwnedArguments.OWNED.wireName}"
            Scope.TIER_E_READY_TRANSFER ->
                "${mode.jsonName}_ready_transfer_${readyTransfer?.wireName?.replace('-', '_') ?: ReadyTransfer.READ_ONLY.wireName.replace('-', '_')}"
            Scope.TIER_E_COLLECTOR_APPEND ->
                "${mode.jsonName}_collector_result_${collectorResult?.wireName?.replace('-', '_') ?: CollectorResult.TEMPORARY_LIST.wireName.replace('-', '_')}"
            Scope.TIER_E_UNIQUE_EDGE_OBSERVER ->
                "${mode.jsonName}_observer_${uniqueEdgeObserver?.wireName ?: UniqueEdgeObserver.ORACLE.wireName}"
            Scope.TIER_E_MARKER_TRANSPORT, Scope.TIER_E_MARKER_TRANSPORT_COMPARABLE, Scope.TIER_E_LIFECYCLE, Scope.TIER_E_PRODUCTION_SELECTION ->
                if (mode.tierE) "${mode.jsonName}_marker_${markerTransport?.wireName ?: MarkerTransport.UPROBE.wireName}" else mode.jsonName
        }
    }

    internal fun configuredCaptureProfile(): TierECaptureProfile = TierECaptureProfile.fromProperty(System.getProperty("mazewall.tier-e.capture-profile", "full"))

    /** Converts a typed profile to the sole accepted external configuration spelling. */
    private fun captureProfileProperty(profile: TierECaptureProfile): String = profile.agentOption?.removePrefix("capture-profile=") ?: profile.wireName

    /** Selects the reviewed narrowed profile whose bindings cover the named workload family. */
    internal fun reviewedCaptureProfileForWorkload(workload: String): TierECaptureProfile =
        when (workload) {
            "filesystem_metadata" -> TierECaptureProfilePreset.FILESYSTEM_METADATA.profile
            "application", "buffered_file_io" ->
                TierECaptureProfile.selected(
                    TierECaptureBinding.UNIX_OPEN0,
                    TierECaptureBinding.UNIX_OPENAT0,
                    TierECaptureBinding.UNIX_CLOSE0,
                    TierECaptureBinding.UNIX_UNLINK0,
                    TierECaptureBinding.FILE_READ0,
                    TierECaptureBinding.FILE_WRITE0,
                    TierECaptureBinding.FILE_CLOSE_INT_FD,
                )
            "loopback_socket" -> TierECaptureProfilePreset.NETWORK_IO.profile
            else -> TierECaptureProfile.fromProperty("jdk25-unix-openat0")
        }

    internal fun captureProfileFor(variant: Variant): TierECaptureProfile = variant.captureProfile ?: configuredCaptureProfile()

    internal fun nativePhaseTimingFor(variant: Variant): NativePhaseTiming = variant.nativePhaseTiming ?: NativePhaseTiming.ENABLED

    internal fun ringDecodeFor(variant: Variant): RingDecode = variant.ringDecode ?: RingDecode.LEGACY

    internal fun ringArgumentListFor(variant: Variant): RingArgumentList = variant.ringArgumentList ?: RingArgumentList.IMMUTABLE_FACTORY

    internal fun ringArgumentViewFor(variant: Variant): RingArgumentView = variant.ringArgumentView ?: RingArgumentView.LAZY

    internal fun taskIdentityFor(variant: Variant): TaskIdentity = variant.taskIdentity ?: TaskIdentity.REUSE_CONSECUTIVE

    internal fun knownJoinFor(variant: Variant): KnownJoin = variant.knownJoin ?: KnownJoin.QUEUED_CONTROL

    internal fun ringSubmissionFor(variant: Variant): RingSubmission = variant.ringSubmission ?: RingSubmission.ENABLED

    internal fun ownedArgumentsFor(variant: Variant): OwnedArguments = variant.ownedArguments ?: OwnedArguments.OWNED

    internal fun readyTransferFor(variant: Variant): ReadyTransfer = variant.readyTransfer ?: ReadyTransfer.READ_ONLY

    internal fun collectorResultFor(variant: Variant): CollectorResult = variant.collectorResult ?: CollectorResult.APPEND_TARGET

    private fun uniqueEdgeObserverFor(variant: Variant): UniqueEdgeObserver = variant.uniqueEdgeObserver ?: UniqueEdgeObserver.ORACLE

    private fun pollBackoffFor(variant: Variant): Long = variant.pollBackoff?.nanos ?: 0L

    private fun pollPolicyFor(variant: Variant): String = variant.pollBackoff?.policy ?: "continuous"

    private fun maxPollBackoffFor(variant: Variant): Long = variant.pollBackoff?.maxNanos ?: 0L

    internal fun markerTransportFor(variant: Variant): MarkerTransport = variant.markerTransport ?: MarkerTransport.AUTO

    private fun configuredBenchmarkRingCapacity(): Int =
        System.getProperty("mazewall.tier-e.benchmark-ring-capacity-bytes", "8388608").toInt().also { capacity ->
            require(capacity >= 1 shl 20 && capacity and (capacity - 1) == 0) {
                "mazewall.tier-e.benchmark-ring-capacity-bytes must be a power of two at least 1048576"
            }
        }

    internal fun configuredBenchmarkMaxRetainedRecords(): Int =
        System
            .getProperty(
            "mazewall.tier-e.benchmark-max-retained-records",
            TierEOptions.DEFAULT_RECORD_LIMIT.toString(),
        ).toInt()
            .also { limit ->
            require(limit > 0) {
                "mazewall.tier-e.benchmark-max-retained-records must be positive"
            }
        }

    internal fun fullVariantNames(rotation: Int): List<String> = variants(Scope.FULL, rotation).map { it.jsonName(Scope.FULL) }

    internal fun comparableVariantNames(rotation: Int): List<String> = variants(Scope.TIER_E_COMPARABLE, rotation).map { it.jsonName(Scope.TIER_E_COMPARABLE) }

    internal fun calibrationVariantNames(rotation: Int): List<String> = variants(Scope.TIER_E_CALIBRATION, rotation).map { it.jsonName(Scope.TIER_E_CALIBRATION) }

    internal fun lifecycleVariantNames(rotation: Int): List<String> = variants(Scope.TIER_E_LIFECYCLE, rotation).map { it.jsonName(Scope.TIER_E_LIFECYCLE) }

    internal fun userNotifOperationOracleRequired(workload: String): Boolean = Workload.fromProperty(workload).userNotifArgument == "shared-openat-oracle"

    /**
     * These workloads emit an independently checked batch checksum and a terminal workload frame.
     * That pair is the Tier E controlled-workload oracle; USER_NOTIF still needs an identity oracle.
     */
    internal fun applicationWorkloadRequiresSemanticFrames(workload: String): Boolean = Workload.fromProperty(workload).kernelArgument == COMMON_WORKLOAD

    /** Benchmark-only fault injection: never terminate baseline or USER_NOTIF controls. */
    internal fun shouldTerminateChildAfterStart(
        afterMillis: Long,
        tierE: Boolean,
    ): Boolean = afterMillis > 0L && tierE

    internal fun captureProfileVariantNames(rotation: Int): List<String> = variants(Scope.TIER_E_CAPTURE_PROFILE, rotation).map { it.jsonName(Scope.TIER_E_CAPTURE_PROFILE) }

    internal fun captureTimingVariantNames(rotation: Int): List<String> = variants(Scope.TIER_E_CAPTURE_TIMING, rotation).map { it.jsonName(Scope.TIER_E_CAPTURE_TIMING) }

    internal fun ringDecodeVariantNames(rotation: Int): List<String> = variants(Scope.TIER_E_RING_DECODE, rotation).map { it.jsonName(Scope.TIER_E_RING_DECODE) }

    internal fun readinessVariantNames(rotation: Int): List<String> = variants(Scope.TIER_E_READINESS, rotation).map { it.jsonName(Scope.TIER_E_READINESS) }

    internal fun sustainedCollectorVariantNames(rotation: Int): List<String> = variants(Scope.TIER_E_SUSTAINED_COLLECTOR, rotation).map { it.jsonName(Scope.TIER_E_SUSTAINED_COLLECTOR) }

    internal fun pollBackoffVariantNames(rotation: Int): List<String> = variants(Scope.TIER_E_POLL_BACKOFF, rotation).map { it.jsonName(Scope.TIER_E_POLL_BACKOFF) }

    internal fun ringArgumentListVariantNames(rotation: Int): List<String> = variants(Scope.TIER_E_RING_ARGUMENT_LIST, rotation).map { it.jsonName(Scope.TIER_E_RING_ARGUMENT_LIST) }

    internal fun ringArgumentViewVariantNames(rotation: Int): List<String> = variants(Scope.TIER_E_RING_ARGUMENT_VIEW, rotation).map { it.jsonName(Scope.TIER_E_RING_ARGUMENT_VIEW) }

    internal fun taskIdentityVariantNames(rotation: Int): List<String> = variants(Scope.TIER_E_TASK_IDENTITY, rotation).map { it.jsonName(Scope.TIER_E_TASK_IDENTITY) }

    internal fun knownJoinVariantNames(rotation: Int): List<String> = variants(Scope.TIER_E_KNOWN_JOIN, rotation).map { it.jsonName(Scope.TIER_E_KNOWN_JOIN) }

    internal fun ringSubmissionControlVariantNames(rotation: Int): List<String> = variants(Scope.TIER_E_RING_SUBMISSION_CONTROL, rotation).map { it.jsonName(Scope.TIER_E_RING_SUBMISSION_CONTROL) }

    internal fun ownedArgumentsVariantNames(rotation: Int): List<String> = variants(Scope.TIER_E_OWNED_ARGUMENTS, rotation).map { it.jsonName(Scope.TIER_E_OWNED_ARGUMENTS) }

    internal fun readyTransferVariantNames(rotation: Int): List<String> = variants(Scope.TIER_E_READY_TRANSFER, rotation).map { it.jsonName(Scope.TIER_E_READY_TRANSFER) }

    internal fun collectorAppendVariantNames(rotation: Int): List<String> = variants(Scope.TIER_E_COLLECTOR_APPEND, rotation).map { it.jsonName(Scope.TIER_E_COLLECTOR_APPEND) }

    internal fun publicationVariantNames(rotation: Int): List<String> = variants(Scope.TIER_E_PUBLICATION, rotation).map { it.jsonName(Scope.TIER_E_PUBLICATION) }

    internal fun dictionaryPublicationVariantNames(rotation: Int): List<String> = variants(Scope.TIER_E_DICTIONARY_PUBLICATION, rotation).map { it.jsonName(Scope.TIER_E_DICTIONARY_PUBLICATION) }

    internal fun markerTransportVariantNames(rotation: Int): List<String> = variants(Scope.TIER_E_MARKER_TRANSPORT, rotation).map { it.jsonName(Scope.TIER_E_MARKER_TRANSPORT) }

    internal fun comparableMarkerTransportVariantNames(rotation: Int): List<String> =
        variants(Scope.TIER_E_MARKER_TRANSPORT_COMPARABLE, rotation).map { it.jsonName(Scope.TIER_E_MARKER_TRANSPORT_COMPARABLE) }

    internal fun productionSelectionVariantNames(rotation: Int): List<String> = variants(Scope.TIER_E_PRODUCTION_SELECTION, rotation).map { it.jsonName(Scope.TIER_E_PRODUCTION_SELECTION) }

    internal fun retentionExhaustionVariantNames(rotation: Int): List<String> = variants(Scope.TIER_E_RETENTION_EXHAUSTION, rotation).map { it.jsonName(Scope.TIER_E_RETENTION_EXHAUSTION) }

    /**
     * Selects a benchmark-only subset without changing the default matrix. Targeted diagnostic
     * experiments must name complete generated variant IDs, so a typo cannot turn a decision run
     * into an empty or different workload.
     */
    internal fun selectVariantNames(
        available: List<String>,
        selector: String?,
    ): List<String> {
        val requested = selector
            ?.split(',')
            ?.map(String::trim)
            ?.filter(String::isNotEmpty)
            ?.toSet()
            .orEmpty()
        if (requested.isEmpty()) return available
        val unknown = requested - available.toSet()
        require(unknown.isEmpty()) { "unknown benchmark variant selector(s): ${unknown.sorted().joinToString(",")}" }
        return available.filter { it in requested }
    }

    internal fun expectedSelectedForkCount(
        selectedVariantCount: Int,
        forks: Int,
    ): Int {
        require(selectedVariantCount > 0) { "at least one selected variant is required" }
        require(forks > 0) { "at least one fork is required" }
        return Math.multiplyExact(selectedVariantCount, forks)
    }

    private fun selectedRunVariants(
        scope: Scope,
        rotation: Int,
    ): List<Variant> {
        val available = variants(scope, rotation)
        val selected = selectVariantNames(
            available.map { it.jsonName(scope) },
            System.getProperty("mazewall.tier-e.benchmark-variants"),
        ).toSet()
        return available.filter { it.jsonName(scope) in selected }
    }

    @Suppress("ElseCaseInsteadOfExhaustiveWhen")
    internal fun variants(
        scope: Scope,
        rotation: Int,
    ): List<Variant> {
        val selected = when (scope) {
            Scope.FULL, Scope.TIER_E_MARKER_TRANSPORT -> allModes
            // Ring decoding is collector-local. USER_NOTIF never executes this path, so including
            // it only lengthens the decision matrix without adding a paired control.
            Scope.TIER_E_RING_DECODE -> allModes.filter { it == Mode.BASELINE || it.tierE }
            Scope.TIER_E_POLL_BACKOFF, Scope.TIER_E_READINESS -> listOf(Mode.BASELINE, Mode.FULL_STREAM, Mode.UNIQUE_EDGE)
            Scope.TIER_E_RING_ARGUMENT_LIST, Scope.TIER_E_RING_ARGUMENT_VIEW, Scope.TIER_E_TASK_IDENTITY, Scope.TIER_E_KNOWN_JOIN -> listOf(Mode.BASELINE, Mode.FULL_STREAM)
            Scope.TIER_E_RING_SUBMISSION_CONTROL -> listOf(Mode.FULL_STREAM, Mode.UNIQUE_EDGE)
            Scope.TIER_E_RETENTION_EXHAUSTION -> listOf(Mode.FULL_STREAM)
            Scope.TIER_E_OWNED_ARGUMENTS -> listOf(Mode.FULL_STREAM, Mode.UNIQUE_EDGE)
            Scope.TIER_E_READY_TRANSFER -> listOf(Mode.FULL_STREAM, Mode.UNIQUE_EDGE)
            Scope.TIER_E_COLLECTOR_APPEND -> listOf(Mode.FULL_STREAM, Mode.UNIQUE_EDGE)
            Scope.TIER_E_UNIQUE_EDGE_OBSERVER -> listOf(Mode.UNIQUE_EDGE)
            Scope.TIER_E_MARKER_TRANSPORT_COMPARABLE -> listOf(
                Mode.BASELINE,
                Mode.FULL_STREAM,
                Mode.UNIQUE_EDGE,
                Mode.USER_NOTIF_NO_STACK,
                Mode.USER_NOTIF,
            )
            Scope.TIER_E_LIFECYCLE -> listOf(Mode.FULL_STREAM, Mode.UNIQUE_EDGE)
            Scope.TIER_E_SUSTAINED_COLLECTOR -> listOf(Mode.FULL_STREAM, Mode.UNIQUE_EDGE)
            Scope.TIER_E_ATTACHMENT_DIAGNOSTIC -> listOf(Mode.FULL_STREAM)
            Scope.TIER_E_COVERAGE_DISCOVERY -> allModes.filter { it == Mode.BASELINE || it.tierE }
            Scope.TIER_E_PRODUCTION_SELECTION -> listOf(Mode.BASELINE, Mode.FULL_STREAM)
            Scope.TIER_E_COMPARABLE -> listOf(
                Mode.BASELINE,
                Mode.FULL_STREAM,
                Mode.UNIQUE_EDGE,
                Mode.USER_NOTIF_NO_STACK,
                Mode.USER_NOTIF,
            )
            Scope.TIER_E_CALIBRATION -> listOf(Mode.BASELINE)
            Scope.TIER_E_CACHE_AB, Scope.TIER_E_CACHE_PAIRED, Scope.TIER_E_PUBLICATION -> allModes.filter { it == Mode.BASELINE || it.tierE }
            Scope.TIER_E_DICTIONARY_PUBLICATION -> listOf(Mode.BASELINE, Mode.FULL_STREAM, Mode.UNIQUE_EDGE)
            Scope.TIER_E_CAPTURE_PROFILE -> listOf(Mode.BASELINE, Mode.FULL_STREAM)
            Scope.TIER_E_CAPTURE_TIMING -> listOf(Mode.BASELINE, Mode.FULL_STREAM)
        }.let { it.drop(rotation % it.size) + it.take(rotation % it.size) }
        return selected.flatMap { mode ->
            if (!mode.tierE) return@flatMap listOf(Variant(mode))
            when (scope) {
                Scope.TIER_E_CACHE_PAIRED -> {
                    val caches = if (rotation % 2 == 0) listOf("disabled", "enabled") else listOf("enabled", "disabled")
                    caches.map { cache -> Variant(mode, cache) }
                }
                Scope.TIER_E_PUBLICATION, Scope.TIER_E_DICTIONARY_PUBLICATION -> {
                    val publications = if (rotation % 2 == 0) {
                        listOf(Publication.TERMINAL, Publication.LIVE)
                    } else {
                        listOf(Publication.LIVE, Publication.TERMINAL)
                    }
                    publications.map { publication -> Variant(mode, publication = publication) }
                }
                Scope.TIER_E_CAPTURE_PROFILE -> {
                    val narrowed = reviewedCaptureProfileForWorkload(
                        System.getProperty("mazewall.tier-e.benchmark-workload", "oracle"),
                    )
                    val profiles = if (rotation % 2 == 0) {
                        listOf(TierECaptureProfile.Full, narrowed)
                    } else {
                        listOf(narrowed, TierECaptureProfile.Full)
                    }
                    profiles.map { captureProfile -> Variant(mode, captureProfile = captureProfile) }
                }
                Scope.TIER_E_CAPTURE_TIMING -> {
                    val timingModes = if (rotation % 2 == 0) {
                        listOf(NativePhaseTiming.ENABLED, NativePhaseTiming.DISABLED)
                    } else {
                        listOf(NativePhaseTiming.DISABLED, NativePhaseTiming.ENABLED)
                    }
                    timingModes.map { nativePhaseTiming -> Variant(mode, nativePhaseTiming = nativePhaseTiming) }
                }
                Scope.TIER_E_RING_DECODE -> {
                    val decoders = if (rotation % 2 == 0) listOf(RingDecode.DIRECT, RingDecode.LEGACY) else listOf(RingDecode.LEGACY, RingDecode.DIRECT)
                    decoders.map { ringDecode -> Variant(mode, ringDecode = ringDecode) }
                }
                Scope.TIER_E_POLL_BACKOFF -> {
                    val backoffEntries = PollBackoff.entries.filterNot { it == PollBackoff.READINESS }
                    val backoffs = if (rotation % 2 == 0) backoffEntries else backoffEntries.reversed()
                    backoffs.map { pollBackoff -> Variant(mode, pollBackoff = pollBackoff) }
                }
                Scope.TIER_E_READINESS -> {
                    val policies = if (rotation % 2 == 0) {
                        listOf(PollBackoff.NONE, PollBackoff.READINESS)
                    } else {
                        listOf(PollBackoff.READINESS, PollBackoff.NONE)
                    }
                    policies.map { policy -> Variant(mode, pollBackoff = policy) }
                }
                Scope.TIER_E_SUSTAINED_COLLECTOR -> {
                    // Capacity evidence characterizes the production collector only. Adaptive
                    // backoff remains an independent experimental policy in TIER_E_POLL_BACKOFF.
                    listOf(Variant(mode, pollBackoff = PollBackoff.NONE))
                }
                Scope.TIER_E_ATTACHMENT_DIAGNOSTIC -> listOf(Variant(mode, pollBackoff = PollBackoff.NONE))
                Scope.TIER_E_RING_ARGUMENT_LIST -> {
                    val constructions = if (rotation % 2 == 0) {
                        listOf(RingArgumentList.IMMUTABLE_FACTORY, RingArgumentList.LAMBDA_COPY)
                    } else {
                        listOf(RingArgumentList.LAMBDA_COPY, RingArgumentList.IMMUTABLE_FACTORY)
                    }
                    constructions.map { construction ->
                        Variant(
                            mode,
                            ringDecode = RingDecode.DIRECT,
                            ringArgumentList = construction,
                            markerTransport = MarkerTransport.AUTO,
                        )
                    }
                }
                Scope.TIER_E_RING_ARGUMENT_VIEW -> {
                    val views = if (rotation % 2 == 0) {
                        listOf(RingArgumentView.LAZY, RingArgumentView.EAGER_CONTROL)
                    } else {
                        listOf(RingArgumentView.EAGER_CONTROL, RingArgumentView.LAZY)
                    }
                    views.map { view ->
                        Variant(
                            mode,
                            ringDecode = RingDecode.DIRECT,
                            ringArgumentView = view,
                            markerTransport = MarkerTransport.AUTO,
                        )
                    }
                }
                Scope.TIER_E_TASK_IDENTITY -> {
                    val identities = if (rotation % 2 == 0) {
                        listOf(TaskIdentity.PER_EVENT, TaskIdentity.REUSE_CONSECUTIVE)
                    } else {
                        listOf(TaskIdentity.REUSE_CONSECUTIVE, TaskIdentity.PER_EVENT)
                    }
                    identities.map { taskIdentity ->
                        Variant(
                            mode,
                            ringDecode = RingDecode.DIRECT,
                            taskIdentity = taskIdentity,
                            markerTransport = MarkerTransport.AUTO,
                        )
                    }
                }
                Scope.TIER_E_KNOWN_JOIN -> {
                    val joins = if (rotation % 2 == 0) {
                        listOf(KnownJoin.QUEUED_CONTROL, KnownJoin.DIRECT_KNOWN)
                    } else {
                        listOf(KnownJoin.DIRECT_KNOWN, KnownJoin.QUEUED_CONTROL)
                    }
                    joins.map { knownJoin ->
                        Variant(
                            mode,
                            ringDecode = RingDecode.DIRECT,
                            knownJoin = knownJoin,
                            markerTransport = MarkerTransport.AUTO,
                        )
                    }
                }
                Scope.TIER_E_RING_SUBMISSION_CONTROL -> {
                    val submissions = if (rotation % 2 == 0) RingSubmission.entries else RingSubmission.entries.reversed()
                    submissions.map { submission -> Variant(mode, ringSubmission = submission) }
                }
                Scope.TIER_E_OWNED_ARGUMENTS -> {
                    val storage = if (rotation % 2 == 0) OwnedArguments.entries else OwnedArguments.entries.reversed()
                    storage.map { ownedArguments -> Variant(mode, ownedArguments = ownedArguments) }
                }
                Scope.TIER_E_READY_TRANSFER -> {
                    val transfers = if (rotation % 2 == 0) ReadyTransfer.entries else ReadyTransfer.entries.reversed()
                    transfers.map { readyTransfer -> Variant(mode, readyTransfer = readyTransfer) }
                }
                Scope.TIER_E_COLLECTOR_APPEND -> {
                    val results = if (rotation % 2 == 0) CollectorResult.entries else CollectorResult.entries.reversed()
                    results.map { collectorResult -> Variant(mode, collectorResult = collectorResult) }
                }
                Scope.TIER_E_UNIQUE_EDGE_OBSERVER -> {
                    val observers = if (rotation % 2 == 0) UniqueEdgeObserver.entries else UniqueEdgeObserver.entries.reversed()
                    observers.map { observer -> Variant(mode, uniqueEdgeObserver = observer) }
                }
                Scope.TIER_E_MARKER_TRANSPORT, Scope.TIER_E_MARKER_TRANSPORT_COMPARABLE, Scope.TIER_E_LIFECYCLE -> {
                    val transports = if (rotation % 2 == 0) {
                        listOf(MarkerTransport.UPROBE, MarkerTransport.USDT)
                    } else {
                        listOf(MarkerTransport.USDT, MarkerTransport.UPROBE)
                    }
                    transports.map { markerTransport -> Variant(mode, markerTransport = markerTransport) }
                }
                Scope.TIER_E_PRODUCTION_SELECTION -> {
                    val transports = if (rotation % 2 == 0) {
                        listOf(MarkerTransport.AUTO, MarkerTransport.UPROBE, MarkerTransport.USDT)
                    } else {
                        listOf(MarkerTransport.USDT, MarkerTransport.UPROBE, MarkerTransport.AUTO)
                    }
                    transports.map { markerTransport -> Variant(mode, markerTransport = markerTransport) }
                }
                Scope.TIER_E_CALIBRATION -> listOf(Variant(mode))
                else -> listOf(Variant(mode))
            }
        }
    }

    internal data class Config(
        val agent: Path,
        val iterations: Int,
        val warmups: Int,
        val batches: Int,
        val forks: Int,
        val workloadCpu: String,
        val collectorCpu: String,
        val artifact: Path,
        val scope: Scope,
        val workload: Workload,
        val lifecycleScenario: String,
        val dumpPerfMapAtExit: Boolean,
        val childTimeoutSeconds: Long,
        val childTerminationAfterMillis: Long,
        val userNotifWorkerTimeoutSeconds: Long,
        val userNotifChildTimeoutSeconds: Long,
        val calibrationEnabled: Boolean,
        val runLevel: String,
        val sustainedLoad: TierESustainedCollectorDecision.Load,
        val sustainedRatePerSecond: Long,
        val rawSysEnterAudit: Boolean,
        val exactAdmissionAudit: Boolean,
        val invocationWitness: Boolean = false,
        val sustainedComparison: Boolean = false,
    )

    internal data class CalibrationOutcome(
        val selection: TierEBenchmarkCalibration.Selection,
        val artifact: String,
    )

    internal data class Batch(
        val index: Int,
        val operations: Long,
        val checksum: Long,
        val workloadNanos: Long,
    )

    internal data class Evidence(
        val observations: Long,
        val resolved: Long,
        val workloadResolved: Long,
        val workloadUnlinksResolved: Long,
        val requiresUnlinkObservation: Boolean,
        val unknownNoActive: Long,
        val ambientInactive: Long,
        val unknownOther: Long,
        val wrong: Long,
        val lost: Long,
        val attributionFailures: Long,
        val dropped: Long,
        val reconciliationAdmittedInvocations: Long,
        val reconciliationExactInvocations: Long,
        val reconciliationFailedInvocations: Long,
        val reconciliationKernelActiveObservations: Long,
        val workloadFrames: Boolean,
        val evidenceComplete: Boolean,
        val producerClosed: Boolean,
        val selectedMarkerTransport: String?,
        val controlledWorkloadVerified: Boolean,
        val detachedInactiveScenario: Boolean,
        val terminalWhileActiveScenario: Boolean,
        val forcedCaptureFailureScenario: Boolean,
        val execTransitionScenario: Boolean,
        val callbackSuppressionScenario: Boolean,
        val callbackProbeResolved: Long,
        val observerFreeUniqueEdgeMeasurement: Boolean,
        val profileSemanticStackComplete: Boolean,
        val profileSemanticStackDigest: String?,
        val captureProfileBoundaries: CaptureProfileBoundaryMetrics,
        val operationOracle: TierEBenchmarkContract.OperationOracle,
        val phases: PhaseMetrics,
        val captureYield: CaptureYieldMetrics,
        val userNotifPhases: UserNotifPhaseMetrics,
        val configuredRingCapacityBytes: Long,
        val configuredMaxRetainedRecords: Long,
    ) {
        fun contractEvidence() =
            TierEBenchmarkContract.Evidence(
            observations = observations,
            workloadResolved = workloadResolved,
            workloadUnlinksResolved = workloadUnlinksResolved,
            requiresUnlinkObservation = requiresUnlinkObservation,
            wrong = wrong,
            lost = lost,
            unknownOther = unknownOther,
            ambientInactive = ambientInactive,
            dropped = dropped,
            workloadFrames = workloadFrames,
            evidenceComplete = evidenceComplete,
            controlledWorkloadVerified = controlledWorkloadVerified,
            detachedInactiveScenario = detachedInactiveScenario,
            terminalWhileActiveScenario = terminalWhileActiveScenario,
            forcedCaptureFailureScenario = forcedCaptureFailureScenario,
            execTransitionScenario = execTransitionScenario,
            callbackSuppressionScenario = callbackSuppressionScenario,
            callbackProbeResolved = callbackProbeResolved,
            observerFreeUniqueEdgeMeasurement = observerFreeUniqueEdgeMeasurement,
            operationOracle = operationOracle,
        )
    }

    internal data class PhaseMetrics(
        val getStackTraceNanos: Long,
        val rawKeyNanos: Long,
        val rawHashNanos: Long,
        val rawEqualityNanos: Long,
        val generationValidationNanos: Long,
        val guardValidationNanos: Long,
        val canonicalCacheLockWaitNanos: Long,
        val logicalMetadataNanos: Long,
        val markerSetNanos: Long,
        val markerClearNanos: Long,
        val markerAdmissionClearNanos: Long,
        val markerExactSetNanos: Long,
        val markerExitClearNanos: Long,
        val markerAdmissionClearCount: Long,
        val markerExactSetCount: Long,
        val markerExitClearCount: Long,
        val ringDrainNanos: Long,
        val ringScanNanos: Long,
        val ringPayloadSliceNanos: Long,
        val ringDecodeNanos: Long,
        val ringAppendNanos: Long,
        val ringConsumerPublishNanos: Long,
        val ringScannedRecords: Long,
        val ringReadyRecords: Long,
        val ringReaderInitializationNanos: Long,
        val collectorJoinNanos: Long,
        val allocationMeasurementAvailable: Long,
        val ringDrainAllocatedBytes: Long,
        val collectorJoinAllocatedBytes: Long,
        val observationConversionAllocatedBytes: Long,
        val collectorResolutionAllocatedBytes: Long,
        val resolvedEvidenceAllocatedBytes: Long,
        val joinerEnqueueAllocatedBytes: Long,
        val joinerTakeReadyAllocatedBytes: Long,
        val uniqueEdgeGateAllocatedBytes: Long,
        val uniqueEdgeSuppressionDiagnosticAllocatedBytes: Long,
        val uniqueEdgeCandidateOwnershipAllocatedBytes: Long,
        val uniqueEdgeCandidateDiagnosticAllocatedBytes: Long,
        val batchFreezeAllocatedBytes: Long,
        val collectorPolls: Long,
        val collectorLoopActivePolls: Long,
        val collectorLoopIdlePolls: Long,
        val collectorLoopParks: Long,
        val collectorLoopParkedNanos: Long,
        val collectorLoopMaxConsecutiveIdlePolls: Long,
        val collectorReadinessWaits: Long,
        val collectorReadinessWakeups: Long,
        val collectorReadinessTimeouts: Long,
        val collectorReadinessSpuriousWakeups: Long,
        val collectorReadinessWaitedNanos: Long,
        val collectorReceiptSamples: Long,
        val collectorReceiptMinNanos: Long,
        val collectorReceiptMeanNanos: Long,
        val collectorReceiptMaxNanos: Long,
        val collectorReceiptP50UpperNanos: Long,
        val collectorReceiptP95UpperNanos: Long,
        val collectorReceiptP99UpperNanos: Long,
        val ringRecordsCopied: Long,
        val ringBytesCopied: Long,
        val ringBusyRecords: Long,
        val ringDiscardedRecords: Long,
        val ringScanPasses: Long,
        val ringBatches: Long,
        val ringMaxBatchRecords: Long,
        val ringDrainP50UpperRecords: Long,
        val ringDrainP95UpperRecords: Long,
        val ringDrainP99UpperRecords: Long,
        val serializationNanos: Long,
        val publicationBytes: Long,
        val publicationLatencyNanos: Long,
        val lockWaitNanos: Long,
        val peakRetainedBytes: Long,
        val nativeRetainedBytes: Long,
        val nativeRetentionExhaustions: Long,
        val publicationCount: Long,
        val coalescedPublications: Long,
        val failedPublications: Long,
        val cacheHits: Long,
        val cacheMisses: Long,
        val kernelRingLosses: Long,
        val retainedResultDrops: Long,
        val pendingObservationBudgetDrops: Long,
        val pendingObservationQueueDrops: Long,
        val kernelExactAdmissions: Long,
        val kernelMarkerDetached: Long,
        val kernelTaskStorageUnavailable: Long,
        val kernelStaleMarkerGeneration: Long,
    )

    internal data class CaptureProfileBoundaryMetrics(
        val admitted: Long = 0,
        val rejected: Long = 0,
    )

    internal data class UserNotifPhaseMetrics(
        val timedOperations: Long,
        val operationNanos: Long,
        val blockedBeforeListenerNanos: Long,
        val listenerToAckNanos: Long,
        val stackCaptureNanos: Long,
        val queueNanos: Long,
        val ackToReturnNanos: Long,
    )

    internal data class CaptureYieldMetrics(
        val records: Long,
        val captured: Long,
        val captureFailed: Long,
        val admissionFailed: Long,
        val excluded: Long,
        val exactJoined: Long,
        val missingDefinition: Long,
        val outcomeMismatch: Long,
        val unrecordedDefinitions: Long,
        val bindings: Map<Int, CaptureYieldBindingMetrics>,
    )

    internal data class CaptureYieldBindingMetrics(
        val records: Long,
        val exactJoined: Long,
        val missingDefinition: Long,
        val outcomeMismatch: Long,
        val resolvedInvocations: Long,
        val resolvedSyscalls: Long,
        val capturedWithoutResolvedSyscall: Long,
    )

    internal data class CaptureEfficiencyMetrics(
        val executedOperations: Long,
        val exactCaptures: Long,
        val resolvedSyscalls: Long,
        val productiveCaptures: Long,
        val getStackTraceNanos: Long,
        val valid: Boolean,
    )

    internal data class ForkResult(
        val scope: Scope,
        val lifecycleScenario: String,
        val sustainedLoad: TierESustainedCollectorDecision.Load,
        val sustainedRatePerSecond: Long,
        val variant: Variant,
        val workloadProfile: TierESharedOpenatOracleWorkload.Profile,
        val fork: Int,
        val batches: List<Batch>,
        val evidence: Evidence,
        val captureEfficiency: CaptureEfficiencyMetrics,
        val verdict: TierEBenchmarkContract.Verdict,
        val elapsedNanos: Long,
        val targetPid: Long,
        val cpuNanos: Long?,
        val peakRssBytes: Long,
    )

    internal data class ProcessTelemetry(
        val completed: Boolean,
        val targetPid: Long,
        val cpuNanos: Long?,
        val peakRssBytes: Long,
    )

    private val BATCH_PATTERN =
        Regex("(?:tier-e-common-workload|tier-e-write-oracle|tier-e-shared-openat-oracle|user-notif-oracle)-batch: phase=(\\w+) index=(\\d+) operations=(\\d+) checksum=(-?\\d+) .*workloadNs=(\\d+)")
    private val CAPTURE_PROFILE_BINDING_PATTERN =
        Regex("(?:mazewall-jvmti-ebpf-profiler|mazewall-stack-agent): capture-profile-binding=\\S+ admitted=(\\d+) excluded=(\\d+)")

    private val CAPTURE_YIELD_BINDINGS_PATTERN = Regex("(?:^|\\s)capture_yield_bindings=([^\\s]*)")
}
