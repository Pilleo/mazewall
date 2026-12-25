package io.mazewall.profiler.jvmtiebpf.stress

import io.mazewall.ffi.internal.RealNativeEngine
import io.mazewall.profiler.jvmtiebpf.attribution.AgentDefinitionFile
import io.mazewall.profiler.jvmtiebpf.attribution.ExecutionKind
import io.mazewall.profiler.jvmtiebpf.attribution.ResolutionStatus
import io.mazewall.profiler.jvmtiebpf.attribution.TierECaptureBinding
import io.mazewall.profiler.jvmtiebpf.attribution.TierECaptureProfile
import io.mazewall.profiler.jvmtiebpf.attribution.TierECaptureProfilePreset
import io.mazewall.profiler.jvmtiebpf.attribution.TierECollectorLoop
import io.mazewall.profiler.jvmtiebpf.attribution.TierECollectorLoopPolicy
import io.mazewall.profiler.jvmtiebpf.attribution.TierECollectorResultMode
import io.mazewall.profiler.jvmtiebpf.attribution.TierEEmissionMode
import io.mazewall.profiler.jvmtiebpf.attribution.TierEKernelCoverageMode
import io.mazewall.profiler.jvmtiebpf.attribution.TierEKnownJoinMode
import io.mazewall.profiler.jvmtiebpf.attribution.TierELinuxMonotonicClock
import io.mazewall.profiler.jvmtiebpf.attribution.TierEOptions
import io.mazewall.profiler.jvmtiebpf.attribution.TierEProfile
import io.mazewall.profiler.jvmtiebpf.attribution.TierEProfilerSession
import io.mazewall.profiler.jvmtiebpf.attribution.TierEReadyTransferMode
import io.mazewall.profiler.jvmtiebpf.attribution.TierERingArgumentListMode
import io.mazewall.profiler.jvmtiebpf.attribution.TierERingArgumentViewMode
import io.mazewall.profiler.jvmtiebpf.attribution.TierERingDecodeMode
import io.mazewall.profiler.jvmtiebpf.attribution.TierERingSubmissionMode
import io.mazewall.profiler.jvmtiebpf.attribution.TierEStackTransport
import io.mazewall.profiler.jvmtiebpf.attribution.TierESysEnterAttachmentBackend
import io.mazewall.profiler.jvmtiebpf.attribution.TierESysEnterAttachmentShape
import io.mazewall.profiler.jvmtiebpf.attribution.TierETaskIdentityMode
import io.mazewall.profiler.jvmtiebpf.attribution.UniqueEdgeDecision
import io.mazewall.profiler.jvmtiebpf.daemon.AttachMode
import io.mazewall.profiler.jvmtiebpf.daemon.ElfSymbolOffset
import io.mazewall.profiler.jvmtiebpf.daemon.UsdtProbeNotes
import io.mazewall.profiler.jvmtiebpf.daemon.selectMarkerTransport
import io.mazewall.profiler.jvmtiebpf.engine.TierEbpfEngine
import io.mazewall.profiler.jvmtiebpf.ringbuf.SyscallInvocationEvent
import io.mazewall.profiler.triage.ManagedProcessCapture
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.security.MessageDigest
import java.time.Duration
import java.util.HexFormat
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import kotlin.system.exitProcess

/** Privileged end-to-end diagnostic used by the Docker kernel gate. */
internal object TierEKernelSmoke {
    @JvmStatic
    public fun main(args: Array<String>) {
        require(
            args.size in 4..13,
        ) {
            "usage: <agent.so> <marker-offset-hex|auto> <workload-classpath> <definitions-file> [virtual|platform] [iterations] [force-cpu] [full-stream|unique-stack-syscall] [dictionary|inline-per-invocation] [common-file-workload] [benchmark <warmups> <batches>]"
        }
        val agent = Path.of(args[0]).toAbsolutePath()
        val markerOffset = if (args[1] == "auto") {
            ElfSymbolOffset.resolve(agent, "mazewall_stack_marker")
        } else {
            args[1].removePrefix("0x").toLong(16)
        }
        val requestedMarkerTransport = when (System.getProperty("mazewall.tier-e.marker-transport", "uprobe")) {
            "auto" -> AttachMode.AUTO
            "uprobe" -> AttachMode.UPROBE
            "usdt" -> AttachMode.USDT
            else -> error("unknown Tier E marker transport")
        }
        val markerSelection = selectMarkerTransport(requestedMarkerTransport) {
            UsdtProbeNotes.findStackMarkerV1(agent)
        }
        val markerTransport = markerSelection.selected.name.lowercase()
        val usdtNote = markerSelection.usdtNote
        val definitions = Path.of(args[3]).toAbsolutePath()
        val captureYieldPath = System.getProperty("mazewall.tier-e.capture-yield")?.let(Path::of)?.toAbsolutePath()
        val straceOutputPath = System
            .getProperty("mazewall.tier-e.benchmark-strace-output")
            ?.takeIf(String::isNotBlank)
            ?.let(Path::of)
        val lifecycleScenario = System.getProperty("mazewall.tier-e.lifecycle-scenario", "normal")
        require(lifecycleScenario in setOf("normal", "detach_while_active", "callback_suppression", "terminal_while_active", "capture_failure", "exec_transition")) {
            "unknown Tier E lifecycle scenario: $lifecycleScenario"
        }
        val sessionTag = 0x4d5a
        val emissionMode = when (args.getOrElse(7) { "full-stream" }) {
            "full-stream" -> TierEEmissionMode.FULL_STREAM
            "unique-stack-syscall" -> TierEEmissionMode.UNIQUE_STACK_SYSCALL
            else -> error("unknown Tier E emission mode: ${args[7]}")
        }
        val stackTransport = when (args.getOrElse(8) { "dictionary" }) {
            "dictionary" -> TierEStackTransport.DICTIONARY
            "inline-per-invocation" -> TierEStackTransport.INLINE_PER_INVOCATION
            else -> error("unknown Tier E stack transport: ${args[8]}")
        }
        val gate = Path.of("$definitions.gate")
        val oracleManifest = Path.of("$definitions.openat-fds")
        val lifecycleBarrier = Path.of("$definitions.lifecycle-barrier")
        val lifecycleReady = Path.of("$lifecycleBarrier.ready")
        val lifecycleRelease = Path.of("$lifecycleBarrier.release")
        Files.deleteIfExists(gate)
        Files.deleteIfExists(oracleManifest)
        Files.deleteIfExists(lifecycleReady)
        Files.deleteIfExists(lifecycleRelease)
        Files.deleteIfExists(definitions)
        captureYieldPath?.let(Files::deleteIfExists)
        val java = Path.of(System.getProperty("java.home"), "bin", "java").toString()
        val commonWorkload = args.getOrNull(9) == "common-file-workload"
        val writeOracleWorkload = args.getOrNull(9) == "write-oracle-workload"
        val sharedOpenatOracleWorkload = args.getOrNull(9) == "shared-openat-oracle-workload"
        val workloadClass = when {
            commonWorkload -> TierECommonFileWorkload::class.java.name
            writeOracleWorkload -> TierEWriteOracleWorkload::class.java.name
            sharedOpenatOracleWorkload -> TierESharedOpenatOracleWorkload::class.java.name
            else -> "AgentWorkload"
        }
        val workloadClasspath = if (commonWorkload || writeOracleWorkload || sharedOpenatOracleWorkload) System.getProperty("java.class.path") else args[2]
        val benchmark = args.getOrNull(10) == "benchmark"
        val nativePhaseTiming = System.getProperty("mazewall.tier-e.native-phase-timing", "true").toBooleanStrictOrNull()
            ?: error("native phase timing must be true or false")
        val expectRetentionExhaustion = System
            .getProperty(
            "mazewall.tier-e.expect-retention-exhaustion",
            "false",
        ).toBooleanStrictOrNull()
            ?: error("retention exhaustion expectation must be true or false")
        require(benchmark || !expectRetentionExhaustion) {
            "retention exhaustion expectation is benchmark-only"
        }
        val maxRetainedRecords = System
            .getProperty(
            "mazewall.tier-e.max-retained-records",
            TierEOptions.DEFAULT_RECORD_LIMIT.toString(),
        ).toInt()
            .also { limit ->
            require(limit > 0) { "max retained records must be positive" }
        }
        require(benchmark || maxRetainedRecords == TierEOptions.DEFAULT_RECORD_LIMIT) {
            "custom retained record limits are benchmark-only"
        }
        val benchmarkAllocationAccounting = System.getProperty("mazewall.tier-e.benchmark-allocation-accounting", "false").toBooleanStrictOrNull()
            ?: error("benchmark allocation accounting must be true or false")
        val benchmarkEmitTaskStorageUnavailableEvents = System
            .getProperty("mazewall.tier-e.benchmark-emit-task-storage-unavailable-events", "false")
            .toBooleanStrictOrNull()
            ?: error("task-storage unavailable event diagnostics must be true or false")
        val benchmarkEmitMarkerLossEvents = System
            .getProperty("mazewall.tier-e.benchmark-emit-marker-loss-events", "false")
            .toBooleanStrictOrNull()
            ?: error("marker-loss event diagnostics must be true or false")
        val benchmarkRawSysEnterAudit = System
            .getProperty("mazewall.tier-e.benchmark-raw-sys-enter-audit", "false")
            .toBooleanStrictOrNull()
            ?: error("raw sys_enter audit must be true or false")
        val benchmarkExactAdmissionAudit = System
            .getProperty("mazewall.tier-e.benchmark-exact-admission-audit", "false")
            .toBooleanStrictOrNull()
            ?: error("exact-admission audit must be true or false")
        val coverageDiscovery = System.getProperty(TierECoverageOracle.ENABLED_PROPERTY, "false").toBooleanStrict()
        val attachmentDiagnostic = System
            .getProperty("mazewall.tier-e.attachment-diagnostic", "false")
            .toBooleanStrictOrNull()
            ?: error("attachment diagnostic must be true or false")
        val configuredSysEnterAttachmentBackend = sysEnterAttachmentBackend(
            System.getProperty("mazewall.tier-e.sys-enter-attachment-backend", "auto"),
        )
        val configuredKernelCoverageMode = kernelCoverageMode(
            System.getProperty("mazewall.tier-e.kernel-coverage-mode", "diagnostic-update"),
        )
        val configuredAttachmentShape = sysEnterAttachmentShape(
            System.getProperty("mazewall.tier-e.sys-enter-attachment-shape", "main-plus-audit"),
        )
        val startupPreGateAudit = benchmarkRawSysEnterAudit &&
            benchmarkExactAdmissionAudit &&
            configuredAttachmentShape == TierESysEnterAttachmentShape.MAIN_PLUS_AUDIT &&
            TierEbpfEngine.selectSysEnterAttachmentBackend(configuredSysEnterAttachmentBackend) ==
            TierESysEnterAttachmentBackend.DIRECT_RAW_TRACEPOINT
        val sustainedSharedBenchmark = benchmark &&
            sharedOpenatOracleWorkload &&
            System.getProperty("mazewall.tier-e.benchmark-scope") == "tier-e-sustained-collector"
        val sustainedComparison = System.getProperty("mazewall.tier-e.sustained-comparison", "false").toBooleanStrictOrNull()
            ?: error("sustained comparison must be true or false")
        check(!sustainedComparison || sustainedSharedBenchmark) { "comparison requires sustained shared-openat workload" }
        val startupPinnedTarget = TierEWorkloadLaunch.shouldPinFromStartup(
            benchmark,
            sharedOpenatOracleWorkload,
            System.getProperty("mazewall.tier-e.benchmark-scope"),
            coverageDiscovery,
            startupPreGateAudit,
        )
        val invocationWitness = System.getProperty("mazewall.tier-e.benchmark-invocation-id-witness", "false").toBooleanStrictOrNull()
            ?: error("invocation-ID witness must be true or false")
        check(!invocationWitness || (benchmark && startupPreGateAudit)) {
            "invocation-ID witness requires benchmark paired direct raw/main audit"
        }
        val invocationFdPath = if (invocationWitness) {
            System.getProperty("mazewall.tier-e.invocation-fd-file")?.takeIf(String::isNotBlank)?.let(Path::of)
                ?: error("invocation-ID witness requires an owned target output path")
        } else {
            null
        }
        val uniqueEdgeObserverEnabled = System.getProperty("mazewall.tier-e.unique-edge-observer", "true").toBooleanStrictOrNull()
            ?: error("unique edge observer must be true or false")
        val idlePollBackoffNanos = System.getProperty("mazewall.tier-e.idle-poll-backoff-nanos", "0").toLong()
        val idlePollPolicy = System.getProperty("mazewall.tier-e.idle-poll-policy", "continuous")
        val maxIdlePollBackoffNanos = System.getProperty("mazewall.tier-e.idle-poll-max-backoff-nanos", "50000").toLong()
        val receiptClockMode = System.getProperty("mazewall.tier-e.collector-receipt-clock", "disabled")
        val ringSubmissionMode = when (System.getProperty("mazewall.tier-e.ring-submission", "enabled")) {
            "enabled" -> TierERingSubmissionMode.ENABLED
            "benchmark-disabled" -> TierERingSubmissionMode.BENCHMARK_DISABLED
            else -> error("unknown Tier E ring submission mode")
        }
        val ownedArgumentStorage = when (System.getProperty("mazewall.tier-e.owned-arguments", "owned")) {
            "owned" -> true
            "boxed-control" -> false
            else -> error("unknown Tier E owned argument storage mode")
        }
        val readyTransferMode = when (System.getProperty("mazewall.tier-e.ready-transfer", "read-only")) {
            "read-only" -> TierEReadyTransferMode.READ_ONLY
            "copy-control" -> TierEReadyTransferMode.COPY_CONTROL
            else -> error("unknown Tier E ready transfer mode")
        }
        val collectorResultMode = when (System.getProperty("mazewall.tier-e.collector-result", "append-target")) {
            "temporary-list" -> TierECollectorResultMode.TEMPORARY_LIST
            "append-target" -> TierECollectorResultMode.APPEND_TARGET
            else -> error("unknown Tier E collector result mode")
        }
        require(idlePollBackoffNanos in 0..1_000_000L) { "idle poll backoff must be between zero and one millisecond" }
        require(maxIdlePollBackoffNanos in idlePollBackoffNanos..1_000_000L) { "maximum idle poll backoff must cover the initial delay and be at most one millisecond" }
        require(idlePollPolicy in setOf("continuous", "fixed", "adaptive", "readiness")) { "unknown idle poll policy" }
        require(receiptClockMode in setOf("disabled", "monotonic")) { "unknown collector receipt clock" }
        require(benchmark || idlePollPolicy == "continuous") { "idle poll pacing is benchmark-only" }
        require(benchmark || receiptClockMode == "disabled") { "collector receipt clock is benchmark-only" }
        require(benchmark || !benchmarkAllocationAccounting) { "allocation accounting is benchmark-only" }
        require(benchmark || !(benchmarkEmitTaskStorageUnavailableEvents || benchmarkEmitMarkerLossEvents)) {
            "marker-loss event diagnostics are benchmark-only"
        }
        require(benchmark || !benchmarkRawSysEnterAudit) { "raw sys_enter audit is benchmark-only" }
        require(!benchmarkRawSysEnterAudit || sharedOpenatOracleWorkload) {
            "raw sys_enter audit requires the shared openat operation oracle"
        }
        require(!benchmarkExactAdmissionAudit || sharedOpenatOracleWorkload) {
            "exact-admission audit requires the shared openat operation oracle"
        }
        require(!attachmentDiagnostic || benchmarkRawSysEnterAudit) {
            "attachment diagnostic requires raw sys_enter auditing"
        }
        require(!attachmentDiagnostic || !benchmarkExactAdmissionAudit) {
            "attachment diagnostic does not install exact-admission auditing"
        }
        require(benchmark || configuredSysEnterAttachmentBackend == TierESysEnterAttachmentBackend.AUTO) {
            "explicit sys_enter attachment backend selection is benchmark-only"
        }
        require(benchmark || configuredKernelCoverageMode == TierEKernelCoverageMode.DIAGNOSTIC_UPDATE) {
            "kernel coverage variants are benchmark-only"
        }
        require(benchmark || configuredAttachmentShape == TierESysEnterAttachmentShape.MAIN_PLUS_AUDIT) {
            "sys_enter attachment shapes are benchmark-only"
        }
        require(benchmark || ringSubmissionMode == TierERingSubmissionMode.ENABLED) {
            "ring submission control is benchmark-only"
        }
        require(benchmark || ownedArgumentStorage) { "boxed argument storage is benchmark-only" }
        require(benchmark || readyTransferMode == TierEReadyTransferMode.READ_ONLY) {
            "copying ready transfer is benchmark-only"
        }
        require(benchmark || collectorResultMode == TierECollectorResultMode.APPEND_TARGET) {
            "temporary collector results are benchmark-only"
        }
        require(benchmark || uniqueEdgeObserverEnabled) { "unique-edge observer control is benchmark-only" }
        require(ringSubmissionMode == TierERingSubmissionMode.ENABLED || lifecycleScenario == "normal") {
            "ring submission control does not support lifecycle fixtures"
        }
        require(idlePollPolicy != "continuous" || idlePollBackoffNanos == 0L) { "continuous idle poll policy requires zero delay" }
        require(lifecycleScenario == "normal" || sharedOpenatOracleWorkload) {
            "$lifecycleScenario requires the shared-openat-oracle-workload"
        }
        val ringDecodeMode = when (System.getProperty("mazewall.tier-e.ring-decode", "legacy")) {
            "direct" -> TierERingDecodeMode.DIRECT
            "legacy" -> TierERingDecodeMode.LEGACY_BYTES
            else -> error("unknown Tier E ring decode mode")
        }
        val ringArgumentListMode = when (System.getProperty("mazewall.tier-e.ring-argument-list", "immutable-factory")) {
            "immutable-factory" -> TierERingArgumentListMode.IMMUTABLE_FACTORY
            "lambda-copy" -> TierERingArgumentListMode.LAMBDA_COPY
            else -> error("unknown Tier E ring argument list mode")
        }
        val ringArgumentViewMode = when (System.getProperty("mazewall.tier-e.ring-argument-view", "lazy")) {
            "lazy" -> TierERingArgumentViewMode.LAZY
            "eager-control" -> TierERingArgumentViewMode.EAGER_CONTROL
            else -> error("unknown Tier E ring argument view mode")
        }
        val taskIdentityMode = when (System.getProperty("mazewall.tier-e.task-identity", "reuse-consecutive")) {
            "per-event" -> TierETaskIdentityMode.PER_EVENT
            "reuse-consecutive" -> TierETaskIdentityMode.REUSE_CONSECUTIVE
            else -> error("unknown Tier E task identity mode")
        }
        val knownJoinMode = when (System.getProperty("mazewall.tier-e.known-join", "queued-control")) {
            "queued-control" -> TierEKnownJoinMode.QUEUED_CONTROL
            "direct-known" -> TierEKnownJoinMode.DIRECT_KNOWN
            else -> error("unknown Tier E known join mode")
        }
        require(benchmark || knownJoinMode == TierEKnownJoinMode.QUEUED_CONTROL) {
            "direct known joins are benchmark-only"
        }
        require(benchmark || ringArgumentViewMode == TierERingArgumentViewMode.LAZY) {
            "eager ring argument views are benchmark-only"
        }
        val captureProfile = TierECaptureProfile.fromProperty(System.getProperty("mazewall.tier-e.capture-profile", "full"))
        val benchmarkOptions = if (benchmark) {
            (if (nativePhaseTiming) ",benchmark-phases" else "") +
                (if (System.getProperty("mazewall.tier-e.canonical-cache") == "disabled") ",canonical-cache=disabled" else "") +
                (if (System.getProperty("mazewall.tier-e.live-publication") == "true" || lifecycleScenario in setOf("terminal_while_active", "exec_transition")) ",live-definitions" else "") +
                captureProfileOption(captureProfile)
        } else {
            ""
        }
        val captureYieldOption = captureYieldPath?.let { ",capture-yield=$it" } ?: ""
        val invocationFdOption = invocationFdPath?.let { ",invocation-fd=$it" }.orEmpty()
        val lifecycleBarrierOption = if (lifecycleScenario in setOf("detach_while_active", "terminal_while_active", "exec_transition")) {
            ",lifecycle-barrier=$lifecycleBarrier,lifecycle-gate=$gate"
        } else {
            ""
        }
        val callbackSuppressionOption = if (lifecycleScenario == "callback_suppression") {
            ",callback-suppression-probe,callback-suppression-gate=$gate"
        } else {
            ""
        }
        val captureFailureOption = if (lifecycleScenario == "capture_failure") {
            ",force-capture-failure-once,capture-failure-gate=$gate"
        } else {
            ""
        }
        val execTransitionOption = if (lifecycleScenario == "exec_transition") ",force-exec-once" else ""
        val command = mutableListOf(
            java,
            "-D${TierECoverageOracle.ENABLED_PROPERTY}=$coverageDiscovery",
            "-D${TierECoverageOracle.SEED_PROPERTY}=${System.getProperty(TierECoverageOracle.SEED_PROPERTY, "1").toLong()}",
            "-agentpath:$agent=definitions=$definitions,session=${sessionTag.toString(
                16,
            )},mode=${args.getOrElse(
                7,
            ) { "full-stream" }},stack-transport=${args.getOrElse(
                8,
             ) { "dictionary" }}$benchmarkOptions$captureYieldOption$invocationFdOption$lifecycleBarrierOption$callbackSuppressionOption$captureFailureOption$execTransitionOption",
            "--add-opens=java.base/sun.nio.fs=ALL-UNNAMED",
            "-D${TierESharedOpenatOracleWorkload.PROFILE_PROPERTY}=${TierESharedOpenatOracleWorkload.Profile.fromSystemProperty().wireName}",
            "-D${TierECommonFileWorkload.APPLICATION_KIND_PROPERTY}=${System.getProperty(
                TierECommonFileWorkload.APPLICATION_KIND_PROPERTY,
                TierECommonFileWorkload.ApplicationKind.BUFFERED_FILE_IO.wireName,
            )}",
            "-D${TierESharedOpenatOracleWorkload.RATE_PER_SECOND_PROPERTY}=${System.getProperty(TierESharedOpenatOracleWorkload.RATE_PER_SECOND_PROPERTY, "0")}",
            "-D${TierESharedOpenatOracleWorkload.MANIFEST_PROPERTY}=$oracleManifest",
            "-cp",
            workloadClasspath,
            workloadClass,
        ).apply {
            if (benchmark) {
                addAll(listOf("benchmark", "gate:$gate", args.getOrElse(4) { "platform" }, args.getOrElse(11) { "3" }, args.getOrElse(12) { "10" }, args.getOrElse(5) { "1" }))
            } else {
                addAll(listOf("gate:$gate", args.getOrElse(4) { "platform" }, args.getOrElse(5) { "1" }))
            }
        }
        val targetCpu = args.getOrNull(6)
        val launchCommand = TierEWorkloadLaunch.command(command, targetCpu, startupPinnedTarget)
        val child = ManagedProcessCapture.start(ProcessBuilder(launchCommand).inheritIO())
        val process = child.process
        val processEpoch = runCatching { processEpoch(process.pid()) }
            .getOrElse { failure ->
                error("target exited before process identity could be admitted: ${failure.message ?: "unknown"}")
            }
        val uniqueEdgeDecisions = if (uniqueEdgeObserverEnabled) mutableListOf<UniqueEdgeDecision>() else null
        val uniqueEdgeDecisionObserver: ((UniqueEdgeDecision) -> Unit)? = uniqueEdgeDecisions?.let { decisions ->
            { decision: UniqueEdgeDecision -> decisions.add(decision) }
        }
        val engine = TierEbpfEngine(RealNativeEngine)
        val session = TierEProfilerSession(
            engine,
            processEpoch,
            TierEOptions(
                emissionMode = emissionMode,
                stackTransport = stackTransport,
                captureProfile = captureProfile,
                sysEnterAttachmentBackend = configuredSysEnterAttachmentBackend,
                kernelCoverageMode = configuredKernelCoverageMode,
                benchmarkSysEnterAttachmentShape = configuredAttachmentShape,
                maxPendingRecords = maxRetainedRecords,
                maxRetainedRecords = maxRetainedRecords,
                benchmarkPhases = benchmark,
                benchmarkAllocationAccounting = benchmarkAllocationAccounting,
                benchmarkEmitTaskStorageUnavailableEvents = benchmarkEmitTaskStorageUnavailableEvents,
                benchmarkEmitMarkerLossEvents = benchmarkEmitMarkerLossEvents,
                benchmarkRawSysEnterAudit = benchmarkRawSysEnterAudit,
                benchmarkExactAdmissionAudit = benchmarkExactAdmissionAudit,
                benchmarkInvocationIdWitness = invocationWitness,
                ringDecodeMode = ringDecodeMode,
                ringArgumentListMode = ringArgumentListMode,
                ringArgumentViewMode = ringArgumentViewMode,
                taskIdentityMode = taskIdentityMode,
                knownJoinMode = knownJoinMode,
                ringSubmissionMode = ringSubmissionMode,
                ownedArgumentStorage = ownedArgumentStorage,
                readyTransferMode = readyTransferMode,
                collectorResultMode = collectorResultMode,
            ),
            uniqueEdgeDecisionObserver = uniqueEdgeDecisionObserver,
        )
        val receiptClock = if (receiptClockMode == "monotonic") TierELinuxMonotonicClock() else null
        var coverageStartedNanos = 0L
        var coverageExpected = emptyMap<Int, Int>()
        val coverageFirstSeen = mutableMapOf<Int, Long>()
        val collectorLoop = TierECollectorLoop(
            session = session,
            policy = when (idlePollPolicy) {
                "continuous" -> TierECollectorLoopPolicy.CONTINUOUS
                "fixed" -> TierECollectorLoopPolicy(idlePollBackoffNanos, idlePollBackoffNanos, multiplier = 1)
                "adaptive" -> TierECollectorLoopPolicy.boundedAdaptive(idlePollBackoffNanos, maxIdlePollBackoffNanos)
                "readiness" -> TierECollectorLoopPolicy.READINESS_DRIVEN
                else -> error("unreachable idle poll policy")
            },
            receiptClock = receiptClock,
            onResolved = { batch ->
                if (coverageDiscovery && coverageStartedNanos != 0L) {
                    val elapsed = System.nanoTime() - coverageStartedNanos
                    batch.forEach { syscall ->
                        val path = coverageExpected[syscall.observation.args[0].toInt()]
                        if (path != null &&
                            syscall.observation.syscallNumber == SYS_OPENAT &&
                            syscall.resolutionStatus == ResolutionStatus.RESOLVED &&
                            syscall.stackDefinition?.frames?.any {
                                it.className == TierECoveragePaths::class.java.name && it.methodName == "path${path.toString().padStart(2, '0')}"
                            } == true
                        ) {
                            coverageFirstSeen.putIfAbsent(path, elapsed)
                        }
                    }
                }
            },
        )
        var oracleRoot: Path? = null
        var lifecycleFaultApplied = false
        var kernelActiveBeforeDetach: Long? = null
        var terminalProfile: TierEProfile? = null
        var terminalLastMarkerPidTgid: Long? = null
        var strace: Process? = null
        val straceMessages = LinkedBlockingQueue<String>()
        try {
            val expectedOpenatFds = if (sharedOpenatOracleWorkload) {
                while (!Files.exists(oracleManifest) || Files.size(oracleManifest) == 0L) Thread.sleep(1)
                val manifest = Files.readAllLines(oracleManifest)
                if (coverageDiscovery) {
                    coverageExpected = manifest
                        .filter { it.startsWith("coverage=") }
                        .map { it.removePrefix("coverage=").split(',') }
                        .filter { it[1].toInt() >= 0 }
                        .associate { it[0].toInt() to it[1].toInt() }
                }
                oracleRoot = manifest.first { it.startsWith("root=") }.removePrefix("root=").let(Path::of)
                manifest.filter { it.startsWith("fd=") }.map { it.removePrefix("fd=").toInt() }.toSet()
            } else {
                emptySet()
            }
            val auditExpectedOpenatFds = boundedAuditSample(expectedOpenatFds)
            val pairedPreGateAudit = startupPreGateAudit
            if (pairedPreGateAudit) {
                check(auditExpectedOpenatFds.all { it in 0 until TierEbpfEngine.BENCHMARK_AUDIT_MAX_DESCRIPTORS }) {
                    "declared pre-gate audit descriptor exceeds bounded BPF array capacity"
                }
                check(auditExpectedOpenatFds == expectedOpenatFds) { "version-five pre-gate diagnostic requires every declared ID" }
            }
            val declaredIdReceipt = if (TierESustainedComparisonMode.exportDeclaredManifest(
                    sustainedComparison,
                    sustainedSharedBenchmark,
                    pairedPreGateAudit,
                )
            ) {
                val destination = System
                    .getProperty("mazewall.tier-e.declared-id-evidence-file")
                    ?.takeIf(String::isNotBlank)
                    ?.let(Path::of)
                    ?: error("version-five diagnostic requires the original declared-ID artifact path")
                TierEDeclaredIdManifestArtifact.publish(oracleManifest, destination, expectedOpenatFds)
            } else {
                null
            }
            if (coverageDiscovery) pinTargetToCpu(args[6].toInt(), ProcessHandle.current().pid())
            val attachStarted = System.nanoTime()
            session.installAndAttach(process.pid().toInt(), sessionTag, agent, markerOffset, usdtNote)
            val attachNanos = System.nanoTime() - attachStarted
            val (effectiveSysEnterAttachmentBackend, sysEnterAttachmentCpus) = engine.sysEnterAttachmentEvidence()
            if (benchmarkRawSysEnterAudit) engine.configureRawSysEnterAudit(auditExpectedOpenatFds)
            if (benchmarkExactAdmissionAudit) engine.configureExactAdmissionAudit(auditExpectedOpenatFds)
            if (pairedPreGateAudit) engine.configurePreGateAudit(auditExpectedOpenatFds)
            val pairedEarlyAudit = benchmarkRawSysEnterAudit &&
                benchmarkExactAdmissionAudit &&
                configuredAttachmentShape == TierESysEnterAttachmentShape.MAIN_PLUS_AUDIT
            val recursionBeforeArm = if (pairedPreGateAudit) {
                engine.readSysEnterProgramExecutionEvidence().also { evidence ->
                    val baseline = TierEProgramMissComparison.compare(evidence, evidence)
                    check(baseline.main == 0L && baseline.raw == 0L) {
                        "kernel cannot report both per-program recursion-miss baselines"
                    }
                }
            } else {
                null
            }
            if (pairedEarlyAudit) engine.armEarlyTargetOpenatComparison()
            straceOutputPath?.let { output ->
                output.parent?.let(Files::createDirectories)
                Files.deleteIfExists(output)
                val tracer = ProcessBuilder(
                    "strace",
                    "-f",
                    "-e",
                    "trace=openat,openat2,close",
                    "-o",
                    output.toString(),
                    "-p",
                    process.pid().toString(),
                ).start()
                strace = tracer
                Thread.startVirtualThread {
                    tracer.errorStream.bufferedReader().useLines { lines ->
                        lines.forEach(straceMessages::offer)
                    }
                }
                val attachmentDeadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5)
                var attached = false
                while (!attached && System.nanoTime() < attachmentDeadline) {
                    val message = straceMessages.poll(25, TimeUnit.MILLISECONDS) ?: continue
                    attached = message.contains("Process ${process.pid()} attached")
                }
                check(attached && tracer.isAlive) {
                    "strace shadow oracle exited before workload release"
                }
            }
            // Benchmark-only synchronization point for concurrent host-noise fixtures. The marker
            // proves attachment completed; it does not imply producer closure or collector drain.
            println("tier-e-kernel-smoke: attachment_ready=true workload_pid=${process.pid()}")
            System
                .getProperty("mazewall.tier-e.attachment-ready-file")
                ?.takeIf { it.isNotBlank() }
                ?.let { path ->
                    Files.writeString(Path.of(path), "workload_pid=${process.pid()}\n")
                }
            targetCpu?.toInt()?.let { cpu ->
                pinTargetToCpu(cpu, process.pid())
            }
            if (coverageDiscovery) {
                val collectorCpu = System.getProperty("mazewall.tier-e.coverage-collector-cpu").toInt()
                val pin = ProcessBuilder("taskset", "-apc", collectorCpu.toString(), ProcessHandle.current().pid().toString())
                    .redirectErrorStream(true)
                    .start()
                val output = pin.inputStream.bufferedReader().readText()
                check(pin.waitFor() == 0) { "collector affinity failed: $output" }
                val targetAffinity = Files
                    .readAllLines(Path.of("/proc/${process.pid()}/status"))
                    .single { it.startsWith("Cpus_allowed_list:") }
                    .substringAfter(':')
                    .trim()
                val collectorAffinity = Files
                    .readAllLines(Path.of("/proc/self/status"))
                    .single { it.startsWith("Cpus_allowed_list:") }
                    .substringAfter(':')
                    .trim()
                check(targetAffinity == args[6] && collectorAffinity == collectorCpu.toString())
                println("tier-e-coverage-affinity: workload=$targetAffinity collector=$collectorAffinity launched_pinned=true")
            }
            if (pairedPreGateAudit || sustainedSharedBenchmark) {
                TierEWorkloadLaunch.verifyRunningTarget(process.pid(), targetCpu)
            }
            val workloadStarted = System.nanoTime()
            coverageStartedNanos = workloadStarted
            Files.writeString(gate, "go")
            while (process.isAlive) {
                if (terminalProfile == null) {
                    collectorLoop.pollOnce()
                }
                if (lifecycleScenario == "detach_while_active" && !lifecycleFaultApplied && Files.exists(lifecycleReady)) {
                    session.detachMarker()
                    collectorLoop.pollOnce()
                    kernelActiveBeforeDetach = session.kernelActiveObservationCount()
                    Files.writeString(lifecycleRelease, "release\n")
                    lifecycleFaultApplied = true
                }
                if (lifecycleScenario == "terminal_while_active" && !lifecycleFaultApplied && Files.exists(lifecycleReady)) {
                    val snapshotDeadline = System.nanoTime() + 10_000_000_000L
                    while ((!Files.exists(definitions) || Files.size(definitions) == 0L) && System.nanoTime() < snapshotDeadline) {
                        Thread.sleep(10)
                    }
                    check(Files.exists(definitions) && Files.size(definitions) > 0L) {
                        "terminal scenario did not receive a live definition snapshot"
                    }
                    collectorLoop.pollOnce()
                    terminalLastMarkerPidTgid = session.lastMarkerPidTgid()
                    terminalProfile = session.finish(definitions, producerClosed = false)
                    Files.writeString(lifecycleRelease, "release\n")
                    lifecycleFaultApplied = true
                }
                if (lifecycleScenario == "exec_transition" && !lifecycleFaultApplied && Files.exists(lifecycleReady)) {
                    val snapshotDeadline = System.nanoTime() + 10_000_000_000L
                    while ((!Files.exists(definitions) || Files.size(definitions) == 0L) && System.nanoTime() < snapshotDeadline) {
                        Thread.sleep(10)
                    }
                    check(Files.exists(definitions) && Files.size(definitions) > 0L) {
                        "exec scenario did not receive a live definition snapshot"
                    }
                    collectorLoop.pollOnce()
                    terminalLastMarkerPidTgid = session.lastMarkerPidTgid()
                    Files.writeString(lifecycleRelease, "release\n")
                    lifecycleFaultApplied = true
                }
                if (!benchmark) {
                    Thread.sleep(5)
                }
            }
            check(process.waitFor() == 0) { "agent workload failed" }
            val rawSysEnterAuditCounts = if (benchmarkRawSysEnterAudit) {
                engine.readRawSysEnterAuditCounts(auditExpectedOpenatFds)
            } else {
                emptyMap()
            }
            val rawSysEnterAuditCpuCounts = if (benchmarkRawSysEnterAudit) {
                engine.readRawSysEnterAuditCpuCounts()
            } else {
                emptyMap()
            }
            val sysEnterProgramExecutionEvidence = engine.readSysEnterProgramExecutionEvidence()
            val recursionMissDelta = recursionBeforeArm?.let { before ->
                TierEProgramMissComparison.compare(before, sysEnterProgramExecutionEvidence).also { delta ->
                    check(delta.main != null && delta.raw != null) { "kernel lost program recursion-miss evidence after the armed interval" }
                }
            }
            val rawAuditArgumentReadFailures = if (benchmarkRawSysEnterAudit) {
                engine.readRawAuditArgumentReadFailureCount()
            } else {
                0L
            }
            val exactAdmissionAuditCounts = if (benchmarkExactAdmissionAudit) {
                engine.readExactAdmissionAuditCounts(auditExpectedOpenatFds)
            } else {
                emptyMap()
            }
            val earlyTargetOpenat = TierEAdmissionAuditSummary.captureEarlyTargetCounts(
                engine,
                pairedEarlyAudit,
            )
            val preGateCounts = if (pairedPreGateAudit) engine.readPreGateAuditCounts(auditExpectedOpenatFds) else emptyMap()
            val preGateFailures = if (pairedPreGateAudit) engine.readPreGateAuditFailures() else emptyMap()
            val sysEnterProgramEvidence = engine.sysEnterProgramEvidence()
            val rawAuditProgramIdentity = engine.rawAuditProgramIdentity()
            val preGateReceipt = if (pairedPreGateAudit) {
                check(
                    sysEnterProgramEvidence.attached &&
                    sysEnterProgramEvidence.backend == effectiveSysEnterAttachmentBackend.name.lowercase() &&
                    rawAuditProgramIdentity?.backend == effectiveSysEnterAttachmentBackend,
                ) {
                    "version-five sidecar requires the exact installed raw and main programs"
                }
                val path = System
                    .getProperty("mazewall.tier-e.pre-gate-evidence-file")
                    ?.takeIf(String::isNotBlank)
                    ?.let(Path::of)
                    ?: error("version-five pre-gate audit requires an owned output artifact path")
                TierEPreGateEvidenceArtifact.write(
                    path = path,
                    targetPid = process.pid().toInt(),
                    expected = auditExpectedOpenatFds,
                    counts = preGateCounts,
                    rawTarget = rawSysEnterAuditCounts.mapValues { (_, count) -> count.openat },
                    mainSubmitted = exactAdmissionAuditCounts.mapValues { (_, count) -> count.submitted },
                    oracleSha256 = requireNotNull(declaredIdReceipt).sha256,
                    mainProgramSha256 = sysEnterProgramEvidence.digest,
                    rawProgramSha256 = requireNotNull(rawAuditProgramIdentity).sha256,
                )
            } else {
                null
            }
            val invocationNativeIds = if (invocationWitness) {
                TierEInvocationFdArtifact.read(requireNotNull(invocationFdPath), auditExpectedOpenatFds, sessionTag)
            } else {
                emptyMap()
            }
            val invocationTokenCounts = if (invocationWitness) engine.readInvocationWitness() else emptyMap()
            val invocationFailures = if (invocationWitness) engine.readInvocationWitnessFailures() else emptyMap()
            val invocationWitnessReceipt = if (invocationWitness) {
                val mainProgram = engine.sysEnterProgramEvidence()
                val auditProgram = requireNotNull(engine.rawAuditProgramIdentity())
                val evidencePath = System
                    .getProperty("mazewall.tier-e.invocation-witness-evidence-file")
                    ?.takeIf(String::isNotBlank)
                    ?.let(Path::of)
                    ?: error("invocation-ID witness requires an owned sidecar path")
                TierEInvocationWitnessEvidenceArtifact.write(
                    path = evidencePath,
                    targetPid = process.pid().toInt(),
                    nativeIds = invocationNativeIds,
                    tokenCounts = invocationTokenCounts,
                    fdCounts = preGateCounts,
                    oracleSha256 = requireNotNull(declaredIdReceipt).sha256,
                    nativeSha256 = TierEPreGateEvidenceArtifact.sha256(requireNotNull(invocationFdPath)),
                    rawProgramSha256 = auditProgram.sha256,
                    mainProgramSha256 = mainProgram.digest,
                    failures = invocationFailures,
                )
            } else {
                null
            }
            val exactAdmissionAuditArgumentReadFailures = if (benchmarkExactAdmissionAudit) {
                engine.readExactAdmissionAuditArgumentReadFailureCount()
            } else {
                0L
            }
            val exactAdmissionAuditLookupFailures = if (benchmarkExactAdmissionAudit) {
                engine.readExactAdmissionAuditLookupFailureCount()
            } else {
                0L
            }
            val rawSysEnterAuditMissing = rawSysEnterAuditCounts.filterValues { count -> count.total != 1L }.keys
            val rawSysEnterAuditObserved = rawSysEnterAuditCounts.values.sumOf { count -> count.total }
            val rawSysEnterAuditPreSessionObserved = rawSysEnterAuditCounts.values.sumOf { count -> count.preSession }
            val rawSysEnterAuditNoSession = rawSysEnterAuditCounts.values.sumOf { count -> count.noSession }
            val rawSysEnterAuditWrongTarget = rawSysEnterAuditCounts.values.sumOf { count -> count.wrongTarget }
            val rawSysEnterAuditNonSingletons = rawSysEnterAuditCounts.filterValues { count -> count.total != 1L }
            val rawSysEnterAuditOpenat2 = rawSysEnterAuditCounts.filterValues { count -> count.openat2 > 0L }
            val rawSysEnterAuditCpuTotal = rawSysEnterAuditCpuCounts.values.sum()
            val attachmentDiagnosticDescriptorComplete =
                configuredAttachmentShape in setOf(
                    TierESysEnterAttachmentShape.MINIMAL_COUNTER_ONLY,
                    TierESysEnterAttachmentShape.MINIMAL_AUDIT_ONLY,
                ) ||
                    rawSysEnterAuditCounts.values.all { it.total == 1L }
            val attachmentDiagnosticComplete = attachmentDiagnostic &&
                rawAuditArgumentReadFailures == 0L &&
                rawSysEnterAuditCpuTotal == expectedOpenatFds.size.toLong() &&
                attachmentDiagnosticDescriptorComplete
            val exactAdmissionAuditMissing = exactAdmissionAuditCounts.filterValues { count -> count.submitted != 1L }
            val exactAdmissionAuditRejections = exactAdmissionAuditCounts.values.sumOf { count -> count.rejected }
            val pairedAuditComplete = earlyTargetOpenat?.let { early ->
                TierEAdmissionAuditSummary.pairedAuditComplete(
                    expected = auditExpectedOpenatFds.size,
                    rawObserved = rawSysEnterAuditObserved,
                    rawMissing = rawSysEnterAuditMissing.size,
                    exactMissing = exactAdmissionAuditMissing.size,
                    rawReadFailures = rawAuditArgumentReadFailures,
                    exactReadFailures = exactAdmissionAuditArgumentReadFailures,
                    early = early,
                )
            } ?: true
            val preGateBoundary = if (pairedPreGateAudit) {
                TierEAdmissionAuditSummary.preGateSummary(
                    auditExpectedOpenatFds,
                    preGateCounts,
                )
            } else {
                "disabled"
            }
            val preGateComplete = !pairedPreGateAudit || (preGateBoundary == "PASS" && preGateFailures.values.all { it == 0L })
            val invocationConservation = if (invocationWitness) {
                TierEInvocationWitnessConservation.evaluate(
                    invocationNativeIds,
                    invocationTokenCounts,
                    preGateCounts,
                    rawSysEnterAuditCounts.mapValues { (_, count) -> count.openat },
                    exactAdmissionAuditCounts.mapValues { (_, count) -> count.submitted },
                    requireNotNull(earlyTargetOpenat),
                    invocationFailures,
                )
            } else {
                null
            }
            val invocationWitnessComplete = invocationConservation?.complete ?: true
            val captureYield = captureYieldPath
                ?.takeIf(Files::exists)
                ?.let(TierECaptureYield::read)
            val terminalStarted = System.nanoTime()
            val lastMarkerPidTgid = terminalLastMarkerPidTgid ?: session.lastMarkerPidTgid()
            // The child has exited successfully, providing the producer-quiescence proof that
            // finish deliberately refuses to infer from an empty final ring drain.
            val producerClosed = terminalProfile == null && lifecycleScenario != "exec_transition"
            val profile = terminalProfile ?: session.finish(definitions, producerClosed = producerClosed)
            if (coverageDiscovery) {
                val expectedCoverage = Files
                    .readAllLines(oracleManifest)
                    .filter { it.startsWith("coverage=") }
                    .map { it.removePrefix("coverage=").split(',') }
                    .filter { it[1].toInt() >= 0 }
                    .associate { it[0].toInt() to it[1].toInt() }
                val coverageObservations = profile.syscalls
                    .asSequence()
                    .filter { it.observation.syscallNumber == SYS_OPENAT && it.observation.args[0].toInt() in expectedCoverage }
                    .map { syscall ->
                        TierECoverageOracle.Observation(
                            operationId = syscall.observation.args[0].toInt(),
                            actualPaths = syscall.stackDefinition
                                ?.frames
                                .orEmpty()
                                .filter { it.className == TierECoveragePaths::class.java.name && it.methodName.matches(Regex("path[0-9]{2}")) }
                                .map { it.methodName.removePrefix("path").toInt() },
                            exact = syscall.resolutionStatus == ResolutionStatus.RESOLVED &&
                                syscall.stackDefinition?.captureQuality == io.mazewall.profiler.jvmtiebpf.attribution.StackCaptureQuality.COMPLETE,
                            // TierEProfilerSession retains first, then acknowledges these exact records.
                            acknowledged = true,
                            elapsedNanos = coverageFirstSeen[expectedCoverage[syscall.observation.args[0].toInt()]]
                                ?: (System.nanoTime() - coverageStartedNanos),
                        )
                    }.asIterable()
                println(
                    "tier-e-coverage: " +
                    TierECoverageOracle
                        .evaluate(expectedCoverage, coverageObservations)
                        .json()
                    .dropLast(1) +
                    ",\"discovery_clock\":\"collector_elapsed_since_workload_gate\"}",
                )
                System.getProperty("mazewall.tier-e.coverage-manifest-output")?.let { target ->
                    Files.copy(oracleManifest, Path.of(target), StandardCopyOption.REPLACE_EXISTING)
                    val stacks = profile.syscalls
                        .filter {
                        it.observation.syscallNumber == SYS_OPENAT &&
                            it.observation.args[0].toInt() in expectedCoverage &&
                            it.resolutionStatus == ResolutionStatus.RESOLVED
                    }.groupBy { expectedCoverage.getValue(it.observation.args[0].toInt()) }
                    val canonical = stacks.entries.sortedBy { it.key }.joinToString(",") { (path, records) ->
                        val definitions = records
                            .map { record ->
                            val definition = requireNotNull(record.stackDefinition)
                            listOf(
                                record.observation.syscallNumber.toString(),
                                record.observation.captureFlags.toString(),
                                definition.captureQuality.name,
                            ) +
                                definition.frames.flatMap { frame ->
                                listOf(
                                    frame.classLoaderIdentity,
                                    frame.className,
                                    frame.methodName,
                                    frame.descriptor,
                                    frame.bytecodeLocation.toString(),
                                    frame.kind.name,
                                )
                            }
                        }.distinct()
                            .sortedBy { it.joinToString(";") }
                            .joinToString(",", "[", "]") { fields ->
                            fields.joinToString(",", "[", "]") { field -> "\"" + TierEMatchedReport.escape(field) + "\"" }
                        }
                        "\"$path\":$definitions"
                    }
                    Files.writeString(Path.of("$target.stacks.json"), "{$canonical}")
                }
            }
            val resolvedInvocationIds = profile.syscalls
                .filter { syscall -> syscall.resolutionStatus == ResolutionStatus.RESOLVED }
                .mapNotNull { syscall -> syscall.observation.invocationId }
                .toSet()
            val captureYieldJoin = captureYield?.let {
                definitions
                    .takeIf(Files::exists)
                    ?.let { definitionFile ->
                        TierECaptureYield.join(
                            it,
                            AgentDefinitionFile.readForInvocations(definitionFile, resolvedInvocationIds).invocations,
                            resolvedInvocationIds,
                        )
                    }
            }
            val terminalNanos = System.nanoTime() - terminalStarted
            val workloadNanos = System.nanoTime() - workloadStarted
            val collectorPhases = session.benchmarkPhaseMetrics()
            val collectorLoopMetrics = collectorLoop.metrics()
            val resolved = profile.syscalls.count { it.resolutionStatus == ResolutionStatus.RESOLVED }
            check(profile.syscalls.all { it.observation.task.tid > 0 }) { "kernel emitted an invalid task identity" }
            val workloadClassName = when {
                commonWorkload -> TierECommonFileWorkload::class.java.name
                writeOracleWorkload -> TierEWriteOracleWorkload::class.java.name
                sharedOpenatOracleWorkload -> TierESharedOpenatOracleWorkload::class.java.name
                else -> "AgentWorkload"
            }
            val wrong = profile.syscalls.count { syscall ->
                syscall.resolutionStatus == ResolutionStatus.RESOLVED &&
                    syscall.stackDefinition?.frames?.none { frame -> frame.className == workloadClassName } != false
            }
            val wronglyAttributedUnlinks = profile.syscalls.count { syscall ->
                syscall.resolutionStatus == ResolutionStatus.RESOLVED &&
                    syscall.observation.syscallNumber == SYS_UNLINK &&
                    syscall.stackDefinition?.frames?.none { frame ->
                        if (commonWorkload) {
                            frame.className == TierECommonFileWorkload::class.java.name && frame.methodName == "run"
                        } else {
                            frame.className == "AgentWorkload" && frame.methodName == "deleteWorkload"
                        }
                    } != false
            }
            val unknown = profile.syscalls.count { it.resolutionStatus == ResolutionStatus.NO_ACTIVE_INVOCATION }
            val unexplainedUnknown = profile.syscalls.count {
                it.resolutionStatus != ResolutionStatus.RESOLVED &&
                    it.resolutionStatus != ResolutionStatus.NO_ACTIVE_INVOCATION
            }
            val workloadResolved = profile.syscalls.count { syscall ->
                syscall.resolutionStatus == ResolutionStatus.RESOLVED &&
                    syscall.stackDefinition?.frames?.any { frame -> frame.className == workloadClassName } == true
            }
            val workloadUnlinksResolved = profile.syscalls.count { syscall ->
                syscall.resolutionStatus == ResolutionStatus.RESOLVED &&
                    syscall.observation.syscallNumber == SYS_UNLINK &&
                    syscall.stackDefinition?.frames?.any { frame ->
                        if (commonWorkload) {
                            frame.className == TierECommonFileWorkload::class.java.name && frame.methodName == "run"
                        } else {
                            frame.className == "AgentWorkload" && frame.methodName == "deleteWorkload"
                        }
                    } == true
            }
            val oracleEnabled = writeOracleWorkload || sharedOpenatOracleWorkload
            val manifestCandidateCounts = if (sharedOpenatOracleWorkload) {
                profile.syscalls
                    .filter { it.observation.syscallNumber == SYS_OPENAT && it.observation.args[0].toInt() in expectedOpenatFds }
                    .groupingBy { it.observation.args[0].toInt() }
                    .eachCount()
            } else {
                emptyMap()
            }
            val operationOracleAvailable = oracleEnabled &&
                (emissionMode != TierEEmissionMode.UNIQUE_STACK_SYSCALL || uniqueEdgeObserverEnabled)
            val oracle = if (operationOracleAvailable) {
                val expected = if (writeOracleWorkload) {
                    TierEWriteOracleWorkload.expectedOperationIds(
                    warmups = args.getOrElse(11) { "3" }.toInt(),
                    batches = args.getOrElse(12) { "10" }.toInt(),
                    iterations = args.getOrElse(5) { "1" }.toInt(),
                )
                } else {
                    expectedOpenatFds
                }
                val argumentIndex = if (writeOracleWorkload) 2 else 0
                val syscallNumber = if (writeOracleWorkload) SYS_WRITE else SYS_OPENAT
                if (emissionMode == TierEEmissionMode.UNIQUE_STACK_SYSCALL) {
                    TierEOperationOracle.evaluateUnique(
                        expected,
                        requireNotNull(uniqueEdgeDecisions)
                            .filter { decision ->
                                decision.syscall.observation.syscallNumber == syscallNumber &&
                                    decision.syscall.observation.args[argumentIndex]
                                        .toInt() in expected
                            }.map { decision ->
                                TierEOperationOracle.UniqueObservation(
                                    operationId = decision.syscall.observation.args[argumentIndex]
                                        .toInt(),
                                    decision = when (decision.kind) {
                                        UniqueEdgeDecision.Kind.CANDIDATE -> TierEOperationOracle.UniqueDecision.CANDIDATE
                                        UniqueEdgeDecision.Kind.ACKNOWLEDGED -> TierEOperationOracle.UniqueDecision.ACKNOWLEDGED
                                        UniqueEdgeDecision.Kind.SUPPRESSED -> TierEOperationOracle.UniqueDecision.SUPPRESSED
                                    },
                                    resolved = decision.syscall.resolutionStatus == ResolutionStatus.RESOLVED,
                                    hasWorkloadStack = decision.syscall.stackDefinition
                                        ?.frames
                                        ?.any { it.className == workloadClassName } == true,
                                    hasInvocationIdentity = decision.syscall.observation.invocationId != null,
                                    hasExecutionIdentity = decision.syscall.executionContext != null,
                                )
                            },
                        profile.syscalls
                            .filter { syscall ->
                                syscall.observation.syscallNumber == syscallNumber &&
                                    syscall.observation.args[argumentIndex].toInt() in expected &&
                                    syscall.resolutionStatus != ResolutionStatus.RESOLVED
                            }.mapTo(mutableSetOf()) { syscall ->
                                syscall.observation.args[argumentIndex].toInt()
                            },
                    )
                } else {
                    TierEOperationOracle.evaluate(
                    expected,
                    profile.syscalls
                        .filter {
                            it.observation.syscallNumber == syscallNumber && it.observation.args[argumentIndex].toInt() in expected
                        }.map { syscall ->
                            TierEOperationOracle.Observation(
                                operationId = syscall.observation.args[argumentIndex].toInt(),
                                resolved = syscall.resolutionStatus == ResolutionStatus.RESOLVED,
                                hasWorkloadStack = syscall.stackDefinition?.frames?.any { it.className == workloadClassName } == true,
                                hasInvocationIdentity = syscall.observation.invocationId != null,
                                hasExecutionIdentity = syscall.executionContext != null,
                                markerLossReason = markerLossReason(syscall.observation.captureFlags),
                            )
                        },
                )
                }
            } else {
                TierEOperationOracle.Report(0, 0, 0, 0, 0)
            }
            if (ringSubmissionMode == TierERingSubmissionMode.BENCHMARK_DISABLED) {
                check(profile.syscalls.isEmpty() && resolved == 0) {
                    "ring submission control unexpectedly retained syscall evidence: ${profile.syscalls.size}"
                }
                check(oracleEnabled && oracle.expected > 0L && oracle.matched == 0L) {
                    "ring submission control did not retain the expected absent-operation control: $oracle"
                }
            }
            // The shared workload declares one delete per batch. This verifies a stable
            // operation count, but path pointers are not copied from the ring record, so it
            // cannot prove a per-operation identity mapping. Keep this explicitly unverified.
            val commonWorkloadRequiresUnlink =
                commonWorkload && System.getProperty(TierECommonFileWorkload.APPLICATION_KIND_PROPERTY) != "loopback_socket"
            val expectedWorkloadUnlinks: Long = if (operationOracleAvailable) {
                oracle.expected
            } else if (commonWorkloadRequiresUnlink && benchmark) {
                args.getOrElse(11) { "3" }.toLong() + args.getOrElse(12) { "10" }.toLong()
            } else if (commonWorkloadRequiresUnlink) {
                1L
            } else {
                0L
            }
            val matchedOperations: Long = if (operationOracleAvailable) oracle.matched else workloadUnlinksResolved.toLong()
            val missingWorkloadUnlinks = if (operationOracleAvailable) oracle.missing else (expectedWorkloadUnlinks - matchedOperations).coerceAtLeast(0L)
            val extraWorkloadUnlinks = (matchedOperations - expectedWorkloadUnlinks).coerceAtLeast(0L)
            val uniqueRepresentativeOracle = operationOracleAvailable && emissionMode == TierEEmissionMode.UNIQUE_STACK_SYSCALL
            val suppressedRepresentatives = if (uniqueRepresentativeOracle) oracle.suppressed else 0L
            val callbackProbeResolved = profile.syscalls.count { syscall ->
                syscall.resolutionStatus == ResolutionStatus.RESOLVED &&
                    syscall.stackDefinition?.frames?.any { frame ->
                        frame.className == TierESharedOpenatOracleWorkload::class.java.name &&
                            frame.methodName == "callbackSuppressionProbe"
                    } == true
            }
            val operationOracleExpectation = if (lifecycleScenario == "detach_while_active") {
                "detached_inactive"
            } else if (lifecycleScenario == "terminal_while_active") {
                "terminal_incomplete"
            } else if (lifecycleScenario == "callback_suppression") {
                "callback_suppressed_outer"
            } else if (lifecycleScenario == "capture_failure") {
                "capture_failure_unknown"
            } else if (uniqueRepresentativeOracle) {
                "unique_representative"
            } else {
                "full_exact"
            }
            val semanticExpectedOperations = when {
                writeOracleWorkload -> TierEWriteOracleWorkload.expectedOperationIds(
                    warmups = args.getOrElse(11) { "3" }.toInt(),
                    batches = args.getOrElse(12) { "10" }.toInt(),
                    iterations = args.getOrElse(5) { "1" }.toInt(),
                )
                sharedOpenatOracleWorkload -> expectedOpenatFds
                else -> emptySet()
            }
            val semanticSyscallNumber = if (writeOracleWorkload) SYS_WRITE else SYS_OPENAT
            val semanticArgumentIndex = if (writeOracleWorkload) 2 else 0
            val semanticRecords =
                if (commonWorkload) {
                    val semanticBindings = semanticBindings(TierECommonFileWorkload.ApplicationKind.fromSystemProperty())
                    profile.syscalls.filter { syscall ->
                        syscall.resolutionStatus == ResolutionStatus.RESOLVED &&
                            syscall.stackDefinition?.frames?.any { frame ->
                                semanticBindings.any { binding ->
                                    binding.matchesFrame(frame.className, frame.methodName, frame.descriptor)
                                }
                            } == true
                    }
                } else {
                    profile.syscalls.filter { syscall ->
                        syscall.resolutionStatus == ResolutionStatus.RESOLVED &&
                            syscall.observation.syscallNumber == semanticSyscallNumber &&
                            syscall.observation.args[semanticArgumentIndex].toInt() in semanticExpectedOperations
                    }
                }
            val semanticStackDigest = semanticStackDigest(semanticRecords)
            val semanticStackComplete =
                if (commonWorkload) {
                    semanticRecords.isNotEmpty() && semanticStackDigest != null
                } else {
                    operationOracleAvailable &&
                        oracle.matched == oracle.expected &&
                        oracle.duplicates == 0L &&
                        oracle.wrong == 0L &&
                        oracle.unclassified == 0L &&
                        semanticRecords.size.toLong() == oracle.expected &&
                        semanticStackDigest != null
                }
            val operationOracleComplete = !operationOracleAvailable ||
                (
                    oracle.matched == oracle.expected &&
                        oracle.missing == 0L &&
                        oracle.unresolved == 0L &&
                        oracle.duplicates == 0L &&
                        oracle.wrong == 0L &&
                        oracle.unclassified == 0L
                    )
            val comparisonVerdict = if (sustainedComparison) {
                TierESustainedComparisonVerdict.evaluate(
                    expected = expectedOpenatFds.size,
                    retainedIds = declaredIdReceipt?.rows,
                    oracleAvailable = operationOracleAvailable,
                    operationOracleComplete = operationOracleComplete,
                    auditsEnabled = benchmarkRawSysEnterAudit || benchmarkExactAdmissionAudit,
                    pairedDiagnosticComplete = pairedAuditComplete && preGateComplete && invocationWitnessComplete,
                )
            } else {
                null
            }
            val effectiveEvidenceComplete = profile.integrity.coverageComplete &&
                operationOracleComplete &&
                pairedAuditComplete &&
                preGateComplete &&
                invocationWitnessComplete &&
                (comparisonVerdict == null || comparisonVerdict.declaredOperations == TierESustainedComparisonVerdict.DeclaredOperations.PASS)
            println(
                "tier-e-kernel-smoke: marker_transport=$markerTransport marker_requested=${requestedMarkerTransport.name.lowercase()} " +
                    "sys_enter_backend_configured=${configuredSysEnterAttachmentBackend.name.lowercase()} " +
                    "sys_enter_backend_effective=${effectiveSysEnterAttachmentBackend.name.lowercase()} " +
                    "sys_enter_attachment_cpus=${sysEnterAttachmentCpus.joinToString(",").ifEmpty { "system-wide" }} " +
                    "kernel_coverage_mode=${sysEnterProgramEvidence.kernelCoverageMode.name.lowercase()} " +
                    "sys_enter_attachment_shape=${configuredAttachmentShape.name.lowercase()} " +
                    "sys_enter_program_instruction_count=${sysEnterProgramEvidence.instructionCount} " +
                    "sys_enter_program_attached=${sysEnterProgramEvidence.attached} " +
                    "sys_enter_program_loaded_backend=${sysEnterProgramEvidence.backend} " +
                    "sys_enter_program_sha256=${sysEnterProgramEvidence.digest} " +
                    "sys_enter_audit_program_instruction_count=${rawAuditProgramIdentity?.instructionCount ?: 0} " +
                    "sys_enter_audit_program_sha256=${rawAuditProgramIdentity?.sha256 ?: "not-attached"} " +
                    "sys_enter_main_program_execution=${sysEnterProgramExecutionEvidence.getValue("main")} " +
                    "sys_enter_audit_program_execution=${sysEnterProgramExecutionEvidence.getValue("audit")} " +
                    "sys_enter_main_recursion_misses_before=${recursionBeforeArm?.getValue("main")?.let { TierEProgramMissComparison.sample(it) } ?: "unavailable"} " +
                    "sys_enter_audit_recursion_misses_before=${recursionBeforeArm?.getValue("audit")?.let { TierEProgramMissComparison.sample(it) } ?: "unavailable"} " +
                    "sys_enter_main_recursion_misses_delta=${recursionMissDelta?.main ?: "unavailable"} " +
                    "sys_enter_audit_recursion_misses_delta=${recursionMissDelta?.raw ?: "unavailable"} " +
                    "invocation_witness_contract_version=${if (invocationWitness) 1 else 0} " +
                    "invocation_witness_evidence_file=${invocationWitnessReceipt?.path ?: "none"} " +
                    "invocation_witness_evidence_rows=${invocationWitnessReceipt?.rows ?: 0} " +
                    "invocation_witness_evidence_sha256=${invocationWitnessReceipt?.sha256 ?: "none"} " +
                    "invocation_witness_native_sha256=${invocationFdPath?.let(TierEPreGateEvidenceArtifact::sha256) ?: "none"} " +
                    "invocation_witness_failure_counts=${invocationFailures.toSortedMap().entries.joinToString(",") { (key, count) -> "$key:$count" }.ifEmpty { "none" }} " +
                    "invocation_witness_map_entries=${invocationTokenCounts.size} " +
                    "invocation_witness_map_raw_total=${invocationTokenCounts.values.sumOf { it.raw }} " +
                    "invocation_witness_map_main_total=${invocationTokenCounts.values.sumOf { it.main }} " +
                    "invocation_witness_ambient_raw=${invocationConservation?.ambientRaw ?: "unavailable"} " +
                    "invocation_witness_ambient_main=${invocationConservation?.ambientMain ?: "unavailable"} " +
                    "invocation_witness_complete=$invocationWitnessComplete " +
                    "sustained_comparison_contract_version=${if (sustainedComparison) 1 else 0} " +
                    "sustained_comparison_declared=${comparisonVerdict?.declaredOperations?.name ?: "DISABLED"} " +
                    "sustained_comparison_diagnostic=${comparisonVerdict?.diagnosticIntegrity?.name ?: "DISABLED"} " +
                    "sustained_comparison_qualification=${comparisonVerdict?.qualification ?: "UNVERIFIED"} " +
                    "sys_enter_program_lookup_helper_calls=${sysEnterProgramEvidence.lookupHelperCalls} " +
                    "sys_enter_program_update_helper_calls=${sysEnterProgramEvidence.updateHelperCalls} " +
                    "marker_fallback=${markerSelection.fallbackReason ?: "none"} markerTransitions=${profile.integrity.reconciliation.markerTransitions} " +
                    "strace_shadow_oracle=${if (straceOutputPath == null) "disabled" else "enabled"} " +
                    "strace_output=${straceOutputPath ?: "none"} " +
                "raw_sys_enter_audit=${if (benchmarkRawSysEnterAudit) "enabled" else "disabled"} " +
                "raw_sys_enter_audit_expected_operations=${rawSysEnterAuditCounts.size} " +
                "raw_sys_enter_audit_population_operations=${expectedOpenatFds.size} " +
                "raw_sys_enter_audit_sampled_operations=${auditExpectedOpenatFds.size} " +
                "raw_sys_enter_audit_sampling=${auditSamplingLabel(expectedOpenatFds, auditExpectedOpenatFds)} " +
                "raw_sys_enter_audit_observed_operations=$rawSysEnterAuditObserved " +
                    "raw_sys_enter_audit_cpu_counts=${rawSysEnterAuditCpuCounts.entries.joinToString(",") { (cpu, count) -> "$cpu:$count" }.ifEmpty { "none" }} " +
                    "raw_sys_enter_audit_cpu_total=$rawSysEnterAuditCpuTotal " +
                    "attachment_diagnostic=$attachmentDiagnostic " +
                    "attachment_diagnostic_descriptor_complete=$attachmentDiagnosticDescriptorComplete " +
                    "attachment_diagnostic_verdict=${if (attachmentDiagnosticComplete) "PASS" else "INCOMPLETE"} " +
                "raw_sys_enter_audit_pre_session_operations=$rawSysEnterAuditPreSessionObserved " +
                "raw_sys_enter_audit_no_session_operations=$rawSysEnterAuditNoSession " +
                "raw_sys_enter_audit_wrong_target_operations=$rawSysEnterAuditWrongTarget " +
                "raw_sys_enter_audit_non_singleton_operations=${rawSysEnterAuditNonSingletons.size} " +
                "raw_sys_enter_audit_openat2_operations=${rawSysEnterAuditOpenat2.size} " +
                "raw_audit_argument_read_failures=$rawAuditArgumentReadFailures " +
                "raw_sys_enter_audit_missing_fd_samples=${rawSysEnterAuditMissing.sorted().take(16).joinToString(",").ifEmpty { "none" }} " +
                "raw_sys_enter_audit_non_singleton_samples=${rawSysEnterAuditNonSingletons.toSortedMap().entries.take(
                    16,
                ).joinToString(",") { (fd, count) -> "$fd:${count.openat}/${count.openat2}" }.ifEmpty { "none" }} " +
                "raw_sys_enter_audit_openat2_samples=${rawSysEnterAuditOpenat2.toSortedMap().entries.take(
                    16,
                ).joinToString(",") { (fd, count) -> "$fd:${count.openat}/${count.openat2}" }.ifEmpty { "none" }} " +
                "exact_admission_audit=${if (benchmarkExactAdmissionAudit) "enabled" else "disabled"} " +
                "${TierEAdmissionAuditSummary.render(
                    benchmarkExactAdmissionAudit,
                    exactAdmissionAuditCounts,
                    earlyTargetOpenat,
                    preGateCounts.takeIf { pairedPreGateAudit },
                    versionFive =
                    pairedPreGateAudit,
                )} " +
                "paired_early_target_audit_verdict=${if (pairedAuditComplete) "PASS" else "INCOMPLETE"} " +
                "declared_ids_evidence_file=${declaredIdReceipt?.path ?: "none"} " +
                "declared_ids_evidence_sha256=${declaredIdReceipt?.sha256 ?: "none"} " +
                "declared_ids_evidence_rows=${declaredIdReceipt?.rows ?: 0} " +
                "pre_gate_audit_boundary=$preGateBoundary " +
                "pre_gate_audit_failure_counts=${preGateFailures.toSortedMap().entries.joinToString(",") { (key, count) -> "$key:$count" }.ifEmpty { "none" }} " +
                "pre_gate_audit_evidence_rows=${preGateReceipt?.rows ?: 0} " +
                "pre_gate_audit_evidence_file=${preGateReceipt?.path ?: "none"} " +
                "pre_gate_audit_evidence_sha256=${preGateReceipt?.sha256 ?: "none"} " +
                "exact_admission_audit_population_operations=${expectedOpenatFds.size} " +
                "exact_admission_audit_sampled_operations=${auditExpectedOpenatFds.size} " +
                "exact_admission_audit_sampling=${auditSamplingLabel(expectedOpenatFds, auditExpectedOpenatFds)} " +
                "exact_admission_audit_handler_entered=${exactAdmissionAuditCounts.values.sumOf { it.handlerEntered }} " +
                "exact_admission_audit_session_matched=${exactAdmissionAuditCounts.values.sumOf { it.sessionMatched }} " +
                "exact_admission_audit_in_flight_admitted=${exactAdmissionAuditCounts.values.sumOf { it.inFlightAdmitted }} " +
                "exact_admission_audit_marker_attached=${exactAdmissionAuditCounts.values.sumOf { it.markerAttached }} " +
                "exact_admission_audit_task_storage_available=${exactAdmissionAuditCounts.values.sumOf { it.taskStorageAvailable }} " +
                "exact_admission_audit_active_invocation=${exactAdmissionAuditCounts.values.sumOf { it.activeInvocation }} " +
                "exact_admission_audit_generation_validated=${exactAdmissionAuditCounts.values.sumOf { it.generationValidated }} " +
                "exact_admission_audit_ring_reserved=${exactAdmissionAuditCounts.values.sumOf { it.ringReserved }} " +
                "exact_admission_audit_submitted=${exactAdmissionAuditCounts.values.sumOf { it.submitted }} " +
                "exact_admission_audit_rejected_operations=$exactAdmissionAuditRejections " +
                "exact_admission_audit_argument_read_failures=$exactAdmissionAuditArgumentReadFailures " +
                "exact_admission_audit_lookup_failures=$exactAdmissionAuditLookupFailures " +
                "exact_admission_audit_non_singleton_operations=${exactAdmissionAuditMissing.size} " +
                "exact_admission_audit_non_singleton_samples=${exactAdmissionAuditMissing.toSortedMap().entries.take(
                    16,
                ).joinToString(",") { (fd, count) -> "$fd:${count.submitted}" }.ifEmpty { "none" }} " +
                "exact_admission_audit_rejection_samples=${exactAdmissionAuditCounts.filterValues { it.rejected > 0L }.toSortedMap().entries.take(
                    16,
                ).joinToString(
                    ",",
                ) { (fd, count) ->
                    "$fd:session_unavailable=${count.sessionUnavailable},wrong_target=${count.wrongTarget},in_flight_unavailable=${count.inFlightUnavailable},detached=${count.markerDetached},no_task=${count.markerStateUnavailable},no_storage=${count.taskStorageUnavailable},inactive=${count.inactiveInvocation},stale_generation=${count.staleMarkerGeneration},ring_reservation_failed=${count.ringReservationFailed}"
                }.ifEmpty { "none" }} " +
                "collector_pid=${ProcessHandle.current().pid()} workload_pid=${process.pid()} " +
                "benchmark_ring_submission=${if (ringSubmissionMode == TierERingSubmissionMode.ENABLED) "enabled" else "disabled"} " +
                "configured_ring_capacity_bytes=${engine.configuredRingCapacityBytes()} " +
                "configured_max_retained_records=$maxRetainedRecords " +
                "benchmark_control_evidence=${if (ringSubmissionMode == TierERingSubmissionMode.ENABLED) "none" else "EXPECTED_INCOMPLETE"} " +
                "lastMarkerPidTgid=${lastMarkerPidTgid.toULong().toString(16)} " +
                "observations=${profile.syscalls.size} resolved=$resolved workload_resolved=$workloadResolved workloadFrames=${workloadResolved > 0} " +
                "workload_unlinks_resolved=$workloadUnlinksResolved unknown_no_active=$unknown " +
                "ambient_inactive=${profile.integrity.ambientInactiveObservations} " +
                "reconciliation_admitted_invocations=${profile.integrity.reconciliation.admittedInvocations} " +
                "reconciliation_exact_invocations=${profile.integrity.reconciliation.exactInvocations} " +
                "reconciliation_failed_invocations=${profile.integrity.reconciliation.failedInvocations} " +
                "reconciliation_kernel_active_observations=${profile.integrity.reconciliation.kernelActiveObservations} " +
                "kernel_active_before_detach=${kernelActiveBeforeDetach ?: -1} " +
                "unknown_other=$unexplainedUnknown wrong=$wrong lost=${profile.integrity.observedLosses} " +
                "kernel_ring_loss=${collectorPhases.kernelRingLosses} retained_result_drops=${collectorPhases.retainedResultDrops} " +
                "pending_observation_budget_drops=${collectorPhases.pendingObservationBudgetDrops} " +
                "pending_observation_queue_drops=${collectorPhases.pendingObservationQueueDrops} " +
                "kernel_exact_admissions=${collectorPhases.kernelExactAdmissions} " +
                "kernel_marker_detached=${collectorPhases.kernelMarkerDetached} " +
                "kernel_task_storage_unavailable=${collectorPhases.kernelTaskStorageUnavailable} " +
                "kernel_stale_marker_generation=${collectorPhases.kernelStaleMarkerGeneration} " +
                "failures=${profile.integrity.attributionFailures} evidence_complete=$effectiveEvidenceComplete " +
                "producer_closed=$producerClosed " +
                "expected_operations=$expectedWorkloadUnlinks matched_operations=$matchedOperations " +
                "missing_operations=$missingWorkloadUnlinks extra_operations=$extraWorkloadUnlinks " +
                "missing_operation_id_samples=${oracle.missingOperationIdSamples.joinToString(",").ifEmpty { "none" }} " +
                "wrong_operation_id_samples=${oracle.wrongOperationIdSamples.joinToString(",").ifEmpty { "none" }} " +
                "marker_loss_reasons=${oracle.markerLossReasons.entries.joinToString(",") { (reason, count) -> "${reason.name.lowercase()}:$count" }.ifEmpty { "none" }} " +
                "candidate_operations=${oracle.candidates} acknowledged_operations=${oracle.acknowledged} " +
                "suppressed_representatives=$suppressedRepresentatives " +
                "callback_probe_resolved=$callbackProbeResolved " +
                "unresolved_operations=${oracle.unresolved} " +
                "duplicate_operations=${oracle.duplicates} wrong_operations=${oracle.wrong} " +
                "unclassified_operations=${oracle.unclassified} operation_oracle_available=$operationOracleAvailable " +
                "operation_oracle_complete=$operationOracleComplete " +
                "unique_edge_observer_enabled=$uniqueEdgeObserverEnabled " +
                "operation_oracle_expectation=$operationOracleExpectation " +
                "profile_semantic_stack_complete=$semanticStackComplete " +
                "profile_semantic_stack_records=${semanticRecords.size} " +
                "profile_semantic_stack_digest=${semanticStackDigest ?: "unavailable"} " +
                "capture_yield_join_available=${captureYieldJoin != null} " +
                "capture_yield_records=${captureYield?.records?.size ?: 0} " +
                "capture_yield_captured=${captureYield?.captured ?: 0} " +
                "capture_yield_capture_failed=${captureYield?.captureFailed ?: 0} " +
                "capture_yield_admission_failed=${captureYield?.admissionFailed ?: 0} " +
                "capture_yield_excluded=${captureYield?.excluded ?: 0} " +
                "capture_yield_exact_joined=${captureYieldJoin?.exactJoined ?: 0} " +
                "capture_yield_missing_definition=${captureYieldJoin?.missingDefinition ?: 0} " +
                "capture_yield_outcome_mismatch=${captureYieldJoin?.outcomeMismatch ?: 0} " +
                "capture_yield_unrecorded_definitions=${captureYieldJoin?.unrecordedDefinitions ?: 0} " +
                "capture_yield_bindings=${captureYieldJoin?.bindings.orEmpty().toSortedMap().entries.joinToString(",") { (binding, yield) ->
                    "$binding:${yield.records}:${yield.exactJoined}:${yield.missingDefinition}:${yield.outcomeMismatch}:" +
                        "${yield.resolvedInvocations}:${yield.resolvedSyscalls}:${yield.capturedWithoutResolvedSyscall}"
                }} " +
                "ring_drain_ns=${collectorPhases.ringDrainNanos} ring_scan_ns=${collectorPhases.ringScanNanos} " +
                    "ring_payload_slice_ns=${collectorPhases.ringPayloadSliceNanos} ring_decode_ns=${collectorPhases.ringDecodeNanos} ring_append_ns=${collectorPhases.ringAppendNanos} " +
                    "ring_consumer_publish_ns=${collectorPhases.ringConsumerPublishNanos} " +
                    "ring_scanned_records=${collectorPhases.ringScannedRecords} ring_ready_records=${collectorPhases.ringReadyRecords} " +
                    "ring_batches=${collectorPhases.ringBatches} ring_max_batch_records=${collectorPhases.ringMaxBatchRecords} " +
                    "records_per_drain_p50_upper=${collectorPhases.ringDrainP50UpperRecords} " +
                    "records_per_drain_p95_upper=${collectorPhases.ringDrainP95UpperRecords} " +
                    "records_per_drain_p99_upper=${collectorPhases.ringDrainP99UpperRecords} " +
                    "ring_reader_initialization_ns=${collectorPhases.ringReaderInitializationNanos} " +
                    "collector_join_ns=${collectorPhases.collectorJoinNanos} " +
                    "allocation_measurement_available=${if (collectorPhases.allocationMeasurementAvailable) 1 else 0} " +
                    "ring_drain_allocated_bytes=${collectorPhases.ringDrainAllocatedBytes} " +
                    "collector_join_allocated_bytes=${collectorPhases.collectorJoinAllocatedBytes} " +
                    "observation_conversion_allocated_bytes=${collectorPhases.observationConversionAllocatedBytes} " +
                    "collector_resolution_allocated_bytes=${collectorPhases.collectorResolutionAllocatedBytes} " +
                    "resolved_evidence_allocated_bytes=${collectorPhases.resolvedEvidenceAllocatedBytes} " +
                    "joiner_enqueue_allocated_bytes=${collectorPhases.joinerEnqueueAllocatedBytes} " +
                    "joiner_take_ready_allocated_bytes=${collectorPhases.joinerTakeReadyAllocatedBytes} " +
                    "unique_edge_gate_allocated_bytes=${collectorPhases.uniqueEdgeGateAllocatedBytes} " +
                    "unique_edge_suppression_diagnostic_allocated_bytes=${collectorPhases.uniqueEdgeSuppressionDiagnosticAllocatedBytes} " +
                    "unique_edge_candidate_ownership_allocated_bytes=${collectorPhases.uniqueEdgeCandidateOwnershipAllocatedBytes} " +
                    "unique_edge_candidate_diagnostic_allocated_bytes=${collectorPhases.uniqueEdgeCandidateDiagnosticAllocatedBytes} " +
                    "batch_freeze_allocated_bytes=${collectorPhases.batchFreezeAllocatedBytes} " +
                "collector_polls=${collectorPhases.polls} " +
                "collector_loop_active_polls=${collectorLoopMetrics.activePolls} " +
                "collector_loop_idle_polls=${collectorLoopMetrics.idlePolls} " +
                "collector_loop_parks=${collectorLoopMetrics.parks} " +
                "collector_loop_parked_ns=${collectorLoopMetrics.parkedNanos} " +
                "collector_loop_max_consecutive_idle_polls=${collectorLoopMetrics.maxConsecutiveIdlePolls} " +
                "collector_readiness_waits=${collectorLoopMetrics.readinessWaits} " +
                "collector_readiness_wakeups=${collectorLoopMetrics.readinessWakeups} " +
                "collector_readiness_timeouts=${collectorLoopMetrics.readinessTimeouts} " +
                "collector_readiness_spurious_wakeups=${collectorLoopMetrics.readinessSpuriousWakeups} " +
                "collector_readiness_waited_ns=${collectorLoopMetrics.readinessWaitedNanos} " +
                "collector_receipt_samples=${collectorLoopMetrics.receiptAge.samples} " +
                "collector_receipt_min_ns=${collectorLoopMetrics.receiptAge.minNanos} " +
                "collector_receipt_mean_ns=${collectorLoopMetrics.receiptAge.meanNanos} " +
                "collector_receipt_max_ns=${collectorLoopMetrics.receiptAge.maxNanos} " +
                "collector_receipt_p50_upper_ns=${collectorLoopMetrics.receiptAge.p50UpperBoundNanos} " +
                "collector_receipt_p95_upper_ns=${collectorLoopMetrics.receiptAge.p95UpperBoundNanos} " +
                "collector_receipt_p99_upper_ns=${collectorLoopMetrics.receiptAge.p99UpperBoundNanos} " +
                "openat_manifest_non_singletons=${manifestCandidateCounts.filterValues { it != 1 }.entries.take(16).joinToString(",") { "${it.key}:${it.value}" }} " +
                "attach_ns=$attachNanos terminal_ns=$terminalNanos workloadNs=$workloadNanos",
            )
            check(
                pairedAuditComplete &&
                preGateComplete &&
                invocationWitnessComplete &&
                (comparisonVerdict == null || comparisonVerdict.declaredOperations == TierESustainedComparisonVerdict.DeclaredOperations.PASS),
            ) {
                "Tier E paired raw/main audit incomplete: raw=$rawSysEnterAuditObserved/${auditExpectedOpenatFds.size} " +
                    "rawMissing=${rawSysEnterAuditMissing.size} exactMissing=${exactAdmissionAuditMissing.size} " +
                    "early=${earlyTargetOpenat ?: "none"} preGate=$preGateBoundary failures=$preGateFailures invocationWitness=$invocationWitnessComplete witnessFailures=$invocationFailures"
            }
            if (lifecycleScenario == "detach_while_active") {
                check(lifecycleFaultApplied) { "native lifecycle barrier was never observed" }
                check(profile.integrity.lifecycleInvalidations > 0L) {
                    "detach scenario did not invalidate the active lifecycle: ${profile.integrity}"
                }
                check(profile.integrity.ambientInactiveObservations > 0L) {
                    "detach scenario produced no explicit inactive observations: ${profile.integrity}"
                }
                check(profile.integrity.reconciliation.admittedInvocations > 0L) {
                    "detach scenario did not admit a native invocation before detachment: ${profile.integrity}"
                }
                val activeBeforeDetach = requireNotNull(kernelActiveBeforeDetach) { "detach scenario missed active-observation snapshot" }
                check(profile.integrity.reconciliation.kernelActiveObservations == activeBeforeDetach) {
                    "detach scenario retained kernel-active observations after detachment: before=$activeBeforeDetach after=${profile.integrity.reconciliation.kernelActiveObservations}"
                }
            } else if (lifecycleScenario == "terminal_while_active") {
                check(lifecycleFaultApplied) { "native terminal barrier was never observed" }
                check(!profile.integrity.coverageComplete) {
                    "terminal shutdown with an active producer was incorrectly complete: ${profile.integrity}"
                }
                check(profile.integrity.lifecycleInvalidations > 0L) {
                    "terminal shutdown with an active producer did not invalidate lifecycle evidence: ${profile.integrity}"
                }
                check(profile.integrity.reconciliation.admittedInvocations > 0L) {
                    "terminal scenario did not retain the active native invocation"
                }
            } else if (lifecycleScenario == "capture_failure") {
                val yield = requireNotNull(captureYield) { "capture failure scenario requires capture-yield evidence" }
                val join = requireNotNull(captureYieldJoin) { "capture failure scenario requires capture-yield join evidence" }
                val failedInvocationIds = yield.records
                    .filter { it.outcome == TierECaptureYield.Outcome.CAPTURE_FAILED }
                    .mapTo(HashSet()) { it.invocationId }
                check(failedInvocationIds.isNotEmpty()) { "native capture failure injection did not fire" }
                check(join.missingDefinition > 0) { "failed capture unexpectedly had an exact invocation definition: $join" }
                check(
                    profile.syscalls.none { syscall ->
                        syscall.resolutionStatus == ResolutionStatus.RESOLVED &&
                            syscall.observation.invocationId?.value in failedInvocationIds
                    },
                ) { "a failed capture invocation was emitted as exact attribution" }
                check(oracle.expected > oracle.matched && oracle.duplicates == 0L && oracle.wrong == 0L && oracle.unclassified == 0L) {
                    "capture failure did not omit its controlled operation from exact attribution: $oracle"
                }
            } else if (lifecycleScenario == "exec_transition") {
                check(lifecycleFaultApplied) { "native exec barrier was never observed" }
                check(!profile.integrity.coverageComplete) {
                    "exec transition incorrectly claimed complete lifecycle evidence: ${profile.integrity}"
                }
                check(profile.integrity.lifecycleInvalidations > 0L) {
                    "exec transition did not invalidate lifecycle evidence: ${profile.integrity}"
                }
                check(profile.integrity.ambientInactiveObservations > 0L) {
                    "post-exec syscalls did not become explicitly inactive: ${profile.integrity}"
                }
                check(profile.syscalls.none { it.resolutionStatus == ResolutionStatus.RESOLVED }) {
                    "post-exec syscall retained exact attribution from the replaced JVM"
                }
            } else if (expectRetentionExhaustion) {
                check(profile.integrity.observedLosses > 0L && !profile.integrity.coverageComplete) {
                    "retention exhaustion must remain explicit incomplete evidence: ${profile.integrity}"
                }
                check(resolved > 0) { "retention exhaustion control did not retain any resolved observations" }
            } else if (!attachmentDiagnostic && !coverageDiscovery) {
                check(profile.integrity.observedLosses == 0L) { "Tier E lost observations: ${profile.integrity}" }
                if (ringSubmissionMode == TierERingSubmissionMode.ENABLED) {
                    check(resolved > 0) { "no syscall received a logical Java stack" }
                } else {
                    check(resolved == 0 && profile.syscalls.isEmpty()) {
                        "ring submission control retained exact observation evidence"
                    }
                }
                if (lifecycleScenario == "callback_suppression") {
                    check(profile.integrity.ambientInactiveObservations > 0L) {
                        "callback probe did not produce an explicit inactive interval: ${profile.integrity}"
                    }
                    check(callbackProbeResolved > 0L) {
                        "callback probe did not establish an independently resolved nested attribution"
                    }
                    check(
                            operationOracleAvailable &&
                            oracle.expected > 0L &&
                            oracle.matched == 0L &&
                            oracle.candidates == 0L &&
                            oracle.acknowledged == 0L &&
                            oracle.suppressed == 0L &&
                            oracle.unresolved == 0L &&
                            (oracle.missing == 0L || oracle.missing == oracle.expected) &&
                            oracle.duplicates == 0L &&
                            oracle.wrong == 0L &&
                            oracle.unclassified == 0L,
                    ) {
                        "callback suppression restored or misclassified an invalidated outer operation: $oracle"
                    }
                }
            }
            check(wrong == 0) { "$wrong syscalls were attributed outside the controlled workload stack" }
            check(wronglyAttributedUnlinks == 0) {
                "$wronglyAttributedUnlinks unlink syscalls were assigned a non-deletion stack"
            }
            if (
                !attachmentDiagnostic &&
                    !coverageDiscovery &&
                    configuredAttachmentShape != TierESysEnterAttachmentShape.DESCRIPTOR_AUDIT_ONLY &&
                    ringSubmissionMode == TierERingSubmissionMode.ENABLED &&
                lifecycleScenario !in setOf("detach_while_active", "callback_suppression", "terminal_while_active", "capture_failure", "exec_transition") &&
                operationOracleAvailable &&
                !expectRetentionExhaustion
            ) {
                val oracleMatchesMode = if (uniqueRepresentativeOracle) {
                    oracle.expected > 0L &&
                        oracle.matched == oracle.expected &&
                        oracle.acknowledged > 0L &&
                        oracle.missing == 0L &&
                        oracle.unresolved == 0L
                } else {
                    oracle.matched == oracle.expected
                }
                check(oracleMatchesMode && oracle.duplicates == 0L && oracle.wrong == 0L && oracle.unclassified == 0L) {
                    "Tier E write oracle mismatch: $oracle"
                }
            }
            if (args.getOrNull(4) == "virtual") {
                val virtualResolved = profile.syscalls.filter { it.resolutionStatus == ResolutionStatus.RESOLVED }
                check(
                    virtualResolved.all { it.observation.captureFlags and 1 != 0 },
                ) {
                    "virtual-thread observations were not marked as virtual"
                }
                check(virtualResolved.all { it.executionContext?.kind == ExecutionKind.VIRTUAL }) {
                    "virtual-thread observations lost their logical execution identity"
                }
                check(profile.integrity.virtualPinnedScopes > 0) {
                    "virtual-thread proxy intervals did not report their pinning cost"
                }
            }
            if (captureYield != null) {
                check(captureYield.records.isNotEmpty()) { "native capture-yield sidecar is empty" }
            }
        } catch (expectedFailure: Exception) {
            process.destroyForcibly()
            System.err.print(expectedFailure.stackTraceToString())
            exitProcess(1)
        } finally {
            strace?.let { tracer ->
                if (tracer.isAlive) tracer.destroy()
                tracer.waitFor(5, TimeUnit.SECONDS)
                if (tracer.isAlive) tracer.destroyForcibly()
            }
            receiptClock?.close()
            session.close()
            child.close()
            oracleRoot?.let { root ->
                @Suppress("IgnoredReturnValue")
                runCatching { deleteTree(root) }
                Unit
            }
            Files.deleteIfExists(gate)
            Files.deleteIfExists(oracleManifest)
            Files.deleteIfExists(lifecycleReady)
            Files.deleteIfExists(lifecycleRelease)
            captureYieldPath?.let(Files::deleteIfExists)
        }
    }

    private fun processEpoch(pid: Long): Long {
        val stat = Files.readString(Path.of("/proc/$pid/stat"))
        return stat.substringAfterLast(") ").split(' ')[19].toLong()
    }

    internal fun captureProfileOption(captureProfile: TierECaptureProfile): String = captureProfile.agentOption?.let { ",$it" }.orEmpty()

    private fun deleteTree(root: Path) {
        Files.walk(root).use { paths ->
            paths.sorted(java.util.Comparator.reverseOrder()).forEach(Files::deleteIfExists)
        }
    }

    private fun pinTargetToCpu(
        cpu: Int,
        pid: Long,
    ) {
        ManagedProcessCapture
            .start(ProcessBuilder("taskset", "-pc", cpu.toString(), pid.toString()).redirectErrorStream(true))
            .use { affinity ->
                val output = affinity.readStdout(Duration.ofSeconds(AFFINITY_TIMEOUT_SECONDS))
                check(affinity.awaitExit(Duration.ofSeconds(AFFINITY_TIMEOUT_SECONDS)) == 0) {
                    "failed to pin target to CPU $cpu: $output"
                }
            }
    }

    /**
     * Hashes normalized decoded frames only after the oracle selected its declared operations.
     * The comparison is deliberately restricted to the workload-owned frame chain. Stack,
     * invocation, class-loader instance IDs, bytecode locations, and JDK implementation frames
     * are not stable across independent JVM compilation histories. Session dictionaries retain
     * the complete exact stack; this benchmark proves that both profiles preserve the declared
     * workload's decoded logical frames for every oracle-selected operation.
     */
    internal fun semanticStackDigest(records: List<io.mazewall.profiler.jvmtiebpf.attribution.ResolvedSyscall>): String? {
        if (records.isEmpty()) return null
        return semanticStackDefinitionDigest(
            records.map { syscall ->
                checkNotNull(syscall.stackDefinition) { "resolved syscall lacks a stack definition" }
            },
        )
    }

    internal fun semanticStackDefinitionDigest(definitions: List<io.mazewall.profiler.jvmtiebpf.attribution.StackDefinition>): String? {
        if (definitions.isEmpty()) return null
        val canonical = definitions
            .map { definition ->
            val workloadFrames = definition.frames.filter { it.className.startsWith("io.mazewall.profiler.jvmtiebpf.stress.") }
            check(workloadFrames.isNotEmpty()) { "oracle-selected syscall lacks a workload-owned frame" }
            buildString {
                appendField(definition.captureQuality.name)
                workloadFrames.forEach { frame ->
                    appendField(frame.className)
                    appendField(frame.methodName)
                    appendField(frame.descriptor)
                    appendField(frame.kind.name)
                }
            }
        }.sorted()
            .joinToString(separator = "\n")
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(canonical.encodeToByteArray()))
    }

    private fun StringBuilder.appendField(value: String) {
        append(value.length).append(':').append(value).append(';')
    }

    private fun markerLossReason(captureFlags: Int): TierEOperationOracle.MarkerLossReason? =
        when {
            captureFlags and SyscallInvocationEvent.FLAG_TASK_STORAGE_UNAVAILABLE != 0 -> TierEOperationOracle.MarkerLossReason.TASK_STORAGE_UNAVAILABLE
            captureFlags and SyscallInvocationEvent.FLAG_MARKER_DETACHED != 0 -> TierEOperationOracle.MarkerLossReason.DETACHED
            captureFlags and SyscallInvocationEvent.FLAG_STALE_MARKER_GENERATION != 0 -> TierEOperationOracle.MarkerLossReason.STALE_GENERATION
            captureFlags and SyscallInvocationEvent.FLAG_INACTIVE_INVOCATION != 0 -> TierEOperationOracle.MarkerLossReason.INACTIVE_INVOCATION
            captureFlags and SyscallInvocationEvent.FLAG_MARKER_STATE_UNAVAILABLE != 0 -> TierEOperationOracle.MarkerLossReason.MARKER_STATE_UNAVAILABLE
            else -> null
        }

    internal fun boundedAuditSample(
        descriptors: Set<Int>,
        limit: Int = TierEbpfEngine.BENCHMARK_AUDIT_MAX_DESCRIPTORS,
    ): Set<Int> {
        require(limit > 0) { "audit sample limit must be positive" }
        if (descriptors.size <= limit) return descriptors
        val sorted = descriptors.sorted()
        return buildSet(limit) {
            repeat(limit) { index ->
                add(sorted[(index.toLong() * sorted.size / limit).toInt()])
            }
        }
    }

    internal fun sysEnterAttachmentBackend(value: String): TierESysEnterAttachmentBackend =
        when (value) {
            "auto" -> TierESysEnterAttachmentBackend.AUTO
            "direct-raw-tracepoint" -> TierESysEnterAttachmentBackend.DIRECT_RAW_TRACEPOINT
            "perf-tracepoint-compat" -> TierESysEnterAttachmentBackend.PERF_TRACEPOINT_COMPAT
            else -> error("unknown Tier E sys_enter attachment backend: $value")
        }

    internal fun kernelCoverageMode(value: String): TierEKernelCoverageMode =
        when (value) {
            "none" -> TierEKernelCoverageMode.NONE
            "diagnostic-lookup" -> TierEKernelCoverageMode.DIAGNOSTIC_LOOKUP
            "diagnostic-update" -> TierEKernelCoverageMode.DIAGNOSTIC_UPDATE
            else -> error("unknown Tier E kernel coverage mode: $value")
        }

    internal fun sysEnterAttachmentShape(value: String): TierESysEnterAttachmentShape =
        when (value) {
            "main-plus-audit" -> TierESysEnterAttachmentShape.MAIN_PLUS_AUDIT
            "descriptor-audit-only" -> TierESysEnterAttachmentShape.DESCRIPTOR_AUDIT_ONLY
            "minimal-audit-only" -> TierESysEnterAttachmentShape.MINIMAL_AUDIT_ONLY
            "minimal-counter-only" -> TierESysEnterAttachmentShape.MINIMAL_COUNTER_ONLY
            else -> error("unknown Tier E sys_enter attachment shape: $value")
        }

    private fun auditSamplingLabel(
        population: Set<Int>,
        sample: Set<Int>,
    ): String = if (population.size == sample.size) "full" else "deterministic_uniform"

    private fun semanticBindings(applicationKind: TierECommonFileWorkload.ApplicationKind): List<TierECaptureBinding> =
        when (applicationKind) {
            TierECommonFileWorkload.ApplicationKind.FILESYSTEM_METADATA -> TierECaptureProfilePreset.FILESYSTEM_METADATA.profile.bindings
            TierECommonFileWorkload.ApplicationKind.BUFFERED_FILE_IO -> listOf(
                TierECaptureBinding.UNIX_OPEN0,
                TierECaptureBinding.UNIX_OPENAT0,
                TierECaptureBinding.UNIX_CLOSE0,
                TierECaptureBinding.UNIX_UNLINK0,
                TierECaptureBinding.FILE_READ0,
                TierECaptureBinding.FILE_WRITE0,
                TierECaptureBinding.FILE_CLOSE_INT_FD,
            )
            TierECommonFileWorkload.ApplicationKind.LOOPBACK_SOCKET -> TierECaptureProfilePreset.NETWORK_IO.profile.bindings
        }

    private const val AFFINITY_TIMEOUT_SECONDS = 10L
    private const val SYS_UNLINK: Int = 87
    private const val SYS_WRITE: Int = 1
    private const val SYS_OPENAT: Int = 257
}
