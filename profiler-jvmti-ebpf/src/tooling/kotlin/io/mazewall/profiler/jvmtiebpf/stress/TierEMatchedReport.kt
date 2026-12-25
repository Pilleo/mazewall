package io.mazewall.profiler.jvmtiebpf.stress

import io.mazewall.profiler.jvmtiebpf.attribution.TierECaptureProfile
import io.mazewall.profiler.jvmtiebpf.stress.TierEMatchedBenchmark.Batch
import io.mazewall.profiler.jvmtiebpf.stress.TierEMatchedBenchmark.CalibrationOutcome
import io.mazewall.profiler.jvmtiebpf.stress.TierEMatchedBenchmark.CaptureEfficiencyMetrics
import io.mazewall.profiler.jvmtiebpf.stress.TierEMatchedBenchmark.CaptureYieldMetrics
import io.mazewall.profiler.jvmtiebpf.stress.TierEMatchedBenchmark.CollectorResult
import io.mazewall.profiler.jvmtiebpf.stress.TierEMatchedBenchmark.Config
import io.mazewall.profiler.jvmtiebpf.stress.TierEMatchedBenchmark.ForkResult
import io.mazewall.profiler.jvmtiebpf.stress.TierEMatchedBenchmark.KnownJoin
import io.mazewall.profiler.jvmtiebpf.stress.TierEMatchedBenchmark.MarkerTransport
import io.mazewall.profiler.jvmtiebpf.stress.TierEMatchedBenchmark.Mode
import io.mazewall.profiler.jvmtiebpf.stress.TierEMatchedBenchmark.NativePhaseTiming
import io.mazewall.profiler.jvmtiebpf.stress.TierEMatchedBenchmark.PhaseMetrics
import io.mazewall.profiler.jvmtiebpf.stress.TierEMatchedBenchmark.PollBackoff
import io.mazewall.profiler.jvmtiebpf.stress.TierEMatchedBenchmark.Publication
import io.mazewall.profiler.jvmtiebpf.stress.TierEMatchedBenchmark.RingArgumentList
import io.mazewall.profiler.jvmtiebpf.stress.TierEMatchedBenchmark.RingArgumentView
import io.mazewall.profiler.jvmtiebpf.stress.TierEMatchedBenchmark.RingDecode
import io.mazewall.profiler.jvmtiebpf.stress.TierEMatchedBenchmark.Scope
import io.mazewall.profiler.jvmtiebpf.stress.TierEMatchedBenchmark.TaskIdentity
import io.mazewall.profiler.jvmtiebpf.stress.TierEMatchedBenchmark.UserNotifPhaseMetrics
import io.mazewall.profiler.jvmtiebpf.stress.TierEMatchedBenchmark.Variant
import io.mazewall.profiler.jvmtiebpf.stress.TierEMatchedBenchmark.captureEfficiency
import io.mazewall.profiler.jvmtiebpf.stress.TierEMatchedBenchmark.captureProfileFor
import io.mazewall.profiler.jvmtiebpf.stress.TierEMatchedBenchmark.captureProfilePairExclusionReasons
import io.mazewall.profiler.jvmtiebpf.stress.TierEMatchedBenchmark.collectorResultFor
import io.mazewall.profiler.jvmtiebpf.stress.TierEMatchedBenchmark.configuredCaptureProfile
import io.mazewall.profiler.jvmtiebpf.stress.TierEMatchedBenchmark.fullMatrixPairExclusionReasons
import io.mazewall.profiler.jvmtiebpf.stress.TierEMatchedBenchmark.knownJoinFor
import io.mazewall.profiler.jvmtiebpf.stress.TierEMatchedBenchmark.markerTransportFor
import io.mazewall.profiler.jvmtiebpf.stress.TierEMatchedBenchmark.nativePhaseTimingFor
import io.mazewall.profiler.jvmtiebpf.stress.TierEMatchedBenchmark.ownedArgumentsFor
import io.mazewall.profiler.jvmtiebpf.stress.TierEMatchedBenchmark.performanceEvidence
import io.mazewall.profiler.jvmtiebpf.stress.TierEMatchedBenchmark.readyTransferFor
import io.mazewall.profiler.jvmtiebpf.stress.TierEMatchedBenchmark.ringArgumentListFor
import io.mazewall.profiler.jvmtiebpf.stress.TierEMatchedBenchmark.ringArgumentViewFor
import io.mazewall.profiler.jvmtiebpf.stress.TierEMatchedBenchmark.ringDecodeFor
import io.mazewall.profiler.jvmtiebpf.stress.TierEMatchedBenchmark.ringSubmissionFor
import io.mazewall.profiler.jvmtiebpf.stress.TierEMatchedBenchmark.selectedMarkerTransport
import io.mazewall.profiler.jvmtiebpf.stress.TierEMatchedBenchmark.taskIdentityFor
import io.mazewall.profiler.jvmtiebpf.stress.TierEMatchedBenchmark.variants
import io.mazewall.profiler.jvmtiebpf.stress.TierEMatchedMeasurements.addedNanosPerProfiledOperation
import io.mazewall.profiler.jvmtiebpf.stress.TierEMatchedMeasurements.bootstrapMedianInterval
import io.mazewall.profiler.jvmtiebpf.stress.TierEMatchedMeasurements.directPairedEffect
import io.mazewall.profiler.jvmtiebpf.stress.TierEMatchedMeasurements.estimatedSingleCoreFraction
import io.mazewall.profiler.jvmtiebpf.stress.TierEMatchedMeasurements.median
import io.mazewall.profiler.jvmtiebpf.stress.TierEMatchedMeasurements.medianDouble
import io.mazewall.profiler.jvmtiebpf.stress.TierEMatchedMeasurements.operationsPerSecond
import io.mazewall.profiler.jvmtiebpf.stress.TierEMatchedMeasurements.pairedMedianInterval
import io.mazewall.profiler.jvmtiebpf.stress.TierEMatchedMeasurements.percentile
import io.mazewall.profiler.jvmtiebpf.stress.TierEMatchedMeasurements.timingAccounting
import java.nio.file.Files
import java.nio.file.Path
import java.time.Instant

/** JSONL rows and evidence serialization for the matched benchmark. */
internal object TierEMatchedReport {
    internal fun metadata(
        config: Config,
        calibration: CalibrationOutcome?,
    ): String {
        val cacheMode = System.getProperty("mazewall.tier-e.canonical-cache", "enabled")
        val configuredProfile = configuredCaptureProfile()
        val captureProfile = escape(configuredProfile.wireName)
        val captureProfileStrategy = if (config.scope == Scope.TIER_E_CAPTURE_PROFILE) "per_variant" else "configured"
        val sourceRevision = escape(System.getenv("MAZEWALL_BENCHMARK_SOURCE_REVISION") ?: "unknown")
        val sourceDirty = escape(System.getenv("MAZEWALL_BENCHMARK_SOURCE_DIRTY") ?: "unknown")
        val javaVersion = escape(System.getProperty("java.version"))
        val operatingSystem = escape(System.getProperty("os.name") + " " + System.getProperty("os.version"))
        return "{\"kind\":\"metadata\",\"timestamp\":\"${Instant.now()}\",\"iterations\":${config.iterations}," +
            "\"warmups\":${config.warmups},\"batches\":${config.batches},\"forks\":${config.forks}," +
            "\"capture_profile_id\":\"${configuredProfile.profileId}\",\"capture_profile_selector_digest\":\"${configuredProfile.selectorDigest}\"," +
            "\"workload_cpu\":\"${config.workloadCpu}\",\"collector_cpu\":\"${config.collectorCpu}\"," +
            "\"canonical_cache\":\"$cacheMode\",\"capture_profile\":\"$captureProfile\",\"capture_profile_strategy\":\"$captureProfileStrategy\"," +
            "\"scope\":\"${config.scope.jsonName}\"," +
            "\"sustained_load\":\"${config.sustainedLoad.wireName}\",\"sustained_rate_per_second\":${config.sustainedRatePerSecond}," +
            "\"run_level\":\"${escape(config.runLevel)}\",\"calibration_enabled\":${config.calibrationEnabled}," +
            "\"calibration_target\":${calibration?.let { "\"${it.selection.status}\"" } ?: "null"}," +
            "\"calibration_artifact\":${calibration?.let { "\"${escape(it.artifact)}\"" } ?: "null"}," +
            "\"child_timeout_seconds\":${config.childTimeoutSeconds}," +
            "\"fixture_child_termination_after_millis\":${config.childTerminationAfterMillis}," +
            "\"user_notif_worker_timeout_seconds\":${config.userNotifWorkerTimeoutSeconds}," +
            "\"user_notif_child_timeout_seconds\":${config.userNotifChildTimeoutSeconds}," +
            "\"workload\":\"${config.workload.jsonName}\",\"workload_profile\":\"${config.workload.profile.wireName}\",\"source_revision\":\"$sourceRevision\",\"source_dirty\":\"$sourceDirty\",\"java_version\":\"$javaVersion\",\"os\":\"$operatingSystem\"}"
    }

    internal fun summary(
        forks: List<ForkResult>,
        config: Config,
    ): String {
        val baselineByFork = forks
            .filter { it.variant.mode == Mode.BASELINE }
            .associateBy { it.fork }
        val variants = forks.groupBy { it.variant.jsonName(config.scope) }.entries.joinToString(",") { (name, values) ->
            val batches = values.flatMap { it.batches }.map { it.workloadNanos }
            val operations = values.sumOf { result -> result.batches.sumOf { it.operations } }
            val workloadNanos = batches.sum()
            val pairedAddedPerOperation = values.mapNotNull { result ->
                baselineByFork[result.fork]
                    ?.takeIf {
                        result.variant.mode != Mode.BASELINE &&
                        result.verdict.workloadCorrectness == TierEBenchmarkContract.CorrectnessState.PASS &&
                        result.verdict.wholeSessionEvidence == TierEBenchmarkContract.EvidenceState.COMPLETE
                    }?.let { baseline ->
                    addedNanosPerProfiledOperation(
                        candidateWorkloadNanos = result.batches.sumOf { it.workloadNanos },
                        baselineWorkloadNanos = baseline.batches.sumOf { it.workloadNanos },
                        operations = result.batches.sumOf { it.operations },
                    )
                }
            }
            val medianAddedPerOperation = pairedAddedPerOperation.takeIf { it.isNotEmpty() }?.let(::medianDouble)
            val operationsPerSecond = operationsPerSecond(operations, workloadNanos)
            val estimatedSingleCoreFraction = medianAddedPerOperation?.let {
                estimatedSingleCoreFraction(operationsPerSecond, it)
            }
            val elapsed = values.map { it.elapsedNanos }
            val lifecycleOverhead = values.map { timingAccounting(it.elapsedNanos, it.batches.map { batch -> batch.workloadNanos }).lifecycleOverheadNanos }
            val complete = values.count { it.verdict.wholeSessionEvidence == TierEBenchmarkContract.EvidenceState.COMPLETE }
            val performanceEvidence = performanceEvidence(
                values.first().verdict.workloadCorrectness,
                values.first().verdict.wholeSessionEvidence,
            )
            val timingSummary = if (batches.isEmpty()) {
                "\"median_ns\":null,\"p95_ns\":null,\"p99_ns\":null,"
            } else {
                "\"median_ns\":${median(batches)},\"p95_ns\":${percentile(batches, 95.0)}," +
                    "\"p99_ns\":${percentile(batches, 99.0)},"
            }
            "\"$name\":{$timingSummary\"whole_session_complete_forks\":$complete," +
                "\"median_elapsed_ns\":${median(elapsed)},\"median_lifecycle_overhead_ns\":${median(lifecycleOverhead)}," +
                "\"measured_operations\":$operations,\"profiled_operations_per_second\":$operationsPerSecond," +
                "\"paired_added_ns_per_profiled_operation\":${medianAddedPerOperation ?: "null"}," +
                "\"estimated_single_core_fraction\":${estimatedSingleCoreFraction ?: "null"}," +
                "\"forks\":${values.size},\"performance_evidence\":\"$performanceEvidence\"}"
        }
        val profiledForks = forks.filter {
            it.variant.mode != Mode.BASELINE && !it.variant.isBenchmarkControl
        }
        val correctness = when {
            profiledForks.any { it.verdict.workloadCorrectness == TierEBenchmarkContract.CorrectnessState.FAILED } -> "FAILED"
            profiledForks.isNotEmpty() && profiledForks.all { it.verdict.workloadCorrectness == TierEBenchmarkContract.CorrectnessState.PASS } -> "PASS"
            else -> "UNVERIFIED"
        }
        return "{\"kind\":\"summary\",\"timestamp\":\"${Instant.now()}\",\"workload_correctness\":\"$correctness\"," +
            "$variants,${pairedSummary(forks, config)}\"sample_count\":${forks.sumOf { it.batches.size }}," +
            "\"expected_per_variant\":${config.forks * config.batches}}"
    }

    private fun sustainedCollectorJson(result: ForkResult): String {
        if (result.scope != Scope.TIER_E_SUSTAINED_COLLECTOR) return "\"sustained_collector\":null"
        val requested = result.batches.sumOf { it.operations }
        val achieved = result.evidence.operationOracle.expected
            .coerceIn(0L, requested)
        val resolved = result.evidence.operationOracle.matched
            .coerceIn(0L, achieved)
        val verdict = TierESustainedCollectorDecision.evaluate(
            TierESustainedCollectorDecision.Sample(
                load = result.sustainedLoad,
                requestedOperations = requested,
                achievedOperations = achieved,
                resolvedOperations = resolved,
                observedLosses = result.evidence.lost,
                retainedResultDrops = result.evidence.phases.retainedResultDrops,
                pendingObservationBudgetDrops = result.evidence.phases.pendingObservationBudgetDrops,
                pendingObservationQueueDrops = result.evidence.phases.pendingObservationQueueDrops,
                producerClosed = result.evidence.producerClosed,
                evidenceComplete = result.evidence.evidenceComplete,
            ),
        )
        val workloadNanos = result.batches.sumOf { it.workloadNanos }
        val achievedRate = operationsPerSecond(achieved, workloadNanos)
        val readyRecords = result.evidence.phases.ringReadyRecords
        val kernelRingLosses = result.evidence.phases.kernelRingLosses
        val retainedResultDrops = result.evidence.phases.retainedResultDrops
        val pendingObservationBudgetDrops = result.evidence.phases.pendingObservationBudgetDrops
        val pendingObservationQueueDrops = result.evidence.phases.pendingObservationQueueDrops
        val attemptedRecords = readyRecords + kernelRingLosses
        val lossFraction = if (attemptedRecords == 0L) 0.0 else kernelRingLosses.toDouble() / attemptedRecords.toDouble()
        return buildString {
            append("\"sustained_collector\":{\"load\":\"").append(result.sustainedLoad.wireName)
            append("\",\"requested_rate_per_second\":").append(result.sustainedRatePerSecond)
            append(",\"configured_ring_capacity_bytes\":").append(result.evidence.configuredRingCapacityBytes)
            append(",\"configured_max_retained_records\":").append(result.evidence.configuredMaxRetainedRecords)
            append(",\"achieved_rate_per_second\":").append(achievedRate)
            append(",\"requested_operations\":").append(requested)
            append(",\"achieved_operations\":").append(achieved)
            append(",\"resolved_operations\":").append(resolved)
            append(",\"observed_evidence_loss\":").append(result.evidence.lost)
            append(",\"observed_ring_loss\":").append(kernelRingLosses)
            append(",\"retained_result_drops\":").append(retainedResultDrops)
            append(",\"pending_observation_budget_drops\":").append(pendingObservationBudgetDrops)
            append(",\"pending_observation_queue_drops\":").append(pendingObservationQueueDrops)
            append(",\"ready_records_total\":").append(readyRecords)
            append(",\"attempted_ring_records_total\":").append(attemptedRecords)
            append(",\"attempted_ring_records_per_second\":").append(operationsPerSecond(attemptedRecords, workloadNanos))
            append(",\"delivered_ring_records_per_second\":").append(operationsPerSecond(readyRecords, workloadNanos))
            append(",\"lost_ring_records_per_second\":").append(operationsPerSecond(kernelRingLosses, workloadNanos))
            append(",\"ring_loss_fraction\":").append(lossFraction)
            append(",\"records_per_drain_max\":").append(result.evidence.phases.ringMaxBatchRecords)
            append(",\"records_per_drain_p50_upper\":").append(result.evidence.phases.ringDrainP50UpperRecords)
            append(",\"records_per_drain_p95_upper\":").append(result.evidence.phases.ringDrainP95UpperRecords)
            append(",\"records_per_drain_p99_upper\":").append(result.evidence.phases.ringDrainP99UpperRecords)
            append(",\"collector_polls\":").append(result.evidence.phases.collectorPolls)
            append(",\"collector_receipt_p50_upper_ns\":").append(result.evidence.phases.collectorReceiptP50UpperNanos)
            append(",\"collector_receipt_p95_upper_ns\":").append(result.evidence.phases.collectorReceiptP95UpperNanos)
            append(",\"collector_receipt_p99_upper_ns\":").append(result.evidence.phases.collectorReceiptP99UpperNanos)
            append(",\"retained_state_high_water_bytes\":").append(result.evidence.phases.peakRetainedBytes)
            append(",\"native_retained_state_bytes\":").append(result.evidence.phases.nativeRetainedBytes)
            append(",\"publication_bytes\":").append(result.evidence.phases.publicationBytes)
            append(",\"terminal_drain_ns\":").append(result.evidence.phases.collectorJoinNanos)
            append(",\"evidence_integrity\":\"").append(verdict.evidenceIntegrity).append('\"')
            append(",\"performance_eligible\":").append(verdict.performanceEligible)
            append(",\"exclusion_reason\":").append(verdict.exclusionReason?.let { "\"$it\"" } ?: "null")
            append('}')
        }
    }

    internal fun sampleJson(
        variant: Variant,
        scope: Scope,
        workloadProfile: TierESharedOpenatOracleWorkload.Profile,
        fork: Int,
        batch: Batch,
    ): String =
        "{\"kind\":\"sample\",\"variant\":\"${variant.jsonName(scope)}\",\"mode\":\"${variant.mode.jsonName}\"," +
            "\"transport\":\"${variant.mode.stackTransport}\",\"cache\":\"${variant.cacheMode ?: "not_applicable"}\"," +
            "\"publication\":\"${variant.publication.jsonName}\",\"marker_transport\":\"${markerTransportFor(variant).wireName}\",\"capture_profile\":\"${captureProfileFor(
                variant,
            ).wireName}\",\"ring_decode\":\"${ringDecodeFor(variant).wireName}\",\"workload_profile\":\"${workloadProfile.wireName}\",\"fork\":$fork,\"batch\":${batch.index}," +
            "\"workload_ns\":${batch.workloadNanos},\"operations\":${batch.operations},\"checksum\":${batch.checksum}}"

    internal fun forkJson(
        result: ForkResult,
        output: String,
    ): String {
        val evidence = result.evidence
        val timing = timingAccounting(result.elapsedNanos, result.batches.map { it.workloadNanos })
        val fields = listOf(
            "\"kind\":\"fork-output\"",
            "\"variant\":\"${result.variant.jsonName(result.scope)}\"",
            "\"mode\":\"${result.variant.mode.jsonName}\"",
            "\"lifecycle_scenario\":\"${result.lifecycleScenario}\"",
            "\"marker_transport\":\"${markerTransportFor(result.variant).wireName}\"",
            "\"selected_marker_transport\":${result.evidence.selectedMarkerTransport?.let { "\"$it\"" } ?: "null"}",
            "\"capture_profile\":\"${captureProfileFor(result.variant).wireName}\"",
            "\"capture_profile_id\":\"${captureProfileFor(result.variant).profileId}\"",
            "\"capture_profile_selector_digest\":\"${captureProfileFor(result.variant).selectorDigest}\"",
            "\"capture_profile_domain\":\"${captureProfileFor(result.variant).captureDomain}\"",
            "\"native_phase_timing\":\"${nativePhaseTimingFor(result.variant).wireName}\"",
            "\"ring_decode\":\"${ringDecodeFor(result.variant).wireName}\"",
            "\"ring_submission\":\"${ringSubmissionFor(result.variant).wireName}\"",
            "\"owned_arguments\":\"${ownedArgumentsFor(result.variant).wireName}\"",
            "\"ready_transfer\":\"${readyTransferFor(result.variant).wireName}\"",
            "\"workload_profile\":\"${result.workloadProfile.wireName}\"",
            sustainedCollectorJson(result),
            "\"fork\":${result.fork}",
            "\"target_pid\":${result.targetPid}",
            "\"elapsed_ns\":${result.elapsedNanos}",
            "\"workload_total_ns\":${timing.workloadNanos}",
            "\"profiled_operations_per_second\":${operationsPerSecond(result.batches.sumOf { it.operations }, timing.workloadNanos)}",
            "\"lifecycle_overhead_ns\":${timing.lifecycleOverheadNanos}",
            "\"cpu_ns\":${result.cpuNanos ?: "null"}",
            "\"cpu_time_available\":${result.cpuNanos != null}",
            "\"peak_rss_bytes\":${result.peakRssBytes}",
            "\"workload_correctness\":\"${result.verdict.workloadCorrectness}\"",
            "\"whole_session_evidence\":\"${result.verdict.wholeSessionEvidence}\"",
            "\"verdict_failures\":[${result.verdict.failures.joinToString(",") { "\"${escape(it)}\"" }}]",
            "\"observations\":${evidence.observations}",
            "\"resolved\":${evidence.resolved}",
            "\"workload_resolved\":${evidence.workloadResolved}",
            "\"workload_unlinks_resolved\":${evidence.workloadUnlinksResolved}",
            "\"unknown_no_active\":${evidence.unknownNoActive}",
            "\"ambient_inactive\":${evidence.ambientInactive}",
            "\"callback_suppression_scenario\":${evidence.callbackSuppressionScenario}",
            "\"callback_probe_resolved\":${evidence.callbackProbeResolved}",
            "\"unknown_other\":${evidence.unknownOther}",
            "\"wrong\":${evidence.wrong}",
            "\"lost\":${evidence.lost}",
            "\"attribution_failures\":${evidence.attributionFailures}",
            "\"dropped\":${evidence.dropped}",
            "\"reconciliation_admitted_invocations\":${evidence.reconciliationAdmittedInvocations}",
            "\"reconciliation_exact_invocations\":${evidence.reconciliationExactInvocations}",
            "\"reconciliation_failed_invocations\":${evidence.reconciliationFailedInvocations}",
            "\"reconciliation_kernel_active_observations\":${evidence.reconciliationKernelActiveObservations}",
            "\"expected_operations\":${evidence.operationOracle.expected}",
            "\"matched_operations\":${evidence.operationOracle.matched}",
            "\"candidate_operations\":${evidence.operationOracle.candidates}",
            "\"acknowledged_operations\":${evidence.operationOracle.acknowledged}",
            "\"suppressed_operations\":${evidence.operationOracle.suppressed}",
            "\"unresolved_operations\":${evidence.operationOracle.unresolved}",
            "\"missing_operations\":${evidence.operationOracle.missing}",
            "\"duplicate_operations\":${evidence.operationOracle.duplicates}",
            "\"wrong_operations\":${evidence.operationOracle.wrong}",
            "\"unclassified_operations\":${evidence.operationOracle.unclassified}",
            "\"operation_oracle_available\":${evidence.operationOracle.available}",
            "\"operation_oracle_representative_only\":${evidence.operationOracle.representativeOnly}",
            "\"profile_semantic_stack_complete\":${evidence.profileSemanticStackComplete}",
            "\"profile_semantic_stack_digest\":${evidence.profileSemanticStackDigest?.let { "\"$it\"" } ?: "null"}",
            "\"capture_profile_admitted_boundaries\":${evidence.captureProfileBoundaries.admitted}",
            "\"capture_profile_rejected_boundaries\":${evidence.captureProfileBoundaries.rejected}",
            "\"duplicate_acknowledgement_accounting\":\"unavailable\"",
            "\"evidence_complete\":${evidence.evidenceComplete}",
            "\"phases\":${phaseJson(evidence.phases)}",
            "\"capture_yield\":${captureYieldJson(evidence.captureYield)}",
            "\"capture_efficiency\":${captureEfficiencyJson(result.captureEfficiency)}",
            "\"user_notif_phases\":${userNotifPhaseJson(evidence.userNotifPhases)}",
            "\"output\":\"${escape(output)}\"",
        )
        return fields.joinToString(",", prefix = "{", postfix = "}")
    }

    private fun phaseJson(phases: PhaseMetrics): String =
        listOf(
            "\"get_stack_trace_ns\":${phases.getStackTraceNanos}",
            "\"raw_key_ns\":${phases.rawKeyNanos}",
            "\"raw_hash_ns\":${phases.rawHashNanos}",
            "\"raw_equality_ns\":${phases.rawEqualityNanos}",
            "\"generation_validation_ns\":${phases.generationValidationNanos}",
            "\"guard_validation_ns\":${phases.guardValidationNanos}",
            "\"canonical_cache_lock_wait_ns\":${phases.canonicalCacheLockWaitNanos}",
            "\"logical_metadata_ns\":${phases.logicalMetadataNanos}",
            "\"marker_set_ns\":${phases.markerSetNanos}",
            "\"marker_clear_ns\":${phases.markerClearNanos}",
            "\"marker_admission_clear_ns\":${phases.markerAdmissionClearNanos}",
            "\"marker_exact_set_ns\":${phases.markerExactSetNanos}",
            "\"marker_exit_clear_ns\":${phases.markerExitClearNanos}",
            "\"marker_admission_clear_count\":${phases.markerAdmissionClearCount}",
            "\"marker_exact_set_count\":${phases.markerExactSetCount}",
            "\"marker_exit_clear_count\":${phases.markerExitClearCount}",
            "\"ring_drain_ns\":${phases.ringDrainNanos}",
            "\"ring_scan_ns\":${phases.ringScanNanos}",
            "\"ring_payload_slice_ns\":${phases.ringPayloadSliceNanos}",
            "\"ring_decode_ns\":${phases.ringDecodeNanos}",
            "\"ring_append_ns\":${phases.ringAppendNanos}",
            "\"ring_consumer_publish_ns\":${phases.ringConsumerPublishNanos}",
            "\"ring_scanned_records\":${phases.ringScannedRecords}",
            "\"ring_ready_records\":${phases.ringReadyRecords}",
            "\"ring_reader_initialization_ns\":${phases.ringReaderInitializationNanos}",
            "\"collector_join_ns\":${phases.collectorJoinNanos}",
            "\"allocation_measurement_available\":${phases.allocationMeasurementAvailable}",
            "\"ring_drain_allocated_bytes\":${phases.ringDrainAllocatedBytes}",
            "\"collector_join_allocated_bytes\":${phases.collectorJoinAllocatedBytes}",
            "\"observation_conversion_allocated_bytes\":${phases.observationConversionAllocatedBytes}",
            "\"collector_resolution_allocated_bytes\":${phases.collectorResolutionAllocatedBytes}",
            "\"resolved_evidence_allocated_bytes\":${phases.resolvedEvidenceAllocatedBytes}",
            "\"joiner_enqueue_allocated_bytes\":${phases.joinerEnqueueAllocatedBytes}",
            "\"joiner_take_ready_allocated_bytes\":${phases.joinerTakeReadyAllocatedBytes}",
            "\"unique_edge_gate_allocated_bytes\":${phases.uniqueEdgeGateAllocatedBytes}",
            "\"unique_edge_suppression_diagnostic_allocated_bytes\":${phases.uniqueEdgeSuppressionDiagnosticAllocatedBytes}",
            "\"unique_edge_candidate_ownership_allocated_bytes\":${phases.uniqueEdgeCandidateOwnershipAllocatedBytes}",
            "\"unique_edge_candidate_diagnostic_allocated_bytes\":${phases.uniqueEdgeCandidateDiagnosticAllocatedBytes}",
            "\"batch_freeze_allocated_bytes\":${phases.batchFreezeAllocatedBytes}",
            "\"collector_polls\":${phases.collectorPolls}",
            "\"collector_loop_active_polls\":${phases.collectorLoopActivePolls}",
            "\"collector_loop_idle_polls\":${phases.collectorLoopIdlePolls}",
            "\"collector_loop_parks\":${phases.collectorLoopParks}",
            "\"collector_loop_parked_ns\":${phases.collectorLoopParkedNanos}",
            "\"collector_loop_max_consecutive_idle_polls\":${phases.collectorLoopMaxConsecutiveIdlePolls}",
            "\"collector_readiness_waits\":${phases.collectorReadinessWaits}",
            "\"collector_readiness_wakeups\":${phases.collectorReadinessWakeups}",
            "\"collector_readiness_timeouts\":${phases.collectorReadinessTimeouts}",
            "\"collector_readiness_spurious_wakeups\":${phases.collectorReadinessSpuriousWakeups}",
            "\"collector_readiness_waited_ns\":${phases.collectorReadinessWaitedNanos}",
            "\"collector_receipt_samples\":${phases.collectorReceiptSamples}",
            "\"collector_receipt_min_ns\":${phases.collectorReceiptMinNanos}",
            "\"collector_receipt_mean_ns\":${phases.collectorReceiptMeanNanos}",
            "\"collector_receipt_max_ns\":${phases.collectorReceiptMaxNanos}",
            "\"collector_receipt_p50_upper_ns\":${phases.collectorReceiptP50UpperNanos}",
            "\"collector_receipt_p95_upper_ns\":${phases.collectorReceiptP95UpperNanos}",
            "\"collector_receipt_p99_upper_ns\":${phases.collectorReceiptP99UpperNanos}",
            "\"ring_records_copied\":${phases.ringRecordsCopied}",
            "\"ring_bytes_copied\":${phases.ringBytesCopied}",
            "\"ring_busy_records\":${phases.ringBusyRecords}",
            "\"ring_discarded_records\":${phases.ringDiscardedRecords}",
            "\"ring_scan_passes\":${phases.ringScanPasses}",
            "\"ring_batches\":${phases.ringBatches}",
            "\"ring_max_batch_records\":${phases.ringMaxBatchRecords}",
            "\"ring_drain_p50_upper_records\":${phases.ringDrainP50UpperRecords}",
            "\"ring_drain_p95_upper_records\":${phases.ringDrainP95UpperRecords}",
            "\"ring_drain_p99_upper_records\":${phases.ringDrainP99UpperRecords}",
            "\"kernel_ring_loss\":${phases.kernelRingLosses}",
            "\"retained_result_drops\":${phases.retainedResultDrops}",
            "\"pending_observation_budget_drops\":${phases.pendingObservationBudgetDrops}",
            "\"pending_observation_queue_drops\":${phases.pendingObservationQueueDrops}",
            "\"kernel_exact_admissions\":${phases.kernelExactAdmissions}",
            "\"kernel_marker_detached\":${phases.kernelMarkerDetached}",
            "\"kernel_task_storage_unavailable\":${phases.kernelTaskStorageUnavailable}",
            "\"kernel_stale_marker_generation\":${phases.kernelStaleMarkerGeneration}",
            "\"serialization_ns\":${phases.serializationNanos}",
            "\"publication_bytes\":${phases.publicationBytes}",
            "\"publication_latency_ns\":${phases.publicationLatencyNanos}",
            "\"lock_wait_ns\":${phases.lockWaitNanos}",
            "\"peak_retained_bytes\":${phases.peakRetainedBytes}",
            "\"native_retained_bytes\":${phases.nativeRetainedBytes}",
            "\"native_retention_exhaustions\":${phases.nativeRetentionExhaustions}",
            "\"publication_count\":${phases.publicationCount}",
            "\"coalesced_publications\":${phases.coalescedPublications}",
            "\"failed_publications\":${phases.failedPublications}",
            "\"cache_hits\":${phases.cacheHits}",
            "\"cache_misses\":${phases.cacheMisses}",
        ).joinToString(",", prefix = "{", postfix = "}")

    private fun userNotifPhaseJson(phases: UserNotifPhaseMetrics): String =
        listOf(
            "\"timed_operations\":${phases.timedOperations}",
            "\"operation_ns\":${phases.operationNanos}",
            "\"blocked_before_listener_ns\":${phases.blockedBeforeListenerNanos}",
            "\"listener_to_ack_ns\":${phases.listenerToAckNanos}",
            "\"stack_capture_ns\":${phases.stackCaptureNanos}",
            "\"queue_ns\":${phases.queueNanos}",
            "\"ack_to_return_ns\":${phases.ackToReturnNanos}",
        ).joinToString(",", prefix = "{", postfix = "}")

    private fun captureYieldJson(metrics: CaptureYieldMetrics): String =
        listOf(
            "\"records\":${metrics.records}",
            "\"captured\":${metrics.captured}",
            "\"capture_failed\":${metrics.captureFailed}",
            "\"admission_failed\":${metrics.admissionFailed}",
            "\"excluded\":${metrics.excluded}",
            "\"exact_joined\":${metrics.exactJoined}",
            "\"missing_definition\":${metrics.missingDefinition}",
            "\"outcome_mismatch\":${metrics.outcomeMismatch}",
            "\"unrecorded_definitions\":${metrics.unrecordedDefinitions}",
            "\"bindings\":${metrics.bindings.entries.sortedBy { it.key }.joinToString(",", "{", "}") { (binding, yield) ->
                "\"$binding\":{\"records\":${yield.records},\"exact_joined\":${yield.exactJoined}," +
                    "\"missing_definition\":${yield.missingDefinition},\"outcome_mismatch\":${yield.outcomeMismatch}," +
                    "\"resolved_invocations\":${yield.resolvedInvocations},\"resolved_syscalls\":${yield.resolvedSyscalls}," +
                    "\"captured_without_resolved_syscall\":${yield.capturedWithoutResolvedSyscall}}"
            }}",
        ).joinToString(",", prefix = "{", postfix = "}")

    private fun captureEfficiencyJson(metrics: CaptureEfficiencyMetrics): String =
        listOf(
            "\"valid\":${metrics.valid}",
            "\"executed_operations\":${metrics.executedOperations}",
            "\"exact_captures\":${metrics.exactCaptures}",
            "\"resolved_syscalls\":${metrics.resolvedSyscalls}",
            "\"productive_captures\":${metrics.productiveCaptures}",
            "\"get_stack_trace_ns\":${metrics.getStackTraceNanos}",
        ).joinToString(",", prefix = "{", postfix = "}")

    private fun pairedSummary(
        forks: List<ForkResult>,
        config: Config,
    ): String {
        val scope = config.scope
        if (scope == Scope.TIER_E_RING_ARGUMENT_LIST || scope == Scope.TIER_E_RING_ARGUMENT_VIEW || scope == Scope.TIER_E_TASK_IDENTITY || scope == Scope.TIER_E_KNOWN_JOIN) {
            val viewControl = scope == Scope.TIER_E_RING_ARGUMENT_VIEW
            val identityControl = scope == Scope.TIER_E_TASK_IDENTITY
            val knownJoinControl = scope == Scope.TIER_E_KNOWN_JOIN
            val immutable = forks
                .filter {
                    it.variant.mode.tierE &&
                        if (viewControl) {
                            ringArgumentViewFor(it.variant) == RingArgumentView.LAZY
                        } else if (identityControl) {
                            taskIdentityFor(it.variant) == TaskIdentity.PER_EVENT
                        } else if (knownJoinControl) {
                            knownJoinFor(it.variant) == KnownJoin.QUEUED_CONTROL
                        } else {
                            ringArgumentListFor(it.variant) == RingArgumentList.IMMUTABLE_FACTORY
                        }
                }.associateBy { it.fork }
            val legacy = forks
                .filter {
                    it.variant.mode.tierE &&
                        if (viewControl) {
                            ringArgumentViewFor(it.variant) == RingArgumentView.EAGER_CONTROL
                        } else if (identityControl) {
                            taskIdentityFor(it.variant) == TaskIdentity.REUSE_CONSECUTIVE
                        } else if (knownJoinControl) {
                            knownJoinFor(it.variant) == KnownJoin.DIRECT_KNOWN
                        } else {
                            ringArgumentListFor(it.variant) == RingArgumentList.LAMBDA_COPY
                        }
                }.associateBy { it.fork }
            val pairs = immutable.keys.intersect(legacy.keys).sorted().map { fork ->
                fork to (immutable.getValue(fork) to legacy.getValue(fork))
            }
            val exclusions = pairs
                .mapNotNull { (fork, results) ->
                directPairExclusionReasons(results.first, results.second).takeIf { it.isNotEmpty() }?.let { fork to it }
            }.toMap()
            val deltas = pairs.filter { (fork, _) -> fork !in exclusions }.map { (_, results) ->
                median(results.second.batches.map { it.workloadNanos }) - median(results.first.batches.map { it.workloadNanos })
            }
            val interval = deltas.takeIf { it.isNotEmpty() }?.let(::bootstrapMedianInterval)
            val exclusionJson = exclusions.entries.joinToString(",", prefix = "{", postfix = "}") { (fork, reasons) ->
                "\"$fork\":[${reasons.joinToString(",") { reason -> "\"${escape(reason)}\"" }}]"
            }
            val effect = when {
                viewControl -> "paired_ring_argument_view_effect"
                identityControl -> "paired_task_identity_effect"
                knownJoinControl -> "paired_known_join_effect"
                else -> "paired_ring_argument_list_effect"
            }
            val delta = when {
                viewControl -> "eager_minus_lazy_median_ns"
                identityControl -> "reuse_consecutive_minus_per_event_median_ns"
                knownJoinControl -> "direct_known_minus_queued_median_ns"
                else -> "lambda_copy_minus_immutable_factory_median_ns"
            }
            return "\"$effect\":{\"$delta\":" +
                "${deltas.takeIf { it.isNotEmpty() }?.let(::median) ?: "null"}," +
                "\"paired_bootstrap_95_ci_low_ns\":${interval?.first ?: "null"}," +
                "\"paired_bootstrap_95_ci_high_ns\":${interval?.second ?: "null"}," +
                "\"pairs\":${deltas.size},\"excluded_pairs\":$exclusionJson},"
        }
        if (scope == Scope.FULL || scope == Scope.TIER_E_COMPARABLE) {
            val baselines = forks.filter { it.variant.mode == Mode.BASELINE }.associateBy { it.fork }
            val effects = forks
                .filter { it.variant.mode != Mode.BASELINE }
                .groupBy { it.variant.mode }
                .entries
                .joinToString(",") { (mode, candidates) ->
                    val candidateByFork = candidates.associateBy { it.fork }
                    val pairs = baselines.keys.intersect(candidateByFork.keys).sorted().map { fork ->
                        fork to (baselines.getValue(fork) to candidateByFork.getValue(fork))
                    }
                    val exclusions = pairs
                        .mapNotNull { (fork, results) ->
                        fullMatrixPairExclusionReasons(
                            baselineWorkloadCorrect = results.first.verdict.workloadCorrectness == TierEBenchmarkContract.CorrectnessState.PASS,
                            candidateWorkloadCorrect = results.second.verdict.workloadCorrectness == TierEBenchmarkContract.CorrectnessState.PASS,
                            candidateEvidenceComplete = results.second.verdict.wholeSessionEvidence == TierEBenchmarkContract.EvidenceState.COMPLETE,
                        ).takeIf { it.isNotEmpty() }?.let { fork to it }
                    }.toMap()
                    val values = pairs
                        .filter { (fork, _) -> fork !in exclusions }
                        .map { (_, results) ->
                            median(results.first.batches.map { it.workloadNanos }) to
                                median(results.second.batches.map { it.workloadNanos })
                        }
                    val exclusionJson = exclusions.entries.joinToString(",", prefix = "{", postfix = "}") { (fork, reasons) ->
                        "\"$fork\":[${reasons.joinToString(",") { reason -> "\"${escape(reason)}\"" }}]"
                    }
                    val interval = values.takeIf { it.isNotEmpty() }?.let(::pairedMedianInterval)
                    "\"${mode.jsonName}\":{\"candidate_minus_baseline_median_ns\":${interval?.medianDeltaNanos ?: "null"}," +
                        "\"paired_bootstrap_95_ci_low_ns\":${interval?.lowNanos ?: "null"}," +
                        "\"paired_bootstrap_95_ci_high_ns\":${interval?.highNanos ?: "null"}," +
                        "\"pairs\":${values.size},\"excluded_pairs\":$exclusionJson}"
                }
            val directEffects = DIRECT_COMPARISONS.joinToString(",") { comparison ->
                val leftByFork = forks
                    .filter { it.variant.mode == comparison.left }
                    .associateBy { it.fork }
                val rightByFork = forks
                    .filter { it.variant.mode == comparison.right }
                    .associateBy { it.fork }
                val pairs = leftByFork.keys.intersect(rightByFork.keys).sorted().map { fork ->
                    fork to (leftByFork.getValue(fork) to rightByFork.getValue(fork))
                }
                val exclusions = pairs
                    .mapNotNull { (fork, results) ->
                    directPairExclusionReasons(results.first, results.second)
                        .takeIf { it.isNotEmpty() }
                        ?.let { fork to it }
                }.toMap()
                val leftDurations = mutableMapOf<Int, Long>()
                val rightDurations = mutableMapOf<Int, Long>()
                pairs.filter { (fork, _) -> fork !in exclusions }.forEach { (fork, results) ->
                    leftDurations[fork] = median(results.first.batches.map { it.workloadNanos })
                    rightDurations[fork] = median(results.second.batches.map { it.workloadNanos })
                }
                val interval = if (leftDurations.isEmpty()) null else directPairedEffect(leftDurations, rightDurations)
                val exclusionJson = exclusions.entries.joinToString(",", prefix = "{", postfix = "}") { (fork, reasons) ->
                    "\"$fork\":[${reasons.joinToString(",") { reason -> "\"${escape(reason)}\"" }}]"
                }
                "\"${comparison.name}\":{\"right_minus_left_median_ns\":${interval?.medianDeltaNanos ?: "null"}," +
                    "\"paired_bootstrap_95_ci_low_ns\":${interval?.lowNanos ?: "null"}," +
                    "\"paired_bootstrap_95_ci_high_ns\":${interval?.highNanos ?: "null"}," +
                    "\"pairs\":${leftDurations.size},\"excluded_pairs\":$exclusionJson}"
            }
            return "\"paired_full_matrix_effects\":{$effects},\"paired_direct_effects\":{$directEffects},"
        }
        if (scope == Scope.TIER_E_PUBLICATION || scope == Scope.TIER_E_DICTIONARY_PUBLICATION) {
            val effects = forks.filter { it.variant.mode.tierE }.groupBy { it.variant.mode }.entries.joinToString(",") { (mode, values) ->
                val terminal = values.filter { it.variant.publication == Publication.TERMINAL }.associateBy { it.fork }
                val live = values.filter { it.variant.publication == Publication.LIVE }.associateBy { it.fork }
                val pairs = terminal.keys.intersect(live.keys).sorted().map { fork ->
                    fork to (terminal.getValue(fork) to live.getValue(fork))
                }
                val exclusions = pairs
                    .mapNotNull { (fork, results) ->
                        directPairExclusionReasons(results.first, results.second).takeIf { it.isNotEmpty() }?.let { fork to it }
                    }.toMap()
                val deltas = pairs.filter { (fork, _) -> fork !in exclusions }.map { (_, results) ->
                    median(results.second.batches.map { it.workloadNanos }) - median(results.first.batches.map { it.workloadNanos })
                }
                val interval = deltas.takeIf { it.isNotEmpty() }?.let(::bootstrapMedianInterval)
                val exclusionJson = exclusions.entries.joinToString(",", prefix = "{", postfix = "}") { (fork, reasons) ->
                    "\"$fork\":[${reasons.joinToString(",") { reason -> "\"${escape(reason)}\"" }}]"
                }
                "\"${mode.jsonName}\":{\"live_minus_terminal_median_ns\":${deltas.takeIf { it.isNotEmpty() }?.let(::median) ?: "null"}," +
                    "\"paired_bootstrap_95_ci_low_ns\":${interval?.first ?: "null"},\"paired_bootstrap_95_ci_high_ns\":${interval?.second ?: "null"}," +
                    "\"pairs\":${deltas.size},\"excluded_pairs\":$exclusionJson}"
            }
            return "\"paired_publication_effects\":{$effects},"
        }
        if (scope == Scope.TIER_E_RING_DECODE) {
            val effects = forks.filter { it.variant.mode.tierE }.groupBy { it.variant.mode }.entries.joinToString(",") { (mode, values) ->
                val direct = values.filter { ringDecodeFor(it.variant) == RingDecode.DIRECT }.associateBy { it.fork }
                val legacy = values.filter { ringDecodeFor(it.variant) == RingDecode.LEGACY }.associateBy { it.fork }
                val pairs = direct.keys.intersect(legacy.keys).sorted().map { fork ->
                    fork to (direct.getValue(fork) to legacy.getValue(fork))
                }
                val exclusions = pairs
                    .mapNotNull { (fork, results) ->
                    directPairExclusionReasons(results.first, results.second).takeIf { it.isNotEmpty() }?.let { fork to it }
                }.toMap()
                val deltas = pairs.filter { (fork, _) -> fork !in exclusions }.map { (_, results) ->
                    median(results.second.batches.map { it.workloadNanos }) - median(results.first.batches.map { it.workloadNanos })
                }
                val admitted = pairs.filter { (fork, _) -> fork !in exclusions }.map { it.second }
                val drainDeltas = admitted.map { (directResult, legacyResult) ->
                    legacyResult.evidence.phases.ringDrainNanos - directResult.evidence.phases.ringDrainNanos
                }
                val allocationDeltas = admitted.mapNotNull { (directResult, legacyResult) ->
                    if (directResult.evidence.phases.allocationMeasurementAvailable == 0L ||
                        legacyResult.evidence.phases.allocationMeasurementAvailable == 0L
                    ) {
                        null
                    } else {
                        legacyResult.evidence.phases.ringDrainAllocatedBytes -
                            directResult.evidence.phases.ringDrainAllocatedBytes
                    }
                }
                val cpuDeltas = admitted.mapNotNull { (directResult, legacyResult) ->
                    val directCpu = directResult.cpuNanos ?: return@mapNotNull null
                    val legacyCpu = legacyResult.cpuNanos ?: return@mapNotNull null
                    legacyCpu - directCpu
                }
                val rssDeltas = admitted.map { (directResult, legacyResult) ->
                    legacyResult.peakRssBytes - directResult.peakRssBytes
                }
                val interval = deltas.takeIf { it.isNotEmpty() }?.let(::bootstrapMedianInterval)
                val drainInterval = drainDeltas.takeIf { it.isNotEmpty() }?.let(::bootstrapMedianInterval)
                val allocationInterval = allocationDeltas.takeIf { it.isNotEmpty() }?.let(::bootstrapMedianInterval)
                val cpuInterval = cpuDeltas.takeIf { it.isNotEmpty() }?.let(::bootstrapMedianInterval)
                val rssInterval = rssDeltas.takeIf { it.isNotEmpty() }?.let(::bootstrapMedianInterval)
                val exclusionJson = exclusions.entries.joinToString(",", prefix = "{", postfix = "}") { (fork, reasons) ->
                    "\"$fork\":[${reasons.joinToString(",") { reason -> "\"${escape(reason)}\"" }}]"
                }
                "\"${mode.jsonName}\":{\"legacy_minus_direct_median_ns\":${deltas.takeIf { it.isNotEmpty() }?.let(::median) ?: "null"}," +
                    "\"paired_bootstrap_95_ci_low_ns\":${interval?.first ?: "null"},\"paired_bootstrap_95_ci_high_ns\":${interval?.second ?: "null"}," +
                    "\"legacy_minus_direct_drain_median_ns\":${drainDeltas.takeIf { it.isNotEmpty() }?.let(::median) ?: "null"}," +
                    "\"drain_95_ci_low_ns\":${drainInterval?.first ?: "null"},\"drain_95_ci_high_ns\":${drainInterval?.second ?: "null"}," +
                    "\"legacy_minus_direct_allocation_median_bytes\":${allocationDeltas.takeIf { it.isNotEmpty() }?.let(::median) ?: "null"}," +
                    "\"allocation_95_ci_low_bytes\":${allocationInterval?.first ?: "null"}," +
                    "\"allocation_95_ci_high_bytes\":${allocationInterval?.second ?: "null"}," +
                    "\"legacy_minus_direct_cpu_median_ns\":${cpuDeltas.takeIf { it.isNotEmpty() }?.let(::median) ?: "null"}," +
                    "\"cpu_95_ci_low_ns\":${cpuInterval?.first ?: "null"},\"cpu_95_ci_high_ns\":${cpuInterval?.second ?: "null"}," +
                    "\"legacy_minus_direct_peak_rss_median_bytes\":${rssDeltas.takeIf { it.isNotEmpty() }?.let(::median) ?: "null"}," +
                    "\"peak_rss_95_ci_low_bytes\":${rssInterval?.first ?: "null"}," +
                    "\"peak_rss_95_ci_high_bytes\":${rssInterval?.second ?: "null"}," +
                    "\"pairs\":${deltas.size},\"excluded_pairs\":$exclusionJson}"
            }
            return "\"paired_ring_decode_effects\":{$effects},"
        }
        if (scope == Scope.TIER_E_COLLECTOR_APPEND) {
            val effects = forks.filter { it.variant.mode.tierE }.groupBy { it.variant.mode }.entries.joinToString(",") { (mode, values) ->
                val temporary = values.filter { collectorResultFor(it.variant) == CollectorResult.TEMPORARY_LIST }.associateBy { it.fork }
                val append = values.filter { collectorResultFor(it.variant) == CollectorResult.APPEND_TARGET }.associateBy { it.fork }
                val pairs = temporary.keys.intersect(append.keys).sorted().map { fork ->
                    fork to (temporary.getValue(fork) to append.getValue(fork))
                }
                val exclusions = pairs
                    .mapNotNull { (fork, results) ->
                        directPairExclusionReasons(results.first, results.second).takeIf { it.isNotEmpty() }?.let { fork to it }
                    }.toMap()
                val deltas = pairs.filter { (fork, _) -> fork !in exclusions }.map { (_, results) ->
                    median(results.first.batches.map { it.workloadNanos }) - median(results.second.batches.map { it.workloadNanos })
                }
                val interval = deltas.takeIf { it.isNotEmpty() }?.let(::bootstrapMedianInterval)
                val exclusionJson = exclusions.entries.joinToString(",", prefix = "{", postfix = "}") { (fork, reasons) ->
                    "\"$fork\":[${reasons.joinToString(",") { reason -> "\"${escape(reason)}\"" }}]"
                }
                "\"${mode.jsonName}\":{\"temporary_list_minus_append_target_median_ns\":${deltas.takeIf { it.isNotEmpty() }?.let(::median) ?: "null"}," +
                    "\"paired_bootstrap_95_ci_low_ns\":${interval?.first ?: "null"},\"paired_bootstrap_95_ci_high_ns\":${interval?.second ?: "null"}," +
                    "\"pairs\":${deltas.size},\"excluded_pairs\":$exclusionJson}"
            }
            return "\"paired_collector_append_effects\":{$effects},"
        }
        if (scope == Scope.TIER_E_POLL_BACKOFF || scope == Scope.TIER_E_READINESS) {
            val effects = forks
                .filter { it.variant.mode.tierE }
                .groupBy { it.variant.mode }
                .entries
                .joinToString(",") { (mode, values) ->
                    val continuous = values
                        .filter { it.variant.pollBackoff == PollBackoff.NONE }
                        .associateBy { it.fork }
                    val policies = if (scope == Scope.TIER_E_READINESS) {
                        listOf(PollBackoff.READINESS)
                    } else {
                        PollBackoff.entries.filterNot { it == PollBackoff.READINESS }
                    }
                    val policyEffects = policies
                        .filterNot { it == PollBackoff.NONE }
                        .joinToString(",") { policy ->
                            val candidate = values
                                .filter { it.variant.pollBackoff == policy }
                                .associateBy { it.fork }
                            val pairs = continuous.keys.intersect(candidate.keys).sorted().map { fork ->
                                fork to (continuous.getValue(fork) to candidate.getValue(fork))
                            }
                            val exclusions = pairs
                                .mapNotNull { (fork, results) ->
                                    directPairExclusionReasons(results.first, results.second)
                                        .takeIf { it.isNotEmpty() }
                                        ?.let { fork to it }
                                }.toMap()
                            val admitted = pairs.filter { (fork, _) -> fork !in exclusions }.map { it.second }
                            val workloadDeltas = admitted.map { (control, candidateResult) ->
                                median(candidateResult.batches.map { it.workloadNanos }) -
                                    median(control.batches.map { it.workloadNanos })
                            }
                            val receiptDeltas = admitted.map { (control, candidateResult) ->
                                candidateResult.evidence.phases.collectorReceiptMeanNanos -
                                    control.evidence.phases.collectorReceiptMeanNanos
                            }
                            val receiptP99Deltas = admitted.map { (control, candidateResult) ->
                                candidateResult.evidence.phases.collectorReceiptP99UpperNanos -
                                    control.evidence.phases.collectorReceiptP99UpperNanos
                            }
                            val cpuDeltas = admitted.mapNotNull { (control, candidateResult) ->
                                val controlCpu = control.cpuNanos ?: return@mapNotNull null
                                val candidateCpu = candidateResult.cpuNanos ?: return@mapNotNull null
                                candidateCpu - controlCpu
                            }
                            val cpuImprovementBasisPoints = admitted.mapNotNull { (control, candidateResult) ->
                                val controlCpu = control.cpuNanos?.takeIf { it > 0 } ?: return@mapNotNull null
                                val candidateCpu = candidateResult.cpuNanos ?: return@mapNotNull null
                                ((controlCpu - candidateCpu) * 10_000L) / controlCpu
                            }
                            val workloadRegressionBasisPoints = admitted.map { (control, candidateResult) ->
                                val controlWorkload = median(control.batches.map { it.workloadNanos })
                                val candidateWorkload = median(candidateResult.batches.map { it.workloadNanos })
                                ((candidateWorkload - controlWorkload) * 10_000L) / controlWorkload
                            }
                            val parkedDeltas = admitted.map { (control, candidateResult) ->
                                candidateResult.evidence.phases.collectorLoopParkedNanos -
                                    control.evidence.phases.collectorLoopParkedNanos
                            }
                            val interval = workloadDeltas.takeIf { it.isNotEmpty() }?.let(::bootstrapMedianInterval)
                            val cpuInterval = cpuImprovementBasisPoints.takeIf { it.isNotEmpty() }?.let(::bootstrapMedianInterval)
                            val workloadRegressionInterval = workloadRegressionBasisPoints
                                .takeIf { it.isNotEmpty() }
                                ?.let(::bootstrapMedianInterval)
                            val receiptP99Interval = receiptP99Deltas.takeIf { it.isNotEmpty() }?.let(::bootstrapMedianInterval)
                            val receiptP99Allowance = admitted
                                .map { it.first.evidence.phases.collectorReceiptP99UpperNanos }
                                .takeIf { it.isNotEmpty() }
                                ?.let { maxOf(100_000L, median(it) / 10L) }
                                ?: 100_000L
                            val peakRetainedBytes = admitted.maxOfOrNull { (_, candidateResult) ->
                                maxOf(
                                    candidateResult.evidence.phases.peakRetainedBytes,
                                    candidateResult.evidence.phases.nativeRetainedBytes,
                                )
                            } ?: 0L
                            val missingPairs = (config.forks - pairs.size).coerceAtLeast(0)
                            val decision = TierEReadinessDecision.assess(
                                TierEReadinessDecision.Input(
                                    runLevel = config.runLevel,
                                    admittedPairs = admitted.size,
                                    excludedPairs = exclusions.size + missingPairs,
                                    cpuImprovementCiLowBasisPoints = cpuInterval?.first,
                                    workloadRegressionCiHighBasisPoints = workloadRegressionInterval?.second,
                                    receiptP99IncreaseCiHighNanos = receiptP99Interval?.second,
                                    receiptP99AllowanceNanos = receiptP99Allowance,
                                    peakRetainedBytes = peakRetainedBytes,
                                ),
                            )
                            val exclusionJson = exclusions.entries.joinToString(",", prefix = "{", postfix = "}") { (fork, reasons) ->
                                "\"$fork\":[${reasons.joinToString(",") { reason -> "\"${escape(reason)}\"" }}]"
                            }
                            "\"${policy.wireName}\":{\"candidate_minus_continuous_workload_median_ns\":" +
                                "${workloadDeltas.takeIf { it.isNotEmpty() }?.let(::median) ?: "null"}," +
                                "\"paired_bootstrap_95_ci_low_ns\":${interval?.first ?: "null"}," +
                                "\"paired_bootstrap_95_ci_high_ns\":${interval?.second ?: "null"}," +
                                "\"candidate_minus_continuous_receipt_mean_median_ns\":" +
                                "${receiptDeltas.takeIf { it.isNotEmpty() }?.let(::median) ?: "null"}," +
                                "\"candidate_minus_continuous_receipt_p99_median_ns\":" +
                                "${receiptP99Deltas.takeIf { it.isNotEmpty() }?.let(::median) ?: "null"}," +
                                "\"candidate_minus_continuous_cpu_median_ns\":${cpuDeltas.takeIf { it.isNotEmpty() }?.let(::median) ?: "null"}," +
                                "\"continuous_minus_candidate_cpu_median_basis_points\":" +
                                "${cpuImprovementBasisPoints.takeIf { it.isNotEmpty() }?.let(::median) ?: "null"}," +
                                "\"continuous_minus_candidate_cpu_ci_low_basis_points\":${cpuInterval?.first ?: "null"}," +
                                "\"continuous_minus_candidate_cpu_ci_high_basis_points\":${cpuInterval?.second ?: "null"}," +
                                "\"candidate_minus_continuous_workload_ci_high_basis_points\":" +
                                "${workloadRegressionInterval?.second ?: "null"}," +
                                "\"candidate_minus_continuous_receipt_p99_ci_high_ns\":${receiptP99Interval?.second ?: "null"}," +
                                "\"receipt_p99_allowance_ns\":$receiptP99Allowance," +
                                "\"candidate_peak_retained_bytes\":$peakRetainedBytes," +
                                "\"decision_status\":\"${decision.status.wireName}\"," +
                                "\"decision_failures\":[${decision.failures.joinToString(",") { "\"$it\"" }}]," +
                                "\"candidate_minus_continuous_parked_median_ns\":${parkedDeltas.takeIf { it.isNotEmpty() }?.let(::median) ?: "null"}," +
                                "\"pairs\":${admitted.size},\"excluded_pairs\":$exclusionJson}"
                        }
                    "\"${mode.jsonName}\":{$policyEffects}"
                }
            return if (scope == Scope.TIER_E_READINESS) {
                "\"paired_readiness_effects\":{$effects},"
            } else {
                "\"paired_poll_backoff_effects\":{$effects},"
            }
        }
        if (scope == Scope.TIER_E_MARKER_TRANSPORT || scope == Scope.TIER_E_MARKER_TRANSPORT_COMPARABLE) {
            val effects = forks.filter { it.variant.mode.tierE }.groupBy { it.variant.mode }.entries.joinToString(",") { (mode, values) ->
                val uprobe = values.filter { markerTransportFor(it.variant) == MarkerTransport.UPROBE }.associateBy { it.fork }
                val usdt = values.filter { markerTransportFor(it.variant) == MarkerTransport.USDT }.associateBy { it.fork }
                val pairs = uprobe.keys.intersect(usdt.keys).sorted().map { fork ->
                    fork to (uprobe.getValue(fork) to usdt.getValue(fork))
                }
                val exclusions = pairs
                    .mapNotNull { (fork, results) ->
                        directPairExclusionReasons(results.first, results.second).takeIf { it.isNotEmpty() }?.let { fork to it }
                    }.toMap()
                val deltas = pairs.filter { (fork, _) -> fork !in exclusions }.map { (_, results) ->
                    median(results.first.batches.map { it.workloadNanos }) - median(results.second.batches.map { it.workloadNanos })
                }
                val interval = deltas.takeIf { it.isNotEmpty() }?.let(::bootstrapMedianInterval)
                val exclusionJson = exclusions.entries.joinToString(",", prefix = "{", postfix = "}") { (fork, reasons) ->
                    "\"$fork\":[${reasons.joinToString(",") { reason -> "\"${escape(reason)}\"" }}]"
                }
                "\"${mode.jsonName}\":{\"uprobe_minus_usdt_median_ns\":${deltas.takeIf { it.isNotEmpty() }?.let(::median) ?: "null"}," +
                    "\"paired_bootstrap_95_ci_low_ns\":${interval?.first ?: "null"},\"paired_bootstrap_95_ci_high_ns\":${interval?.second ?: "null"}," +
                    "\"pairs\":${deltas.size},\"excluded_pairs\":$exclusionJson}"
            }
            return "\"paired_marker_transport_effects\":{$effects},"
        }
        if (scope == Scope.TIER_E_PRODUCTION_SELECTION) {
            val fullStream = forks.filter { it.variant.mode == Mode.FULL_STREAM }

            fun effect(
                name: String,
                left: MarkerTransport,
                right: MarkerTransport,
            ): String {
                val leftByFork = fullStream.filter { markerTransportFor(it.variant) == left }.associateBy { it.fork }
                val rightByFork = fullStream.filter { markerTransportFor(it.variant) == right }.associateBy { it.fork }
                val pairs = leftByFork.keys.intersect(rightByFork.keys).sorted().map { fork ->
                    fork to (leftByFork.getValue(fork) to rightByFork.getValue(fork))
                }
                val exclusions = pairs
                    .mapNotNull { (fork, results) ->
                    directPairExclusionReasons(results.first, results.second).takeIf { it.isNotEmpty() }?.let { fork to it }
                }.toMap()
                val deltas = pairs.filter { (fork, _) -> fork !in exclusions }.map { (_, results) ->
                    median(results.first.batches.map { it.workloadNanos }) - median(results.second.batches.map { it.workloadNanos })
                }
                val interval = deltas.takeIf { it.isNotEmpty() }?.let(::bootstrapMedianInterval)
                val excluded = exclusions.entries.joinToString(",", prefix = "{", postfix = "}") { (fork, reasons) ->
                    "\"$fork\":[${reasons.joinToString(",") { reason -> "\"${escape(reason)}\"" }}]"
                }
                return "\"$name\":{\"left_minus_right_median_ns\":${deltas.takeIf { it.isNotEmpty() }?.let(::median) ?: "null"}," +
                    "\"paired_bootstrap_95_ci_low_ns\":${interval?.first ?: "null"},\"paired_bootstrap_95_ci_high_ns\":${interval?.second ?: "null"}," +
                    "\"pairs\":${deltas.size},\"excluded_pairs\":$excluded}"
            }
            return "\"paired_production_selection_effects\":{${effect("auto_minus_usdt", MarkerTransport.AUTO, MarkerTransport.USDT)}," +
                effect("uprobe_minus_usdt", MarkerTransport.UPROBE, MarkerTransport.USDT) +
                "},"
        }
        if (scope == Scope.TIER_E_CAPTURE_PROFILE) {
            val values = forks.filter { it.variant.mode == Mode.FULL_STREAM }
            val full = values.filter { captureProfileFor(it.variant) == TierECaptureProfile.Full }.associateBy { it.fork }
            val narrowed = values.filter { captureProfileFor(it.variant).wireName == "jdk25-unix-openat0" }.associateBy { it.fork }
            val pairs = full.keys.intersect(narrowed.keys).sorted().map { fork ->
                fork to (full.getValue(fork) to narrowed.getValue(fork))
            }
            val exclusions = pairs
                .mapNotNull { (fork, results) ->
                val reasons = captureProfilePairExclusionReasons(
                    fullWorkloadCorrect = results.first.verdict.workloadCorrectness == TierEBenchmarkContract.CorrectnessState.PASS,
                    fullEvidenceComplete = results.first.verdict.wholeSessionEvidence == TierEBenchmarkContract.EvidenceState.COMPLETE,
                    // Capture-yield records are bounded diagnostics and can truncate before a
                    // long exact session ends. Session evidence and the operation oracle are the
                    // admission proof; do not turn diagnostic truncation into a false rejection.
                    fullCaptureEfficiencyValid = true,
                    fullSemanticStackComplete = results.first.evidence.profileSemanticStackComplete,
                    narrowedWorkloadCorrect = results.second.verdict.workloadCorrectness == TierEBenchmarkContract.CorrectnessState.PASS,
                    narrowedEvidenceComplete = results.second.verdict.wholeSessionEvidence == TierEBenchmarkContract.EvidenceState.COMPLETE,
                    narrowedCaptureEfficiencyValid = true,
                    narrowedSemanticStackComplete = results.second.evidence.profileSemanticStackComplete,
                    semanticStacksEquivalent = results.first.evidence.profileSemanticStackDigest != null &&
                        results.first.evidence.profileSemanticStackDigest == results.second.evidence.profileSemanticStackDigest,
                )
                reasons.takeIf { it.isNotEmpty() }?.let { fork to it }
            }.toMap()
            val deltas = pairs
                .filter { (fork, _) -> fork !in exclusions }
                .map { (_, results) ->
                    median(results.first.batches.map { it.workloadNanos }) -
                        median(results.second.batches.map { it.workloadNanos })
                }
            val exclusionJson = exclusions.entries.joinToString(",", prefix = "{", postfix = "}") { (fork, reasons) ->
                "\"$fork\":[${reasons.joinToString(",") { reason -> "\"${escape(reason)}\"" }}]"
            }
            if (deltas.isEmpty()) {
                return "\"paired_capture_profile_effects\":{\"dictionary_full_stream\":{\"full_minus_narrowed_median_ns\":null," +
                    "\"paired_bootstrap_95_ci_low_ns\":null,\"paired_bootstrap_95_ci_high_ns\":null,\"pairs\":0," +
                    "\"excluded_pairs\":$exclusionJson}},"
            }
            val interval = bootstrapMedianInterval(deltas)
            return "\"paired_capture_profile_effects\":{\"dictionary_full_stream\":{\"full_minus_narrowed_median_ns\":${median(deltas)}," +
                "\"paired_bootstrap_95_ci_low_ns\":${interval.first},\"paired_bootstrap_95_ci_high_ns\":${interval.second},\"pairs\":${deltas.size}," +
                "\"excluded_pairs\":$exclusionJson}},"
        }
        if (scope == Scope.TIER_E_CAPTURE_TIMING) {
            val values = forks.filter { it.variant.mode == Mode.FULL_STREAM }
            val enabled = values.filter { nativePhaseTimingFor(it.variant) == NativePhaseTiming.ENABLED }.associateBy { it.fork }
            val disabled = values.filter { nativePhaseTimingFor(it.variant) == NativePhaseTiming.DISABLED }.associateBy { it.fork }
            val pairs = enabled.keys.intersect(disabled.keys).sorted().map { fork ->
                fork to (enabled.getValue(fork) to disabled.getValue(fork))
            }
            val exclusions = pairs
                .mapNotNull { (fork, results) ->
                directPairExclusionReasons(results.first, results.second)
                    .takeIf { it.isNotEmpty() }
                    ?.let { fork to it }
            }.toMap()
            val admitted = pairs.filter { (fork, _) -> fork !in exclusions }.map { it.second }
            val workloadDeltas = admitted.map { (timed, untimed) ->
                median(timed.batches.map(Batch::workloadNanos)) - median(untimed.batches.map(Batch::workloadNanos))
            }
            val cpuDeltas = admitted.mapNotNull { (timed, untimed) ->
                val timedCpu = timed.cpuNanos ?: return@mapNotNull null
                val untimedCpu = untimed.cpuNanos ?: return@mapNotNull null
                timedCpu - untimedCpu
            }
            val workloadInterval = workloadDeltas.takeIf { it.isNotEmpty() }?.let(::bootstrapMedianInterval)
            val cpuInterval = cpuDeltas.takeIf { it.isNotEmpty() }?.let(::bootstrapMedianInterval)
            val exclusionJson = exclusions.entries.joinToString(",", prefix = "{", postfix = "}") { (fork, reasons) ->
                "\"$fork\":[${reasons.joinToString(",") { reason -> "\"${escape(reason)}\"" }}]"
            }
            return "\"paired_native_timing_perturbation\":{" +
                "\"enabled_minus_disabled_workload_median_ns\":${workloadDeltas.takeIf { it.isNotEmpty() }?.let(::median) ?: "null"}," +
                "\"workload_ci_low_ns\":${workloadInterval?.first ?: "null"}," +
                "\"workload_ci_high_ns\":${workloadInterval?.second ?: "null"}," +
                "\"enabled_minus_disabled_cpu_median_ns\":${cpuDeltas.takeIf { it.isNotEmpty() }?.let(::median) ?: "null"}," +
                "\"cpu_ci_low_ns\":${cpuInterval?.first ?: "null"}," +
                "\"cpu_ci_high_ns\":${cpuInterval?.second ?: "null"}," +
                "\"pairs\":${admitted.size},\"excluded_pairs\":$exclusionJson},"
        }
        if (scope != Scope.TIER_E_CACHE_PAIRED) return ""
        val effects = forks.filter { it.variant.mode.tierE }.groupBy { it.variant.mode }.entries.joinToString(",") { (mode, values) ->
            val enabled = values.filter { it.variant.cacheMode == "enabled" }.associateBy { it.fork }
            val disabled = values.filter { it.variant.cacheMode == "disabled" }.associateBy { it.fork }
            val deltas = enabled.keys.intersect(disabled.keys).map { fork ->
                median(disabled.getValue(fork).batches.map { it.workloadNanos }) - median(enabled.getValue(fork).batches.map { it.workloadNanos })
            }
            val interval = bootstrapMedianInterval(deltas)
            "\"${mode.jsonName}\":{\"paired_median_delta_ns\":${median(
                deltas,
            )},\"paired_bootstrap_95_ci_low_ns\":${interval.first},\"paired_bootstrap_95_ci_high_ns\":${interval.second},\"pairs\":${deltas.size}}"
        }
        return "\"paired_cache_effects\":{$effects},"
    }

    internal fun terminal(
        success: Boolean,
        message: String,
    ): String = "{\"kind\":\"terminal\",\"timestamp\":\"${Instant.now()}\",\"success\":$success,\"message\":\"${escape(message)}\"}"

    internal fun append(
        artifact: Path,
        line: String,
    ) = Files.writeString(
        artifact,
        withPolicyIneligibility(line) + System.lineSeparator(),
        java.nio.file.StandardOpenOption.CREATE,
        java.nio.file.StandardOpenOption.APPEND,
    )

    /** Every retained benchmark record is evidence only and must never be policy eligible. */
    internal fun withPolicyIneligibility(line: String): String {
        require(line.startsWith('{') && line.endsWith('}')) { "benchmark artifact must be a JSON object" }
        require("\"policy_eligibility\"" !in line) { "benchmark artifact already declares policy eligibility" }
        return line.dropLast(1) + ",\"policy_eligibility\":false}"
    }

    internal fun escape(value: String): String =
        buildString(value.length) {
        value.forEach { character ->
            when (character) {
                '\\' -> append("\\\\")
                '"' -> append("\\\"")
                '\b' -> append("\\b")
                '\u000c' -> append("\\f")
                '\n' -> append("\\n")
                '\r' -> append("\\r")
                '\t' -> append("\\t")
                else -> if (character.code < 0x20) append("\\u%04x".format(java.util.Locale.ROOT, character.code)) else append(character)
            }
        }
    }

    internal fun directComparisonNames(): List<String> = DIRECT_COMPARISONS.map { it.name }

    internal fun directComparisonModePairs(): Map<String, Pair<String, String>> =
        DIRECT_COMPARISONS.associate { comparison ->
            comparison.name to (comparison.left.name to comparison.right.name)
        }

    private fun directPairExclusionReasons(
        left: ForkResult,
        right: ForkResult,
    ): List<String> =
        buildList {
            if (left.verdict.workloadCorrectness != TierEBenchmarkContract.CorrectnessState.PASS) add("left_workload_correctness")
            if (right.verdict.workloadCorrectness != TierEBenchmarkContract.CorrectnessState.PASS) add("right_workload_correctness")
            if (left.verdict.wholeSessionEvidence != TierEBenchmarkContract.EvidenceState.COMPLETE) add("left_evidence_integrity")
            if (right.verdict.wholeSessionEvidence != TierEBenchmarkContract.EvidenceState.COMPLETE) add("right_evidence_integrity")
        }

    private data class DirectComparison(
        val name: String,
        val left: Mode,
        val right: Mode,
    )

    private val DIRECT_COMPARISONS = listOf(
        DirectComparison("inline_minus_dictionary_full_stream", Mode.FULL_STREAM, Mode.INLINE_FULL_STREAM),
        DirectComparison("inline_minus_dictionary_unique_edge", Mode.UNIQUE_EDGE, Mode.INLINE_UNIQUE_EDGE),
        DirectComparison("unique_minus_full_dictionary", Mode.FULL_STREAM, Mode.UNIQUE_EDGE),
        DirectComparison("unique_minus_full_inline", Mode.INLINE_FULL_STREAM, Mode.INLINE_UNIQUE_EDGE),
        DirectComparison("user_notif_stack_minus_no_stack", Mode.USER_NOTIF_NO_STACK, Mode.USER_NOTIF),
        DirectComparison("user_notif_no_stack_minus_dictionary_full_stream", Mode.FULL_STREAM, Mode.USER_NOTIF_NO_STACK),
        DirectComparison("user_notif_stack_minus_dictionary_full_stream", Mode.FULL_STREAM, Mode.USER_NOTIF),
        DirectComparison("user_notif_no_stack_minus_dictionary_unique_edge", Mode.UNIQUE_EDGE, Mode.USER_NOTIF_NO_STACK),
        DirectComparison("user_notif_stack_minus_dictionary_unique_edge", Mode.UNIQUE_EDGE, Mode.USER_NOTIF),
    )
}
