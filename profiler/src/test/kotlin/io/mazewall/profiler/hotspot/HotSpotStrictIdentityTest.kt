@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.profiler.hotspot

import io.mazewall.profiler.internal.hotspot.HOTSPOT_GADGET_REVISION
import io.mazewall.profiler.internal.hotspot.HOTSPOT_PATCH_SHA256
import io.mazewall.profiler.internal.hotspot.HOTSPOT_PROFILER_REVISION
import io.mazewall.profiler.internal.hotspot.HotSpotCaptureExpectation
import io.mazewall.profiler.internal.hotspot.HotSpotCollectorTiming
import io.mazewall.profiler.internal.hotspot.HotSpotEvidenceAssembler
import io.mazewall.profiler.internal.hotspot.HotSpotProtocolException
import io.mazewall.profiler.internal.hotspot.HotSpotReplayLimits
import io.mazewall.profiler.internal.hotspot.HotSpotSessionEvent
import io.mazewall.profiler.internal.hotspot.HotSpotSessionInterpreter
import io.mazewall.profiler.internal.hotspot.HotSpotSessionState
import io.mazewall.profiler.internal.hotspot.HotSpotWireReader
import org.junit.jupiter.api.Test
import java.io.ByteArrayInputStream
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class HotSpotStrictIdentityTest {
    @Test
    fun `strict stream admits valid cpu0 epoch0 even epochs non-correlated terminals pre-ready and zero retention`() {
        val limitsNormal = HotSpotReplayLimits()
        val limitsZeroOcc = HotSpotReplayLimits(maxRetainedOccurrences = 0)
        val limitsZeroBytes = HotSpotReplayLimits(maxRetainedBytes = 0)
        for (limits in listOf(limitsNormal, limitsZeroOcc, limitsZeroBytes)) {
            assertEquals(HotSpotSessionState.Completed(SESSION), interpret(sessionLines(cpu = 0, epoch = 0uL), limits))

            assertEquals(HotSpotSessionState.Completed(SESSION), interpret(sessionLines(cpu = 8, epoch = 2uL), limits))

            val unavailableWithProvider = interpret(
                sessionLines(
                    eventIdentity = """{"state":"unknown","profile":"temurin25_xint_serial"}""",
                    attribution = "unavailable",
                    terminalIdentity = """{"state":"read_error","profile":"temurin25_xint_serial"}""",
                    resolvedCount = 0,
                    unavailableCount = 1,
                ),
                limits,
            )
            assertEquals(HotSpotSessionState.Completed(SESSION), unavailableWithProvider)

            val skippedWithoutProvider = interpret(
                sessionLines(
                    eventIdentity = """{"state":"in_progress","profile":"temurin25_xint_serial"}""",
                    attribution = "skipped",
                    terminalIdentity = """{"state":"changed","profile":"temurin25_xint_serial"}""",
                    includeProvider = false,
                    resolvedCount = 0,
                    skippedCount = 1,
                ),
                limits,
            )
            assertEquals(HotSpotSessionState.Completed(SESSION), skippedWithoutProvider)
        }

        // Pre-ready occurrence flow (session_started -> event -> enrichment -> collector_ready -> session_summary)
        val base = sessionLines()
        val preReady = listOf(base[0], base[2], base[3], base[1], base[4])
        assertEquals(HotSpotSessionState.Completed(SESSION), interpret(preReady, limitsNormal))
    }

    @Test
    fun `strict stream rejects provider mismatch and absent correlated provider under normal and zero retention`() {
        val wrongPatch = sessionLines().toMutableList().also { rows ->
            rows[3] = rows[3].replace(HOTSPOT_PATCH_SHA256, "9".repeat(64))
        }
        val wrongPatchUnavailable = sessionLines(
            eventIdentity = """{"state":"unknown","profile":"temurin25_xint_serial"}""",
            attribution = "unavailable",
            terminalIdentity = """{"state":"read_error","profile":"temurin25_xint_serial"}""",
            resolvedCount = 0,
            unavailableCount = 1,
        ).toMutableList().also { rows ->
            rows[3] = rows[3].replace(HOTSPOT_PATCH_SHA256, "9".repeat(64))
        }
        val absentCorrelatedProvider = sessionLines(includeProvider = false)

        for (limits in retentionProfiles()) {
            for (bad in listOf(wrongPatch, wrongPatchUnavailable, absentCorrelatedProvider)) {
                assertFailsWith<HotSpotProtocolException> { interpret(bad, limits) }
            }
        }
    }

    @Test
    fun `strict stream rejects epoch mismatches odd overflow read_error profile and identity state errors`() {
        val epochMismatch = sessionLines(
            eventIdentity = """{"state":"stable","epoch":2,"profile":"temurin25_xint_serial"}""",
            terminalIdentity = """{"state":"safepoint_epoch_checked","epoch":4,"profile":"temurin25_xint_serial"}""",
        )
        val missingEventIdentity = sessionLines(eventIdentity = null)
        val missingTerminalIdentity = sessionLines(terminalIdentity = null)
        val checkedInEvent = sessionLines(
            eventIdentity = """{"state":"safepoint_epoch_checked","epoch":2,"profile":"temurin25_xint_serial"}""",
        )
        val stableInTerminal = sessionLines(
            terminalIdentity = """{"state":"stable","epoch":0,"profile":"temurin25_xint_serial"}""",
        )
        val oddEventEpoch = sessionLines(
            eventIdentity = """{"state":"stable","epoch":1,"profile":"temurin25_xint_serial"}""",
            terminalIdentity = """{"state":"safepoint_epoch_checked","epoch":1,"profile":"temurin25_xint_serial"}""",
        )
        val oddTerminalEpoch = sessionLines(
            eventIdentity = """{"state":"stable","epoch":2,"profile":"temurin25_xint_serial"}""",
            terminalIdentity = """{"state":"safepoint_epoch_checked","epoch":3,"profile":"temurin25_xint_serial"}""",
        )
        val overflowEpoch = sessionLines(
            eventIdentity = """{"state":"stable","epoch":9223372036854775808,"profile":"temurin25_xint_serial"}""",
            terminalIdentity = """{"state":"safepoint_epoch_checked","epoch":9223372036854775808,"profile":"temurin25_xint_serial"}""",
        )
        val positiveReadError = sessionLines(
            eventIdentity = """{"state":"stable","epoch":2,"read_error":1,"profile":"temurin25_xint_serial"}""",
            terminalIdentity = """{"state":"safepoint_epoch_checked","epoch":2,"profile":"temurin25_xint_serial"}""",
        )
        val negativeReadError = sessionLines(
            terminalIdentity = """{"state":"safepoint_epoch_checked","epoch":0,"read_error":-1,"profile":"temurin25_xint_serial"}""",
        )
        val wrongProfile = sessionLines(
            terminalIdentity = """{"state":"safepoint_epoch_checked","epoch":0,"profile":"otel_hotspot25_observed_v1"}""",
        )
        val unknownState = sessionLines(
            eventIdentity = """{"state":"bogus","profile":"temurin25_xint_serial"}""",
        )

        val cases = listOf(
            epochMismatch,
            missingEventIdentity,
            missingTerminalIdentity,
            checkedInEvent,
            stableInTerminal,
            oddEventEpoch,
            oddTerminalEpoch,
            overflowEpoch,
            positiveReadError,
            negativeReadError,
            wrongProfile,
            unknownState,
        )
        for (limits in retentionProfiles()) {
            for (bad in cases) {
                assertFailsWith<HotSpotProtocolException> { interpret(bad, limits) }
            }
        }
    }

    @Test
    fun `strict stream rejects terminal before event and occurrence identity contradictions while preserving schema1`() {
        val base = sessionLines()
        val terminalFirst = listOf(base[0], base[1], base[3], base[2], base[4])
        val wrongCpuEventId = sessionLines().toMutableList().also { rows ->
            rows[2] = rows[2].replace("\"event_id\":\"$SESSION:0:1\"", "\"event_id\":\"$SESSION:1:1\"")
            rows[3] = rows[3].replace("\"event_id\":\"$SESSION:0:1\"", "\"event_id\":\"$SESSION:1:1\"")
        }
        val wrongSequence = sessionLines().toMutableList().also { rows ->
            rows[2] = rows[2].replace("\"sequence\":1", "\"sequence\":2")
        }
        val zeroSequence = sessionLines(sequence = 0)
        val zeroCorrelation = sessionLines(correlationId = 0)
        val wrongSessionNested = sessionLines().toMutableList().also { rows ->
            rows[2] = rows[2].replace("\"event\":{\"session_id\":\"$SESSION\"", "\"event\":{\"session_id\":\"other\"")
        }

        for (limits in retentionProfiles()) {
            for (bad in listOf(terminalFirst, wrongCpuEventId, wrongSequence, zeroSequence, zeroCorrelation, wrongSessionNested)) {
                assertFailsWith<HotSpotProtocolException> { interpret(bad, limits) }
            }
        }

        // Legacy schema 1 out-of-order replay remains supported when expectation is null.
        val schema1 = HotSpotEvidenceAssemblerTest.replay(
            HotSpotEvidenceAssemblerTest.terminal(1),
            HotSpotEvidenceAssemblerTest.event(1),
            HotSpotEvidenceAssemblerTest.summary(1),
        )
        assertEquals(1, schema1.records.size)
        assertTrue(HotSpotEvidenceAssemblerTest.summary(1).isNotEmpty())
        HotSpotEvidenceAssembler().read(
            ByteArrayInputStream(
                listOf(
                    HotSpotEvidenceAssemblerTest.terminal(1),
                    HotSpotEvidenceAssemblerTest.event(1),
                    HotSpotEvidenceAssemblerTest.summary(1),
                ).joinToString("\n", postfix = "\n").toByteArray(),
            ),
        )
    }

    @Test
    fun `strict stream validates finalization errors selected accounting global loss and cpu bounds`() {
        val baselineEvidence = HotSpotEvidenceAssembler(HotSpotReplayLimits(), HotSpotCaptureExpectation.Strict).read(
            ByteArrayInputStream(sessionLines(cpu = 0, possibleCpus = 2).drop(2).joinToString("\n", postfix = "\n").toByteArray()),
        )
        assertTrue(baselineEvidence.summary.physicalDrainComplete)
        assertFalse(baselineEvidence.collectionLossComplete)

        val validLines = sessionLines(cpu = 0, possibleCpus = 1)
        assertEquals(HotSpotSessionState.Completed(SESSION), interpret(validLines, HotSpotReplayLimits()))

        val finalizationError = mutateSummary(validLines, """"stop_cause":"request",""", """"stop_cause":"request","error":"native EACCES",""")
        val selectedBlock =
            """"selected_event_accounting":{"schema_version":1,"scope":"owned_openat_handler_entry",""" +
                """"session_id":"$SESSION","host_pid":123,"process_start_ticks":456,"map_id":7,"possible_cpus":1,""" +
                """"attempted":1,"submitted":1,"reserve_failed":0,"received":1,"terminals":1,"complete":true},"""
        val missingSelected = mutateSummary(validLines, selectedBlock, "")
        val wrongSelectedPid = mutateSummary(validLines, """"host_pid":123""", """"host_pid":124""")
        val wrongSelectedTicks = mutateSummary(validLines, """"process_start_ticks":456""", """"process_start_ticks":457""")
        val selectedSessionPrefix = """"selected_event_accounting":{"schema_version":1,"scope":"owned_openat_handler_entry","session_id":"$SESSION""""
        val wrongSelectedSession =
            mutateSummary(
                validLines,
                selectedSessionPrefix,
                selectedSessionPrefix.replace(""""$SESSION"""", """"other""""),
            )
        val incompleteSelected = mutateSummary(validLines, """"complete":true""", """"complete":false""")
        val selectedReason = mutateSummary(validLines, """"complete":true""", """"complete":true,"reason":"truncated"""")
        val zeroMapId = mutateSummary(validLines, """"map_id":7""", """"map_id":0""")
        val zeroPossibleCpus = mutateSummary(validLines, """"possible_cpus":1""", """"possible_cpus":0""")
        val wrongReserveFailed = mutateSummary(validLines, """"reserve_failed":0""", """"reserve_failed":1""")
        val submittedExceedsAttempted = mutateSummary(validLines, """"attempted":1,"submitted":1""", """"attempted":1,"submitted":2""")
        val receivedExceedsSubmitted = mutateSummary(validLines, """"attempted":1,"submitted":1,"reserve_failed":0,"received":1""", """"attempted":2,"submitted":1,"reserve_failed":1,"received":2""")
        val terminalMismatch = mutateSummary(validLines, """"terminals":1""", """"terminals":2""")
        val overflowTotals = mutateSummary(validLines, """"resolved":1,"unavailable":0,"skipped":0""", """"resolved":18446744073709551615,"unavailable":1,"skipped":0""")
        val badStopScope = mutateSummary(validLines, """"scope":"owned_openat_event_ring"""", """"scope":"other"""")
        val badPhase = mutateSummary(validLines, """"phase":"resources_retired"""", """"phase":"draining"""")
        val badStopCause = mutateSummary(validLines, """"stop_cause":"request"""", """"stop_cause":"timeout"""")
        val backgroundLossSampler = mutateSummary(validLines, """"background_loss_sampler_started":false""", """"background_loss_sampler_started":true""")
        val badDefinitionSemantics = mutateSummary(validLines, """"semantics":"owned_definition_perf_drained_partial_loss_snapshot"""", """"semantics":"other"""")
        val badEventLossSemantics = mutateSummary(validLines, """"semantics":"quiescent_native_reserve_failures_partial_snapshot"""", """"semantics":"other"""")
        val claimedGlobalLossComplete = mutateSummary(validLines, """"loss_complete":false""", """"loss_complete":true""")
        val claimedPartialHealthComplete = mutateSummary(validLines, """"collection_health":"partial"""", """"collection_health":"complete"""")
        val includedEventLoss = mutateSummary(validLines, """"collection_health":"partial",""", """"collection_health":"partial","event_loss":0,""")
        val includedDefinitionLoss = mutateSummary(validLines, """"collection_health":"partial",""", """"collection_health":"partial","definition_loss":0,""")
        val missingUnprovenLane = mutateSummary(validLines, """["definitions","enrichment","wire","retention"]""", """["definitions","enrichment","wire"]""")
        val exceededPending = mutateSummary(validLines, """"max_pending":1""", """"max_pending":1025""")
        val exceededPendingBytes = mutateSummary(validLines, """"max_pending_payload_bytes":10""", """"max_pending_payload_bytes":16777217""")
        val recoveryCountMismatch = mutateSummary(validLines, """"recovery_attempts":0""", """"recovery_attempts":1""")
        val cpuOutOfRange = sessionLines(cpu = 1, possibleCpus = 1)

        val rejected = listOf(
            finalizationError,
            missingSelected,
            wrongSelectedPid,
            wrongSelectedTicks,
            wrongSelectedSession,
            incompleteSelected,
            selectedReason,
            zeroMapId,
            zeroPossibleCpus,
            wrongReserveFailed,
            submittedExceedsAttempted,
            receivedExceedsSubmitted,
            terminalMismatch,
            overflowTotals,
            badStopScope,
            badPhase,
            badStopCause,
            backgroundLossSampler,
            badDefinitionSemantics,
            badEventLossSemantics,
            claimedGlobalLossComplete,
            claimedPartialHealthComplete,
            includedEventLoss,
            includedDefinitionLoss,
            missingUnprovenLane,
            exceededPending,
            exceededPendingBytes,
            recoveryCountMismatch,
            cpuOutOfRange,
        )
        for (limits in retentionProfiles()) {
            for (bad in rejected) {
                assertFailsWith<HotSpotProtocolException> { interpret(bad, limits) }
            }
        }
    }

    private fun retentionProfiles(): List<HotSpotReplayLimits> =
        listOf(
            HotSpotReplayLimits(),
            HotSpotReplayLimits(maxRetainedOccurrences = 0),
            HotSpotReplayLimits(maxRetainedBytes = 0),
        )

    private fun interpret(
        lines: List<String>,
        limits: HotSpotReplayLimits,
    ): HotSpotSessionState {
        val interpreter = HotSpotSessionInterpreter(
            expectedPid = 123,
            expectedStartTicks = 456uL,
            limits = limits,
            timing = HotSpotCollectorTiming(),
            expectation = HotSpotCaptureExpectation.Strict,
        )
        interpreter.event(HotSpotSessionEvent.Start)
        val bytes = (lines.joinToString("\n") + "\n").toByteArray(Charsets.UTF_8)
        val receipt = HotSpotWireReader(limits, 2uL).read(ByteArrayInputStream(bytes)) { row ->
            interpreter.record(row)
        }
        interpreter.event(HotSpotSessionEvent.Finish(1L))
        interpreter.wireReceipt(receipt)
        interpreter.event(HotSpotSessionEvent.StdoutEnded)
        interpreter.event(HotSpotSessionEvent.StderrJoined)
        interpreter.event(HotSpotSessionEvent.ProcessExited(0))
        interpreter.event(HotSpotSessionEvent.ResourcesJoined)
        return interpreter.state
    }

    private fun mutateSummary(
        lines: List<String>,
        old: String,
        replacement: String,
    ): List<String> = lines.toMutableList().also { rows -> rows[4] = rows[4].replace(old, replacement) }

    private fun sessionLines(
        cpu: Int = 0,
        sequence: Int = 1,
        epoch: ULong = 0uL,
        correlationId: Int = 1,
        eventIdentity: String? = """{"state":"stable","epoch":$epoch,"profile":"temurin25_xint_serial"}""",
        terminalIdentity: String? = """{"state":"safepoint_epoch_checked","epoch":$epoch,"profile":"temurin25_xint_serial"}""",
        attribution: String = "event_correlated",
        includeProvider: Boolean = true,
        resolvedCount: Int = 1,
        unavailableCount: Int = 0,
        skippedCount: Int = 0,
        possibleCpus: Int = maxOf(cpu + 1, 1),
    ): List<String> {
        val provider =
            """{"name":"otel-ebpf-profiler-via-gadget","gadget_revision":"$HOTSPOT_GADGET_REVISION","profiler_revision":"$HOTSPOT_PROFILER_REVISION","patch_sha256":"$HOTSPOT_PATCH_SHA256"}"""
        val eventId = "$SESSION:$cpu:$sequence"
        val eventIdentityField = eventIdentity?.let { ""","hotspot_identity":$it""" }.orEmpty()
        val terminalIdentityField = terminalIdentity?.let { ""","hotspot_identity":$it""" }.orEmpty()
        val providerField = if (includeProvider) ""","provider":$provider""" else ""
        val frames =
            if (attribution == "event_correlated") {
                """[{"provider_type":5,"frame_type":"jvm","function_name":"leaf","bci":0,"raw_position":0,"position_domain":"provider_hotspot_bci_or_fallback","error_frame":false}]"""
            } else {
                "[]"
            }
        val started =
            """{"schema_version":2,"kind":"session_started","session_id":"$SESSION","lifecycle":{"pid":123,"clock_domain":"CLOCK_BOOTTIME","boot_ns":100,"runtime_profile":"temurin25_xint_serial","provider":$provider}}"""
        val ready =
            """{"schema_version":2,"kind":"collector_ready","session_id":"$SESSION","lifecycle":{"pid":123,"process_start_ticks":456,"clock_domain":"CLOCK_BOOTTIME","boot_ns":101,"runtime_profile":"temurin25_xint_serial","jvm_build_id":"e4dad22744e32e4d71755f4a58c5cf1f1d336f87","jvm_sha256":"5e0fb6e83a5676090f28ff0b453e9199df06af1ff90d473c1b9837e41096114c","provider":$provider}}"""
        val event =
            """{"schema_version":2,"kind":"event","session_id":"$SESSION","event_id":"$eventId","event":{"session_id":"$SESSION","event_id":"$eventId","cpu":$cpu,"sequence":$sequence,"host_pid":123,"host_tid":124,"process_start_ticks":456,"capture_boot_ns":102,"clock_domain":"CLOCK_BOOTTIME","event_kind":"openat_handler_entry","correlation_id":$correlationId,"dirfd":-100,"flags":0,"filename":"/synthetic","path_truncated":false$eventIdentityField}}"""
        val enrichment =
            """{"schema_version":2,"kind":"enrichment","session_id":"$SESSION","event_id":"$eventId","evidence":{"attribution":"$attribution","walk":"returned","scope_lookup":"mixed"$terminalIdentityField$providerField,"frames":$frames}}"""
        val summary =
            """{"schema_version":2,"kind":"session_summary","session_id":"$SESSION","summary":{"enrichment":{"received":1,"resolved":$resolvedCount,"unavailable":$unavailableCount,"skipped":$skippedCount,"max_pending":1,"max_pending_payload_bytes":10,"recovery_attempts":0,"recovery_invalidations":0,"recovery_errors":0},"collection_health":"partial","terminal_accounting_complete":true,"unproven_collection_sources":["definitions","enrichment","wire","retention"],"selected_event_accounting":{"schema_version":1,"scope":"owned_openat_handler_entry","session_id":"$SESSION","host_pid":123,"process_start_ticks":456,"map_id":7,"possible_cpus":$possibleCpus,"attempted":1,"submitted":1,"reserve_failed":0,"received":1,"terminals":1,"complete":true},"definition_stop_observation":{"reader_stopped":true,"consumer_stopped":true,"buffers_drained":true,"auxiliary_stopped":true,"semantics":"owned_definition_perf_drained_partial_loss_snapshot"},"event_finalization_observation":{"scope":"owned_openat_event_ring","phase":"resources_retired","stop_cause":"request","producers_quiesced":true,"buffer_drained":true,"receiver_joined":true,"final_counter_read":true,"resources_retired":true,"native_reserve_failures":0,"background_loss_sampler_started":false,"loss_complete":false},"event_loss_observation":{"observed":0,"complete":false,"semantics":"quiescent_native_reserve_failures_partial_snapshot"}}}"""
        return listOf(started, ready, event, enrichment, summary)
    }

    private companion object {
        const val SESSION = "strictsession"
    }
}
