package dev.mazewall.profiler

import dev.mazewall.platform.lifecycle.Tid
import dev.mazewall.platform.syscall.Syscall
import dev.mazewall.profiler.api.BillOfBehavior
import dev.mazewall.profiler.api.EbpfLoad
import dev.mazewall.profiler.api.IoUringVisibility
import dev.mazewall.profiler.api.ObservationCorrelation
import dev.mazewall.profiler.api.ObservationSource
import dev.mazewall.profiler.api.PathResolutionQuality
import dev.mazewall.profiler.api.ProfileCollectorKind
import dev.mazewall.profiler.api.ProfileDocument
import dev.mazewall.profiler.api.ProfileEnvironment
import dev.mazewall.profiler.api.ProfileEvidence
import dev.mazewall.profiler.api.ProfileIntegrity
import dev.mazewall.profiler.api.ProfileObservation
import dev.mazewall.profiler.api.ProfileStrategy
import dev.mazewall.profiler.api.ProfilingCoverage
import dev.mazewall.profiler.api.ProfilingResult
import dev.mazewall.profiler.api.StackAttribution
import org.junit.jupiter.api.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue

class ProfilingCoverageTest {
    @Test
    fun `subprocess coverage classifies denied unseen and blind io_uring modes accurately`() {
        val disabledEnv = ProfileEnvironment("6.12.0", EbpfLoad.Denied("unprivileged"), ioUringDisabled = true)
        val blocked =
            ProfilingCoverage.inferSubprocess(
                strategyReason = "DENY io_uring",
                observations = emptyList(),
                droppedEvents = 0,
                drainComplete = true,
                environment = disabledEnv,
                deniedIoUringAttempts = 2,
                extraWarnings = listOf("extra advisory"),
            )
        assertEquals(IoUringVisibility.BLOCKED, blocked.ioUring)
        assertTrue(blocked.complete)
        assertTrue(blocked.warnings.any { "blocked 2 io_uring" in it })
        assertTrue("extra advisory" in blocked.warnings)

        val docJson = ProfilingResult(Unit, BillOfBehavior(), emptyMap(), blocked).toProfileDocumentJson()
        val roundTripped = ProfileDocument.fromJson(docJson)
        assertEquals(ProfileCollectorKind.SUBPROCESS_USER_NOTIF, roundTripped.coverage.collectorKind)
        assertNull(roundTripped.coverage.strategy)
        assertEquals(IoUringVisibility.BLOCKED, roundTripped.coverage.ioUring)
        assertTrue(roundTripped.coverage.complete)

        val disabledUnused =
            ProfilingCoverage.inferSubprocess(
                strategyReason = "DENY io_uring",
                observations = emptyList(),
                droppedEvents = 0,
                drainComplete = true,
                environment = disabledEnv,
                deniedIoUringAttempts = 0,
            )
        assertEquals(IoUringVisibility.DISABLED_FOR_HYBRID, disabledUnused.ioUring)
        assertTrue(disabledUnused.complete)

        val enabledEnv = disabledEnv.copy(ioUringDisabled = false)
        val allowUnseen =
            ProfilingCoverage.inferSubprocess(
                strategyReason = "ALLOW io_uring",
                observations = emptyList(),
                droppedEvents = 0,
                drainComplete = true,
                environment = enabledEnv,
            )
        assertEquals(IoUringVisibility.UNSEEN, allowUnseen.ioUring)
        assertTrue(allowUnseen.complete)

        val uringObs =
            listOf(
                ProfileObservation.Syscall(
                    ObservationCorrelation(1, Tid(1)),
                    ObservationSource.USER_NOTIF,
                    Syscall.IO_URING_SETUP.name,
                ),
            )
        val allowBlind =
            ProfilingCoverage.inferSubprocess(
                strategyReason = "ALLOW io_uring",
                observations = uringObs,
                droppedEvents = 0,
                drainComplete = true,
                environment = enabledEnv,
            )
        assertEquals(IoUringVisibility.BLIND, allowBlind.ioUring)
        assertEquals(false, allowBlind.complete)
    }

    @Test
    fun `evidence reports complete and incomplete profiles honestly`() {
        val complete = ProfilingCoverage.absent().copy(drainComplete = true, integrity = ProfileIntegrity(true))
        assertSame(ProfileEvidence.Complete, complete.evidence())

        val incomplete = ProfilingCoverage.absent().copy(integrity = ProfileIntegrity(false))
        val evidence = assertIs<ProfileEvidence.Incomplete>(incomplete.evidence())
        assertEquals(listOf("profile is incomplete"), evidence.reasons)
    }

    @Test
    fun `prior failed path resolution makes a complete profile incomplete`() {
        val current = ProfilingCoverage.absent().copy(
            pathResolution = PathResolutionQuality.RESOLVED,
            drainComplete = true,
            integrity = ProfileIntegrity(true),
        )
        val prior = ProfilingCoverage.absent().copy(pathResolution = PathResolutionQuality.FAILED)

        val retained = current.retainStricterPathResolution(prior)

        assertEquals(PathResolutionQuality.FAILED, retained.pathResolution)
        assertEquals(false, retained.complete)
        assertEquals(listOf("prior USER_NOTIF path resolution was FAILED"), retained.warnings)
    }

    @Test
    fun `already stricter path resolution retains the original coverage dimensions`() {
        val current = ProfilingCoverage.absent().copy(pathResolution = PathResolutionQuality.MIXED)
        val prior = ProfilingCoverage.absent().copy(pathResolution = PathResolutionQuality.RESOLVED)

        assertEquals(current, current.retainStricterPathResolution(prior))
    }

    @Test
    fun `eBPF inference records missing drain events and io uring evidence`() {
        val coverage =
            ProfilingCoverage.infer(
                strategy = ProfileStrategy.EBPF,
                strategyReason = "test",
                processWide = true,
                observations = emptyList(),
                stacks = StackAttribution.CAPTURED,
                droppedEvents = 2,
                drainComplete = false,
                environment = ProfilingCoverage.absent().environment,
            )

        assertEquals(false, coverage.complete)
        assertEquals(
            listOf(
                "event drain did not complete",
                "dropped 2 events",
                "eBPF did not observe io_uring; destinations are unproven",
            ),
            coverage.warnings,
        )
    }

    @Test
    fun `ProfileIntegrity stores explicit pathFailures and ProfileCollectorKind separates non-session collectors`() {
        val failure =
            dev.mazewall.profiler.api.PathResolutionFailure(
                operandIndex = 0,
                reason = dev.mazewall.profiler.api.PathResolutionFailure.Reason.Missing,
                detail = "missing operand",
            )
        val integrity = ProfileIntegrity(complete = false, warnings = listOf("base warning"), pathFailures = listOf(failure))
        assertEquals(listOf(failure), integrity.pathFailures)
        assertEquals(
            listOf("base warning", "path operand 0: Missing; missing operand"),
            integrity.warnings,
        )
        val withFailure = ProfilingCoverage.absent().copy(integrity = integrity)
        assertEquals(listOf(failure), withFailure.pathFailures)

        val strace =
            ProfilingCoverage.infer(
                collectorKind = ProfileCollectorKind.STRACE,
                strategyReason = "floor probe",
                processWide = true,
                observations = emptyList(),
                stacks = StackAttribution.SKIPPED,
                droppedEvents = 0,
                drainComplete = true,
                environment = ProfilingCoverage.absent().environment,
            )
        assertEquals(ProfileCollectorKind.STRACE, strace.collectorKind)
        assertNull(strace.strategy)

        val auto =
            ProfilingCoverage.infer(
                strategy = ProfileStrategy.AUTO,
                strategyReason = "auto selected user_notif",
                processWide = true,
                observations = emptyList(),
                stacks = StackAttribution.SKIPPED,
                droppedEvents = 0,
                drainComplete = true,
                environment = ProfilingCoverage.absent().environment,
            )
        assertEquals(ProfileCollectorKind.USER_NOTIF, auto.collectorKind)
        assertEquals(ProfileStrategy.AUTO, auto.strategy)
    }
}
