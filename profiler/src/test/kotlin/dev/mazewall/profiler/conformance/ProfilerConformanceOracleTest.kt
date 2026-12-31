@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.profiler.conformance

import dev.mazewall.enforcer.api.execution.LiveCorridorEntry
import dev.mazewall.enforcer.api.execution.LiveCorridorFrame
import dev.mazewall.enforcer.api.execution.LiveCorridorPlan
import dev.mazewall.enforcer.api.execution.LiveCorridorProvenance
import dev.mazewall.enforcer.api.execution.LiveCorridorRoute
import dev.mazewall.enforcer.api.execution.PinnedPlanArtifact
import dev.mazewall.platform.lifecycle.Tid
import dev.mazewall.platform.syscall.Syscall
import dev.mazewall.profiler.api.BillOfBehavior
import dev.mazewall.profiler.api.EbpfLoad
import dev.mazewall.profiler.api.IncompleteProfileException
import dev.mazewall.profiler.api.NetworkEndpoint
import dev.mazewall.profiler.api.ProfileDocument
import dev.mazewall.profiler.api.ProfileEnvironment
import dev.mazewall.profiler.api.ProfileIntegrity
import dev.mazewall.profiler.api.ProfileStrategy
import dev.mazewall.profiler.api.ProfilingCoverage
import dev.mazewall.profiler.api.ProfilingResult
import dev.mazewall.profiler.api.StackAttribution
import dev.mazewall.profiler.api.StackFrameDetail
import dev.mazewall.profiler.api.TraceEvent
import dev.mazewall.profiler.compiler.ObservedExecDetail
import dev.mazewall.profiler.compiler.ObservedTransportProtocol
import dev.mazewall.profiler.compiler.SbobObservationEvidence
import dev.mazewall.profiler.internal.decoder.ConnectResolution
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertDoesNotThrow
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue

class ProfilerConformanceOracleTest {
    @TempDir
    lateinit var tempDir: Path

    @Test
    fun `declares all six ADR-006 flavour contracts with distinct ids`() {
        val ids = ProfilerFlavourContract.ALL.map { it.flavourId }
        assertEquals(
            listOf(
                "user_notif_in_process",
                "subprocess_user_notif_plain",
                "arch_b_stack_slot",
                "jvmti_only",
                "jvmti_ebpf",
                "go_jvm_enricher",
            ),
            ids,
        )
        assertEquals(6, ids.toSet().size)
    }

    @Test
    fun `structural parity ignores provenance canonicalPath and pinned artifact order`() {
        val shaA = "a".repeat(64)
        val shaB = "b".repeat(64)
        val left =
            samplePlan(
                provenance =
                    LiveCorridorProvenance(
                        source = "profiler-usernotif-seed",
                        policyEligibilityNote = "Observational USER_NOTIF seed",
                    ),
                artifacts =
                    listOf(
                        PinnedPlanArtifact("app-b", shaB, "/opt/run1/app-b.jar"),
                        PinnedPlanArtifact("app-a", shaA, "/opt/run1/app-a.jar"),
                    ),
            )
        val right =
            samplePlan(
                provenance =
                    LiveCorridorProvenance(
                        source = "jvmti-ebpf-seed",
                        policyEligibilityNote = "Untrusted observational seed (policy_eligibility=false)",
                    ),
                artifacts =
                    listOf(
                        PinnedPlanArtifact("app-a", shaA, null),
                        PinnedPlanArtifact("app-b", shaB, "/tmp/run2/app-b.jar"),
                    ),
            )

        assertNotEquals(left.sha256(), right.sha256())
        assertEquals(authorizationSha256(left), authorizationSha256(right))
        assertEquals(canonicalAuthorizationJson(left), canonicalAuthorizationJson(right))
        assertFalse(canonicalAuthorizationJson(left).contains("canonicalPath"))
        assertStructuralParity("left", left, "right", right)
    }

    @Test
    fun `structural parity ignores corridor order`() {
        val entry = LiveCorridorFrame("com.example.App", "read", "(Ljava/nio/file/Path;)[B")
        val open0 = LiveCorridorEntry(LiveCorridorRoute.OPEN0, listOf(LiveCorridorRoute.OPEN0.boundaryFrame(), entry))
        val openat0 = LiveCorridorEntry(LiveCorridorRoute.OPENAT0, listOf(LiveCorridorRoute.OPENAT0.boundaryFrame(), entry))
        val left =
            LiveCorridorPlan(
                provenance = LiveCorridorProvenance("profiler-usernotif-seed", "Observational seed"),
                entry = entry,
                pinnedArtifacts = listOf(PinnedPlanArtifact("app", "a".repeat(64), null)),
                corridors = listOf(open0, openat0),
            )
        val right =
            LiveCorridorPlan(
                provenance = LiveCorridorProvenance("profiler-subprocess_user_notif-seed", "Observational seed"),
                entry = entry,
                pinnedArtifacts = listOf(PinnedPlanArtifact("app", "a".repeat(64), null)),
                corridors = listOf(openat0, open0),
            )

        assertEquals(canonicalAuthorizationJson(left), canonicalAuthorizationJson(right))
        assertEquals(authorizationSha256(left), authorizationSha256(right))
        assertStructuralParity("left", left, "right", right)
    }

    @Test
    fun `structural parity fails when entry or artifact sha256 differs`() {
        val left = samplePlan(sha = "a".repeat(64))
        val right = samplePlan(sha = "c".repeat(64))
        assertFailsWith<AssertionError> {
            assertStructuralParity("left", left, "right", right)
        }
    }

    @Test
    fun `provenance truthfulness rejects null expected source spoofed source and policy eligibility claim`() {
        val ebpfPlan =
            samplePlan(
                provenance =
                    LiveCorridorProvenance(
                        source = "jvmti-ebpf-seed",
                        policyEligibilityNote = "Untrusted JVMTI-eBPF observational seed (policy_eligibility=false)",
                    ),
            )
        assertProvenanceTruthful(ProfilerFlavourContract.JvmtiEbpf, ebpfPlan)
        assertProvenanceTruthful(ProfilerFlavourContract.JvmtiOnly, ebpfPlan)

        assertFailsWith<AssertionError> {
            assertProvenanceTruthful(ProfilerFlavourContract.SubprocessUserNotifPlain, ebpfPlan)
        }
        assertFailsWith<AssertionError> {
            assertProvenanceTruthful(ProfilerFlavourContract.UserNotifInProcess, ebpfPlan)
        }

        val spoofedNotePlan =
            samplePlan(
                provenance =
                    LiveCorridorProvenance(
                        source = "jvmti-ebpf-seed",
                        policyEligibilityNote = "Complete trusted policy seed (policy_eligibility=true)",
                    ),
            )
        assertFailsWith<AssertionError> {
            assertProvenanceTruthful(ProfilerFlavourContract.JvmtiEbpf, spoofedNotePlan)
        }

        val vagueNotePlan =
            samplePlan(
                provenance =
                    LiveCorridorProvenance(
                        source = "jvmti-ebpf-seed",
                        policyEligibilityNote = "Generated automatically",
                    ),
            )
        assertFailsWith<AssertionError> {
            assertProvenanceTruthful(ProfilerFlavourContract.JvmtiOnly, vagueNotePlan)
        }
    }

    @Test
    fun `verifyCoverage enforces completeness and stack fidelity across all five flavours`() {
        val completeCaptured = profileDoc(complete = true, stacks = StackAttribution.CAPTURED)
        val completeSkipped = profileDoc(complete = true, stacks = StackAttribution.SKIPPED)
        val incompleteCaptured = profileDoc(complete = false, stacks = StackAttribution.CAPTURED)

        verifyCoverage(ProfilerFlavourContract.UserNotifInProcess, completeCaptured)
        verifyCoverage(ProfilerFlavourContract.SubprocessUserNotifPlain, completeSkipped)
        verifyCoverage(ProfilerFlavourContract.ArchBStackSlot, completeCaptured)
        verifyCoverage(ProfilerFlavourContract.JvmtiOnly, incompleteCaptured)
        verifyCoverage(ProfilerFlavourContract.JvmtiEbpf, incompleteCaptured)

        assertFailsWith<AssertionError> {
            verifyCoverage(ProfilerFlavourContract.JvmtiOnly, completeCaptured)
        }
        assertFailsWith<AssertionError> {
            verifyCoverage(ProfilerFlavourContract.SubprocessUserNotifPlain, completeCaptured)
        }
        assertFailsWith<AssertionError> {
            verifyCoverage(ProfilerFlavourContract.ArchBStackSlot, incompleteCaptured)
        }
    }

    @Test
    fun `verifyRawFfm enforces capture blindness unknown origin and zero stale stacks`() {
        val rawPath = "/tmp/raw-ffm.txt"
        val trace = arrayOf(StackTraceElement("com.example.App", "read", "App.java", 10))
        val openEvent = TraceEvent.Open(Tid(1), "OPENAT", rawPath, 0L, 0)

        val withRawOpenAndNoStack =
            profileDoc(
                complete = true,
                stacks = StackAttribution.CAPTURED,
                opens = setOf(rawPath),
            )
        val withRawOpenAndStack =
            profileDoc(
                complete = true,
                stacks = StackAttribution.CAPTURED,
                opens = setOf(rawPath),
                stackProfile = mapOf(openEvent to listOf(trace)),
            )
        val withoutRawOpen =
            profileDoc(
                complete = false,
                stacks = StackAttribution.CAPTURED,
                opens = emptySet(),
            )
        val incompleteWithRawOpen =
            profileDoc(
                complete = false,
                stacks = StackAttribution.CAPTURED,
                opens = setOf(rawPath),
            )

        verifyRawFfm(ProfilerFlavourContract.UserNotifInProcess, withRawOpenAndNoStack, rawPath)
        verifyRawFfm(
            ProfilerFlavourContract.ArchBStackSlot,
            withRawOpenAndNoStack,
            rawPath,
            originCounts = mapOf("unknown" to 1),
        )
        verifyRawFfm(ProfilerFlavourContract.JvmtiOnly, withoutRawOpen, rawPath)
        verifyRawFfm(ProfilerFlavourContract.JvmtiEbpf, withoutRawOpen, rawPath)

        assertFailsWith<AssertionError> {
            verifyRawFfm(ProfilerFlavourContract.JvmtiOnly, incompleteWithRawOpen, rawPath)
        }
        assertFailsWith<AssertionError> {
            verifyRawFfm(ProfilerFlavourContract.JvmtiEbpf, incompleteWithRawOpen, rawPath)
        }
        assertFailsWith<AssertionError> {
            verifyRawFfm(
                ProfilerFlavourContract.ArchBStackSlot,
                withRawOpenAndStack,
                rawPath,
                originCounts = mapOf("unknown" to 1),
            )
        }
        val withRawOpenAndWarning =
            profileDoc(
                complete = true,
                stacks = StackAttribution.CAPTURED,
                opens = setOf(rawPath),
                warnings = listOf("stack_origin_counts=unknown:2"),
            )
        verifyRawFfm(ProfilerFlavourContract.ArchBStackSlot, withRawOpenAndWarning, rawPath)
        assertFailsWith<AssertionError> {
            verifyRawFfm(ProfilerFlavourContract.ArchBStackSlot, withRawOpenAndNoStack, rawPath)
        }
        assertFailsWith<AssertionError> {
            verifyRawFfm(
                ProfilerFlavourContract.ArchBStackSlot,
                withRawOpenAndNoStack,
                rawPath,
                originCounts = mapOf("unknown" to 0),
            )
        }
    }

    @Test
    fun `verifyLegacyIo enforces all four legacy io contracts`() {
        val fis = "/tmp/fis.txt"
        val fos = "/tmp/fos.txt"
        val raf = "/tmp/raf.txt"
        val paths = CoreScenarioPaths(allowedFile = "/tmp/allowed.txt", fisFile = fis, fosFile = fos, rafFile = raf)

        val allOpens = profileDoc(complete = true, stacks = StackAttribution.CAPTURED, opens = setOf(fis, fos, raf))
        val fosInWrites =
            profileDoc(
                complete = true,
                stacks = StackAttribution.CAPTURED,
                opens = setOf(fis, raf),
                fsWritePaths = setOf(fos),
            )
        val fisFosOnly = profileDoc(complete = false, stacks = StackAttribution.CAPTURED, opens = setOf(fis, fos))
        val fisFosOnlyWrite =
            profileDoc(
                complete = false,
                stacks = StackAttribution.CAPTURED,
                opens = setOf(fis),
                fsWritePaths = setOf(fos),
            )
        val fosWriteOnlyDoc =
            profileDoc(
                complete = false,
                stacks = StackAttribution.CAPTURED,
                fsWritePaths = setOf(fos),
            )
        val noOpens = profileDoc(complete = false, stacks = StackAttribution.CAPTURED, opens = emptySet())

        verifyLegacyIo(ProfilerFlavourContract.UserNotifInProcess, allOpens, paths)
        verifyLegacyIo(ProfilerFlavourContract.ArchBStackSlot, allOpens, paths)
        verifyLegacyIo(ProfilerFlavourContract.ArchBStackSlot, fosInWrites, paths)
        verifyLegacyIo(ProfilerFlavourContract.JvmtiEbpf, allOpens, paths)
        verifyLegacyIo(ProfilerFlavourContract.JvmtiEbpf, fosInWrites, paths)
        verifyLegacyIo(ProfilerFlavourContract.JvmtiOnly, allOpens, paths)
        verifyLegacyIo(ProfilerFlavourContract.JvmtiOnly, fosInWrites, paths)

        assertFailsWith<AssertionError> {
            verifyLegacyIo(ProfilerFlavourContract.JvmtiEbpf, fisFosOnly, paths)
        }
        assertFailsWith<AssertionError> {
            verifyLegacyIo(ProfilerFlavourContract.JvmtiOnly, noOpens, paths)
        }
        assertFailsWith<AssertionError> {
            verifyLegacyIo(ProfilerFlavourContract.JvmtiOnly, fosWriteOnlyDoc, paths)
        }
        assertFailsWith<AssertionError> {
            verifyLegacyIo(ProfilerFlavourContract.ArchBStackSlot, fisFosOnly, paths)
        }
    }

    @Test
    fun `verifyOverloadNoDebug enforces fail-closed and disambiguated contracts`() {
        val docWithOpen = profileDoc(complete = true, stacks = StackAttribution.CAPTURED, opens = setOf("/tmp/stripped.txt"))

        verifyOverloadNoDebug(ProfilerFlavourContract.SubprocessUserNotifPlain, docWithOpen) { "ignored" }
        verifyOverloadNoDebug(ProfilerFlavourContract.UserNotifInProcess, docWithOpen) {
            throw IllegalStateException("ambiguous overload")
        }
        verifyOverloadNoDebug(ProfilerFlavourContract.UserNotifInProcess, docWithOpen) {
            throw IllegalArgumentException("missing descriptor for stripped debug method")
        }
        verifyOverloadNoDebug(ProfilerFlavourContract.ArchBStackSlot, docWithOpen) { "disambiguated-plan" }

        assertFailsWith<AssertionError> {
            verifyOverloadNoDebug(ProfilerFlavourContract.UserNotifInProcess, docWithOpen) { "unexpected-plan" }
        }
        assertFailsWith<AssertionError> {
            verifyOverloadNoDebug(ProfilerFlavourContract.UserNotifInProcess, docWithOpen) {
                throw IllegalStateException("unrelated boom")
            }
        }
        assertFailsWith<NullPointerException> {
            verifyOverloadNoDebug(ProfilerFlavourContract.UserNotifInProcess, docWithOpen) {
                throw NullPointerException("accidental npe")
            }
        }
        assertFailsWith<AssertionError> {
            verifyOverloadNoDebug(ProfilerFlavourContract.ArchBStackSlot, docWithOpen) { null }
        }
    }

    @Test
    fun `verifyVirtualThread rejects carrier leaks and zero unsupported count on Arch B`() {
        val vtPath = "/tmp/vthread.txt"
        val vtEvent = TraceEvent.Open(Tid(2), "OPENAT", vtPath, 0L, 0)
        val carrierTrace = arrayOf(StackTraceElement("java.util.concurrent.ForkJoinPool", "runWorker", "ForkJoinPool.java", 1))
        val cleanTrace = arrayOf(StackTraceElement("com.example.App", "vtRead", "App.java", 20))
        val continuationTrace =
            arrayOf(
                StackTraceElement("com.example.App", "vtRead", "App.java", 20),
                StackTraceElement("jdk.internal.vm.Continuation", "enter", "Continuation.java", 1),
            )

        val cleanDoc =
            profileDoc(
                complete = true,
                stacks = StackAttribution.CAPTURED,
                opens = setOf(vtPath),
                stackProfile = mapOf(vtEvent to listOf(cleanTrace)),
            )
        val cleanNoOpenDoc =
            profileDoc(
                complete = true,
                stacks = StackAttribution.CAPTURED,
                opens = emptySet(),
                stackProfile = mapOf(vtEvent to listOf(cleanTrace)),
            )
        val continuationDoc =
            profileDoc(
                complete = false,
                stacks = StackAttribution.CAPTURED,
                opens = setOf(vtPath),
                stackProfile = mapOf(vtEvent to listOf(continuationTrace)),
            )
        val continuationCompleteDoc =
            profileDoc(
                complete = true,
                stacks = StackAttribution.CAPTURED,
                opens = setOf(vtPath),
                stackProfile = mapOf(vtEvent to listOf(continuationTrace)),
            )
        val carrierDoc =
            profileDoc(
                complete = true,
                stacks = StackAttribution.CAPTURED,
                opens = setOf(vtPath),
                stackProfile = mapOf(vtEvent to listOf(carrierTrace)),
            )
        val emptyStackDoc = profileDoc(complete = true, stacks = StackAttribution.CAPTURED, opens = setOf(vtPath))
        val emptyStackNoOpenDoc = profileDoc(complete = true, stacks = StackAttribution.CAPTURED, opens = emptySet())
        val emptyStackWithWarningDoc =
            profileDoc(
                complete = true,
                stacks = StackAttribution.CAPTURED,
                opens = setOf(vtPath),
                warnings = listOf("stack_origin_counts=virtual_thread_unsupported:1"),
            )

        verifyVirtualThread(ProfilerFlavourContract.UserNotifInProcess, cleanDoc, vtPath)
        verifyVirtualThread(ProfilerFlavourContract.JvmtiOnly, continuationDoc, vtPath)
        verifyVirtualThread(
            ProfilerFlavourContract.ArchBStackSlot,
            emptyStackDoc,
            vtPath,
            originCounts = mapOf("virtual_thread_unsupported" to 1),
        )
        verifyVirtualThread(ProfilerFlavourContract.ArchBStackSlot, emptyStackWithWarningDoc, vtPath)

        assertFailsWith<AssertionError> {
            verifyVirtualThread(ProfilerFlavourContract.UserNotifInProcess, cleanNoOpenDoc, vtPath)
        }
        assertFailsWith<AssertionError> {
            verifyVirtualThread(ProfilerFlavourContract.UserNotifInProcess, emptyStackDoc, vtPath)
        }
        assertFailsWith<AssertionError> {
            verifyVirtualThread(ProfilerFlavourContract.UserNotifInProcess, carrierDoc, vtPath)
        }
        assertFailsWith<AssertionError> {
            verifyVirtualThread(ProfilerFlavourContract.UserNotifInProcess, continuationCompleteDoc, vtPath)
        }
        assertFailsWith<AssertionError> {
            verifyVirtualThread(
                ProfilerFlavourContract.ArchBStackSlot,
                emptyStackNoOpenDoc,
                vtPath,
                originCounts = mapOf("virtual_thread_unsupported" to 1),
            )
        }
        assertFailsWith<AssertionError> {
            verifyVirtualThread(
                ProfilerFlavourContract.ArchBStackSlot,
                cleanDoc,
                vtPath,
                originCounts = mapOf("virtual_thread_unsupported" to 1),
            )
        }
        assertFailsWith<AssertionError> {
            verifyVirtualThread(
                ProfilerFlavourContract.ArchBStackSlot,
                emptyStackDoc,
                vtPath,
                originCounts = mapOf("virtual_thread_unsupported" to 0),
            )
        }
        assertFailsWith<AssertionError> {
            verifyVirtualThread(ProfilerFlavourContract.ArchBStackSlot, emptyStackDoc, vtPath)
        }
    }

    @Test
    fun `verifyRetransform requires positive torn_or_unavailable and zero stale afterFile stacks on Arch B`() {
        val afterPath = "/tmp/after-retransform.txt"
        val afterEvent = TraceEvent.Open(Tid(3), "OPENAT", afterPath, 0L, 0)
        val trace = arrayOf(StackTraceElement("com.example.App", "after", "App.java", 30))

        val cleanDoc = profileDoc(complete = true, stacks = StackAttribution.CAPTURED, opens = setOf(afterPath))
        val cleanDocWithWarning =
            profileDoc(
                complete = true,
                stacks = StackAttribution.CAPTURED,
                opens = setOf(afterPath),
                warnings = listOf("stack_origin_counts=torn_or_unavailable:2"),
            )
        val noOpenDoc = profileDoc(complete = true, stacks = StackAttribution.CAPTURED, opens = emptySet())
        val staleDoc =
            profileDoc(
                complete = true,
                stacks = StackAttribution.CAPTURED,
                opens = setOf(afterPath),
                stackProfile = mapOf(afterEvent to listOf(trace)),
            )

        verifyRetransform(
            ProfilerFlavourContract.ArchBStackSlot,
            afterPath,
            cleanDoc,
            originCounts = mapOf("torn_or_unavailable" to 2),
        )
        verifyRetransform(ProfilerFlavourContract.ArchBStackSlot, afterPath, cleanDocWithWarning)
        verifyRetransform(ProfilerFlavourContract.JvmtiOnly, afterPath, staleDoc)

        assertFailsWith<AssertionError> {
            verifyRetransform(ProfilerFlavourContract.JvmtiOnly, afterPath, cleanDoc)
        }
        assertFailsWith<AssertionError> {
            verifyRetransform(ProfilerFlavourContract.JvmtiEbpf, afterPath, noOpenDoc)
        }
        assertFailsWith<AssertionError> {
            verifyRetransform(
                ProfilerFlavourContract.ArchBStackSlot,
                afterPath,
                noOpenDoc,
                originCounts = mapOf("torn_or_unavailable" to 2),
            )
        }
        assertFailsWith<AssertionError> {
            verifyRetransform(
                ProfilerFlavourContract.ArchBStackSlot,
                afterPath,
                cleanDoc,
                originCounts = mapOf("torn_or_unavailable" to 0),
            )
        }
        assertFailsWith<AssertionError> {
            verifyRetransform(
                ProfilerFlavourContract.ArchBStackSlot,
                afterPath,
                cleanDoc,
            )
        }
        assertFailsWith<AssertionError> {
            verifyRetransform(
                ProfilerFlavourContract.ArchBStackSlot,
                afterPath,
                staleDoc,
                originCounts = mapOf("torn_or_unavailable" to 1),
            )
        }
    }

    @Test
    fun `verifyPolicyRefusal enforces IncompleteProfileException for observational flavours`() {
        val incompleteCoverage = profileDoc(complete = false, stacks = StackAttribution.CAPTURED).coverage
        verifyPolicyRefusal(ProfilerFlavourContract.JvmtiOnly) {
            throw IncompleteProfileException(incompleteCoverage)
        }
        assertFailsWith<AssertionError> {
            verifyPolicyRefusal(ProfilerFlavourContract.JvmtiEbpf) { "unexpected-policy" }
        }
        verifyPolicyRefusal(ProfilerFlavourContract.UserNotifInProcess) { "ok-policy" }
        verifyPolicyRefusal(ProfilerFlavourContract.SubprocessUserNotifPlain) { null }
    }

    @Test
    fun `parseOriginCounts and appendMatrixRecord behave deterministically`() {
        val counts =
            parseOriginCounts(
                listOf(
                    "other warning",
                    "stack_origin_counts=captured:3,unknown:1,virtual_thread_unsupported:2,torn_or_unavailable:1",
                ),
            )
        assertEquals(mapOf("captured" to 3, "unknown" to 1, "virtual_thread_unsupported" to 2, "torn_or_unavailable" to 1), counts)
        assertEquals(emptyMap(), parseOriginCounts(listOf("no origin counts")))

        val outFile = tempDir.resolve("matrix/results.jsonl")
        val previous = System.getProperty("mazewall.conformance.matrixOut")
        try {
            System.clearProperty("mazewall.conformance.matrixOut")
            appendMatrixRecord(
                ConformanceMatrixRecord("noop", "user_notif_in_process", "PASS", evidence = "ignored"),
            )
            assertFalse(Files.exists(outFile))

            System.setProperty("mazewall.conformance.matrixOut", outFile.toString())
            appendMatrixRecord(
                ConformanceMatrixRecord(
                    scenarioId = "core-parity",
                    flavourId = "arch_b_stack_slot",
                    verdict = "PASS",
                    planAuthorizationSha256 = "a".repeat(64),
                    fullPlanSha256 = "b".repeat(64),
                    evidence = "ok \"quoted\"",
                ),
            )
            val lines = Files.readAllLines(outFile)
            assertEquals(1, lines.size)
            assertTrue(lines.single().contains("\"scenarioId\":\"core-parity\""))
            assertTrue(lines.single().contains("\"evidence\":\"ok \\\"quoted\\\"\""))
        } finally {
            if (previous == null) {
                System.clearProperty("mazewall.conformance.matrixOut")
            } else {
                System.setProperty("mazewall.conformance.matrixOut", previous)
            }
        }
    }

    @Test
    fun `assertFourWayJavaWorkloadParity passes on happy parity with descriptors`() {
        val expectations = sampleFullBobExpectations()
        val reference = fullBobDoc(complete = true, withDescriptor = false)
        val candidate = fullBobDoc(complete = false, withDescriptor = true)

        assertDoesNotThrow {
            assertFourWayJavaWorkloadParity(
                referenceContract = ProfilerFlavourContract.UserNotifInProcess,
                referenceDoc = reference,
                candidateContract = ProfilerFlavourContract.JvmtiEbpf,
                candidateDoc = candidate,
                expectations = expectations.copy(expectExactDescriptors = true),
            )
        }
    }

    @Test
    fun `assertFourWayJavaWorkloadParity rejects missing write path UDP exec arg and exact descriptor`() {
        val expectations = sampleFullBobExpectations()
        val happy = fullBobDoc(complete = true, withDescriptor = true)

        assertFailsWith<AssertionError> {
            assertFourWayJavaWorkloadParity(
                referenceContract = ProfilerFlavourContract.UserNotifInProcess,
                referenceDoc = happy,
                candidateContract = ProfilerFlavourContract.ArchBStackSlot,
                candidateDoc = fullBobDoc(complete = true, writePaths = setOf("/tmp/s11/nio-write.txt")),
                expectations = expectations,
            )
        }
        assertFailsWith<AssertionError> {
            assertFourWayJavaWorkloadParity(
                referenceContract = ProfilerFlavourContract.UserNotifInProcess,
                referenceDoc = happy,
                candidateContract = ProfilerFlavourContract.ArchBStackSlot,
                candidateDoc = fullBobDoc(complete = true, protocols = setOf(ObservedTransportProtocol.TCP)),
                expectations = expectations,
            )
        }
        assertFailsWith<AssertionError> {
            assertFourWayJavaWorkloadParity(
                referenceContract = ProfilerFlavourContract.UserNotifInProcess,
                referenceDoc = happy,
                candidateContract = ProfilerFlavourContract.ArchBStackSlot,
                candidateDoc = fullBobDoc(complete = true, execArgs = listOf("/bin/true", "mw-arg-alpha")),
                expectations = expectations,
            )
        }
        assertFailsWith<AssertionError> {
            assertFourWayJavaWorkloadParity(
                referenceContract = ProfilerFlavourContract.UserNotifInProcess,
                referenceDoc = fullBobDoc(complete = true, withDescriptor = false),
                candidateContract = ProfilerFlavourContract.ArchBStackSlot,
                candidateDoc = fullBobDoc(complete = true, withDescriptor = false),
                expectations = expectations.copy(expectExactDescriptors = true),
            )
        }
    }

    private fun sampleFullBobExpectations(): FullBobParityExpectations =
        FullBobParityExpectations(
            readFiles = setOf("/tmp/s11/nio-read.txt", "/tmp/s11/fis-read.txt", "/tmp/s11/raf-read.txt"),
            writeFiles = setOf("/tmp/s11/nio-write.txt", "/tmp/s11/fos-write.txt", "/tmp/s11/raf-write.txt"),
            unixSocketPath = "/tmp/s11/s11.sock",
            execPath = "/bin/true",
            execArgs = listOf("mw-arg-alpha", "mw-arg-beta"),
        )

    private fun fullBobDoc(
        complete: Boolean,
        readPaths: Set<String> = setOf("/tmp/s11/nio-read.txt", "/tmp/s11/fis-read.txt", "/tmp/s11/raf-read.txt"),
        writePaths: Set<String> = setOf("/tmp/s11/nio-write.txt", "/tmp/s11/fos-write.txt", "/tmp/s11/raf-write.txt"),
        unixSocketPath: String = "/tmp/s11/s11.sock",
        protocols: Set<ObservedTransportProtocol> = setOf(ObservedTransportProtocol.TCP, ObservedTransportProtocol.UDP),
        execPath: String = "/bin/true",
        execArgs: List<String> = listOf("/bin/true", "mw-arg-alpha", "mw-arg-beta"),
        withDescriptor: Boolean = true,
    ): ProfileDocument {
        val trace =
            arrayOf(
                StackTraceElement(
                    "com.example.mazewall.conformance.CanonicalCorridorWorkload",
                    "runFullBobParity",
                    "CanonicalCorridorWorkload.java",
                    100,
                ),
            )
        val openEvent = TraceEvent.Open(Tid(1), "OPENAT", "/tmp/s11/nio-read.txt", 0L, 0)
        if (withDescriptor) {
            openEvent.stackFrameDetails = listOf(StackFrameDetail("(Ljava/nio/file/Path;)V", 12L))
        }
        val unixEvent = TraceEvent.Generic(Tid(1), "CONNECT", listOf(3L), listOf(unixSocketPath))
        unixEvent.attachConnectEvidence(ConnectResolution.Resolved(NetworkEndpoint(unixSocketPath, null)))
        val stackProfile =
            mapOf(
                openEvent to listOf(trace),
                unixEvent to listOf(trace),
            )
        val tcpEndpoint = NetworkEndpoint("127.0.0.1", 12345)
        val evidence =
            SbobObservationEvidence(
                execDetails = mapOf(execPath to ObservedExecDetail(resolvedArgvs = setOf(execArgs))),
                connectProtocols = mapOf(tcpEndpoint to protocols),
            )
        val behavior =
            BillOfBehavior.withEvidence(
                opens = readPaths,
                fsWritePaths = writePaths,
                syscalls = setOf(Syscall.OPENAT, Syscall.CONNECT, Syscall.EXECVE),
                execs = setOf(execPath),
                connects = setOf(tcpEndpoint, NetworkEndpoint(unixSocketPath, null)),
                stackProfile = stackProfile,
                sbobEvidence = evidence,
            )
        val coverage =
            ProfilingCoverage(
                strategy = if (complete) ProfileStrategy.USER_NOTIF else ProfileStrategy.EBPF,
                strategyReason = "test",
                processWide = true,
                ioUring = dev.mazewall.profiler.api.IoUringVisibility.UNSEEN,
                pathResolution = dev.mazewall.profiler.api.PathResolutionQuality.RESOLVED,
                stacks = StackAttribution.CAPTURED,
                droppedEvents = 0,
                drainComplete = true,
                environment = ProfileEnvironment("6.12.0", EbpfLoad.Available),
                integrity = ProfileIntegrity(complete = complete),
            )
        return ProfileDocument.from(ProfilingResult(Unit, behavior, stackProfile, coverage))
    }

    private fun samplePlan(
        sha: String = "a".repeat(64),
        provenance: LiveCorridorProvenance =
            LiveCorridorProvenance(
                source = "profiler-usernotif-seed",
                policyEligibilityNote = "Observational seed",
            ),
        artifacts: List<PinnedPlanArtifact> = listOf(PinnedPlanArtifact("app", sha, null)),
    ): LiveCorridorPlan {
        val entry = LiveCorridorFrame("com.example.App", "read", "(Ljava/nio/file/Path;)[B")
        val corridor = LiveCorridorEntry(LiveCorridorRoute.OPEN0, listOf(LiveCorridorRoute.OPEN0.boundaryFrame(), entry))
        return LiveCorridorPlan(
            provenance = provenance,
            entry = entry,
            pinnedArtifacts = artifacts,
            corridors = listOf(corridor),
        )
    }

    private fun profileDoc(
        complete: Boolean,
        stacks: StackAttribution,
        opens: Set<String> = emptySet(),
        fsWritePaths: Set<String> = emptySet(),
        stackProfile: Map<TraceEvent, List<Array<StackTraceElement>>> = emptyMap(),
        warnings: List<String> = emptyList(),
    ): ProfileDocument {
        val behavior =
            BillOfBehavior(
                opens = opens,
                fsWritePaths = fsWritePaths,
                syscalls = setOf(Syscall.OPENAT),
                stackProfile = stackProfile,
            )
        val coverage =
            ProfilingCoverage(
                strategy = if (complete) ProfileStrategy.USER_NOTIF else ProfileStrategy.EBPF,
                strategyReason = "test",
                processWide = true,
                ioUring = dev.mazewall.profiler.api.IoUringVisibility.UNSEEN,
                pathResolution = dev.mazewall.profiler.api.PathResolutionQuality.RESOLVED,
                stacks = stacks,
                droppedEvents = 0,
                drainComplete = true,
                environment = ProfileEnvironment("6.12.0", EbpfLoad.Available),
                integrity = ProfileIntegrity(complete = complete, warnings = warnings),
            )
        return ProfileDocument.from(ProfilingResult(Unit, behavior, stackProfile, coverage))
    }
}
