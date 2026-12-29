@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.profiler.jvmtiebpf

import io.mazewall.enforcer.api.execution.LiveCorridorPlan
import io.mazewall.profiler.api.ProfileDocument
import io.mazewall.profiler.compiler.LiveCorridorExportOptions
import io.mazewall.profiler.compiler.LiveCorridorExportResult
import io.mazewall.profiler.compiler.LiveCorridorPlanExporter
import io.mazewall.profiler.compiler.PinnedJarSpec
import io.mazewall.profiler.conformance.ProfilerFlavourContract
import io.mazewall.profiler.conformance.assertProvenanceTruthful
import io.mazewall.profiler.conformance.assertStructuralParity
import io.mazewall.profiler.conformance.verifyCoverage
import io.mazewall.profiler.conformance.verifyPolicyRefusal
import io.mazewall.profiler.conformance.verifyRawFfm
import io.mazewall.profiler.jvmtiebpf.api.AgentCollectionMode
import io.mazewall.profiler.jvmtiebpf.api.AgentOptions
import io.mazewall.profiler.jvmtiebpf.api.JvmtiEbpfProfiler
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.Tag
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path

/**
 * Unprivileged conformance and differential parity tests for [AgentCollectionMode.JVMTI_ONLY]
 * and [AgentCollectionMode.JVMTI_USER_NOTIF] (Architecture B) against [CanonicalCorridorWorkload].
 */
class ProfilerFlavourDifferentialTest {
    @TempDir
    lateinit var tempDir: Path

    @Test
    @Tag("conformance:jvmti_only")
    fun `JVMTI_ONLY honours incomplete contract and honest blindness on raw-ffm and legacy-io`() {
        val agent = resolveJvmtiAgentOrSkip()
        val workloadJar = resolveWorkloadJarOrSkip()
        val appDir = Files.createDirectories(tempDir.resolve("app-core")).toRealPath()
        val allowedFile = Files.writeString(appDir.resolve("allowed.txt"), "core-ok").toRealPath()
        val rawFfmFile = Files.writeString(tempDir.resolve("raw-ffm.txt"), "raw-ok").toRealPath()
        val legacyReadFile = Files.writeString(tempDir.resolve("legacy-read.txt"), "legacy-read-ok").toRealPath()
        val legacyWriteFile = tempDir.resolve("legacy-write.txt").toAbsolutePath().normalize()

        JvmtiEbpfProfiler
            .open(
                AgentOptions(
                    agentLibrary = agent,
                    classpathEntries = listOf(workloadJar),
                    captureProfile = "full",
                    collectionMode = AgentCollectionMode.JVMTI_ONLY,
                ),
            ).use { profiler ->
                val coreResult =
                    profiler.profileCommand(
                        workloadCommand(workloadJar, "core", allowedFile.toString(), appDir.toString()),
                    )
                assertEquals(0, coreResult.value, "JVMTI_ONLY core workload failed")
                val coreDoc = ProfileDocument.fromJson(coreResult.toProfileDocumentJson())
                verifyCoverage(ProfilerFlavourContract.JvmtiOnly, coreDoc)
                verifyPolicyRefusal(ProfilerFlavourContract.JvmtiOnly) { coreResult.toPolicy() }

                val rawResult =
                    profiler.profileCommand(
                        workloadCommand(
                            workloadJar,
                            "raw-ffm",
                            rawFfmFile.toString(),
                            extraJvmArgs = listOf("--enable-native-access=ALL-UNNAMED"),
                        ),
                    )
                assertEquals(0, rawResult.value, "JVMTI_ONLY raw-ffm workload failed")
                val rawDoc = ProfileDocument.fromJson(rawResult.toProfileDocumentJson())
                assertFalse(rawDoc.coverage.complete, "JVMTI_ONLY raw-ffm profile must remain incomplete")
                verifyPolicyRefusal(ProfilerFlavourContract.JvmtiOnly) { rawResult.toPolicy() }
                verifyRawFfm(ProfilerFlavourContract.JvmtiOnly, rawDoc, rawFfmFile.toString())

                val legacyResult =
                    profiler.profileCommand(
                        workloadCommand(workloadJar, "legacy-io", legacyReadFile.toString(), legacyWriteFile.toString()),
                    )
                assertEquals(0, legacyResult.value, "JVMTI_ONLY legacy-io workload failed")
                val legacyDoc = ProfileDocument.fromJson(legacyResult.toProfileDocumentJson())
                assertFalse(legacyDoc.coverage.complete, "JVMTI_ONLY legacy-io profile must remain incomplete")
                verifyPolicyRefusal(ProfilerFlavourContract.JvmtiOnly) { legacyResult.toPolicy() }
                assertFalse(
                    legacyReadFile.toString() in legacyDoc.behavior.opens,
                    "JVMTI_ONLY must be honestly blind to legacy FIS/RAF path '$legacyReadFile'",
                )
                assertFalse(
                    legacyWriteFile.toString() in legacyDoc.behavior.opens,
                    "JVMTI_ONLY must be honestly blind to legacy FOS path '$legacyWriteFile'",
                )
            }
    }

    @Test
    @Tag("conformance:arch_b_stack_slot")
    @Tag("conformance:jvmti_only")
    fun `Arch B JVMTI_USER_NOTIF and JVMTI_ONLY export structurally identical LiveCorridorPlan`() {
        val jvmtiAgent = resolveJvmtiAgentOrSkip()
        val stackSlotAgent = resolveStackSlotAgentOrSkip()
        val workloadJar = resolveWorkloadJarOrSkip()
        val appDir = Files.createDirectories(tempDir.resolve("app-parity")).toRealPath()
        val allowedFile = Files.writeString(appDir.resolve("allowed.txt"), "parity-ok").toRealPath()
        val command = workloadCommand(workloadJar, "core", allowedFile.toString(), appDir.toString())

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
                    assertEquals(0, result.value, "Arch B JVMTI_USER_NOTIF core workload failed")
                    ProfileDocument.fromJson(result.toProfileDocumentJson())
                }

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
                    assertEquals(0, result.value, "JVMTI_ONLY core workload failed")
                    ProfileDocument.fromJson(result.toProfileDocumentJson())
                }

        val archBPlan = exportCorridorPlan("ArchB-JvmtiUserNotif", archBDoc, workloadJar)
        val jvmtiOnlyPlan = exportCorridorPlan("JVMTI_ONLY", jvmtiOnlyDoc, workloadJar)

        assertStructuralParity("ArchB-JvmtiUserNotif", archBPlan, "JVMTI_ONLY", jvmtiOnlyPlan)
        assertProvenanceTruthful(ProfilerFlavourContract.ArchBStackSlot, archBPlan)
        assertProvenanceTruthful(ProfilerFlavourContract.JvmtiOnly, jvmtiOnlyPlan)
    }

    private fun exportCorridorPlan(
        label: String,
        document: ProfileDocument,
        workloadJar: Path,
    ): LiveCorridorPlan {
        val options =
            LiveCorridorExportOptions(
                entry = LiveCorridorPlanExporter.parseCorridorEntry(CORE_ENTRY_SPEC),
                pinnedJars = listOf(PinnedJarSpec("app", workloadJar, includeCanonicalPath = false)),
            )
        return when (val result = LiveCorridorPlanExporter.export(document, options)) {
            is LiveCorridorExportResult.Success -> result.plan
            is LiveCorridorExportResult.NoEligibleCorridors -> {
                throw AssertionError(
                    "$label exported no eligible corridors for $CORE_ENTRY_SPEC:\n" +
                        result.review.formatReviewReport(planSha256 = null),
                )
            }
        }
    }

    private fun workloadCommand(
        workloadJar: Path,
        vararg args: String,
        extraJvmArgs: List<String> = emptyList(),
    ): List<String> {
        val javaBin = Path.of(System.getProperty("java.home"), "bin/java").toString()
        return buildList {
            add(javaBin)
            addAll(extraJvmArgs)
            add("-cp")
            add(workloadJar.toString())
            add(WORKLOAD_MAIN_CLASS)
            addAll(args)
        }
    }

    private fun resolveJvmtiAgentOrSkip(): Path {
        val required = System.getProperty(NATIVE_REQUIRED_PROP) == "true"
        val explicit = System.getProperty(JVMTI_AGENT_PROP)?.takeIf { it.isNotBlank() }?.let(Path::of)
        val resolved = explicit?.takeIf(Files::isRegularFile) ?: findSiblingFile(JVMTI_AGENT_CANDIDATES)
        if (required) {
            assertTrue(resolved != null, "$NATIVE_REQUIRED_PROP=true but JVMTI agent library is missing ($JVMTI_AGENT_PROP=${explicit ?: "<unset>"})")
        } else {
            assumeTrue(resolved != null, "JVMTI agent library not built; set -D$JVMTI_AGENT_PROP")
        }
        return checkNotNull(resolved).toRealPath()
    }

    private fun resolveStackSlotAgentOrSkip(): Path {
        val required = System.getProperty(STACK_SLOT_REQUIRED_PROP) == "true"
        val explicit = System.getProperty(STACK_SLOT_AGENT_PROP)?.takeIf { it.isNotBlank() }?.let(Path::of)
        val resolved = explicit?.takeIf(Files::isRegularFile) ?: findSiblingFile(STACK_SLOT_AGENT_CANDIDATES)
        if (required) {
            assertTrue(
                resolved != null,
                "$STACK_SLOT_REQUIRED_PROP=true but stack-slot agent library is missing ($STACK_SLOT_AGENT_PROP=${explicit ?: "<unset>"})",
            )
        } else {
            assumeTrue(resolved != null, "Stack-slot agent library not built; set -D$STACK_SLOT_AGENT_PROP")
        }
        return checkNotNull(resolved).toRealPath()
    }

    private fun resolveWorkloadJarOrSkip(): Path {
        val required = System.getProperty(NATIVE_REQUIRED_PROP) == "true"
        val raw = System.getProperty(WORKLOAD_JAR_PROP)?.takeIf { it.isNotBlank() }
        val resolved = raw?.let(Path::of)?.takeIf(Files::isRegularFile)
        if (required) {
            assertTrue(resolved != null, "$NATIVE_REQUIRED_PROP=true but conformance workload JAR is missing ($WORKLOAD_JAR_PROP=${raw ?: "<unset>"})")
        } else {
            assumeTrue(resolved != null, "Conformance workload JAR missing; set -D$WORKLOAD_JAR_PROP")
        }
        return checkNotNull(resolved).toRealPath()
    }

    private fun findSiblingFile(candidates: List<String>): Path? {
        var dir = Path.of("").toAbsolutePath()
        repeat(4) {
            for (candidate in candidates) {
                val path = dir.resolve(candidate)
                if (Files.isRegularFile(path)) return path
            }
            dir = dir.parent ?: return null
        }
        return null
    }

    private companion object {
        const val WORKLOAD_MAIN_CLASS = "com.example.mazewall.conformance.CanonicalCorridorWorkload"
        const val CORE_ENTRY_SPEC = "com.example.mazewall.conformance.CanonicalCorridorWorkload#runCore(Ljava/nio/file/Path;Ljava/nio/file/Path;)V"
        const val JVMTI_AGENT_PROP = "tier.e.agent"
        const val NATIVE_REQUIRED_PROP = "tier.e.nativeTestsRequired"
        const val STACK_SLOT_AGENT_PROP = "tier.e.stackSlotAgent"
        const val STACK_SLOT_REQUIRED_PROP = "tier.e.stackSlotAgentRequired"
        const val WORKLOAD_JAR_PROP = "mazewall.conformance.workloadJar"

        val JVMTI_AGENT_CANDIDATES =
            listOf(
                "native/build/libmazewall_jvmti_ebpf_profiler.so",
                "profiler-jvmti-ebpf/native/build/libmazewall_jvmti_ebpf_profiler.so",
            )
        val STACK_SLOT_AGENT_CANDIDATES =
            listOf(
                "profiler/build/distributions/stack-slot-native/libmazewall_stack_slot.so",
                "profiler/build/native/stack-slot/libmazewall_stack_slot.so",
            )
    }
}
