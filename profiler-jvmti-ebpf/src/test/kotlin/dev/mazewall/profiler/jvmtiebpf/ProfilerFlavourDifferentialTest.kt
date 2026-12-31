@file:OptIn(
    dev.mazewall.enforcer.api.MazewallExperimental::class,
    dev.mazewall.platform.lifecycle.MazewallInternal::class,
)

package dev.mazewall.profiler.jvmtiebpf

import dev.mazewall.enforcer.api.execution.LiveCorridorPlan
import dev.mazewall.profiler.api.ProfileDocument
import dev.mazewall.profiler.compiler.LiveCorridorExportOptions
import dev.mazewall.profiler.compiler.LiveCorridorExportResult
import dev.mazewall.profiler.compiler.LiveCorridorPlanExporter
import dev.mazewall.profiler.compiler.PinnedJarSpec
import dev.mazewall.profiler.conformance.ConformanceMatrixRecord
import dev.mazewall.profiler.conformance.CoreScenarioPaths
import dev.mazewall.profiler.conformance.FullBobParityExpectations
import dev.mazewall.profiler.conformance.ProfilerFlavourContract
import dev.mazewall.profiler.conformance.appendMatrixRecord
import dev.mazewall.profiler.conformance.assertFourWayJavaWorkloadParity
import dev.mazewall.profiler.conformance.assertProvenanceTruthful
import dev.mazewall.profiler.conformance.assertStructuralParity
import dev.mazewall.profiler.conformance.authorizationSha256
import dev.mazewall.profiler.conformance.verifyCoverage
import dev.mazewall.profiler.conformance.verifyLegacyIo
import dev.mazewall.profiler.conformance.verifyOverloadNoDebug
import dev.mazewall.profiler.conformance.verifyPolicyRefusal
import dev.mazewall.profiler.conformance.verifyRawFfm
import dev.mazewall.profiler.conformance.verifyRetransform
import dev.mazewall.profiler.conformance.verifyVirtualThread
import dev.mazewall.profiler.internal.decoder.ConnectResolution
import dev.mazewall.profiler.jvmtiebpf.api.AgentCollectionMode
import dev.mazewall.profiler.jvmtiebpf.api.AgentOptions
import dev.mazewall.profiler.jvmtiebpf.api.JvmtiEbpfProfiler
import dev.mazewall.testing.conformance.CanonicalScenarioCatalog
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.Tag
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.File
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
    fun `JVMTI_ONLY satisfies conformance contract across S1-S4, S6-S10`() {
        val agent = resolveJvmtiAgentOrSkip()
        val workloadJar = resolveWorkloadJarOrSkip()
        val retransformAgentJar = resolveRetransformAgentJarOrSkip()
        val appDir = Files.createDirectories(tempDir.resolve("app-core")).toRealPath()
        val allowedFile = Files.writeString(appDir.resolve("allowed.txt"), "core-ok").toRealPath()
        val rawFfmFile = Files.writeString(tempDir.resolve("raw-ffm.txt"), "raw-ok").toRealPath()
        val legacyReadFile = Files.writeString(tempDir.resolve("legacy-read.txt"), "legacy-read-ok").toRealPath()
        val legacyWriteFile = tempDir.resolve("legacy-write.txt").toAbsolutePath().normalize()
        val overloadFile = Files.writeString(tempDir.resolve("overload.txt"), "overload-ok").toRealPath()
        val overloadNoDebugFile = Files.writeString(tempDir.resolve("overload-nodebug.txt"), "overload-nodebug-ok").toRealPath()
        val vthreadFile = Files.writeString(tempDir.resolve("vthread.txt"), "vthread-ok").toRealPath()
        val beforeFile = Files.writeString(tempDir.resolve("retransform-before.txt"), "before-ok").toRealPath()
        val afterFile = Files.writeString(tempDir.resolve("retransform-after.txt"), "after-ok").toRealPath()
        val multiScratchDir = Files.createDirectories(tempDir.resolve("multi-scratch")).toRealPath()
        val contentionPlatformFile = Files.writeString(tempDir.resolve("contention-platform.txt"), "platform-ok").toRealPath()
        val contentionVthreadFile = Files.writeString(tempDir.resolve("contention-vthread.txt"), "vthread-ok").toRealPath()
        val missingFile = tempDir.resolve("missing-enoent.txt").toAbsolutePath().normalize()

        JvmtiEbpfProfiler
            .open(
                AgentOptions(
                    agentLibrary = agent,
                    classpathEntries = listOf(workloadJar, retransformAgentJar),
                    captureProfile = "full",
                    collectionMode = AgentCollectionMode.JVMTI_ONLY,
                ),
            ).use { profiler ->
                // S1/S2: core
                val coreResult =
                    profiler.profileCommand(
                        workloadCommand(workloadJar, CanonicalScenarioCatalog.MODE_CORE, allowedFile.toString(), appDir.toString()),
                    )
                assertEquals(0, coreResult.value, "JVMTI_ONLY core workload failed (jar=$workloadJar, exists=${Files.exists(workloadJar)}, size=${Files.size(workloadJar)})")
                val coreDoc = ProfileDocument.fromJson(coreResult.toProfileDocumentJson())
                verifyCoverage(ProfilerFlavourContract.JvmtiOnly, coreDoc)
                assertCoreFrameBciNonNegative(coreDoc, allowedFile.toString())
                verifyPolicyRefusal(ProfilerFlavourContract.JvmtiOnly) { coreResult.toPolicy() }
                recordMatrix("S1-S2", ProfilerFlavourContract.JvmtiOnly, evidence = "core incomplete + policy refused")

                // S6: raw-ffm
                val rawResult =
                    profiler.profileCommand(
                        workloadCommand(
                            workloadJar,
                            CanonicalScenarioCatalog.MODE_RAW_FFM,
                            rawFfmFile.toString(),
                            extraJvmArgs = listOf("--enable-native-access=ALL-UNNAMED"),
                        ),
                    )
                assertEquals(0, rawResult.value, "JVMTI_ONLY raw-ffm workload failed")
                val rawDoc = ProfileDocument.fromJson(rawResult.toProfileDocumentJson())
                assertFalse(rawDoc.coverage.complete, "JVMTI_ONLY raw-ffm profile must remain incomplete")
                verifyPolicyRefusal(ProfilerFlavourContract.JvmtiOnly) { rawResult.toPolicy() }
                verifyRawFfm(ProfilerFlavourContract.JvmtiOnly, rawDoc, rawFfmFile.toString())
                recordMatrix("S6", ProfilerFlavourContract.JvmtiOnly, evidence = "raw-ffm blind absent")

                // S3: legacy-io
                val legacyResult =
                    profiler.profileCommand(
                        workloadCommand(workloadJar, CanonicalScenarioCatalog.MODE_LEGACY_IO, legacyReadFile.toString(), legacyWriteFile.toString()),
                    )
                assertEquals(0, legacyResult.value, "JVMTI_ONLY legacy-io workload failed")
                val legacyDoc = ProfileDocument.fromJson(legacyResult.toProfileDocumentJson())
                assertFalse(legacyDoc.coverage.complete, "JVMTI_ONLY legacy-io profile must remain incomplete")
                verifyPolicyRefusal(ProfilerFlavourContract.JvmtiOnly) { legacyResult.toPolicy() }
                verifyLegacyIo(
                    ProfilerFlavourContract.JvmtiOnly,
                    legacyDoc,
                    CoreScenarioPaths(
                        allowedFile = allowedFile.toString(),
                        fisFile = legacyReadFile.toString(),
                        fosFile = legacyWriteFile.toString(),
                        rafFile = legacyReadFile.toString(),
                    ),
                )
                recordMatrix("S3", ProfilerFlavourContract.JvmtiOnly, evidence = "legacy-io fis+fos+raf")

                // S4a: overload-distinct
                val distinctResult =
                    profiler.profileCommand(
                        workloadCommand(workloadJar, CanonicalScenarioCatalog.MODE_OVERLOAD_DISTINCT, overloadFile.toString()),
                    )
                assertEquals(0, distinctResult.value, "JVMTI_ONLY overload-distinct workload failed")
                val distinctDoc = ProfileDocument.fromJson(distinctResult.toProfileDocumentJson())
                verifyCoverage(ProfilerFlavourContract.JvmtiOnly, distinctDoc)
                val distinctDescriptors =
                    collectDescriptorsForMethod(
                        distinctDoc,
                        overloadFile.toString(),
                        CanonicalScenarioCatalog.WORKLOAD_MAIN_CLASS,
                        "openShared",
                    )
                assertTrue("(Ljava/nio/file/Path;)Ljava/lang/String;" in distinctDescriptors, "missing 1-arg openShared: $distinctDescriptors")
                assertTrue("(Ljava/nio/file/Path;I)Ljava/lang/String;" in distinctDescriptors, "missing 2-arg openShared: $distinctDescriptors")
                recordMatrix("S4a", ProfilerFlavourContract.JvmtiOnly, evidence = "overload-distinct descriptors=$distinctDescriptors")

                // S4b: overload-nodebug (-g:none)
                val noDebugResult =
                    profiler.profileCommand(
                        workloadCommand(workloadJar, CanonicalScenarioCatalog.MODE_OVERLOAD_NODEBUG, overloadNoDebugFile.toString()),
                    )
                assertEquals(0, noDebugResult.value, "JVMTI_ONLY overload-nodebug workload failed")
                val noDebugDoc = ProfileDocument.fromJson(noDebugResult.toProfileDocumentJson())
                verifyCoverage(ProfilerFlavourContract.JvmtiOnly, noDebugDoc)
                verifyOverloadNoDebug(ProfilerFlavourContract.JvmtiOnly, noDebugDoc) {
                    exportCorridorPlan(
                        "JVMTI_ONLY-S4b",
                        noDebugDoc,
                        workloadJar,
                        CanonicalScenarioCatalog.OPEN_STRIPPED_1_ENTRY_SPEC,
                    )
                }
                recordMatrix("S4b", ProfilerFlavourContract.JvmtiOnly, evidence = "overload-nodebug disambiguated")

                // S7: vthread
                val vthreadResult =
                    profiler.profileCommand(
                        workloadCommand(workloadJar, CanonicalScenarioCatalog.MODE_VTHREAD, vthreadFile.toString()),
                    )
                assertEquals(0, vthreadResult.value, "JVMTI_ONLY vthread workload failed")
                val vthreadDoc = ProfileDocument.fromJson(vthreadResult.toProfileDocumentJson())
                verifyCoverage(ProfilerFlavourContract.JvmtiOnly, vthreadDoc)
                verifyVirtualThread(ProfilerFlavourContract.JvmtiOnly, vthreadDoc, vthreadFile.toString())
                recordMatrix("S7", ProfilerFlavourContract.JvmtiOnly, evidence = "vthread no carrier leak")

                // S8-S10: retransform, multi-primitive, contention, enoent
                verifyJvmtiOnlyAdvancedScenarios(
                    profiler = profiler,
                    workloadJar = workloadJar,
                    retransformAgentJar = retransformAgentJar,
                    beforeFile = beforeFile,
                    afterFile = afterFile,
                    multiScratchDir = multiScratchDir,
                    contentionPlatformFile = contentionPlatformFile,
                    contentionVthreadFile = contentionVthreadFile,
                    missingFile = missingFile,
                )
            }
    }

    private fun verifyJvmtiOnlyAdvancedScenarios(
        profiler: JvmtiEbpfProfiler,
        workloadJar: Path,
        retransformAgentJar: Path,
        beforeFile: Path,
        afterFile: Path,
        multiScratchDir: Path,
        contentionPlatformFile: Path,
        contentionVthreadFile: Path,
        missingFile: Path,
    ) {
        // S8: retransform (CACHE_INVALIDATED_RESYMBOLIZED)
        val retransformResult =
            profiler.profileCommand(
                workloadCommand(
                    workloadJar,
                    CanonicalScenarioCatalog.MODE_RETRANSFORM,
                    beforeFile.toString(),
                    afterFile.toString(),
                    extraClasspath = listOf(retransformAgentJar),
                    extraJvmArgs = listOf("-javaagent:$retransformAgentJar"),
                ),
            )
        assertEquals(0, retransformResult.value, "JVMTI_ONLY retransform workload failed")
        val retransformDoc = ProfileDocument.fromJson(retransformResult.toProfileDocumentJson())
        verifyCoverage(ProfilerFlavourContract.JvmtiOnly, retransformDoc)
        assertTrue(beforeFile.toString() in retransformDoc.behavior.opens, "expected beforeFile in retransform opens")
        verifyRetransform(ProfilerFlavourContract.JvmtiOnly, afterFile.toString(), retransformDoc)
        recordMatrix("S8", ProfilerFlavourContract.JvmtiOnly, evidence = "retransform resymbolized")

        // S9: multi-primitive
        val multiResult =
            profiler.profileCommand(
                workloadCommand(workloadJar, CanonicalScenarioCatalog.MODE_MULTI_PRIMITIVE, multiScratchDir.toString()),
            )
        assertEquals(0, multiResult.value, "JVMTI_ONLY multi-primitive workload failed")
        val multiDoc = ProfileDocument.fromJson(multiResult.toProfileDocumentJson())
        verifyCoverage(ProfilerFlavourContract.JvmtiOnly, multiDoc)
        val scratchPrefix = multiScratchDir.toString()
        val hasMultiFsEvent =
            multiDoc.behavior.stackProfile.entries.any { (event, traces) ->
                event.paths.any { it.startsWith(scratchPrefix) } &&
                    traces.any { frames ->
                        frames.any {
                            it.className == CanonicalScenarioCatalog.WORKLOAD_MAIN_CLASS &&
                                it.methodName == "runMultiPrimitive"
                        }
                    }
            }
        assertTrue(
            hasMultiFsEvent,
            "expected filesystem event under $scratchPrefix with runMultiPrimitive attribution; got ${multiDoc.behavior.stackProfile.keys}",
        )
        val hasAttributedConnect =
            multiDoc.behavior.stackProfile.entries.any { (event, traces) ->
                event.connectResolution is ConnectResolution.Resolved &&
                    traces.any { frames ->
                        frames.any {
                            it.className == CanonicalScenarioCatalog.WORKLOAD_MAIN_CLASS &&
                                it.methodName == "connectLoopback"
                        }
                    }
            }
        assertTrue(
            hasAttributedConnect,
            "expected loopback connect event with connectLoopback attribution in JVMTI_ONLY multi-primitive",
        )
        val hasAttributedExec =
            multiDoc.behavior.stackProfile.entries.any { (event, traces) ->
                "/bin/true" in event.paths &&
                    traces.any { frames ->
                        frames.any {
                            it.className == CanonicalScenarioCatalog.WORKLOAD_MAIN_CLASS &&
                                it.methodName == "runTrue"
                        }
                    }
            }
        assertTrue(
            hasAttributedExec,
            "expected /bin/true exec event with runTrue attribution in JVMTI_ONLY multi-primitive",
        )
        recordMatrix("S9", ProfilerFlavourContract.JvmtiOnly, evidence = "multi-primitive fs+connect+exec with frame attribution verified")

        // S10: contention
        val contentionResult =
            profiler.profileCommand(
                workloadCommand(
                    workloadJar,
                    CanonicalScenarioCatalog.MODE_CONTENTION,
                    contentionPlatformFile.toString(),
                    contentionVthreadFile.toString(),
                ),
            )
        assertEquals(0, contentionResult.value, "JVMTI_ONLY contention workload failed")
        val contentionDoc = ProfileDocument.fromJson(contentionResult.toProfileDocumentJson())
        verifyCoverage(ProfilerFlavourContract.JvmtiOnly, contentionDoc)
        assertTrue(contentionPlatformFile.toString() in contentionDoc.behavior.opens, "expected platform file in contention opens")
        recordMatrix("S10-contention", ProfilerFlavourContract.JvmtiOnly, evidence = "contention verified")

        // S10: enoent
        val enoentResult =
            profiler.profileCommand(
                workloadCommand(workloadJar, CanonicalScenarioCatalog.MODE_ENOENT, missingFile.toString()),
            )
        assertEquals(0, enoentResult.value, "JVMTI_ONLY enoent workload failed")
        val enoentDoc = ProfileDocument.fromJson(enoentResult.toProfileDocumentJson())
        verifyCoverage(ProfilerFlavourContract.JvmtiOnly, enoentDoc)
        recordMatrix("S10-enoent", ProfilerFlavourContract.JvmtiOnly, evidence = "enoent handled cleanly")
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
        val command = workloadCommand(workloadJar, CanonicalScenarioCatalog.MODE_CORE, allowedFile.toString(), appDir.toString())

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
        verifyCoverage(ProfilerFlavourContract.ArchBStackSlot, archBDoc)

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
        verifyCoverage(ProfilerFlavourContract.JvmtiOnly, jvmtiOnlyDoc)

        val archBPlan = exportCorridorPlan("ArchB-JvmtiUserNotif", archBDoc, workloadJar)
        val jvmtiOnlyPlan = exportCorridorPlan("JVMTI_ONLY", jvmtiOnlyDoc, workloadJar)

        assertStructuralParity("ArchB-JvmtiUserNotif", archBPlan, "JVMTI_ONLY", jvmtiOnlyPlan)
        assertProvenanceTruthful(ProfilerFlavourContract.ArchBStackSlot, archBPlan)
        assertProvenanceTruthful(ProfilerFlavourContract.JvmtiOnly, jvmtiOnlyPlan)
        val authSha = authorizationSha256(archBPlan)
        recordMatrix("S1-S2-parity", ProfilerFlavourContract.ArchBStackSlot, authSha, "parity with JVMTI_ONLY")
        recordMatrix("S1-S2-parity", ProfilerFlavourContract.JvmtiOnly, authSha, "parity with ArchB-JvmtiUserNotif")
    }

    @Test
    @Tag("conformance:arch_b_stack_slot")
    @Tag("conformance:jvmti_only")
    fun `Arch B JVMTI_USER_NOTIF and JVMTI_ONLY achieve S11 full-bob-parity with exact descriptors`() {
        val jvmtiAgent = resolveJvmtiAgentOrSkip()
        val stackSlotAgent = resolveStackSlotAgentOrSkip()
        val workloadJar = resolveWorkloadJarOrSkip()
        val scratchDir = Files.createDirectories(tempDir.resolve("s11-parity")).toRealPath()
        val nioRead = Files.writeString(scratchDir.resolve("nio-read.txt"), "nio-read-ok").toRealPath()
        val fisRead = Files.writeString(scratchDir.resolve("fis-read.txt"), "fis-read-ok").toRealPath()
        val rafRead = Files.writeString(scratchDir.resolve("raf-read.txt"), "raf-read-ok").toRealPath()
        val nioWrite = scratchDir.resolve("nio-write.txt").toAbsolutePath().normalize()
        val fosWrite = scratchDir.resolve("fos-write.txt").toAbsolutePath().normalize()
        val rafWrite = scratchDir.resolve("raf-write.txt").toAbsolutePath().normalize()
        val unixSocket = scratchDir.resolve("s11.sock").toAbsolutePath().normalize()
        val command = workloadCommand(workloadJar, CanonicalScenarioCatalog.MODE_FULL_BOB_PARITY, scratchDir.toString())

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
                    assertEquals(0, result.value, "Arch B JVMTI_USER_NOTIF full-bob-parity workload failed")
                    ProfileDocument.fromJson(result.toProfileDocumentJson())
                }
        verifyCoverage(ProfilerFlavourContract.ArchBStackSlot, archBDoc)

        Files.deleteIfExists(unixSocket)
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
                    assertEquals(0, result.value, "JVMTI_ONLY full-bob-parity workload failed")
                    ProfileDocument.fromJson(result.toProfileDocumentJson())
                }
        verifyCoverage(ProfilerFlavourContract.JvmtiOnly, jvmtiOnlyDoc)

        val expectations =
            FullBobParityExpectations(
                readFiles = setOf(nioRead.toString(), fisRead.toString(), rafRead.toString()),
                writeFiles = setOf(nioWrite.toString(), fosWrite.toString(), rafWrite.toString()),
                unixSocketPath = unixSocket.toString(),
                execPath = "/bin/true",
                execArgs = listOf("mw-arg-alpha", "mw-arg-beta"),
                expectExactDescriptors = true,
            )
        assertFourWayJavaWorkloadParity(
            referenceContract = ProfilerFlavourContract.ArchBStackSlot,
            referenceDoc = archBDoc,
            candidateContract = ProfilerFlavourContract.JvmtiOnly,
            candidateDoc = jvmtiOnlyDoc,
            expectations = expectations,
        )
        recordMatrix("S11-full-bob-parity", ProfilerFlavourContract.ArchBStackSlot, evidence = "full-bob-parity vs JVMTI_ONLY exact descriptors")
        recordMatrix("S11-full-bob-parity", ProfilerFlavourContract.JvmtiOnly, evidence = "full-bob-parity vs Arch B exact descriptors")
    }

    private fun exportCorridorPlan(
        label: String,
        document: ProfileDocument,
        workloadJar: Path,
        entrySpec: String = CanonicalScenarioCatalog.CORE_ENTRY_SPEC,
    ): LiveCorridorPlan {
        val options =
            LiveCorridorExportOptions(
                entry = LiveCorridorPlanExporter.parseCorridorEntry(entrySpec),
                pinnedJars = listOf(PinnedJarSpec("app", workloadJar, includeCanonicalPath = false)),
            )
        return when (val result = LiveCorridorPlanExporter.export(document, options)) {
            is LiveCorridorExportResult.Success -> result.plan
            is LiveCorridorExportResult.NoEligibleCorridors -> {
                throw AssertionError(
                    "$label exported no eligible corridors for $entrySpec:\n" +
                        result.review.formatReviewReport(planSha256 = null),
                )
            }
        }
    }

    private fun assertCoreFrameBciNonNegative(
        coreDoc: ProfileDocument,
        allowedPath: String,
    ) {
        val coreAllowedEntry =
            coreDoc.behavior.stackProfile.entries
                .firstOrNull { (event, traces) ->
                    allowedPath in event.paths &&
                        traces.any { frames ->
                            frames.any {
                                it.className == CanonicalScenarioCatalog.WORKLOAD_MAIN_CLASS &&
                                    it.methodName == "readAllowed"
                            }
                        }
                }
        assertTrue(
            coreAllowedEntry != null,
            "expected core open event for $allowedPath with CanonicalCorridorWorkload.readAllowed frame",
        )
        val coreTrace = checkNotNull(coreAllowedEntry).value.first()
        val coreFrameIdx =
            coreTrace.indexOfFirst {
                it.className == CanonicalScenarioCatalog.WORKLOAD_MAIN_CLASS &&
                    it.methodName == "readAllowed"
            }
        val coreFrameDetail = coreAllowedEntry.key.stackFrameDetails?.getOrNull(coreFrameIdx)
        assertTrue(
            (coreFrameDetail?.bci ?: -1L) >= 0L,
            "expected JVMTI_ONLY core readAllowed bci >= 0, got $coreFrameDetail",
        )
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

    private fun recordMatrix(
        scenarioId: String,
        contract: ProfilerFlavourContract,
        authSha: String? = null,
        evidence: String,
    ) {
        appendMatrixRecord(
            ConformanceMatrixRecord(
                scenarioId = scenarioId,
                flavourId = contract.flavourId,
                verdict = "PASS",
                planAuthorizationSha256 = authSha,
                evidence = evidence,
            ),
        )
    }

    private fun workloadCommand(
        workloadJar: Path,
        vararg args: String,
        extraClasspath: List<Path> = emptyList(),
        extraJvmArgs: List<String> = emptyList(),
    ): List<String> {
        val javaBin = Path.of(System.getProperty("java.home"), "bin/java").toString()
        val classpath = (extraClasspath + listOf(workloadJar)).joinToString(File.pathSeparator)
        return buildList {
            add(javaBin)
            addAll(extraJvmArgs)
            add("-cp")
            add(classpath)
            add(CanonicalScenarioCatalog.WORKLOAD_MAIN_CLASS)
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

    private fun resolveRetransformAgentJarOrSkip(): Path {
        val required = System.getProperty(NATIVE_REQUIRED_PROP) == "true"
        val raw = System.getProperty(RETRANSFORM_AGENT_JAR_PROP)?.takeIf { it.isNotBlank() }
        val resolved = raw?.let(Path::of)?.takeIf(Files::isRegularFile)
        if (required) {
            assertTrue(
                resolved != null,
                "$NATIVE_REQUIRED_PROP=true but conformance retransform agent JAR is missing ($RETRANSFORM_AGENT_JAR_PROP=${raw ?: "<unset>"})",
            )
        } else {
            assumeTrue(resolved != null, "Conformance retransform agent JAR missing; set -D$RETRANSFORM_AGENT_JAR_PROP")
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
        const val JVMTI_AGENT_PROP = "tier.e.agent"
        const val NATIVE_REQUIRED_PROP = "tier.e.nativeTestsRequired"
        const val STACK_SLOT_AGENT_PROP = "tier.e.stackSlotAgent"
        const val STACK_SLOT_REQUIRED_PROP = "tier.e.stackSlotAgentRequired"
        const val WORKLOAD_JAR_PROP = "mazewall.conformance.workloadJar"
        const val RETRANSFORM_AGENT_JAR_PROP = "mazewall.conformance.retransformAgentJar"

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
