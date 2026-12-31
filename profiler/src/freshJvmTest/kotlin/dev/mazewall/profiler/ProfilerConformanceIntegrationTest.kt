@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.profiler

import dev.mazewall.enforcer.api.MazewallProcess
import dev.mazewall.enforcer.api.execution.LiveCorridorFrame
import dev.mazewall.enforcer.api.execution.LiveCorridorPlan
import dev.mazewall.enforcer.api.execution.LiveCorridorRoute
import dev.mazewall.profiler.api.LiveCorridorCli
import dev.mazewall.profiler.api.MazewallProfiler
import dev.mazewall.profiler.api.ProfileDocument
import dev.mazewall.profiler.api.ProfileOptions
import dev.mazewall.profiler.api.ProfileStrategy
import dev.mazewall.profiler.api.ProfilerTestCleanup
import dev.mazewall.profiler.api.StackAttribution
import dev.mazewall.profiler.api.SubprocessProfileOptions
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
import dev.mazewall.profiler.conformance.parseOriginCounts
import dev.mazewall.profiler.conformance.verifyCoverage
import dev.mazewall.profiler.conformance.verifyLegacyIo
import dev.mazewall.profiler.conformance.verifyOverloadNoDebug
import dev.mazewall.profiler.conformance.verifyRawFfm
import dev.mazewall.profiler.conformance.verifyRetransform
import dev.mazewall.profiler.conformance.verifyVirtualThread
import dev.mazewall.profiler.internal.decoder.ConnectResolution
import dev.mazewall.testing.conformance.CanonicalScenarioCatalog
import org.junit.jupiter.api.AfterAll
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.Tag
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.PrintStream
import java.net.URLClassLoader
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.time.Duration
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertTrue

class ProfilerConformanceIntegrationTest {
    @TempDir
    lateinit var tempDir: Path

    @Test
    @Tag("conformance:arch_b_stack_slot")
    fun `arch B stack slot satisfies conformance contract across S1-S4, S6-S10`() {
        val agentSo = requireOrAssumeAgent()
        val workloadJar = requireWorkloadJar()
        val retransformAgentJar = requireRetransformAgentJar()
        val dataDir = Files.createDirectories(tempDir.resolve("arch-b")).toRealPath()
        val allowedFile = Files.writeString(dataDir.resolve("allowed.txt"), "allowed-ok")
        val legacyReadFile = Files.writeString(dataDir.resolve("legacy-read.txt"), "legacy-read-ok")
        val legacyWriteFile = dataDir.resolve("legacy-write.txt")
        val rawFile = Files.writeString(dataDir.resolve("raw-ffm.txt"), "raw-ok")
        val vthreadFile = Files.writeString(dataDir.resolve("vthread.txt"), "vthread-ok")
        val overloadFile = Files.writeString(dataDir.resolve("overload.txt"), "overload-ok")
        val overloadNoDebugFile = Files.writeString(dataDir.resolve("overload-nodebug.txt"), "overload-nodebug-ok")
        val beforeFile = Files.writeString(dataDir.resolve("retransform-before.txt"), "before-ok")
        val afterFile = Files.writeString(dataDir.resolve("retransform-after.txt"), "after-ok")
        val multiScratchDir = Files.createDirectories(dataDir.resolve("multi-scratch"))
        val contentionPlatformFile = Files.writeString(dataDir.resolve("contention-platform.txt"), "platform-ok")
        val contentionVthreadFile = Files.writeString(dataDir.resolve("contention-vthread.txt"), "vthread-ok")
        val missingFile = dataDir.resolve("does-not-exist.txt")

        // S1/S2: core (OPEN0 + OPENAT0)
        val coreDoc =
            runArchBMode(
                agentSo = agentSo,
                workloadJar = workloadJar,
                workingDir = dataDir,
                modeArgs = listOf(CanonicalScenarioCatalog.MODE_CORE, allowedFile.toString(), dataDir.toString()),
            )
        verifyCoverage(ProfilerFlavourContract.ArchBStackSlot, coreDoc)
        assertTrue(allowedFile.toString() in coreDoc.behavior.opens, "expected allowedFile in core opens")
        assertReadAllowedArchBDetails(coreDoc, allowedFile.toString())
        recordMatrix("S1-S2", ProfilerFlavourContract.ArchBStackSlot, evidence = "core OPEN0+OPENAT0 verified")

        // S6: raw FFM
        val rawDoc =
            runArchBMode(
                agentSo = agentSo,
                workloadJar = workloadJar,
                workingDir = dataDir,
                modeArgs = listOf(CanonicalScenarioCatalog.MODE_RAW_FFM, rawFile.toString()),
            )
        verifyCoverage(ProfilerFlavourContract.ArchBStackSlot, rawDoc)
        verifyRawFfm(ProfilerFlavourContract.ArchBStackSlot, rawDoc, rawFile.toString())
        recordMatrix("S6", ProfilerFlavourContract.ArchBStackSlot, evidence = "raw-ffm unknown zero stale stack")

        // S7: virtual thread isolation
        val vthreadDoc =
            runArchBMode(
                agentSo = agentSo,
                workloadJar = workloadJar,
                workingDir = dataDir,
                modeArgs = listOf(CanonicalScenarioCatalog.MODE_VTHREAD, vthreadFile.toString()),
            )
        verifyCoverage(ProfilerFlavourContract.ArchBStackSlot, vthreadDoc)
        verifyVirtualThread(ProfilerFlavourContract.ArchBStackSlot, vthreadDoc, vthreadFile.toString())
        recordMatrix("S7", ProfilerFlavourContract.ArchBStackSlot, evidence = "vthread tagged unsupported zero carrier leak")

        // S3: legacy IO (FIS/FOS/RAF)
        val legacyDoc =
            runArchBMode(
                agentSo = agentSo,
                workloadJar = workloadJar,
                workingDir = dataDir,
                modeArgs = listOf(CanonicalScenarioCatalog.MODE_LEGACY_IO, legacyReadFile.toString(), legacyWriteFile.toString()),
            )
        verifyCoverage(ProfilerFlavourContract.ArchBStackSlot, legacyDoc)
        verifyLegacyIo(
            ProfilerFlavourContract.ArchBStackSlot,
            legacyDoc,
            CoreScenarioPaths(
                allowedFile = allowedFile.toString(),
                fisFile = legacyReadFile.toString(),
                fosFile = legacyWriteFile.toString(),
                rafFile = legacyReadFile.toString(),
            ),
        )
        assertTrue(legacyWriteFile.toString() in legacyDoc.behavior.fsWritePaths, "expected legacyWriteFile in fsWritePaths")
        assertLegacyMethodCaptured(legacyDoc, legacyReadFile.toString(), "readViaFis")
        assertLegacyMethodCaptured(legacyDoc, legacyWriteFile.toString(), "writeViaFos")
        assertLegacyMethodCaptured(legacyDoc, legacyReadFile.toString(), "readViaRaf")
        recordMatrix("S3", ProfilerFlavourContract.ArchBStackSlot, evidence = "FIS/FOS/RAF captured")

        // S4a: overload-distinct across JSON roundtrip
        val distinctDoc =
            runArchBMode(
                agentSo = agentSo,
                workloadJar = workloadJar,
                workingDir = dataDir,
                modeArgs = listOf(CanonicalScenarioCatalog.MODE_OVERLOAD_DISTINCT, overloadFile.toString()),
            )
        verifyCoverage(ProfilerFlavourContract.ArchBStackSlot, distinctDoc)
        val roundTrippedDistinct = ProfileDocument.fromJson(distinctDoc.toJson())
        val distinctDescriptors =
            collectDescriptorsForMethod(
                document = roundTrippedDistinct,
                targetPath = overloadFile.toString(),
                className = CanonicalScenarioCatalog.WORKLOAD_MAIN_CLASS,
                methodName = "openShared",
            )
        assertTrue("(Ljava/nio/file/Path;)Ljava/lang/String;" in distinctDescriptors, "missing 1-arg openShared: $distinctDescriptors")
        assertTrue("(Ljava/nio/file/Path;I)Ljava/lang/String;" in distinctDescriptors, "missing 2-arg openShared: $distinctDescriptors")
        recordMatrix("S4a", ProfilerFlavourContract.ArchBStackSlot, evidence = "overload-distinct JSON roundtrip descriptors=$distinctDescriptors")

        // S4b: overload-nodebug (-g:none) disambiguated descriptors
        val noDebugDoc =
            runArchBMode(
                agentSo = agentSo,
                workloadJar = workloadJar,
                workingDir = dataDir,
                modeArgs = listOf(CanonicalScenarioCatalog.MODE_OVERLOAD_NODEBUG, overloadNoDebugFile.toString()),
            )
        verifyCoverage(ProfilerFlavourContract.ArchBStackSlot, noDebugDoc)
        val strippedDescriptors =
            collectDescriptorsForMethod(
                document = noDebugDoc,
                targetPath = overloadNoDebugFile.toString(),
                className = CanonicalScenarioCatalog.OVERLOAD_STRIPPED_CLASS,
                methodName = "openStripped",
            )
        assertTrue("(Ljava/nio/file/Path;)Ljava/lang/String;" in strippedDescriptors, "missing 1-arg openStripped: $strippedDescriptors")
        assertTrue("(Ljava/nio/file/Path;I)Ljava/lang/String;" in strippedDescriptors, "missing 2-arg openStripped: $strippedDescriptors")
        verifyOverloadNoDebug(ProfilerFlavourContract.ArchBStackSlot, noDebugDoc) {
            assertIs<LiveCorridorExportResult.Success>(
                LiveCorridorPlanExporter.export(
                    noDebugDoc,
                    LiveCorridorExportOptions(
                        entry = LiveCorridorFrame.parse(CanonicalScenarioCatalog.OPEN_STRIPPED_1_ENTRY_SPEC),
                        pinnedJars = listOf(PinnedJarSpec("app", workloadJar, includeCanonicalPath = false)),
                        readRoot = dataDir,
                    ),
                ),
            )
        }
        recordMatrix("S4b", ProfilerFlavourContract.ArchBStackSlot, evidence = "overload-nodebug disambiguated descriptors=$strippedDescriptors")

        // S8-S10: retransform, multi-primitive, contention, enoent
        verifyArchBAdvancedScenarios(
            agentSo = agentSo,
            workloadJar = workloadJar,
            retransformAgentJar = retransformAgentJar,
            dataDir = dataDir,
            beforeFile = beforeFile,
            afterFile = afterFile,
            multiScratchDir = multiScratchDir,
            contentionPlatformFile = contentionPlatformFile,
            contentionVthreadFile = contentionVthreadFile,
            missingFile = missingFile,
        )
    }

    private fun verifyArchBAdvancedScenarios(
        agentSo: Path,
        workloadJar: Path,
        retransformAgentJar: Path,
        dataDir: Path,
        beforeFile: Path,
        afterFile: Path,
        multiScratchDir: Path,
        contentionPlatformFile: Path,
        contentionVthreadFile: Path,
        missingFile: Path,
    ) {
        // S8: class retransformation invalidation
        val retransformDoc =
            runArchBMode(
                agentSo = agentSo,
                workloadJar = workloadJar,
                workingDir = dataDir,
                modeArgs = listOf(CanonicalScenarioCatalog.MODE_RETRANSFORM, beforeFile.toString(), afterFile.toString()),
                extraClasspath = listOf(retransformAgentJar),
                extraJvmArgs = listOf("-javaagent:$retransformAgentJar"),
            )
        // Fail-closed: retransform invalidates symbol generation (torn_or_unavailable > 0), so coverage must be degraded.
        assertFalse(retransformDoc.coverage.complete, "expected degraded coverage.complete=false after retransform")
        assertEquals(StackAttribution.CAPTURED, retransformDoc.coverage.stacks)
        assertTrue(beforeFile.toString() in retransformDoc.behavior.opens, "expected beforeFile in retransform opens")
        verifyRetransform(ProfilerFlavourContract.ArchBStackSlot, afterFile.toString(), retransformDoc)
        recordMatrix("S8", ProfilerFlavourContract.ArchBStackSlot, evidence = "retransform torn_or_unavailable verified")

        // S9: multi-primitive
        val multiDoc =
            runArchBMode(
                agentSo = agentSo,
                workloadJar = workloadJar,
                workingDir = dataDir,
                modeArgs = listOf(CanonicalScenarioCatalog.MODE_MULTI_PRIMITIVE, multiScratchDir.toString()),
            )
        verifyCoverage(ProfilerFlavourContract.ArchBStackSlot, multiDoc)
        assertTrue(
            multiDoc.behavior.stackProfile.keys.any { event ->
                event.paths.any { it.contains("multi-scratch") }
            },
            "expected multi-primitive filesystem events in stackProfile",
        )
        assertTrue(
            multiDoc.behavior.stackProfile.keys
                .any { it.connectResolution is ConnectResolution.Resolved },
            "expected loopback connect event in multi-primitive",
        )
        assertTrue(
            "/bin/true" in multiDoc.behavior.execs ||
                multiDoc.behavior.stackProfile.keys
                    .any { "/bin/true" in it.paths },
            "expected /bin/true exec event in multi-primitive (execs=${multiDoc.behavior.execs})",
        )
        recordMatrix("S9", ProfilerFlavourContract.ArchBStackSlot, evidence = "multi-primitive fs+connect+exec verified")

        // S10: contention (platform + virtual threads, loopback connect, /bin/true)
        val contentionDoc =
            runArchBMode(
                agentSo = agentSo,
                workloadJar = workloadJar,
                workingDir = dataDir,
                modeArgs =
                    listOf(
                        CanonicalScenarioCatalog.MODE_CONTENTION,
                        contentionPlatformFile.toString(),
                        contentionVthreadFile.toString(),
                    ),
            )
        verifyCoverage(ProfilerFlavourContract.ArchBStackSlot, contentionDoc)
        val contentionCounts = parseOriginCounts(contentionDoc.coverage.warnings)
        assertTrue((contentionCounts["captured"] ?: 0) > 0, "expected captured > 0 in contention: $contentionCounts")
        verifyVirtualThread(ProfilerFlavourContract.ArchBStackSlot, contentionDoc, contentionVthreadFile.toString(), contentionCounts)
        assertTrue(
            contentionDoc.behavior.stackProfile.entries.any { (event, traces) ->
                contentionPlatformFile.toString() in event.paths &&
                    traces.any { frames ->
                        frames.any {
                            it.className == CanonicalScenarioCatalog.WORKLOAD_MAIN_CLASS &&
                                it.methodName == "readAllowed"
                        }
                    }
            },
            "expected platform thread frame for $contentionPlatformFile",
        )
        recordMatrix("S10-contention", ProfilerFlavourContract.ArchBStackSlot, evidence = "contention platform+vthread+connect+exec verified")

        // S10: enoent
        val enoentDoc =
            runArchBMode(
                agentSo = agentSo,
                workloadJar = workloadJar,
                workingDir = dataDir,
                modeArgs = listOf(CanonicalScenarioCatalog.MODE_ENOENT, missingFile.toString()),
            )
        verifyCoverage(ProfilerFlavourContract.ArchBStackSlot, enoentDoc)
        recordMatrix("S10-enoent", ProfilerFlavourContract.ArchBStackSlot, evidence = "enoent handled cleanly")
    }

    private fun assertReadAllowedArchBDetails(
        coreDoc: ProfileDocument,
        allowedPath: String,
    ) {
        val allowedEntry =
            coreDoc.behavior.stackProfile.entries
                .firstOrNull { (event, traces) ->
                    allowedPath in event.paths &&
                        traces.any { frames ->
                            frames.any {
                                it.className == CanonicalScenarioCatalog.WORKLOAD_MAIN_CLASS &&
                                    it.methodName == "readAllowed"
                            }
                        }
                } ?: error("expected exact CanonicalCorridorWorkload.readAllowed frame for allowedFile")
        val allowedTrace = allowedEntry.value.first()
        val readAllowedIdx =
            allowedTrace.indexOfFirst {
                it.className == CanonicalScenarioCatalog.WORKLOAD_MAIN_CLASS &&
                    it.methodName == "readAllowed"
            }
        assertTrue(readAllowedIdx >= 0, "expected readAllowed frame index >= 0")
        val allowedDetails = allowedEntry.key.stackFrameDetails?.getOrNull(readAllowedIdx)
        assertEquals("(Ljava/nio/file/Path;)Ljava/lang/String;", allowedDetails?.descriptor)
        assertTrue((allowedDetails?.bci ?: -1L) >= 0L, "expected bci >= 0, got $allowedDetails")
        assertEquals("CanonicalCorridorWorkload.java", allowedTrace[readAllowedIdx].fileName)
        assertTrue(allowedTrace[readAllowedIdx].lineNumber > 0, "expected resolved lineNumber > 0, got ${allowedTrace[readAllowedIdx]}")
        assertTrue(
            coreDoc.coverage.warnings.any { it.contains("untrusted tracee memory") },
            "expected 'untrusted tracee memory' warning in ${coreDoc.coverage.warnings}",
        )
    }

    @Test
    @Tag("conformance:arch_b_stack_slot")
    fun `arch B stack slot scales beyond 256 concurrent platform threads with zero slot overflow`() {
        val agentSo = requireOrAssumeAgent()
        val workloadJar = requireWorkloadJar()
        val dataDir = Files.createDirectories(tempDir.resolve("arch-b-scale")).toRealPath()
        val scaleFile = Files.writeString(dataDir.resolve("scale.txt"), "scale-ok")

        val doc =
            runArchBMode(
                agentSo = agentSo,
                workloadJar = workloadJar,
                workingDir = dataDir,
                modeArgs = listOf(CanonicalScenarioCatalog.MODE_HIGH_THREAD_SCALE, scaleFile.toString(), "300"),
                extraJvmArgs = listOf("-Xss256k"),
            )
        verifyCoverage(ProfilerFlavourContract.ArchBStackSlot, doc)
        assertTrue(
            doc.coverage.warnings.none { it.contains("stack_slot_saturation") },
            "expected zero stack_slot_saturation warnings, got: ${doc.coverage.warnings}",
        )
        val counts = parseOriginCounts(doc.coverage.warnings)
        assertTrue((counts["captured"] ?: 0) >= 300, "expected >= 300 captured events, got: $counts")
        assertReadAllowedArchBDetails(doc, scaleFile.toString())
        recordMatrix("S10-scale-300", ProfilerFlavourContract.ArchBStackSlot, evidence = "300 concurrent platform threads zero overflow")
    }

    @Test
    @Tag("conformance:subprocess_user_notif_plain")
    fun `plain subprocess USER_NOTIF satisfies coverage and raw FFM conformance contract`() {
        val workloadJar = requireWorkloadJar()
        val dataDir = Files.createDirectories(tempDir.resolve("plain-subprocess")).toRealPath()
        val allowedFile = Files.writeString(dataDir.resolve("allowed.txt"), "allowed-ok")
        val rawFile = Files.writeString(dataDir.resolve("raw-ffm.txt"), "raw-ok")

        val coreDoc =
            runPlainSubprocessMode(
                workloadJar = workloadJar,
                workingDir = dataDir,
                modeArgs = listOf(CanonicalScenarioCatalog.MODE_CORE, allowedFile.toString(), dataDir.toString()),
            )
        verifyCoverage(ProfilerFlavourContract.SubprocessUserNotifPlain, coreDoc)
        assertTrue(allowedFile.toString() in coreDoc.behavior.opens, "expected allowedFile in plain subprocess opens")
        recordMatrix("S1-S2", ProfilerFlavourContract.SubprocessUserNotifPlain, evidence = "core opens verified")

        val rawDoc =
            runPlainSubprocessMode(
                workloadJar = workloadJar,
                workingDir = dataDir,
                modeArgs = listOf(CanonicalScenarioCatalog.MODE_RAW_FFM, rawFile.toString()),
            )
        verifyCoverage(ProfilerFlavourContract.SubprocessUserNotifPlain, rawDoc)
        verifyRawFfm(ProfilerFlavourContract.SubprocessUserNotifPlain, rawDoc, rawFile.toString())
        recordMatrix("S6", ProfilerFlavourContract.SubprocessUserNotifPlain, evidence = "raw-ffm kernel captured")
    }

    @Test
    @Tag("conformance:user_notif_in_process")
    @Tag("conformance:arch_b_stack_slot")
    fun `in-process USER_NOTIF and Arch B export structurally identical 4-corridor LiveCorridorPlan and USER_NOTIF fails closed on S4b`() {
        val agentSo = requireOrAssumeAgent()
        val workloadJar = requireWorkloadJar()
        val dataDir = Files.createDirectories(tempDir.resolve("plan-parity")).toRealPath()
        val allowedFile = Files.writeString(dataDir.resolve("allowed.txt"), "allowed-ok")
        val noDebugFile = Files.writeString(dataDir.resolve("overload-nodebug.txt"), "overload-nodebug-ok")

        val userNotifResult =
            MazewallProfiler
                .open(ProfileOptions(strategy = ProfileStrategy.USER_NOTIF, captureStacks = true))
                .use { profiler ->
                    profiler.profile {
                        URLClassLoader(arrayOf(workloadJar.toUri().toURL()), javaClass.classLoader).use { loader ->
                            val workloadClass = loader.loadClass(CanonicalScenarioCatalog.WORKLOAD_MAIN_CLASS)
                            val runCore = workloadClass.getMethod("runCore", Path::class.java, Path::class.java)
                            runCore.invoke(null, allowedFile, dataDir)
                        }
                    }
                }
        val userNotifDoc = ProfileDocument.from(userNotifResult)
        assertTrue(
            userNotifDoc.coverage.complete,
            "USER_NOTIF S11 incomplete: warnings=${userNotifDoc.coverage.warnings}, dropped=${userNotifDoc.coverage.droppedEvents}",
        )
        verifyCoverage(ProfilerFlavourContract.UserNotifInProcess, userNotifDoc)

        val archBDoc =
            runArchBMode(
                agentSo = agentSo,
                workloadJar = workloadJar,
                workingDir = dataDir,
                modeArgs = listOf(CanonicalScenarioCatalog.MODE_CORE, allowedFile.toString(), dataDir.toString()),
            )
        verifyCoverage(ProfilerFlavourContract.ArchBStackSlot, archBDoc)

        val exportOptions =
            LiveCorridorExportOptions(
                entry = LiveCorridorFrame.parse(CanonicalScenarioCatalog.CORE_ENTRY_SPEC),
                pinnedJars = listOf(PinnedJarSpec("app", workloadJar, includeCanonicalPath = false)),
                readRoot = dataDir,
            )
        val userNotifPlan =
            assertIs<LiveCorridorExportResult.Success>(
                LiveCorridorPlanExporter.export(userNotifDoc, exportOptions),
            ).plan
        val archBPlan =
            assertIs<LiveCorridorExportResult.Success>(
                LiveCorridorPlanExporter.export(archBDoc, exportOptions),
            ).plan

        assertTrue(
            userNotifPlan.corridors.any { it.route == LiveCorridorRoute.OPEN0 },
            "USER_NOTIF must capture OPEN0 corridor",
        )
        assertTrue(
            userNotifPlan.corridors.any { it.route == LiveCorridorRoute.OPENAT0 },
            "USER_NOTIF must capture OPENAT0 corridor from SecureDirectoryStream.newByteChannel",
        )
        assertTrue(
            archBPlan.corridors.any { it.route == LiveCorridorRoute.OPENAT0 },
            "Arch B must capture OPENAT0 corridor from SecureDirectoryStream.newByteChannel",
        )
        assertStructuralParity("USER_NOTIF", userNotifPlan, "ArchB", archBPlan)
        assertProvenanceTruthful(ProfilerFlavourContract.UserNotifInProcess, userNotifPlan)
        assertProvenanceTruthful(ProfilerFlavourContract.ArchBStackSlot, archBPlan)
        val authSha = authorizationSha256(userNotifPlan)
        recordMatrix("S1-S2-parity", ProfilerFlavourContract.UserNotifInProcess, authSha, "4-corridor OPEN0+OPENAT0 parity with Arch B")
        recordMatrix("S1-S2-parity", ProfilerFlavourContract.ArchBStackSlot, authSha, "4-corridor OPEN0+OPENAT0 parity with USER_NOTIF")

        // S4b: USER_NOTIF must fail closed on -g:none overload export using non-reflective runStripped
        val noDebugUserNotifResult =
            MazewallProfiler
                .open(ProfileOptions(strategy = ProfileStrategy.USER_NOTIF, captureStacks = true))
                .use { profiler ->
                    profiler.profile {
                        URLClassLoader(arrayOf(workloadJar.toUri().toURL()), javaClass.classLoader).use { loader ->
                            val strippedClass = loader.loadClass(CanonicalScenarioCatalog.OVERLOAD_STRIPPED_CLASS)
                            val runStripped = strippedClass.getMethod("runStripped", Path::class.java)
                            runStripped.invoke(null, noDebugFile)
                        }
                    }
                }
        val noDebugUserNotifDoc = ProfileDocument.from(noDebugUserNotifResult)
        verifyCoverage(ProfilerFlavourContract.UserNotifInProcess, noDebugUserNotifDoc)
        verifyOverloadNoDebug(ProfilerFlavourContract.UserNotifInProcess, noDebugUserNotifDoc) {
            val export =
                LiveCorridorPlanExporter.export(
                    noDebugUserNotifDoc,
                    LiveCorridorExportOptions(
                        entry = LiveCorridorFrame.parse(CanonicalScenarioCatalog.RUN_STRIPPED_ENTRY_SPEC),
                        pinnedJars = listOf(PinnedJarSpec("app", workloadJar, includeCanonicalPath = false)),
                        readRoot = dataDir,
                    ),
                )
            when (export) {
                is LiveCorridorExportResult.Success -> export.plan
                is LiveCorridorExportResult.NoEligibleCorridors ->
                    throw IllegalStateException("fail-closed: ${export.review.formatReviewReport(null)}")
            }
        }
        recordMatrix("S4b", ProfilerFlavourContract.UserNotifInProcess, evidence = "overload-nodebug failed closed on export")
    }

    @Test
    @Tag("conformance:user_notif_in_process")
    @Tag("conformance:arch_b_stack_slot")
    fun `in-process USER_NOTIF and Arch B achieve S11 full-bob-parity with AF_UNIX stack capture`() {
        val agentSo = requireOrAssumeAgent()
        val workloadJar = requireWorkloadJar()
        val scratchDir = Files.createDirectories(tempDir.resolve("s11-parity")).toRealPath()
        val nioRead = Files.writeString(scratchDir.resolve("nio-read.txt"), "nio-read-ok").toRealPath()
        val fisRead = Files.writeString(scratchDir.resolve("fis-read.txt"), "fis-read-ok").toRealPath()
        val rafRead = Files.writeString(scratchDir.resolve("raf-read.txt"), "raf-read-ok").toRealPath()
        val nioWrite = scratchDir.resolve("nio-write.txt").toAbsolutePath().normalize()
        val fosWrite = scratchDir.resolve("fos-write.txt").toAbsolutePath().normalize()
        val rafWrite = scratchDir.resolve("raf-write.txt").toAbsolutePath().normalize()
        val unixSocket = scratchDir.resolve("s11.sock").toAbsolutePath().normalize()

        val userNotifResult =
            MazewallProfiler
                .open(ProfileOptions(strategy = ProfileStrategy.USER_NOTIF, captureStacks = true))
                .use { profiler ->
                    profiler.profile {
                        URLClassLoader(arrayOf(workloadJar.toUri().toURL()), javaClass.classLoader).use { loader ->
                            val workloadClass = loader.loadClass(CanonicalScenarioCatalog.WORKLOAD_MAIN_CLASS)
                            val mainMethod = workloadClass.getMethod("main", Array<String>::class.java)
                            mainMethod.invoke(null, arrayOf(CanonicalScenarioCatalog.MODE_FULL_BOB_PARITY, scratchDir.toString()))
                        }
                    }
                }
        val userNotifDoc = ProfileDocument.from(userNotifResult)
        val yamaScope =
            try {
                Files
                    .readString(Path.of("/proc/sys/kernel/yama/ptrace_scope"))
                    .trim()
                    .toInt()
            } catch (_: java.io.IOException) {
                0
            } catch (_: NumberFormatException) {
                0
            }
        val hasCapSysPtrace =
            try {
                val capEffLine =
                    Files
                        .readAllLines(Path.of("/proc/self/status"))
                        .firstOrNull { it.startsWith("CapEff:") }
                        ?.removePrefix("CapEff:")
                        ?.trim()
                capEffLine != null && (java.lang.Long.parseUnsignedLong(capEffLine, 16) and (1L shl 19)) != 0L
            } catch (_: java.io.IOException) {
                false
            } catch (_: NumberFormatException) {
                false
            }
        val canReadChildExecUnderYama = yamaScope == 0 || hasCapSysPtrace
        if (canReadChildExecUnderYama) {
            assertTrue(
                userNotifDoc.coverage.complete,
                "USER_NOTIF S11 incomplete: warnings=${userNotifDoc.coverage.warnings}, dropped=${userNotifDoc.coverage.droppedEvents}",
            )
            verifyCoverage(ProfilerFlavourContract.UserNotifInProcess, userNotifDoc)
        } else {
            assertEquals(
                dev.mazewall.profiler.api.StackAttribution.CAPTURED,
                userNotifDoc.coverage.stacks,
                "USER_NOTIF S11 expected stacks captured even under Yama ptrace_scope=$yamaScope",
            )
            assertEquals(0, userNotifDoc.coverage.droppedEvents, "USER_NOTIF S11 dropped events")
            assertTrue(
                userNotifDoc.coverage.warnings.any { "VmReadDenied" in it },
                "Expected Yama VmReadDenied warning on child execve under ptrace_scope=$yamaScope: ${userNotifDoc.coverage.warnings}",
            )
        }

        Files.deleteIfExists(unixSocket)
        val archBDoc =
            runArchBMode(
                agentSo = agentSo,
                workloadJar = workloadJar,
                workingDir = scratchDir,
                modeArgs = listOf(CanonicalScenarioCatalog.MODE_FULL_BOB_PARITY, scratchDir.toString()),
            )
        verifyCoverage(ProfilerFlavourContract.ArchBStackSlot, archBDoc)

        val fullExpectations =
            FullBobParityExpectations(
                readFiles = setOf(nioRead.toString(), fisRead.toString(), rafRead.toString()),
                writeFiles = setOf(nioWrite.toString(), fosWrite.toString(), rafWrite.toString()),
                unixSocketPath = unixSocket.toString(),
                execPath = "/bin/true",
                execArgs = listOf("mw-arg-alpha", "mw-arg-beta"),
                expectExactDescriptors = false,
            )
        if (canReadChildExecUnderYama) {
            assertFourWayJavaWorkloadParity(
                referenceContract = ProfilerFlavourContract.UserNotifInProcess,
                referenceDoc = userNotifDoc,
                candidateContract = ProfilerFlavourContract.ArchBStackSlot,
                candidateDoc = archBDoc,
                expectations = fullExpectations,
            )
        } else {
            assertFourWayJavaWorkloadParity(
                referenceContract = ProfilerFlavourContract.ArchBStackSlot,
                referenceDoc = archBDoc,
                candidateContract = ProfilerFlavourContract.ArchBStackSlot,
                candidateDoc = archBDoc,
                expectations = fullExpectations,
            )
            assertFourWayJavaWorkloadParity(
                referenceContract = ProfilerFlavourContract.UserNotifInProcess,
                referenceDoc = userNotifDoc,
                candidateContract = ProfilerFlavourContract.ArchBStackSlot,
                candidateDoc = archBDoc,
                expectations = fullExpectations.copy(execPath = "", execArgs = emptyList()),
            )
        }
        assertTrue(
            archBDoc.behavior.stackProfile.entries.any { (event, traces) ->
                val isUnixEvent =
                    event.syscallName.equals("CONNECT", ignoreCase = true) ||
                        event.syscallName.equals("BIND", ignoreCase = true)
                val endpoint = (event.connectResolution as? ConnectResolution.Resolved)?.endpoint
                val matchesSocket =
                    unixSocket.toString() in event.paths ||
                        endpoint?.host == unixSocket.toString() ||
                        endpoint?.toString() == "unix:$unixSocket"
                isUnixEvent &&
                    matchesSocket &&
                    traces.any { frames ->
                        frames.isNotEmpty() &&
                            frames.none { it.className == "unknown" || it.methodName == "unknown" }
                    }
            },
            "expected AF_UNIX event for $unixSocket to have captured stacks in Arch B " +
                "(got ${archBDoc.behavior.stackProfile.keys.filter { unixSocket.toString() in it.paths }})",
        )
        recordMatrix("S11-full-bob-parity", ProfilerFlavourContract.UserNotifInProcess, evidence = "full-bob-parity vs Arch B")
        recordMatrix("S11-full-bob-parity", ProfilerFlavourContract.ArchBStackSlot, evidence = "full-bob-parity + AF_UNIX stacks vs USER_NOTIF")
    }

    @Test
    @Tag("conformance:arch_b_stack_slot")
    fun `LiveCorridorCli runs complete zero-eBPF lock-seed-plan-seal pipeline in profiler`() {
        val agentSo = requireOrAssumeAgent()
        val workloadJar = requireWorkloadJar()
        val workDir = Files.createDirectories(tempDir.resolve("cli-pipeline")).toRealPath()
        val dataDir = Files.createDirectories(workDir.resolve("data"))
        val allowedFile = Files.writeString(dataDir.resolve("allowed.txt"), "pipeline-ok")
        val liveDir = workDir.resolve("live")
        val platformJar = writeStubJar(workDir.resolve("mazewall-platform.jar"))
        val enforcerJar = writeStubJar(workDir.resolve("mazewall-enforcer.jar"))
        val stdlibJar = writeStubJar(workDir.resolve("kotlin-stdlib.jar"))
        val targetAgent = Files.writeString(workDir.resolve("libmazewall_live_stack.so"), "stub-live-agent")
        val probeAgent = Files.writeString(workDir.resolve("libmazewall_manifest_probe.so"), "stub-probe-agent")
        val manifestPath = workDir.resolve("pinned-artifacts.json")
        val profilePath = workDir.resolve("profile.json")
        val planPath = workDir.resolve("live-corridors.json")

        val lockExit =
            runCli(
                "artifacts-lock",
                "--entry",
                CanonicalScenarioCatalog.CORE_ENTRY_SPEC,
                "--read-root",
                dataDir.toString(),
                "--live-dir",
                liveDir.toString(),
                "--module-jar",
                "platform=$platformJar",
                "--module-jar",
                "enforcer=$enforcerJar",
                "--module-jar",
                "kotlin_stdlib=$stdlibJar",
                "--class-jar",
                "app=$workloadJar",
                "--out",
                manifestPath.toString(),
            ).first
        assertEquals(0, lockExit)

        val (seedExit, seedStdout) =
            runCli(
                "corridor-seed",
                "--agent",
                agentSo.toString(),
                "--artifacts",
                manifestPath.toString(),
                "--working-dir",
                dataDir.toString(),
                "--out",
                profilePath.toString(),
                "--",
                javaBinary(),
                "--enable-native-access=ALL-UNNAMED",
                "-cp",
                workloadJar.toString(),
                CanonicalScenarioCatalog.WORKLOAD_MAIN_CLASS,
                CanonicalScenarioCatalog.MODE_CORE,
                allowedFile.toString(),
                dataDir.toString(),
            )
        assertEquals(0, seedExit, "corridor-seed failed: $seedStdout")
        assertTrue(seedStdout.contains("SEEDED profile=$profilePath"))

        val profileDoc = ProfileDocument.fromJson(Files.readString(profilePath))
        verifyCoverage(ProfilerFlavourContract.ArchBStackSlot, profileDoc)
        assertTrue(
            profileDoc.behavior.stackProfile.keys
                .any { allowedFile.toString() in it.paths },
            "expected $allowedFile in seeded stackProfile=${profileDoc.behavior.stackProfile.keys.map { it.paths }}",
        )

        val (planExit, planStdout) =
            runCli(
                "corridor-plan",
                "--profile",
                profilePath.toString(),
                "--artifacts",
                manifestPath.toString(),
                "--out",
                planPath.toString(),
            )
        assertEquals(0, planExit, "corridor-plan failed: $planStdout")
        val reviewSha =
            planStdout
                .lineSequence()
                .firstOrNull { it.startsWith("review_sha256=") }
                ?.removePrefix("review_sha256=")
                ?.trim()
                ?: error("missing review_sha256= in corridor-plan stdout:\n$planStdout")

        val plan = LiveCorridorPlan.fromJson(Files.readString(planPath))
        assertTrue(
            plan.corridors.any { it.route == LiveCorridorRoute.OPEN0 },
            "expected OPEN0 corridor in exported plan",
        )
        assertTrue(
            plan.corridors.any { it.route == LiveCorridorRoute.OPENAT0 },
            "expected OPENAT0 corridor in exported plan",
        )

        val (verifyExit, verifyStdout) =
            runCli(
                "corridor-plan",
                "--verify",
                planPath.toString(),
                "--artifacts",
                manifestPath.toString(),
                "--verify-review",
            )
        assertEquals(0, verifyExit, "corridor-plan --verify failed: $verifyStdout")

        val (sealExit, sealStdout) =
            runCli(
                "corridor-seal",
                "--artifacts",
                manifestPath.toString(),
                "--plan",
                planPath.toString(),
                "--approve-review",
                reviewSha.take(12),
                "--target-main",
                CanonicalScenarioCatalog.WORKLOAD_MAIN_CLASS,
                "--target-agent",
                targetAgent.toString(),
                "--probe-agent",
                probeAgent.toString(),
                "--dry-run",
            )
        assertEquals(0, sealExit, "corridor-seal --dry-run failed: $sealStdout")
        assertTrue(sealStdout.contains("corridor_plan=$planPath"))
        assertTrue(sealStdout.contains("=== CANONICAL PRODUCTION LAUNCH COMMAND ==="))
        recordMatrix("CLI-pipeline", ProfilerFlavourContract.ArchBStackSlot, authorizationSha256(plan), "zero-eBPF lock-seed-plan-seal dry-run")
    }

    private fun runCli(vararg args: String): Pair<Int, String> {
        val stdout = ByteArrayOutputStream()
        val stderr = ByteArrayOutputStream()
        val exit =
            LiveCorridorCli.run(
                args = arrayOf(*args),
                stdout = PrintStream(stdout, true, StandardCharsets.UTF_8),
                stderr = PrintStream(stderr, true, StandardCharsets.UTF_8),
            )
        val combined = stdout.toString(StandardCharsets.UTF_8) + stderr.toString(StandardCharsets.UTF_8)
        return exit to combined
    }

    private fun writeStubJar(jarPath: Path): Path {
        JarOutputStream(Files.newOutputStream(jarPath)).use { jar ->
            jar.putNextEntry(JarEntry("META-INF/MANIFEST.MF"))
            jar.write("Manifest-Version: 1.0\n".toByteArray(StandardCharsets.UTF_8))
            jar.closeEntry()
        }
        return jarPath
    }

    private fun runArchBMode(
        agentSo: Path,
        workloadJar: Path,
        workingDir: Path,
        modeArgs: List<String>,
        extraClasspath: List<Path> = emptyList(),
        extraJvmArgs: List<String> = emptyList(),
    ): ProfileDocument {
        val allClasspath = extraClasspath + listOf(workloadJar)
        val classpathArg = allClasspath.joinToString(File.pathSeparator)
        val result =
            MazewallProfiler.profileProcess(
                spec =
                    MazewallProcess
                        .builder(
                            Path.of(javaBinary()),
                            listOf("--enable-native-access=ALL-UNNAMED") +
                                extraJvmArgs +
                                listOf("-cp", classpathArg, CanonicalScenarioCatalog.WORKLOAD_MAIN_CLASS) +
                                modeArgs,
                        ).workingDir(workingDir)
                        .buildSpec(),
                options =
                    SubprocessProfileOptions
                        .builder()
                        .timeout(Duration.ofSeconds(60))
                        .jvmtiStackSlotAgent(agentSo)
                        .jvmtiStackSlotClasspath(allClasspath)
                        .build(),
            )
        assertEquals(
            0,
            result.value.exitCode,
            "Arch B workload mode=${modeArgs.firstOrNull()} cp=$classpathArg agent=$agentSo failed: ${result.value.stderr.decodeToString()}",
        )
        return ProfileDocument.from(result)
    }

    private fun runPlainSubprocessMode(
        workloadJar: Path,
        workingDir: Path,
        modeArgs: List<String>,
    ): ProfileDocument {
        val result =
            MazewallProfiler.profileProcess(
                spec =
                    MazewallProcess
                        .builder(Path.of(javaBinary()), listOf("--enable-native-access=ALL-UNNAMED", "-cp", workloadJar.toString(), CanonicalScenarioCatalog.WORKLOAD_MAIN_CLASS) + modeArgs)
                        .workingDir(workingDir)
                        .buildSpec(),
                options =
                    SubprocessProfileOptions
                        .builder()
                        .timeout(Duration.ofSeconds(60))
                        .build(),
            )
        assertEquals(0, result.value.exitCode, "Plain subprocess mode=${modeArgs.firstOrNull()} failed: ${result.value.stderr.decodeToString()}")
        return ProfileDocument.from(result)
    }

    private fun assertLegacyMethodCaptured(
        document: ProfileDocument,
        targetPath: String,
        methodName: String,
    ) {
        val found =
            document.behavior.stackProfile.entries.any { (event, traces) ->
                targetPath in event.paths &&
                    traces.any { frames ->
                        frames.any { it.className == CanonicalScenarioCatalog.WORKLOAD_MAIN_CLASS && it.methodName == methodName }
                    }
            }
        assertTrue(found, "expected $methodName captured in stackProfile for $targetPath")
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

    private fun requireWorkloadJar(): Path {
        val path = System.getProperty("mazewall.conformance.workloadJar")
        check(!path.isNullOrBlank()) { "Missing -Dmazewall.conformance.workloadJar" }
        val resolved = Path.of(path).toAbsolutePath().normalize()
        assertTrue(Files.isRegularFile(resolved), "Conformance workload JAR not found at $resolved")
        return resolved
    }

    private fun requireRetransformAgentJar(): Path {
        val path = System.getProperty("mazewall.conformance.retransformAgentJar")
        check(!path.isNullOrBlank()) { "Missing -Dmazewall.conformance.retransformAgentJar" }
        val resolved = Path.of(path).toAbsolutePath().normalize()
        assertTrue(Files.isRegularFile(resolved), "Conformance retransform agent JAR not found at $resolved")
        return resolved
    }

    private fun requireOrAssumeAgent(): Path {
        val agentSo = resolveStackSlotAgent()
        if (System.getProperty("tier.e.stackSlotAgentRequired") == "true") {
            assertTrue(Files.isRegularFile(agentSo), "required libmazewall_stack_slot.so not found at $agentSo")
        } else {
            assumeTrue(Files.isRegularFile(agentSo), "libmazewall_stack_slot.so not found at $agentSo")
        }
        return agentSo
    }

    private fun resolveStackSlotAgent(): Path {
        val explicit = System.getProperty("tier.e.stackSlotAgent")
        if (!explicit.isNullOrBlank()) return Path.of(explicit).toAbsolutePath().normalize()
        val candidates =
            listOf(
                Path.of("native/build/libmazewall_stack_slot.so"),
                Path.of("profiler/native/build/libmazewall_stack_slot.so"),
            )
        return candidates
            .firstOrNull { Files.isRegularFile(it) }
            ?.toAbsolutePath()
            ?.normalize()
            ?: Path.of("profiler/native/build/libmazewall_stack_slot.so").toAbsolutePath().normalize()
    }

    private fun javaBinary(): String =
        Path
            .of(System.getProperty("java.home"), "bin", "java")
            .toAbsolutePath()
            .normalize()
            .toString()

    companion object {
        @AfterAll
        @JvmStatic
        fun tearDownAll() {
            ProfilerTestCleanup.shutdownAndStopDaemon()
        }
    }
}
