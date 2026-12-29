@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.profiler

import io.mazewall.enforcer.api.MazewallProcess
import io.mazewall.enforcer.api.execution.LiveCorridorFrame
import io.mazewall.enforcer.api.execution.LiveCorridorPlan
import io.mazewall.enforcer.api.execution.LiveCorridorRoute
import io.mazewall.profiler.api.MazewallProfiler
import io.mazewall.profiler.api.ProfileDocument
import io.mazewall.profiler.api.ProfileOptions
import io.mazewall.profiler.api.ProfileStrategy
import io.mazewall.profiler.api.ProfilerTestCleanup
import io.mazewall.profiler.api.SubprocessProfileOptions
import io.mazewall.profiler.compiler.LiveCorridorExportOptions
import io.mazewall.profiler.compiler.LiveCorridorExportResult
import io.mazewall.profiler.compiler.LiveCorridorPlanExporter
import io.mazewall.profiler.compiler.PinnedJarSpec
import io.mazewall.profiler.conformance.ProfilerFlavourContract
import io.mazewall.profiler.conformance.assertProvenanceTruthful
import io.mazewall.profiler.conformance.assertStructuralParity
import io.mazewall.profiler.conformance.parseOriginCounts
import io.mazewall.profiler.conformance.verifyCoverage
import io.mazewall.profiler.conformance.verifyRawFfm
import io.mazewall.profiler.conformance.verifyVirtualThread
import io.mazewall.testing.conformance.CanonicalScenarioCatalog
import org.junit.jupiter.api.AfterAll
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.Tag
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.net.URLClassLoader
import java.nio.file.Files
import java.nio.file.Path
import java.time.Duration
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertTrue

class ProfilerConformanceIntegrationTest {
    @TempDir
    lateinit var tempDir: Path

    @Test
    @Tag("conformance:arch_b_stack_slot")
    fun `arch B stack slot satisfies conformance contract across core, raw FFM, vthread, legacy IO, and overloads`() {
        val agentSo = requireOrAssumeAgent()
        val workloadJar = requireWorkloadJar()
        val dataDir = Files.createDirectories(tempDir.resolve("arch-b")).toRealPath()
        val allowedFile = Files.writeString(dataDir.resolve("allowed.txt"), "allowed-ok")
        val legacyReadFile = Files.writeString(dataDir.resolve("legacy-read.txt"), "legacy-read-ok")
        val legacyWriteFile = dataDir.resolve("legacy-write.txt")
        val rawFile = Files.writeString(dataDir.resolve("raw-ffm.txt"), "raw-ok")
        val vthreadFile = Files.writeString(dataDir.resolve("vthread.txt"), "vthread-ok")
        val overloadFile = Files.writeString(dataDir.resolve("overload.txt"), "overload-ok")
        val overloadNoDebugFile = Files.writeString(dataDir.resolve("overload-nodebug.txt"), "overload-nodebug-ok")

        val coreDoc =
            runArchBMode(
                agentSo = agentSo,
                workloadJar = workloadJar,
                workingDir = dataDir,
                modeArgs = listOf(CanonicalScenarioCatalog.MODE_CORE, allowedFile.toString(), dataDir.toString()),
            )
        verifyCoverage(ProfilerFlavourContract.ArchBStackSlot, coreDoc)
        assertTrue(allowedFile.toString() in coreDoc.behavior.opens, "expected allowedFile in core opens")

        val rawDoc =
            runArchBMode(
                agentSo = agentSo,
                workloadJar = workloadJar,
                workingDir = dataDir,
                modeArgs = listOf(CanonicalScenarioCatalog.MODE_RAW_FFM, rawFile.toString()),
            )
        val rawOrigins = parseOriginCounts(rawDoc.coverage.warnings)
        verifyCoverage(ProfilerFlavourContract.ArchBStackSlot, rawDoc)
        verifyRawFfm(ProfilerFlavourContract.ArchBStackSlot, rawDoc, rawFile.toString(), rawOrigins)

        val vthreadDoc =
            runArchBMode(
                agentSo = agentSo,
                workloadJar = workloadJar,
                workingDir = dataDir,
                modeArgs = listOf(CanonicalScenarioCatalog.MODE_VTHREAD, vthreadFile.toString()),
            )
        val vthreadOrigins = parseOriginCounts(vthreadDoc.coverage.warnings)
        verifyCoverage(ProfilerFlavourContract.ArchBStackSlot, vthreadDoc)
        verifyVirtualThread(ProfilerFlavourContract.ArchBStackSlot, vthreadDoc, vthreadFile.toString(), vthreadOrigins)

        val legacyDoc =
            runArchBMode(
                agentSo = agentSo,
                workloadJar = workloadJar,
                workingDir = dataDir,
                modeArgs = listOf(CanonicalScenarioCatalog.MODE_LEGACY_IO, legacyReadFile.toString(), legacyWriteFile.toString()),
            )
        verifyCoverage(ProfilerFlavourContract.ArchBStackSlot, legacyDoc)
        assertTrue(legacyReadFile.toString() in legacyDoc.behavior.opens, "expected legacyReadFile in opens")
        assertTrue(legacyWriteFile.toString() in legacyDoc.behavior.fsWritePaths, "expected legacyWriteFile in fsWritePaths")
        assertLegacyMethodCaptured(legacyDoc, legacyReadFile.toString(), "readViaFis")
        assertLegacyMethodCaptured(legacyDoc, legacyWriteFile.toString(), "writeViaFos")
        assertLegacyMethodCaptured(legacyDoc, legacyReadFile.toString(), "readViaRaf")

        val distinctDoc =
            runArchBMode(
                agentSo = agentSo,
                workloadJar = workloadJar,
                workingDir = dataDir,
                modeArgs = listOf(CanonicalScenarioCatalog.MODE_OVERLOAD_DISTINCT, overloadFile.toString()),
            )
        verifyCoverage(ProfilerFlavourContract.ArchBStackSlot, distinctDoc)
        val distinctDescriptors =
            collectDescriptorsForMethod(
                document = distinctDoc,
                targetPath = overloadFile.toString(),
                className = CanonicalScenarioCatalog.WORKLOAD_MAIN_CLASS,
                methodName = "openShared",
            )
        assertTrue("(Ljava/nio/file/Path;)Ljava/lang/String;" in distinctDescriptors, "missing 1-arg openShared: $distinctDescriptors")
        assertTrue("(Ljava/nio/file/Path;I)Ljava/lang/String;" in distinctDescriptors, "missing 2-arg openShared: $distinctDescriptors")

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

        val rawDoc =
            runPlainSubprocessMode(
                workloadJar = workloadJar,
                workingDir = dataDir,
                modeArgs = listOf(CanonicalScenarioCatalog.MODE_RAW_FFM, rawFile.toString()),
            )
        verifyCoverage(ProfilerFlavourContract.SubprocessUserNotifPlain, rawDoc)
        verifyRawFfm(ProfilerFlavourContract.SubprocessUserNotifPlain, rawDoc, rawFile.toString())
    }

    @Test
    @Tag("conformance:user_notif_in_process")
    @Tag("conformance:arch_b_stack_slot")
    fun `in-process USER_NOTIF and Arch B export structurally identical LiveCorridorPlan`() {
        val agentSo = requireOrAssumeAgent()
        val workloadJar = requireWorkloadJar()
        val dataDir = Files.createDirectories(tempDir.resolve("plan-parity")).toRealPath()
        val allowedFile = Files.writeString(dataDir.resolve("allowed.txt"), "allowed-ok")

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
        val userNotifExport =
            assertIs<LiveCorridorExportResult.Success>(
                LiveCorridorPlanExporter.export(userNotifDoc, exportOptions),
            )
        val archBExport =
            assertIs<LiveCorridorExportResult.Success>(
                LiveCorridorPlanExporter.export(archBDoc, exportOptions),
            )
        val userNotifPlan = userNotifExport.plan
        val archBPlan = archBExport.plan

        // In-process USER_NOTIF resolves OPEN0 (AT_FDCWD) corridors identically to Arch B.
        // Arch B (and JVMTI_ONLY) additionally capture relative-dirfd OPENAT0 (SecureDirectoryStream.newByteChannel),
        // which in-process USER_NOTIF currently omits from stackProfile.
        val open0ArchBPlan =
            LiveCorridorPlan(
                provenance = archBPlan.provenance,
                entry = archBPlan.entry,
                pinnedArtifacts = archBPlan.pinnedArtifacts,
                corridors = archBPlan.corridors.filter { it.route == LiveCorridorRoute.OPEN0 },
            )
        assertTrue(
            archBPlan.corridors.any { it.route == LiveCorridorRoute.OPENAT0 },
            "Arch B must capture OPENAT0 corridor from SecureDirectoryStream.newByteChannel",
        )
        assertStructuralParity("USER_NOTIF", userNotifPlan, "ArchB-OPEN0", open0ArchBPlan)
        assertProvenanceTruthful(ProfilerFlavourContract.UserNotifInProcess, userNotifPlan)
        assertProvenanceTruthful(ProfilerFlavourContract.ArchBStackSlot, archBPlan)
    }

    private fun runArchBMode(
        agentSo: Path,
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
                        .jvmtiStackSlotAgent(agentSo)
                        .jvmtiStackSlotClasspath(listOf(workloadJar))
                        .build(),
            )
        assertEquals(0, result.value.exitCode, "Arch B workload mode=${modeArgs.firstOrNull()} failed: ${result.value.stderr.decodeToString()}")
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

    private fun requireWorkloadJar(): Path {
        val path = System.getProperty("mazewall.conformance.workloadJar")
        check(!path.isNullOrBlank()) { "Missing -Dmazewall.conformance.workloadJar" }
        val resolved = Path.of(path).toAbsolutePath().normalize()
        assertTrue(Files.isRegularFile(resolved), "Conformance workload JAR not found at $resolved")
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
