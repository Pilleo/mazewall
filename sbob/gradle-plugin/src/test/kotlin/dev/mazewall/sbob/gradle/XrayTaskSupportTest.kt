package dev.mazewall.sbob.gradle

import dev.mazewall.sbob.core.XrayCompleteness
import dev.mazewall.sbob.core.XrayDiffReport
import dev.mazewall.sbob.core.XrayProvenanceDiff
import dev.mazewall.sbob.core.XrayReport
import dev.mazewall.sbob.gradle.internal.XrayTaskSupport
import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.SbobFailureException
import dev.mazewall.sbob.schema.Sha256
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.ByteArrayOutputStream
import java.lang.classfile.ClassFile
import java.lang.constant.ClassDesc
import java.lang.constant.ConstantDescs
import java.lang.constant.MethodTypeDesc
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream
import java.util.zip.GZIPOutputStream

class XrayTaskSupportTest {
    @Test
    fun `buildOptions trims blanks and rejects non-positive witness limit`() {
        val options =
            XrayTaskSupport.buildOptions(
                XrayTaskSupport.XrayOptionsRequest(
                    platform = "  linux/amd64  ",
                    imageTag = "   ",
                    maxWitnessesPerCategory = 5,
                ),
            )
        assertEquals("linux/amd64", options.platform)
        assertNull(options.imageTag)
        assertEquals(5, options.maxWitnessesPerCategory)

        val ex =
            assertThrows(SbobFailureException::class.java) {
                XrayTaskSupport.buildOptions(
                    XrayTaskSupport.XrayOptionsRequest(maxWitnessesPerCategory = 0),
                )
            }
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, ex.exitCode)
    }

    @Test
    fun `resolveInput accepts each mode allows classpath alongside explicit mode and rejects conflicts`(
        @TempDir tmp: Path,
    ) {
        val jar = tmp.resolve("a.jar")
        val dir = tmp.resolve("dir")
        val rootfs = tmp.resolve("rootfs")
        val imgTar = tmp.resolve("img.tar.gz")
        val ociDir = tmp.resolve("oci")
        val cand = tmp.resolve("cand.json")

        assertEquals(
            XrayTaskSupport.XrayInputMode.CLASSPATH,
            XrayTaskSupport.resolveInput(XrayTaskSupport.ScanInputs(listOf(jar), "subj"), allowCandidate = false).mode,
        )
        assertEquals(
            XrayTaskSupport.XrayInputMode.INPUT_JAR,
            XrayTaskSupport.resolveInput(XrayTaskSupport.ScanInputs(listOf(jar), "subj", inputJar = jar), allowCandidate = false).mode,
        )
        assertEquals(
            XrayTaskSupport.XrayInputMode.SCAN_DIR,
            XrayTaskSupport.resolveInput(XrayTaskSupport.ScanInputs(emptyList(), "subj", scanDir = dir), allowCandidate = false).mode,
        )
        assertEquals(
            XrayTaskSupport.XrayInputMode.ROOTFS_DIR,
            XrayTaskSupport.resolveInput(XrayTaskSupport.ScanInputs(emptyList(), "subj", rootfsDir = rootfs), allowCandidate = false).mode,
        )
        assertEquals(
            XrayTaskSupport.XrayInputMode.IMAGE_ARCHIVE,
            XrayTaskSupport.resolveInput(XrayTaskSupport.ScanInputs(emptyList(), "subj", imageArchive = imgTar), allowCandidate = false).mode,
        )
        assertEquals(
            XrayTaskSupport.XrayInputMode.OCI_LAYOUT_DIR,
            XrayTaskSupport.resolveInput(XrayTaskSupport.ScanInputs(emptyList(), "subj", ociLayoutDir = ociDir), allowCandidate = false).mode,
        )
        assertEquals(
            XrayTaskSupport.XrayInputMode.CANDIDATE_FILE,
            XrayTaskSupport.resolveInput(XrayTaskSupport.ScanInputs(emptyList(), "subj", candidateFile = cand), allowCandidate = true).mode,
        )
        assertEquals(
            XrayTaskSupport.XrayInputMode.CLASSPATH,
            XrayTaskSupport.resolveInput(XrayTaskSupport.ScanInputs(listOf(jar), "subj", candidateFile = cand), allowCandidate = false).mode,
        )

        val emptyEx =
            assertThrows(SbobFailureException::class.java) {
                XrayTaskSupport.resolveInput(XrayTaskSupport.ScanInputs(emptyList(), "subj"), allowCandidate = false)
            }
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, emptyEx.exitCode)

        val archiveConflict =
            assertThrows(SbobFailureException::class.java) {
                XrayTaskSupport.resolveInput(
                    XrayTaskSupport.ScanInputs(emptyList(), "subj", imageArchive = imgTar, ociLayoutDir = ociDir),
                    allowCandidate = false,
                )
            }
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, archiveConflict.exitCode)

        val candConflict =
            assertThrows(SbobFailureException::class.java) {
                XrayTaskSupport.resolveInput(
                    XrayTaskSupport.ScanInputs(emptyList(), "subj", inputJar = jar, candidateFile = cand),
                    allowCandidate = true,
                )
            }
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, candConflict.exitCode)
    }

    @Test
    fun `executeScan writes all four formats and supports classpath jar dir rootfs oci dir and archive`(
        @TempDir tmp: Path,
    ) {
        val cleanJar = writeSampleJar(tmp.resolve("clean.jar"), "com.acme:clean", "1.0.0", withExec = false)
        val scanDir = Files.createDirectories(tmp.resolve("scan-dir"))
        Files.copy(cleanJar, scanDir.resolve("clean.jar"))
        val rootfsDir = Files.createDirectories(tmp.resolve("rootfs/app"))
        Files.copy(cleanJar, rootfsDir.resolve("clean.jar"))
        val (ociDir, ociTarGz) = writeMinimalOciFixtures(tmp, cleanJar)
        val opts = XrayTaskSupport.buildOptions(XrayTaskSupport.XrayOptionsRequest())

        val outDir = tmp.resolve("reports")
        val outputs =
            XrayTaskSupport.ScanOutputs(
                jsonReportFile = outDir.resolve("r.json"),
                markdownReportFile = outDir.resolve("r.md"),
                htmlReportFile = outDir.resolve("r.html"),
                textReportFile = outDir.resolve("r.txt"),
            )
        val cpReport =
            XrayTaskSupport.executeScan(
                XrayTaskSupport.ScanInputs(listOf(cleanJar), "cp-subj"),
                opts,
                outputs,
                allowPartial = false,
            )
        assertEquals(XrayCompleteness.COMPLETE_WITH_STATIC_LIMITATIONS, cpReport.completeness)
        assertTrue(Files.readString(outDir.resolve("r.json")).contains("com.acme:clean"))
        assertTrue(Files.readString(outDir.resolve("r.md")).contains("com.acme:clean"))
        assertTrue(Files.readString(outDir.resolve("r.html")).contains("Content-Security-Policy"))
        assertTrue(Files.readString(outDir.resolve("r.txt")).contains("SBoB Dependency & Image X-Ray:"))

        val jarReport =
            XrayTaskSupport.executeScan(
                XrayTaskSupport.ScanInputs(emptyList(), "jar-subj", inputJar = cleanJar),
                opts,
                XrayTaskSupport.ScanOutputs(),
                allowPartial = false,
            )
        val dirReport =
            XrayTaskSupport.executeScan(
                XrayTaskSupport.ScanInputs(emptyList(), "dir-subj", scanDir = scanDir),
                opts,
                XrayTaskSupport.ScanOutputs(),
                allowPartial = false,
            )
        val rootfsReport =
            XrayTaskSupport.executeScan(
                XrayTaskSupport.ScanInputs(emptyList(), "rootfs-subj", rootfsDir = rootfsDir),
                opts,
                XrayTaskSupport.ScanOutputs(),
                allowPartial = false,
            )
        val ociDirReport =
            XrayTaskSupport.executeScan(
                XrayTaskSupport.ScanInputs(emptyList(), "oci-dir-subj", ociLayoutDir = ociDir),
                opts,
                XrayTaskSupport.ScanOutputs(),
                allowPartial = false,
            )
        val ociTarReport =
            XrayTaskSupport.executeScan(
                XrayTaskSupport.ScanInputs(emptyList(), "oci-tar-subj", imageArchive = ociTarGz),
                opts,
                XrayTaskSupport.ScanOutputs(),
                allowPartial = false,
            )
        assertEquals(1, jarReport.artifacts.size)
        assertEquals(1, dirReport.artifacts.size)
        assertEquals(1, rootfsReport.artifacts.size)
        assertEquals(1, ociDirReport.artifacts.size)
        assertEquals(1, ociTarReport.artifacts.size)
    }

    @Test
    fun `executeScan rejects duplicate outputs and writes reports before failing on PARTIAL_UNVERIFIED`(
        @TempDir tmp: Path,
    ) {
        val dupPath = tmp.resolve("dup.out")
        val cleanJar = writeSampleJar(tmp.resolve("clean.jar"), "com.acme:clean", "1.0.0", withExec = false)
        val opts = XrayTaskSupport.buildOptions(XrayTaskSupport.XrayOptionsRequest())
        val dupEx =
            assertThrows(SbobFailureException::class.java) {
                XrayTaskSupport.executeScan(
                    XrayTaskSupport.ScanInputs(listOf(cleanJar), "dup"),
                    opts,
                    XrayTaskSupport.ScanOutputs(jsonReportFile = dupPath, markdownReportFile = dupPath),
                    allowPartial = false,
                )
            }
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, dupEx.exitCode)

        val partialDir = Files.createDirectories(tmp.resolve("partial"))
        Files.copy(cleanJar, partialDir.resolve("clean.jar"))
        Files.writeString(partialDir.resolve("corrupt.jar"), "not-a-zip")
        val jsonOut = tmp.resolve("partial-out/report.json")
        val mdOut = tmp.resolve("partial-out/report.md")
        val partialEx =
            assertThrows(SbobFailureException::class.java) {
                XrayTaskSupport.executeScan(
                    XrayTaskSupport.ScanInputs(emptyList(), "partial", scanDir = partialDir),
                    opts,
                    XrayTaskSupport.ScanOutputs(jsonReportFile = jsonOut, markdownReportFile = mdOut),
                    allowPartial = false,
                )
            }
        assertEquals(ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED, partialEx.exitCode)
        assertTrue(Files.isRegularFile(jsonOut))
        assertTrue(Files.isRegularFile(mdOut))

        val allowed =
            XrayTaskSupport.executeScan(
                XrayTaskSupport.ScanInputs(emptyList(), "partial", scanDir = partialDir),
                opts,
                XrayTaskSupport.ScanOutputs(),
                allowPartial = true,
            )
        assertEquals(XrayCompleteness.PARTIAL_UNVERIFIED, allowed.completeness)
    }

    @Test
    fun `executeDiff covers all modes multi-outputs write-before-fail and updateBaseline bootstrap and update`(
        @TempDir tmp: Path,
    ) {
        val cleanJar = writeSampleJar(tmp.resolve("clean.jar"), "com.acme:app", "1.0.0", withExec = false)
        val execJar = writeSampleJar(tmp.resolve("exec.jar"), "com.acme:app", "2.0.0", withExec = true)
        val opts = XrayTaskSupport.buildOptions(XrayTaskSupport.XrayOptionsRequest())
        val baseline = tmp.resolve("sbob-xray-baseline.json")
        val outDir = tmp.resolve("diff-out")
        val allOutputs =
            XrayTaskSupport.DiffOutputs(
                writeCandidateFile = outDir.resolve("cand.json"),
                diffJsonFile = outDir.resolve("diff.json"),
                diffMarkdownFile = outDir.resolve("diff.md"),
                diffSarifFile = outDir.resolve("diff.sarif"),
                diffTextFile = outDir.resolve("diff.txt"),
                githubSummaryFile = outDir.resolve("summary.md"),
            )

        val boot =
            XrayTaskSupport.executeDiff(
                XrayTaskSupport.DiffRequest(
                    baselinePath = baseline,
                    inputs = XrayTaskSupport.ScanInputs(listOf(cleanJar), "app"),
                    options = opts,
                    outputs = allOutputs,
                    failOnEscalation = false,
                    updateBaseline = true,
                    allowPartial = false,
                ),
            )
        assertTrue(boot.baselineBootstrapped)
        assertTrue(boot.baselineUpdated)
        assertFalse(boot.diffReport.hasEscalation)
        assertTrue(Files.isRegularFile(baseline))
        assertTrue(Files.readString(outDir.resolve("summary.md")).contains("Baseline Bootstrapped"))
        assertTrue(Files.readString(outDir.resolve("diff.sarif")).contains("\"version\""))
        assertTrue(Files.readString(outDir.resolve("cand.json")).contains("com.acme:app"))

        val escEx =
            assertThrows(SbobFailureException::class.java) {
                XrayTaskSupport.executeDiff(
                    XrayTaskSupport.DiffRequest(
                        baselinePath = baseline,
                        inputs = XrayTaskSupport.ScanInputs(emptyList(), "app", inputJar = execJar),
                        options = opts,
                        outputs = allOutputs,
                        failOnEscalation = true,
                        updateBaseline = false,
                        allowPartial = false,
                    ),
                )
            }
        assertEquals(ExitCode.ERR_UNBOUND_REFLECTION_OR_ESCAPE, escEx.exitCode)
        assertTrue(Files.readString(outDir.resolve("summary.md")).contains("ESCALATION DETECTED"))
        assertTrue(Files.readString(outDir.resolve("diff.json")).contains("JVM_EFFECT_PROCESS_EXEC"))
        assertTrue(Files.readString(outDir.resolve("diff.md")).contains("JVM_EFFECT_PROCESS_EXEC"))
        assertTrue(Files.readString(outDir.resolve("diff.txt")).contains("JVM_EFFECT_PROCESS_EXEC"))

        val noFailEsc =
            XrayTaskSupport.executeDiff(
                XrayTaskSupport.DiffRequest(
                    baselinePath = baseline,
                    inputs = XrayTaskSupport.ScanInputs(emptyList(), "app", candidateFile = outDir.resolve("cand.json")),
                    options = opts,
                    outputs = XrayTaskSupport.DiffOutputs(),
                    failOnEscalation = false,
                    updateBaseline = false,
                    allowPartial = false,
                ),
            )
        assertFalse(noFailEsc.baselineUpdated)
        assertTrue(noFailEsc.diffReport.hasEscalation)
    }

    @Test
    fun `executeDiff supports dir rootfs oci dir archive classpath and updates existing baseline`(
        @TempDir tmp: Path,
    ) {
        val cleanJar = writeSampleJar(tmp.resolve("clean.jar"), "com.acme:app", "1.0.0", withExec = false)
        val execJar = writeSampleJar(tmp.resolve("exec.jar"), "com.acme:app", "2.0.0", withExec = true)
        val scanDir = Files.createDirectories(tmp.resolve("diff-scan"))
        Files.copy(cleanJar, scanDir.resolve("clean.jar"))
        val rootfsDir = Files.createDirectories(tmp.resolve("diff-rootfs/app"))
        Files.copy(cleanJar, rootfsDir.resolve("clean.jar"))
        val (ociDir, ociTarGz) = writeMinimalOciFixtures(tmp, cleanJar)
        val opts = XrayTaskSupport.buildOptions(XrayTaskSupport.XrayOptionsRequest())
        val baseline = tmp.resolve("sbob-xray-baseline.json")
        XrayTaskSupport.executeDiff(
            XrayTaskSupport.DiffRequest(
                baselinePath = baseline,
                inputs = XrayTaskSupport.ScanInputs(listOf(cleanJar), "app"),
                options = opts,
                outputs = XrayTaskSupport.DiffOutputs(),
                failOnEscalation = false,
                updateBaseline = true,
                allowPartial = false,
            ),
        )

        val dirDiff =
            XrayTaskSupport.executeDiff(
                XrayTaskSupport.DiffRequest(
                    baselinePath = baseline,
                    inputs = XrayTaskSupport.ScanInputs(emptyList(), "app", scanDir = scanDir),
                    options = opts,
                    outputs = XrayTaskSupport.DiffOutputs(),
                    failOnEscalation = true,
                    updateBaseline = false,
                    allowPartial = false,
                ),
            )
        val rootfsDiff =
            XrayTaskSupport.executeDiff(
                XrayTaskSupport.DiffRequest(
                    baselinePath = baseline,
                    inputs = XrayTaskSupport.ScanInputs(emptyList(), "app", rootfsDir = rootfsDir),
                    options = opts,
                    outputs = XrayTaskSupport.DiffOutputs(),
                    failOnEscalation = true,
                    updateBaseline = false,
                    allowPartial = false,
                ),
            )
        val ociDirDiff =
            XrayTaskSupport.executeDiff(
                XrayTaskSupport.DiffRequest(
                    baselinePath = baseline,
                    inputs = XrayTaskSupport.ScanInputs(emptyList(), "app", ociLayoutDir = ociDir),
                    options = opts,
                    outputs = XrayTaskSupport.DiffOutputs(),
                    failOnEscalation = false,
                    updateBaseline = false,
                    allowPartial = false,
                ),
            )
        val ociTarDiff =
            XrayTaskSupport.executeDiff(
                XrayTaskSupport.DiffRequest(
                    baselinePath = baseline,
                    inputs = XrayTaskSupport.ScanInputs(emptyList(), "app", imageArchive = ociTarGz),
                    options = opts,
                    outputs = XrayTaskSupport.DiffOutputs(),
                    failOnEscalation = false,
                    updateBaseline = false,
                    allowPartial = false,
                ),
            )
        val cpDiff =
            XrayTaskSupport.executeDiff(
                XrayTaskSupport.DiffRequest(
                    baselinePath = baseline,
                    inputs = XrayTaskSupport.ScanInputs(listOf(cleanJar), "app"),
                    options = opts,
                    outputs = XrayTaskSupport.DiffOutputs(),
                    failOnEscalation = true,
                    updateBaseline = false,
                    allowPartial = false,
                ),
            )
        assertFalse(dirDiff.diffReport.hasEscalation)
        assertFalse(rootfsDiff.diffReport.hasEscalation)
        assertEquals(1, ociDirDiff.candidateReport.artifacts.size)
        assertEquals(1, ociTarDiff.candidateReport.artifacts.size)
        assertFalse(cpDiff.diffReport.hasEscalation)

        val updated =
            XrayTaskSupport.executeDiff(
                XrayTaskSupport.DiffRequest(
                    baselinePath = baseline,
                    inputs = XrayTaskSupport.ScanInputs(emptyList(), "app", inputJar = execJar),
                    options = opts,
                    outputs = XrayTaskSupport.DiffOutputs(),
                    failOnEscalation = false,
                    updateBaseline = true,
                    allowPartial = false,
                ),
            )
        assertFalse(updated.baselineBootstrapped)
        assertTrue(updated.baselineUpdated)
        assertTrue(Files.readString(baseline).contains("2.0.0"))
    }

    @Test
    fun `executeDiff enforces conflict partial overwrite symlink directory and dotdot traversal guards`(
        @TempDir tmp: Path,
    ) {
        val cleanJar = writeSampleJar(tmp.resolve("clean.jar"), "com.acme:app", "1.0.0", withExec = false)
        val opts = XrayTaskSupport.buildOptions(XrayTaskSupport.XrayOptionsRequest())
        val baseline = tmp.resolve("baseline.json")

        val conflictEx =
            assertThrows(SbobFailureException::class.java) {
                XrayTaskSupport.executeDiff(
                    XrayTaskSupport.DiffRequest(
                        baselinePath = baseline,
                        inputs = XrayTaskSupport.ScanInputs(listOf(cleanJar), "app"),
                        options = opts,
                        outputs = XrayTaskSupport.DiffOutputs(),
                        failOnEscalation = true,
                        updateBaseline = true,
                        allowPartial = false,
                    ),
                )
            }
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, conflictEx.exitCode)

        val dupBaselineOut =
            assertThrows(SbobFailureException::class.java) {
                XrayTaskSupport.executeDiff(
                    XrayTaskSupport.DiffRequest(
                        baselinePath = baseline,
                        inputs = XrayTaskSupport.ScanInputs(listOf(cleanJar), "app"),
                        options = opts,
                        outputs = XrayTaskSupport.DiffOutputs(writeCandidateFile = baseline),
                        failOnEscalation = false,
                        updateBaseline = true,
                        allowPartial = false,
                    ),
                )
            }
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, dupBaselineOut.exitCode)

        val missingEx =
            assertThrows(SbobFailureException::class.java) {
                XrayTaskSupport.executeDiff(
                    XrayTaskSupport.DiffRequest(
                        baselinePath = baseline,
                        inputs = XrayTaskSupport.ScanInputs(listOf(cleanJar), "app"),
                        options = opts,
                        outputs = XrayTaskSupport.DiffOutputs(),
                        failOnEscalation = false,
                        updateBaseline = false,
                        allowPartial = false,
                    ),
                )
            }
        assertEquals(ExitCode.ERR_INVALID_INPUT, missingEx.exitCode)

        val partialDir = Files.createDirectories(tmp.resolve("partial-dir"))
        Files.copy(cleanJar, partialDir.resolve("clean.jar"))
        Files.writeString(partialDir.resolve("bad.jar"), "corrupt")
        val partialBootSummary = tmp.resolve("partial-boot-summary.md")
        val partialBootEx =
            assertThrows(SbobFailureException::class.java) {
                XrayTaskSupport.executeDiff(
                    XrayTaskSupport.DiffRequest(
                        baselinePath = baseline,
                        inputs = XrayTaskSupport.ScanInputs(emptyList(), "app", scanDir = partialDir),
                        options = opts,
                        outputs =
                            XrayTaskSupport.DiffOutputs(
                                diffJsonFile = tmp.resolve("partial-boot.json"),
                                githubSummaryFile = partialBootSummary,
                            ),
                        failOnEscalation = false,
                        updateBaseline = true,
                        allowPartial = false,
                    ),
                )
            }
        assertEquals(ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED, partialBootEx.exitCode)
        assertFalse(Files.exists(baseline))
        assertTrue(Files.isRegularFile(tmp.resolve("partial-boot.json")))
        val partialSummaryText = Files.readString(partialBootSummary)
        assertTrue(partialSummaryText.contains("**Status:** PARTIAL_UNVERIFIED"))
        assertFalse(partialSummaryText.contains("Bootstrapped"))
        assertFalse(partialSummaryText.contains("bootstrapped"))

        val dirAsBaseline = Files.createDirectories(tmp.resolve("dir-baseline"))
        val dirEx =
            assertThrows(SbobFailureException::class.java) {
                XrayTaskSupport.executeDiff(
                    XrayTaskSupport.DiffRequest(
                        baselinePath = dirAsBaseline,
                        inputs = XrayTaskSupport.ScanInputs(listOf(cleanJar), "app"),
                        options = opts,
                        outputs = XrayTaskSupport.DiffOutputs(),
                        failOnEscalation = false,
                        updateBaseline = true,
                        allowPartial = false,
                    ),
                )
            }
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, dirEx.exitCode)

        val realFile = Files.writeString(tmp.resolve("real.json"), "{}")
        val symlinkBaseline = Files.createSymbolicLink(tmp.resolve("link.json"), realFile)
        val symlinkEx =
            assertThrows(SbobFailureException::class.java) {
                XrayTaskSupport.executeDiff(
                    XrayTaskSupport.DiffRequest(
                        baselinePath = symlinkBaseline,
                        inputs = XrayTaskSupport.ScanInputs(listOf(cleanJar), "app"),
                        options = opts,
                        outputs = XrayTaskSupport.DiffOutputs(),
                        failOnEscalation = false,
                        updateBaseline = true,
                        allowPartial = false,
                    ),
                )
            }
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, symlinkEx.exitCode)

        val realDir = Files.createDirectories(tmp.resolve("real-dir"))
        val symlinkDir = Files.createSymbolicLink(tmp.resolve("link-dir"), realDir)
        val symlinkParentEx =
            assertThrows(SbobFailureException::class.java) {
                XrayTaskSupport.executeDiff(
                    XrayTaskSupport.DiffRequest(
                        baselinePath = symlinkDir.resolve("base.json"),
                        inputs = XrayTaskSupport.ScanInputs(listOf(cleanJar), "app"),
                        options = opts,
                        outputs = XrayTaskSupport.DiffOutputs(),
                        failOnEscalation = false,
                        updateBaseline = false,
                        allowPartial = false,
                    ),
                )
            }
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, symlinkParentEx.exitCode)

        val dotDotEx =
            assertThrows(SbobFailureException::class.java) {
                XrayTaskSupport.executeDiff(
                    XrayTaskSupport.DiffRequest(
                        baselinePath = symlinkDir.resolve("../base.json"),
                        inputs = XrayTaskSupport.ScanInputs(listOf(cleanJar), "app"),
                        options = opts,
                        outputs = XrayTaskSupport.DiffOutputs(),
                        failOnEscalation = false,
                        updateBaseline = false,
                        allowPartial = false,
                    ),
                )
            }
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, dotDotEx.exitCode)
    }

    @Test
    fun `renderGitHubSummary formats status provenance drift and truncates multi-byte UTF-8 safely`() {
        val diffWithDrift =
            XrayDiffReport(
                baselineSubject = "base-\u00e9".repeat(60),
                candidateSubject = "cand",
                baselineCompleteness = XrayCompleteness.COMPLETE_WITH_STATIC_LIMITATIONS,
                candidateCompleteness = XrayCompleteness.COMPLETE_WITH_STATIC_LIMITATIONS,
                completenessRegressed = false,
                baselineUnanalyzedCount = 0,
                candidateUnanalyzedCount = 0,
                imagePostureDiff = null,
                addedGlobalGaps = emptyList(),
                candidateGuaranteeGaps = emptyList(),
                artifactDiffs = emptyList(),
                unchangedArtifactCount = 2,
                readinessDiffs = emptyList(),
                nonJvmFileCountEscalated = false,
                provenanceDiff =
                    XrayProvenanceDiff(
                        baselineAnalyzerVersion = "0.1.0`bad\u202E\nline",
                        candidateAnalyzerVersion = null,
                        baselineCatalogSha256 = "0123456789abcdef0123456789abcdef",
                        candidateCatalogSha256 = "fedcba9876543210fedcba9876543210",
                    ),
            )
        val full = XrayTaskSupport.renderGitHubSummary(diffWithDrift)
        val header = full.substringBefore("<details>")
        assertTrue(header.contains("**Status:** NO ESCALATION"))
        assertTrue(full.contains("<details>"))
        assertTrue(header.contains("0.1.0bad line"))
        assertTrue(header.contains("0123456789ab"))
        assertTrue(header.contains("`unknown`"))
        assertFalse(header.contains("0.1.0`bad"))
        assertFalse(full.contains('\u202E'))

        val truncated = XrayTaskSupport.renderGitHubSummary(diffWithDrift, maxBytes = 560)
        assertTrue(truncated.toByteArray(StandardCharsets.UTF_8).size <= 560)
        assertTrue(truncated.contains("truncated to fit GitHub step summary limit"))
        assertFalse(truncated.contains('\uFFFD'))

        val tiny = XrayTaskSupport.renderGitHubSummary(diffWithDrift, maxBytes = 25)
        assertTrue(tiny.toByteArray(StandardCharsets.UTF_8).size <= 25)
        assertEquals("", XrayTaskSupport.renderGitHubSummary(diffWithDrift, maxBytes = 0))

        val partialDiff =
            diffWithDrift.copy(
                candidateCompleteness = XrayCompleteness.PARTIAL_UNVERIFIED,
                provenanceDiff = null,
            )
        assertTrue(XrayTaskSupport.renderGitHubSummary(partialDiff).contains("**Status:** PARTIAL_UNVERIFIED"))

        val adversarialDiff =
            diffWithDrift.copy(
                artifactDiffs =
                    listOf(
                        dev.mazewall.sbob.core.XrayArtifactDiff(
                            id = "com.evil:x</details><details>open-${"a".repeat(2000)}",
                            status = dev.mazewall.sbob.core.XrayArtifactDiffStatus.ADDED,
                            candidateVersion = "1.0",
                            location = "evil.jar",
                            isEscalated = false,
                        ),
                    ),
                provenanceDiff =
                    XrayProvenanceDiff(
                        baselineAnalyzerVersion = "\u009B31m\u009D0;title\u009C</details>" + "v".repeat(1000),
                        candidateAnalyzerVersion = "0.2.0",
                        baselineCatalogSha256 = "0123456789ab\uD83D\uDE00",
                        candidateCatalogSha256 = "fedcba987654",
                    ),
            )
        val advSummary = XrayTaskSupport.renderGitHubSummary(adversarialDiff, maxBytes = 1200)
        assertTrue(advSummary.toByteArray(StandardCharsets.UTF_8).size <= 1200)
        assertFalse(advSummary.contains("\u009B"))
        assertFalse(advSummary.contains("\u009D"))
        assertFalse(advSummary.contains("title"))
        assertTrue(advSummary.contains("..."))
        assertEquals(1, Regex("</details>", RegexOption.IGNORE_CASE).findAll(advSummary).count())
        assertTrue(advSummary.contains("</details>"))
        assertTrue(tiny.contains("</details>"))

        val emptyReport = XrayReport("s", XrayCompleteness.COMPLETE_WITH_STATIC_LIMITATIONS)
        assertTrue(emptyReport.artifacts.isEmpty())
    }

    @Test
    fun `upfront output validation prevents partial writes and fingerprintTargetJdkHome tracks release file`(
        @TempDir tmp: Path,
    ) {
        val cleanJar = writeSampleJar(tmp.resolve("u-clean.jar"), "com.acme:u", "1.0.0", withExec = false)
        val opts = XrayTaskSupport.buildOptions(XrayTaskSupport.XrayOptionsRequest())
        val firstOut = tmp.resolve("should-not-exist.json")
        val targetFile = Files.writeString(tmp.resolve("target.txt"), "keep")
        val symSecondOut = Files.createSymbolicLink(tmp.resolve("sym-out.md"), targetFile)
        val scanEx =
            assertThrows(SbobFailureException::class.java) {
                XrayTaskSupport.executeScan(
                    XrayTaskSupport.ScanInputs(listOf(cleanJar), "u"),
                    opts,
                    XrayTaskSupport.ScanOutputs(jsonReportFile = firstOut, markdownReportFile = symSecondOut),
                    allowPartial = false,
                )
            }
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, scanEx.exitCode)
        assertFalse(Files.exists(firstOut))

        val base = tmp.resolve("u-base.json")
        XrayTaskSupport.executeDiff(
            XrayTaskSupport.DiffRequest(
                baselinePath = base,
                inputs = XrayTaskSupport.ScanInputs(listOf(cleanJar), "u"),
                options = opts,
                outputs = XrayTaskSupport.DiffOutputs(),
                failOnEscalation = false,
                updateBaseline = true,
                allowPartial = false,
            ),
        )
        val baseCollideEx =
            assertThrows(SbobFailureException::class.java) {
                XrayTaskSupport.executeDiff(
                    XrayTaskSupport.DiffRequest(
                        baselinePath = base,
                        inputs = XrayTaskSupport.ScanInputs(listOf(cleanJar), "u"),
                        options = opts,
                        outputs = XrayTaskSupport.DiffOutputs(diffJsonFile = base),
                        failOnEscalation = false,
                        updateBaseline = false,
                        allowPartial = false,
                    ),
                )
            }
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, baseCollideEx.exitCode)

        val candFile = Files.copy(base, tmp.resolve("u-cand.json"))
        val candCollideEx =
            assertThrows(SbobFailureException::class.java) {
                XrayTaskSupport.executeDiff(
                    XrayTaskSupport.DiffRequest(
                        baselinePath = base,
                        inputs = XrayTaskSupport.ScanInputs(emptyList(), "u", candidateFile = candFile),
                        options = opts,
                        outputs = XrayTaskSupport.DiffOutputs(diffJsonFile = candFile),
                        failOnEscalation = false,
                        updateBaseline = false,
                        allowPartial = false,
                    ),
                )
            }
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, candCollideEx.exitCode)

        val diffOut1 = tmp.resolve("diff-first.json")
        val diffEx =
            assertThrows(SbobFailureException::class.java) {
                XrayTaskSupport.executeDiff(
                    XrayTaskSupport.DiffRequest(
                        baselinePath = base,
                        inputs = XrayTaskSupport.ScanInputs(listOf(cleanJar), "u"),
                        options = opts,
                        outputs = XrayTaskSupport.DiffOutputs(writeCandidateFile = diffOut1, githubSummaryFile = symSecondOut),
                        failOnEscalation = false,
                        updateBaseline = false,
                        allowPartial = false,
                    ),
                )
            }
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, diffEx.exitCode)
        assertFalse(Files.exists(diffOut1))

        assertEquals("missing", XrayTaskSupport.fingerprintTargetJdkHome(tmp.resolve("no-such-jdk")))
        assertEquals("not-dir", XrayTaskSupport.fingerprintTargetJdkHome(targetFile))
        val fakeJdk = Files.createDirectories(tmp.resolve("fake-jdk"))
        val noRel = XrayTaskSupport.fingerprintTargetJdkHome(fakeJdk)
        assertTrue(noRel.startsWith("no-release|"))
        Files.writeString(fakeJdk.resolve("release"), "JAVA_VERSION=\"25\"\n")
        val rel1 = XrayTaskSupport.fingerprintTargetJdkHome(fakeJdk)
        Files.writeString(fakeJdk.resolve("release"), "JAVA_VERSION=\"25.0.1\"\n")
        val rel2 = XrayTaskSupport.fingerprintTargetJdkHome(fakeJdk)
        assertTrue(rel1.startsWith("release:"))
        assertFalse(rel1 == rel2)
        Files.writeString(fakeJdk.resolve("release"), "x".repeat(70_000))
        assertTrue(XrayTaskSupport.fingerprintTargetJdkHome(fakeJdk).startsWith("no-release|"))

        val symBase = Files.createSymbolicLink(tmp.resolve("read-sym.json"), base)
        assertEquals(
            ExitCode.ERR_INVALID_INPUT,
            assertThrows(SbobFailureException::class.java) {
                XrayTaskSupport.readXrayJsonNoSymlink(tmp.resolve("no-such.json"), "test")
            }.exitCode,
        )
        assertEquals(
            ExitCode.ERR_INVALID_INPUT,
            assertThrows(SbobFailureException::class.java) {
                XrayTaskSupport.readXrayJsonNoSymlink(symBase, "test")
            }.exitCode,
        )
        assertEquals(
            ExitCode.ERR_INVALID_INPUT,
            assertThrows(SbobFailureException::class.java) {
                XrayTaskSupport.readXrayJsonNoSymlink(fakeJdk, "test")
            }.exitCode,
        )
        assertEquals(
            ExitCode.ERR_INVALID_INPUT,
            assertThrows(SbobFailureException::class.java) {
                XrayTaskSupport.readXrayJsonNoSymlink(base, "test", maxBytes = 8L)
            }.exitCode,
        )

        val surrogateDiff =
            dev.mazewall.sbob.core.XrayDiffReport(
                baselineSubject = "base-${"a".repeat(200)}",
                candidateSubject = "cand",
                baselineCompleteness = XrayCompleteness.COMPLETE_WITH_STATIC_LIMITATIONS,
                candidateCompleteness = XrayCompleteness.COMPLETE_WITH_STATIC_LIMITATIONS,
                completenessRegressed = false,
                baselineUnanalyzedCount = 0,
                candidateUnanalyzedCount = 0,
                provenanceDiff =
                    XrayProvenanceDiff(
                        baselineAnalyzerVersion = "0.1.0",
                        candidateAnalyzerVersion = "0.2.0",
                        baselineCatalogSha256 = "0123456789a\uD83D\uDE00xyz",
                        candidateCatalogSha256 = "fedcba9876543210",
                    ),
            )
        val headerTrimmed = XrayTaskSupport.renderGitHubSummary(surrogateDiff, maxBytes = 240)
        assertTrue(headerTrimmed.toByteArray(StandardCharsets.UTF_8).size <= 240)
        assertTrue(headerTrimmed.contains("</details>"))
        val noNotice = XrayTaskSupport.renderGitHubSummary(surrogateDiff, maxBytes = 100)
        assertTrue(noNotice.toByteArray(StandardCharsets.UTF_8).size <= 100)
        assertTrue(noNotice.contains("</details>"))
        val ultraTiny = XrayTaskSupport.renderGitHubSummary(surrogateDiff, maxBytes = 5)
        assertTrue(ultraTiny.toByteArray(StandardCharsets.UTF_8).size <= 5)
        assertFalse(XrayTaskSupport.renderGitHubSummary(surrogateDiff).contains('\uFFFD'))
    }

    @Test
    fun `readXrayJsonNoSymlink enforces UTF-8 and maxBytes while fingerprintTargetJdkHome follows symlinks`(
        @TempDir tmp: Path,
    ) {
        val corrupt = tmp.resolve("corrupt-utf8.json")
        val prefix = """{"subjectName":"app""".toByteArray(StandardCharsets.UTF_8)
        val suffix = """","completeness":"COMPLETE_WITH_STATIC_LIMITATIONS","guaranteeGaps":[],"artifacts":[]}""".toByteArray(StandardCharsets.UTF_8)
        Files.write(corrupt, prefix + byteArrayOf(BYTE_MASK.toByte()) + suffix)
        assertEquals(ExitCode.ERR_INVALID_INPUT, assertThrows(SbobFailureException::class.java) { XrayTaskSupport.readXrayJsonNoSymlink(corrupt, "test") }.exitCode)
        assertThrows(IllegalArgumentException::class.java) { XrayTaskSupport.readXrayJsonNoSymlink(corrupt, "test", maxBytes = Int.MAX_VALUE.toLong()) }
        val (jdk17, jdk21) = Files.createDirectories(tmp.resolve("jdk-17")) to Files.createDirectories(tmp.resolve("jdk-21"))
        Files.writeString(jdk17.resolve("release"), "JAVA_VERSION=\"17.0.12\"\n")
        val jdk17Modules = Files.writeString(Files.createDirectories(jdk17.resolve("lib")).resolve("modules"), "modules-17")
        Files.createSymbolicLink(jdk21.resolve("release"), Files.writeString(tmp.resolve("release-21"), "JAVA_VERSION=\"21.0.5\"\n"))
        Files.createSymbolicLink(Files.createDirectories(jdk21.resolve("lib")).resolve("modules"), jdk17Modules)
        Files.createSymbolicLink(jdk21.resolve("jmods"), Files.createDirectories(jdk17.resolve("jmods")))
        val currentLink = Files.createSymbolicLink(tmp.resolve("default-java"), jdk17)
        val fp17 = XrayTaskSupport.fingerprintTargetJdkHome(currentLink)
        assertEquals(XrayTaskSupport.fingerprintTargetJdkHome(jdk17), fp17)
        assertTrue(fp17.startsWith("release:") && fp17.contains("|modules=true|jmods=true|rt=false"))
        Files.delete(currentLink)
        Files.createSymbolicLink(currentLink, jdk21)
        val fp21 = XrayTaskSupport.fingerprintTargetJdkHome(currentLink)
        assertEquals(XrayTaskSupport.fingerprintTargetJdkHome(jdk21), fp21)
        assertTrue(fp21.startsWith("release:") && fp21.contains("|modules=true|jmods=true|rt=false") && fp17 != fp21)
        val jdk8Alt = Files.createDirectories(tmp.resolve("jdk-8-alt"))
        assertTrue(XrayTaskSupport.fingerprintTargetJdkHome(jdk8Alt).endsWith("|rt=false"))
        Files.writeString(Files.createDirectories(jdk8Alt.resolve("lib")).resolve("rt.jar"), "rt")
        assertTrue(XrayTaskSupport.fingerprintTargetJdkHome(jdk8Alt).endsWith("|rt=true"))
        Files.writeString(Files.createDirectories(tmp.resolve("jdk-8-jre/jre/lib")).resolve("rt.jar"), "rt")
        assertTrue(XrayTaskSupport.fingerprintTargetJdkHome(tmp.resolve("jdk-8-jre")).endsWith("|rt=true"))
    }

    private fun writeSampleJar(
        dest: Path,
        coordinate: String,
        version: String,
        withExec: Boolean,
    ): Path {
        val (groupId, artifactId) = coordinate.split(':')
        val classBytes =
            ClassFile.of().build(ClassDesc.of("com.acme.app.Worker")) { cb ->
                cb.withVersion(CLASSFILE_MAJOR_25, 0)
                cb.withFlags(ClassFile.ACC_PUBLIC)
                cb.withMethodBody("<init>", ConstantDescs.MTD_void, ClassFile.ACC_PUBLIC) { code ->
                    code
                        .aload(0)
                        .invokespecial(ConstantDescs.CD_Object, "<init>", ConstantDescs.MTD_void)
                        .return_()
                }
                if (withExec) {
                    cb.withMethodBody("run", ConstantDescs.MTD_void, ClassFile.ACC_PUBLIC) { code ->
                        code
                            .invokestatic(
                                ClassDesc.of("java.lang.Runtime"),
                                "getRuntime",
                                MethodTypeDesc.ofDescriptor("()Ljava/lang/Runtime;"),
                            ).ldc(code.constantPool().stringEntry("echo hi"))
                            .invokevirtual(
                                ClassDesc.of("java.lang.Runtime"),
                                "exec",
                                MethodTypeDesc.ofDescriptor("(Ljava/lang/String;)Ljava/lang/Process;"),
                            ).pop()
                            .return_()
                    }
                }
            }
        val pom = "groupId=$groupId\nartifactId=$artifactId\nversion=$version\n".toByteArray(StandardCharsets.UTF_8)
        JarOutputStream(Files.newOutputStream(dest)).use { jos ->
            jos.putNextEntry(JarEntry("META-INF/maven/$groupId/$artifactId/pom.properties"))
            jos.write(pom)
            jos.closeEntry()
            jos.putNextEntry(JarEntry("com/acme/app/Worker.class"))
            jos.write(classBytes)
            jos.closeEntry()
        }
        return dest
    }

    private fun writeMinimalOciFixtures(
        tmp: Path,
        jarPath: Path,
    ): Pair<Path, Path> {
        val jarBytes = Files.readAllBytes(jarPath)
        val layerBytes = buildTarBytes(listOf("app/clean.jar" to jarBytes))
        val layerDigest = "sha256:${Sha256.hex(layerBytes)}"
        val cfgBytes =
            """{"architecture":"amd64","os":"linux","config":{"User":"1000","Entrypoint":["java","-jar","/app/clean.jar"]},"rootfs":{"type":"layers","diff_ids":["$layerDigest"]}}"""
                .toByteArray(StandardCharsets.UTF_8)
        val cfgDigest = "sha256:${Sha256.hex(cfgBytes)}"
        val manifestBytes =
            """{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"$cfgDigest","size":${cfgBytes.size}},"layers":[{"mediaType":"application/vnd.oci.image.layer.v1.tar","digest":"$layerDigest","size":${layerBytes.size}}]}"""
                .toByteArray(StandardCharsets.UTF_8)
        val manifestDigest = "sha256:${Sha256.hex(manifestBytes)}"
        val indexBytes =
            """{"schemaVersion":2,"manifests":[{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"$manifestDigest","size":${manifestBytes.size},"platform":{"os":"linux","architecture":"amd64"}}]}"""
                .toByteArray(StandardCharsets.UTF_8)
        val layoutBytes = """{"imageLayoutVersion":"1.0.0"}""".toByteArray(StandardCharsets.UTF_8)

        val ociDir = tmp.resolve("oci-dir")
        val blobs = Files.createDirectories(ociDir.resolve("blobs/sha256"))
        Files.write(ociDir.resolve("oci-layout"), layoutBytes)
        Files.write(ociDir.resolve("index.json"), indexBytes)
        Files.write(blobs.resolve(layerDigest.removePrefix("sha256:")), layerBytes)
        Files.write(blobs.resolve(cfgDigest.removePrefix("sha256:")), cfgBytes)
        Files.write(blobs.resolve(manifestDigest.removePrefix("sha256:")), manifestBytes)

        val ociTarBytes =
            buildTarBytes(
                listOf(
                    "oci-layout" to layoutBytes,
                    "index.json" to indexBytes,
                    "blobs/sha256/${layerDigest.removePrefix("sha256:")}" to layerBytes,
                    "blobs/sha256/${cfgDigest.removePrefix("sha256:")}" to cfgBytes,
                    "blobs/sha256/${manifestDigest.removePrefix("sha256:")}" to manifestBytes,
                ),
            )
        val ociTarGz = tmp.resolve("oci.tar.gz")
        ByteArrayOutputStream().use { raw ->
            GZIPOutputStream(raw).use { gz -> gz.write(ociTarBytes) }
            Files.write(ociTarGz, raw.toByteArray())
        }
        return ociDir to ociTarGz
    }

    private fun buildTarBytes(entries: List<Pair<String, ByteArray>>): ByteArray {
        val out = ByteArrayOutputStream()
        for ((name, data) in entries) {
            val header = ByteArray(TAR_BLOCK_SIZE)
            writeAscii(header, 0, name)
            writeAscii(header, TAR_MODE_OFFSET, "0000644\u0000")
            writeAscii(header, TAR_UID_OFFSET, "0000000\u0000")
            writeAscii(header, TAR_GID_OFFSET, "0000000\u0000")
            writeAscii(header, TAR_SIZE_OFFSET, data.size.toString(8).padStart(TAR_SIZE_DIGITS, '0') + "\u0000")
            writeAscii(header, TAR_MTIME_OFFSET, "00000000000\u0000")
            header.fill(' '.code.toByte(), TAR_CHECKSUM_OFFSET, TAR_CHECKSUM_OFFSET + TAR_CHECKSUM_LEN)
            header[TAR_TYPEFLAG_OFFSET] = '0'.code.toByte()
            writeAscii(header, TAR_MAGIC_OFFSET, "ustar\u0000")
            writeAscii(header, TAR_VERSION_OFFSET, "00")
            val checksum = header.sumOf { it.toInt() and BYTE_MASK }
            writeAscii(header, TAR_CHECKSUM_OFFSET, checksum.toString(8).padStart(TAR_CHECKSUM_DIGITS, '0') + "\u0000 ")
            out.write(header)
            out.write(data)
            val rem = data.size % TAR_BLOCK_SIZE
            if (rem != 0) {
                out.write(ByteArray(TAR_BLOCK_SIZE - rem))
            }
        }
        out.write(ByteArray(TAR_BLOCK_SIZE * 2))
        return out.toByteArray()
    }

    private fun writeAscii(
        target: ByteArray,
        offset: Int,
        value: String,
    ) {
        val bytes = value.toByteArray(StandardCharsets.US_ASCII)
        System.arraycopy(bytes, 0, target, offset, bytes.size)
    }

    private companion object {
        const val CLASSFILE_MAJOR_25 = 69
        const val TAR_BLOCK_SIZE = 512
        const val TAR_MODE_OFFSET = 100
        const val TAR_UID_OFFSET = 108
        const val TAR_GID_OFFSET = 116
        const val TAR_SIZE_OFFSET = 124
        const val TAR_SIZE_DIGITS = 11
        const val TAR_MTIME_OFFSET = 136
        const val TAR_CHECKSUM_OFFSET = 148
        const val TAR_CHECKSUM_LEN = 8
        const val TAR_CHECKSUM_DIGITS = 6
        const val TAR_TYPEFLAG_OFFSET = 156
        const val TAR_MAGIC_OFFSET = 257
        const val TAR_VERSION_OFFSET = 263
        const val BYTE_MASK = 0xFF
    }
}
