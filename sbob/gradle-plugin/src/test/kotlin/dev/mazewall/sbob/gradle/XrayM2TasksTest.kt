package dev.mazewall.sbob.gradle

import com.sun.net.httpserver.HttpServer
import dev.mazewall.sbob.core.XrayArtifactReport
import dev.mazewall.sbob.core.XrayArtifactRole
import dev.mazewall.sbob.core.XrayCompleteness
import dev.mazewall.sbob.core.XrayGuaranteeGap
import dev.mazewall.sbob.core.XrayGuaranteeGapCode
import dev.mazewall.sbob.core.XrayGuaranteeGapSeverity
import dev.mazewall.sbob.core.XrayReachability
import dev.mazewall.sbob.core.XrayReport
import dev.mazewall.sbob.core.XrayRiskFlag
import dev.mazewall.sbob.core.XrayWitness
import dev.mazewall.sbob.gradle.internal.XrayCompareSupport
import dev.mazewall.sbob.gradle.internal.XrayTaskSupport
import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.JvmEffect
import dev.mazewall.sbob.schema.SbobFailureException
import dev.mazewall.sbob.schema.Sha256
import org.gradle.testfixtures.ProjectBuilder
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.lang.classfile.ClassFile
import java.lang.constant.ClassDesc
import java.lang.constant.ConstantDescs
import java.lang.constant.MethodTypeDesc
import java.net.InetSocketAddress
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.atomic.AtomicInteger
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream

class XrayM2TasksTest {
    @Test
    fun `xraySbob resolves gav via loopback http server respects transitive toggle and fails offline with zero http requests`(
        @TempDir tmp: Path,
    ) {
        val depJar = writeSimpleJar(tmp.resolve("repo-src/dep.jar"), "com.acme", "dep", "1.0.0", withExec = false)
        val appJar = writeSimpleJar(tmp.resolve("repo-src/app.jar"), "com.acme", "app", "1.0.0", withExec = true)
        val repoRoot = tmp.resolve("m2-repo")
        stageArtifact(repoRoot, "com.acme", "dep", "1.0.0", depJar, dependencyXml = "")
        stageArtifact(
            repoRoot,
            "com.acme",
            "app",
            "1.0.0",
            appJar,
            dependencyXml =
                """
                <dependencies>
                  <dependency>
                    <groupId>com.acme</groupId>
                    <artifactId>dep</artifactId>
                    <version>1.0.0</version>
                  </dependency>
                </dependencies>
                """.trimIndent(),
        )

        val requestCount = AtomicInteger(0)
        val server = createRepoServer(repoRoot, requestCount)
        try {
            val baseUrl = "http://127.0.0.1:${server.address.port}/"
            val offlineCache = Files.createDirectories(tmp.resolve("offline-cache"))
            val project = ProjectBuilder.builder().withProjectDir(tmp.resolve("proj").toFile()).build()
            project.pluginManager.apply("dev.mazewall.sbob")
            val ext = project.extensions.getByType(SbobExtension::class.java)
            val scanTask = project.tasks.getByName("xraySbob") as XraySbobTask

            ext.xray { xray ->
                xray.mavenRepositories.set(listOf(baseUrl))
                xray.m2CacheDir.set(offlineCache.toFile())
                xray.sarifReportFile.set(tmp.resolve("out/gav.sarif").toFile())
            }
            scanTask.setGavCoordinateOption("com.acme:app:1.0.0")
            scanTask.offlineMode.set(true)

            val offlineEx = assertThrows(SbobFailureException::class.java) { scanTask.xray() }
            assertEquals(ExitCode.ERR_INVALID_INPUT, offlineEx.exitCode)
            assertEquals(0, requestCount.get())

            scanTask.offlineMode.set(false)
            scanTask.xray()
            assertTrue(requestCount.get() > 0)
            val transJson =
                Files.readString(
                    ext.xray.jsonReportFile
                        .get()
                        .asFile
                        .toPath(),
                )
            assertTrue(transJson.contains("com.acme:app:1.0.0"))
            assertTrue(transJson.contains("com.acme:dep"))
            assertTrue(Files.readString(tmp.resolve("out/gav.sarif")).contains("SBOB_XRAY_OS_EFFECT"))

            val reqsAfterPopulate = requestCount.get()
            scanTask.offlineMode.set(true)
            scanTask.xray()
            assertEquals(reqsAfterPopulate, requestCount.get())

            ext.xray.resolveTransitiveGav.set(false)
            scanTask.offlineMode.set(false)
            scanTask.xray()
            val nonTransReport =
                XrayReport.readJson(
                    ext.xray.jsonReportFile
                        .get()
                        .asFile
                        .toPath(),
                )
            assertEquals(1, nonTransReport.artifacts.size)
            assertEquals("com.acme:app", nonTransReport.artifacts.single().id)

            ext.xray.inputJar.set(appJar.toFile())
            val conflictEx = assertThrows(SbobFailureException::class.java) { scanTask.xray() }
            assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, conflictEx.exitCode)
        } finally {
            server.stop(0)
        }
    }

    @Test
    fun `xraySbob and xrayDiffSbob reject duplicate sarifReportFile and diffHtmlFile output targets`(
        @TempDir tmp: Path,
    ) {
        val jar = writeSimpleJar(tmp.resolve("app.jar"), "com.acme", "app", "1.0.0", withExec = false)
        val dupSarif = tmp.resolve("dup-scan.out")
        val opts = XrayTaskSupport.buildOptions(XrayTaskSupport.XrayOptionsRequest())
        val scanDup =
            assertThrows(SbobFailureException::class.java) {
                XrayTaskSupport.executeScan(
                    XrayTaskSupport.ScanInputs(emptyList(), "dup", inputJar = jar),
                    opts,
                    XrayTaskSupport.ScanOutputs(jsonReportFile = dupSarif, sarifReportFile = dupSarif),
                    allowPartial = false,
                )
            }
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, scanDup.exitCode)

        val dupDiff = tmp.resolve("dup-diff.out")
        val baseline = tmp.resolve("base.json")
        val diffDup =
            assertThrows(SbobFailureException::class.java) {
                XrayTaskSupport.executeDiff(
                    XrayTaskSupport.DiffRequest(
                        baselinePath = baseline,
                        inputs = XrayTaskSupport.ScanInputs(emptyList(), "dup", inputJar = jar),
                        options = opts,
                        outputs = XrayTaskSupport.DiffOutputs(diffJsonFile = dupDiff, diffHtmlFile = dupDiff),
                        failOnEscalation = false,
                        updateBaseline = true,
                        allowPartial = false,
                    ),
                )
            }
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, diffDup.exitCode)
    }

    @Test
    fun `xrayCompareSbob compares live jars json reports and loopback gavs with partial and collision guards`(
        @TempDir tmp: Path,
    ) {
        val cleanJar = writeSimpleJar(tmp.resolve("clean.jar"), "com.acme", "clean", "1.0.0", withExec = false)
        val execJar = writeSimpleJar(tmp.resolve("exec.jar"), "com.acme", "exec", "1.0.0", withExec = true)
        val partialJar = writeJarWithCorruptClass(tmp.resolve("partial.jar"), "com.acme", "partial", "1.0.0")
        val extraSink = Files.writeString(tmp.resolve("sinks.tsv"), "EXACT\tcom/acme/clean/Sample#helper()V\tNET_CONNECT_TCP\n")
        val repoRoot = tmp.resolve("cmp-repo")
        stageArtifact(repoRoot, "com.acme", "exec", "1.0.0", execJar, dependencyXml = "")

        val requestCount = AtomicInteger(0)
        val server = createRepoServer(repoRoot, requestCount)
        try {
            val baseUrl = "http://127.0.0.1:${server.address.port}/"
            val m2Cache = Files.createDirectories(tmp.resolve("cmp-cache"))
            val project = ProjectBuilder.builder().withProjectDir(tmp.resolve("cmp-proj").toFile()).build()
            project.pluginManager.apply("dev.mazewall.sbob")
            val ext = project.extensions.getByType(SbobExtension::class.java)
            val compareTask = project.tasks.getByName("xrayCompareSbob") as XrayCompareSbobTask

            val tooFewEx = assertThrows(SbobFailureException::class.java) { compareTask.compareXray() }
            assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, tooFewEx.exitCode)

            val cleanReportPath = tmp.resolve("clean-report.json")
            val partialReportPath = tmp.resolve("partial-report.json")
            val opts = XrayTaskSupport.buildOptions(XrayTaskSupport.XrayOptionsRequest())
            XrayTaskSupport.executeScan(
                XrayTaskSupport.ScanInputs(emptyList(), "clean-subj", inputJar = cleanJar),
                opts,
                XrayTaskSupport.ScanOutputs(jsonReportFile = cleanReportPath),
                allowPartial = false,
            )
            XrayTaskSupport.executeScan(
                XrayTaskSupport.ScanInputs(emptyList(), "partial-subj", inputJar = partialJar),
                opts,
                XrayTaskSupport.ScanOutputs(jsonReportFile = partialReportPath),
                allowPartial = true,
            )

            ext.xray { xray ->
                xray.mavenRepositories.set(listOf(baseUrl))
                xray.m2CacheDir.set(m2Cache.toFile())
                xray.compareTextFile.set(tmp.resolve("out/compare.txt").toFile())
                xray.extraSinksFiles.from(extraSink.toFile())
            }
            compareTask.reportFiles.from(cleanReportPath.toFile())
            compareTask.setGavOptions(listOf("com.acme:exec:1.0.0"))
            compareTask.offlineMode.set(false)
            compareTask.compareXray()
            assertTrue(
                Files
                    .readString(
                    ext.xray.compareJsonFile
                        .get()
                        .asFile
                        .toPath(),
                ).contains("JVM_EFFECT_PROCESS_EXEC"),
            )
            assertTrue(
                Files
                    .readString(
                    ext.xray.compareMarkdownFile
                        .get()
                        .asFile
                        .toPath(),
                ).contains("com.acme:exec:1.0.0"),
            )
            assertTrue(
                Files
                    .readString(
                    ext.xray.compareHtmlFile
                        .get()
                        .asFile
                        .toPath(),
                ).contains("Content-Security-Policy"),
            )
            assertTrue(Files.readString(tmp.resolve("out/compare.txt")).contains("JVM_EFFECT_PROCESS_EXEC"))

            val jsonPartialOk =
                XrayCompareSupport.executeCompare(
                    XrayCompareSupport.CompareRequest(
                        candidateJars = emptyList(),
                        reportFiles = listOf(cleanReportPath, partialReportPath),
                        gavCoordinates = emptyList(),
                        gavConfig = XrayCompareSupport.GavConfig(),
                        options = opts,
                        outputs = XrayCompareSupport.CompareOutputs(),
                        allowPartial = false,
                    ),
                )
            assertEquals(2, jsonPartialOk.candidates.size)
        } finally {
            server.stop(0)
        }
    }

    @Test
    fun `xrayCompareSbob enforces partial live scan and symlink or collision guards`(
        @TempDir tmp: Path,
    ) {
        val cleanJar = writeSimpleJar(tmp.resolve("clean.jar"), "com.acme", "clean", "1.0.0", withExec = false)
        val execJar = writeSimpleJar(tmp.resolve("exec.jar"), "com.acme", "exec", "1.0.0", withExec = true)
        val partialJar = writeJarWithCorruptClass(tmp.resolve("partial.jar"), "com.acme", "partial", "1.0.0")
        val extraSink = Files.writeString(tmp.resolve("sinks.tsv"), "EXACT\tcom/acme/clean/Sample#helper()V\tNET_CONNECT_TCP\n")
        val cleanReportPath = tmp.resolve("clean-report.json")
        val opts = XrayTaskSupport.buildOptions(XrayTaskSupport.XrayOptionsRequest())
        XrayTaskSupport.executeScan(
            XrayTaskSupport.ScanInputs(emptyList(), "clean-subj", inputJar = cleanJar),
            opts,
            XrayTaskSupport.ScanOutputs(jsonReportFile = cleanReportPath),
            allowPartial = false,
        )

        val partialOutJson = tmp.resolve("partial-cmp/compare.json")
        val partialLiveEx =
            assertThrows(SbobFailureException::class.java) {
                XrayCompareSupport.executeCompare(
                    XrayCompareSupport.CompareRequest(
                        candidateJars = listOf(cleanJar, partialJar),
                        reportFiles = emptyList(),
                        gavCoordinates = emptyList(),
                        gavConfig = XrayCompareSupport.GavConfig(),
                        options = opts,
                        outputs = XrayCompareSupport.CompareOutputs(jsonFile = partialOutJson),
                        allowPartial = false,
                    ),
                )
            }
        assertEquals(ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED, partialLiveEx.exitCode)
        assertTrue(Files.isRegularFile(partialOutJson))

        val partialAllowed =
            XrayCompareSupport.executeCompare(
                XrayCompareSupport.CompareRequest(
                    candidateJars = listOf(cleanJar, partialJar),
                    reportFiles = emptyList(),
                    gavCoordinates = emptyList(),
                    gavConfig = XrayCompareSupport.GavConfig(),
                    options = opts.copy(extraSinksPaths = listOf(extraSink)),
                    outputs = XrayCompareSupport.CompareOutputs(),
                    allowPartial = true,
                ),
            )
        assertEquals(2, partialAllowed.candidates.size)

        val symReport = Files.createSymbolicLink(tmp.resolve("sym-report.json"), cleanReportPath)
        assertEquals(
            ExitCode.ERR_INVALID_CONFIGURATION,
            assertThrows(SbobFailureException::class.java) {
                XrayCompareSupport.executeCompare(
                    XrayCompareSupport.CompareRequest(
                        candidateJars = emptyList(),
                        reportFiles = listOf(cleanReportPath, symReport),
                        gavCoordinates = emptyList(),
                        gavConfig = XrayCompareSupport.GavConfig(),
                        options = opts,
                        outputs = XrayCompareSupport.CompareOutputs(),
                        allowPartial = true,
                    ),
                )
            }.exitCode,
        )
        assertEquals(
            ExitCode.ERR_INVALID_CONFIGURATION,
            assertThrows(SbobFailureException::class.java) {
                XrayCompareSupport.executeCompare(
                    XrayCompareSupport.CompareRequest(
                        candidateJars = listOf(cleanJar),
                        reportFiles = listOf(cleanReportPath),
                        gavCoordinates = emptyList(),
                        gavConfig = XrayCompareSupport.GavConfig(),
                        options = opts,
                        outputs = XrayCompareSupport.CompareOutputs(jsonFile = cleanReportPath),
                        allowPartial = true,
                    ),
                )
            }.exitCode,
        )
        assertEquals(
            ExitCode.ERR_INVALID_CONFIGURATION,
            assertThrows(SbobFailureException::class.java) {
                XrayCompareSupport.executeCompare(
                    XrayCompareSupport.CompareRequest(
                        candidateJars = listOf(cleanJar, execJar),
                        reportFiles = emptyList(),
                        gavCoordinates = emptyList(),
                        gavConfig = XrayCompareSupport.GavConfig(),
                        options = opts.copy(extraSinksPaths = listOf(extraSink)),
                        outputs = XrayCompareSupport.CompareOutputs(htmlFile = extraSink),
                        allowPartial = true,
                    ),
                )
            }.exitCode,
        )
    }

    @Test
    fun `xrayAggregate merges sub-reports deterministically enforces partial guard and wires subprojects`(
        @TempDir tmp: Path,
    ) {
        val gapA =
            XrayGuaranteeGap(
                code = XrayGuaranteeGapCode.ISOLATED_PER_JAR_ANALYSIS,
                severity = XrayGuaranteeGapSeverity.LIMITATION,
                subject = "a",
                why = "why-a",
                whatCannotBeGuaranteed = "what-a",
            )
        val gapB =
            XrayGuaranteeGap(
                code = XrayGuaranteeGapCode.NATIVE_CODE_OPAQUE,
                severity = XrayGuaranteeGapSeverity.WARNING,
                subject = "b",
                why = "why-b",
                whatCannotBeGuaranteed = "what-b",
            )
        val witness1 = XrayWitness("EXEC", "com.acme.A#run", "exec", listOf("com.acme.A#run"), "A.java", 10, XrayReachability.APP_REACHABLE)
        val witness2 = XrayWitness("FS_READ", "com.acme.A#load", "read", listOf("com.acme.A#load"), "A.java", 20, XrayReachability.PRESENT_IN_JAR_ONLY)
        val sharedSha = "a".repeat(64)
        val otherSha = "b".repeat(64)

        val report1 =
            XrayReport(
                subjectName = "sub-a",
                completeness = XrayCompleteness.COMPLETE_WITH_STATIC_LIMITATIONS,
                artifacts =
                    listOf(
                        XrayArtifactReport(
                            id = "com.acme:shared",
                            version = "1.0.0",
                            sha256 = sharedSha,
                            location = "sub-a/shared.jar",
                            roles = listOf(XrayArtifactRole.LIBRARY),
                            effects = listOf(JvmEffect.JVM_EFFECT_PROCESS_EXEC),
                            clinitEffects = listOf(JvmEffect.JVM_EFFECT_FS_READ),
                            envVars = listOf("ALPHA"),
                            readsFullEnv = true,
                            hasDynamicEnv = false,
                            systemProperties = listOf("p.one"),
                            readsFullSysProps = false,
                            hasDynamicSysProp = true,
                            requiresNativeAccess = false,
                            bundledNativeLibraries = listOf("liba.so"),
                            riskFlags = listOf(XrayRiskFlag.CLINIT_OS_SINK),
                            referencedHighImpactArtifacts = listOf("com.acme:core"),
                            guaranteeGapCodes = listOf(XrayGuaranteeGapCode.ISOLATED_PER_JAR_ANALYSIS),
                            witnesses = listOf(witness1),
                            appReachableEffects = setOf(JvmEffect.JVM_EFFECT_PROCESS_EXEC),
                        ),
                    ),
                unanalyzedArtifactCount = 1,
                guaranteeGaps = listOf(gapB, gapA),
                analyzerVersion = "1.0.0",
                catalogSha256 = "c".repeat(64),
                appPackagePrefixes = listOf("com.acme.a"),
            )
        val report2 =
            XrayReport(
                subjectName = "sub-b",
                completeness = XrayCompleteness.PARTIAL_UNVERIFIED,
                artifacts =
                    listOf(
                        XrayArtifactReport(
                            id = "com.acme:shared",
                            version = "1.0.0",
                            sha256 = sharedSha,
                            location = "sub-b/shared.jar",
                            roles = listOf(XrayArtifactRole.SERVICE_PROVIDER),
                            effects = listOf(JvmEffect.JVM_EFFECT_FS_READ),
                            clinitEffects = emptyList(),
                            envVars = listOf("BETA"),
                            readsFullEnv = false,
                            hasDynamicEnv = true,
                            systemProperties = listOf("p.two"),
                            readsFullSysProps = true,
                            hasDynamicSysProp = false,
                            requiresNativeAccess = true,
                            bundledNativeLibraries = listOf("libb.so"),
                            riskFlags = listOf(XrayRiskFlag.NATIVE_OR_FFI_CODE),
                            referencedHighImpactArtifacts = listOf("com.acme:net"),
                            guaranteeGapCodes = listOf(XrayGuaranteeGapCode.NATIVE_CODE_OPAQUE),
                            witnesses = listOf(witness2, witness1),
                            appReachableEffects = setOf(JvmEffect.JVM_EFFECT_FS_READ),
                        ),
                    ),
                unanalyzedArtifactCount = 2,
                guaranteeGaps = listOf(gapA),
                analyzerVersion = "1.0.0",
                catalogSha256 = "d".repeat(64),
                appPackagePrefixes = listOf("com.acme.b", "com.acme.a"),
            )
        val report3 =
            XrayReport(
                subjectName = "sub-c",
                completeness = XrayCompleteness.COMPLETE_WITH_STATIC_LIMITATIONS,
                artifacts =
                    listOf(
                        XrayArtifactReport(
                            id = "com.acme:shared",
                            version = "2.0.0",
                            sha256 = otherSha,
                            location = "sub-c/shared-2.jar",
                        ),
                    ),
                unanalyzedArtifactCount = 0,
                guaranteeGaps = emptyList(),
                analyzerVersion = "1.0.0",
                catalogSha256 = "d".repeat(64),
                appPackagePrefixes = emptyList(),
            )

        val r1Path = Files.writeString(tmp.resolve("r1.json"), report1.toJson())
        val r2Path = Files.writeString(tmp.resolve("r2.json"), report2.toJson())
        val r3Path = Files.writeString(tmp.resolve("r3.json"), report3.toJson())
        val forward = XrayTaskSupport.aggregateReports(listOf(r1Path, r2Path, r3Path), "  ")
        val reverse = XrayTaskSupport.aggregateReports(listOf(r3Path, r2Path, r1Path), "  ")
        assertEquals(forward, reverse)
        assertEquals(forward, XrayReport.fromJson(forward.toJson()))
        assertEquals("aggregate", forward.subjectName)
        assertEquals(XrayCompleteness.PARTIAL_UNVERIFIED, forward.completeness)
        assertEquals(3, forward.unanalyzedArtifactCount)
        assertEquals(2, forward.artifacts.size)
        assertEquals("1.0.0", forward.analyzerVersion)
        assertNull(forward.catalogSha256)
        val bothWithPrefixes = XrayTaskSupport.aggregateReports(listOf(r1Path, r2Path), "both")
        assertEquals(listOf("com.acme.a", "com.acme.b"), bothWithPrefixes.appPackagePrefixes)
        assertEquals(setOf(JvmEffect.JVM_EFFECT_PROCESS_EXEC, JvmEffect.JVM_EFFECT_FS_READ), bothWithPrefixes.artifacts.first { it.sha256 == sharedSha }.appReachableEffects)
        assertEquals(emptyList<String>(), forward.appPackagePrefixes)
        assertTrue(forward.guaranteeGaps.contains(gapA))
        assertTrue(forward.guaranteeGaps.contains(gapB))
        assertTrue(forward.guaranteeGaps.any { it.code == XrayGuaranteeGapCode.DUPLICATE_COORDINATE_IN_SCAN })

        val mergedShared = forward.artifacts.first { it.sha256 == sharedSha }
        assertEquals("com.acme:shared@sub-a/shared.jar", mergedShared.id)
        assertEquals("sub-a/shared.jar", mergedShared.location)
        assertTrue(mergedShared.readsFullEnv && mergedShared.hasDynamicEnv)
        assertTrue(mergedShared.readsFullSysProps && mergedShared.hasDynamicSysProp)
        assertTrue(mergedShared.requiresNativeAccess)
        assertEquals(listOf("ALPHA", "BETA"), mergedShared.envVars)
        assertEquals(listOf("p.one", "p.two"), mergedShared.systemProperties)
        assertEquals(listOf("liba.so", "libb.so"), mergedShared.bundledNativeLibraries)
        assertEquals(2, mergedShared.witnesses.size)
        assertEquals(emptySet<JvmEffect>(), mergedShared.appReachableEffects)

        val secondShared = forward.artifacts.first { it.sha256 == otherSha }
        assertEquals("com.acme:shared@sub-c/shared-2.jar", secondShared.id)

        assertEquals(
            ExitCode.ERR_INVALID_CONFIGURATION,
            assertThrows(SbobFailureException::class.java) {
                XrayTaskSupport.aggregateReports(emptyList(), "empty")
            }.exitCode,
        )
    }

    @Test
    fun `gav tasks disable upToDateWhen and compare rejects duplicate gav coordinates`(
        @TempDir tmp: Path,
    ) {
        val project = ProjectBuilder.builder().withProjectDir(tmp.resolve("utd-proj").toFile()).build()
        project.pluginManager.apply("dev.mazewall.sbob")
        val scanTask = project.tasks.getByName("xraySbob") as XraySbobTask
        val compareTask = project.tasks.getByName("xrayCompareSbob") as XrayCompareSbobTask
        val upToDateSpec = { task: org.gradle.api.Task ->
            (task.outputs as org.gradle.api.internal.TaskOutputsInternal).upToDateSpec.isSatisfiedBy(task as org.gradle.api.internal.TaskInternal)
        }
        assertTrue(upToDateSpec(scanTask))
        scanTask.setGavCoordinateOption("com.acme:app:1.0.0")
        assertFalse(upToDateSpec(scanTask))

        assertTrue(upToDateSpec(compareTask))
        compareTask.setGavOptions(listOf("com.acme:app:1.0.0", "com.acme:app:1.0.0"))
        assertFalse(upToDateSpec(compareTask))

        val dupEx = assertThrows(SbobFailureException::class.java) { compareTask.compareXray() }
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, dupEx.exitCode)
        assertTrue(dupEx.message.orEmpty().contains("got 1"))
    }

    @Test
    fun `xrayAggregate caps witnesses handles tie-breakers completeness rename propagation and sanitizes partial errors`(
        @TempDir tmp: Path,
    ) {
        val sha1 = "1".repeat(64)
        val sha2 = "2".repeat(64)
        val renamedGap =
            XrayGuaranteeGap(
                code = XrayGuaranteeGapCode.ZIP_HYGIENE_FALLBACK,
                severity = XrayGuaranteeGapSeverity.WARNING,
                subject = "com.acme:lib",
                why = "zip fallback",
                whatCannotBeGuaranteed = "entries",
            )
        val wShortChain = XrayWitness("EXEC", "c#m", "d", listOf("a\u0000b"), null, null, null, emptyList())
        val wEmptyLocs = XrayWitness("EXEC", "c#m", "d", listOf("a", "b"), null, null, null, emptyList())
        val wNullLocs = XrayWitness("EXEC", "c#m", "d", listOf("a", "b"), null, null, null, listOf(null, null))
        val wExtra1 = XrayWitness("EXEC", "c#z1", "d1", emptyList(), "Z.java", 1, XrayReachability.APP_REACHABLE)
        val wFs1 = XrayWitness("FS_READ", "c#f1", "d1", emptyList(), "F.java", 1, XrayReachability.APP_REACHABLE)
        val wFs2 = XrayWitness("FS_READ", "c#f2", "d2", emptyList(), "F.java", 2, XrayReachability.APP_REACHABLE)
        val wFs3 = XrayWitness("FS_READ", "c#f3", "d3", emptyList(), "F.java", 3, XrayReachability.APP_REACHABLE)

        val r1 =
            XrayReport(
                subjectName = "s1",
                completeness = XrayCompleteness.COMPLETE_WITH_STATIC_LIMITATIONS,
                unanalyzedArtifactCount = 1,
                guaranteeGaps = listOf(renamedGap),
                artifacts =
                    listOf(
                        XrayArtifactReport(
                            id = "com.acme:lib",
                            sha256 = sha1,
                            location = "s1/lib.jar",
                            witnesses = listOf(wNullLocs, wEmptyLocs, wExtra1, wFs2, wFs3),
                        ),
                        XrayArtifactReport(
                            id = "com.acme:consumer",
                            sha256 = "3".repeat(64),
                            location = "s1/consumer.jar",
                            referencedHighImpactArtifacts = listOf("com.acme:lib"),
                        ),
                    ),
            )
        val r2 =
            XrayReport(
                subjectName = "s2",
                completeness = XrayCompleteness.COMPLETE_WITH_STATIC_LIMITATIONS,
                artifacts =
                    listOf(
                        XrayArtifactReport(
                            id = "com.acme:lib",
                            sha256 = sha1,
                            location = "s1/lib.jar",
                            witnesses = listOf(wShortChain, wFs1),
                        ),
                    ),
            )
        val r2b =
            XrayReport(
                subjectName = "s2b",
                completeness = XrayCompleteness.COMPLETE_WITH_STATIC_LIMITATIONS,
                artifacts =
                    listOf(
                        XrayArtifactReport(
                            id = "com.acme:lib",
                            sha256 = sha2,
                            location = "s2/lib.jar",
                        ),
                    ),
            )
        val rIncompleteGap =
            XrayReport(
                subjectName = "s3",
                completeness = XrayCompleteness.COMPLETE_WITH_STATIC_LIMITATIONS,
                guaranteeGaps =
                    listOf(
                        XrayGuaranteeGap(
                            code = XrayGuaranteeGapCode.UNANALYZED_ARTIFACT,
                            severity = XrayGuaranteeGapSeverity.INCOMPLETE,
                            subject = "<scan>",
                            why = "unreadable",
                            whatCannotBeGuaranteed = "completeness",
                        ),
                    ),
            )

        val p1 = Files.writeString(tmp.resolve("p1.json"), r1.toJson())
        val p2 = Files.writeString(tmp.resolve("p2.json"), r2.toJson())
        val p2b = Files.writeString(tmp.resolve("p2b.json"), r2b.toJson())
        val p3 = Files.writeString(tmp.resolve("p3.json"), rIncompleteGap.toJson())

        val cappedFwd = XrayTaskSupport.aggregateReports(listOf(p1, p2, p2b), "capped", maxWitnessesPerCategory = 2)
        val cappedRev = XrayTaskSupport.aggregateReports(listOf(p2b, p2, p1), "capped", maxWitnessesPerCategory = 2)
        assertEquals(cappedFwd, cappedRev)
        assertEquals(XrayCompleteness.PARTIAL_UNVERIFIED, cappedFwd.completeness)

        val lib1 = cappedFwd.artifacts.single { it.sha256 == sha1 }
        assertEquals(listOf(wShortChain, wEmptyLocs, wFs1.copy(reachability = null), wFs2.copy(reachability = null)), lib1.witnesses)
        val uncapped = XrayTaskSupport.aggregateReports(listOf(p1, p2, p2b), "uncapped", maxWitnessesPerCategory = 10)
        val uncappedLib1 = uncapped.artifacts.single { it.sha256 == sha1 }
        assertEquals(
            listOf(
                wShortChain,
                wEmptyLocs,
                wNullLocs,
                wExtra1.copy(reachability = null),
                wFs1.copy(reachability = null),
                wFs2.copy(reachability = null),
                wFs3.copy(reachability = null),
            ),
            uncappedLib1.witnesses,
        )
        assertTrue(cappedFwd.guaranteeGaps.any { it.code == XrayGuaranteeGapCode.ZIP_HYGIENE_FALLBACK && it.subject == lib1.id })
        val consumer = cappedFwd.artifacts.single { it.id == "com.acme:consumer" }
        assertEquals(listOf(lib1.id), consumer.referencedHighImpactArtifacts)

        assertEquals(
            XrayCompleteness.PARTIAL_UNVERIFIED,
            XrayTaskSupport.aggregateReports(listOf(p3), "inc-gap").completeness,
        )
        assertEquals(
            ExitCode.ERR_INVALID_CONFIGURATION,
            assertThrows(SbobFailureException::class.java) {
                XrayTaskSupport.aggregateReports(listOf(p1), "bad-cap", maxWitnessesPerCategory = 0)
            }.exitCode,
        )

        val partialEx =
            assertThrows(SbobFailureException::class.java) {
                XrayTaskSupport.enforceNotPartial(
                    subjectName = "bad\u001B[31m\u202Esubj",
                    completeness = XrayCompleteness.PARTIAL_UNVERIFIED,
                    unanalyzedCount = 1,
                    gapCount = 1,
                    allowPartial = false,
                )
            }
        assertFalse('\u001B' in partialEx.message.orEmpty())
        assertFalse('\u202E' in partialEx.message.orEmpty())
        assertTrue(partialEx.message.orEmpty().contains("badsubj"))

        val badNameJar = writeJarWithCorruptClass(tmp.resolve("bad\u001B[31m.jar"), "com.acme", "bad", "1.0.0")
        val cmpPartialEx =
            assertThrows(SbobFailureException::class.java) {
                XrayCompareSupport.executeCompare(
                    XrayCompareSupport.CompareRequest(
                        candidateJars = listOf(badNameJar, writeSimpleJar(tmp.resolve("ok.jar"), "com.acme", "ok", "1.0.0", withExec = false)),
                        reportFiles = emptyList(),
                        gavCoordinates = emptyList(),
                        gavConfig = XrayCompareSupport.GavConfig(),
                        options = XrayTaskSupport.buildOptions(XrayTaskSupport.XrayOptionsRequest()),
                        outputs = XrayCompareSupport.CompareOutputs(),
                        allowPartial = false,
                    ),
                )
            }
        assertFalse('\u001B' in cmpPartialEx.message.orEmpty())
    }

    @Test
    fun `xrayAggregate task wires subprojects emits all four formats and enforces partial guard`(
        @TempDir tmp: Path,
    ) {
        val partialReport =
            XrayReport(
                subjectName = "sub-partial",
                completeness = XrayCompleteness.PARTIAL_UNVERIFIED,
                unanalyzedArtifactCount = 1,
            )
        val partialPath = Files.writeString(tmp.resolve("partial.json"), partialReport.toJson())

        val rootDir = Files.createDirectories(tmp.resolve("multi-root"))
        val subDir = Files.createDirectories(rootDir.resolve("sub"))
        val root = ProjectBuilder
            .builder()
            .withName("multi-root")
            .withProjectDir(rootDir.toFile())
            .build()
        val sub = ProjectBuilder
            .builder()
            .withName("sub")
            .withParent(root)
            .withProjectDir(subDir.toFile())
            .build()
        root.pluginManager.apply("dev.mazewall.sbob")
        sub.pluginManager.apply("dev.mazewall.sbob")
        assertTrue(root.tasks.names.contains("xrayAggregate"))
        assertFalse(sub.tasks.names.contains("xrayAggregate"))
        assertTrue(sub.configurations.names.contains("sbobXrayReportElements"))

        val subExt = sub.extensions.getByType(SbobExtension::class.java)
        val subScan = sub.tasks.getByName("xraySbob") as XraySbobTask
        val rootExt = root.extensions.getByType(SbobExtension::class.java)
        val aggTask = root.tasks.getByName("xrayAggregate") as XrayAggregateSbobTask

        subExt.xray.inputJar.set(writeSimpleJar(tmp.resolve("sub.jar"), "com.acme", "sub", "1.0.0", withExec = false).toFile())
        subScan.xray()
        assertTrue(
            aggTask.reportFiles.files.contains(
                subExt.xray.jsonReportFile
                    .get()
                    .asFile,
            ),
        )
        rootExt.xray.aggregateTextFile.set(tmp.resolve("agg/report.txt").toFile())
        aggTask.reportFiles.from(partialPath.toFile())
        val partialAggEx = assertThrows(SbobFailureException::class.java) { aggTask.aggregateXray() }
        assertEquals(ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED, partialAggEx.exitCode)
        assertTrue(
            Files.isRegularFile(
                rootExt.xray.aggregateJsonFile
                    .get()
                    .asFile
                    .toPath(),
            ),
        )
        assertTrue(
            Files.isRegularFile(
                rootExt.xray.aggregateMarkdownFile
                    .get()
                    .asFile
                    .toPath(),
            ),
        )
        assertTrue(
            Files
                .readString(
                rootExt.xray.aggregateHtmlFile
                    .get()
                    .asFile
                    .toPath(),
            ).contains("Content-Security-Policy"),
        )
        assertTrue(Files.isRegularFile(tmp.resolve("agg/report.txt")))

        rootExt.xray.maxWitnessesPerCategory.set(2)
        assertEquals(2, aggTask.maxWitnessesPerCategory.get())
        rootExt.xray.allowPartial.set(true)
        aggTask.aggregateXray()
        val aggMerged =
            XrayReport.readJson(
                rootExt.xray.aggregateJsonFile
                    .get()
                    .asFile
                    .toPath(),
            )
        assertEquals("multi-root", aggMerged.subjectName)
        assertEquals(XrayCompleteness.PARTIAL_UNVERIFIED, aggMerged.completeness)
    }

    private fun createRepoServer(
        repoRoot: Path,
        requestCount: AtomicInteger,
    ): HttpServer {
        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        server.createContext("/") { exchange ->
            requestCount.incrementAndGet()
            val rel = exchange.requestURI.path.removePrefix("/")
            val target = repoRoot.resolve(rel).normalize()
            if (!target.startsWith(repoRoot.normalize()) || !Files.isRegularFile(target)) {
                exchange.sendResponseHeaders(HTTP_NOT_FOUND, -1)
            } else {
                val bytes = Files.readAllBytes(target)
                exchange.sendResponseHeaders(HTTP_OK, bytes.size.toLong())
                exchange.responseBody.use { out -> out.write(bytes) }
            }
            exchange.close()
        }
        server.start()
        return server
    }

    private fun stageArtifact(
        repoRoot: Path,
        groupId: String,
        artifactId: String,
        version: String,
        jarSource: Path,
        dependencyXml: String,
    ) {
        val dir = Files.createDirectories(repoRoot.resolve("${groupId.replace('.', '/')}/$artifactId/$version"))
        val pomBytes =
            """
            <project>
              <modelVersion>4.0.0</modelVersion>
              <groupId>$groupId</groupId>
              <artifactId>$artifactId</artifactId>
              <version>$version</version>
              <packaging>jar</packaging>
              $dependencyXml
            </project>
            """.trimIndent().toByteArray(StandardCharsets.UTF_8)
        val jarBytes = Files.readAllBytes(jarSource)
        Files.write(dir.resolve("$artifactId-$version.pom"), pomBytes)
        Files.writeString(dir.resolve("$artifactId-$version.pom.sha256"), Sha256.hex(pomBytes), StandardCharsets.UTF_8)
        Files.write(dir.resolve("$artifactId-$version.jar"), jarBytes)
        Files.writeString(dir.resolve("$artifactId-$version.jar.sha256"), Sha256.hex(jarBytes), StandardCharsets.UTF_8)
    }

    private fun writeJarWithCorruptClass(
        dest: Path,
        groupId: String,
        artifactId: String,
        version: String,
    ): Path {
        Files.createDirectories(dest.parent)
        val pom = "groupId=$groupId\nartifactId=$artifactId\nversion=$version\n".toByteArray(StandardCharsets.UTF_8)
        JarOutputStream(Files.newOutputStream(dest)).use { jos ->
            jos.putNextEntry(JarEntry("META-INF/maven/$groupId/$artifactId/pom.properties"))
            jos.write(pom)
            jos.closeEntry()
            jos.putNextEntry(JarEntry("com/acme/broken/Corrupt.class"))
            jos.write(byteArrayOf(0xDE.toByte(), 0xAD.toByte(), 0xBE.toByte(), 0xEF.toByte()))
            jos.closeEntry()
        }
        return dest
    }

    private fun writeSimpleJar(
        dest: Path,
        groupId: String,
        artifactId: String,
        version: String,
        withExec: Boolean,
    ): Path {
        Files.createDirectories(dest.parent)
        val bytes =
            ClassFile.of().build(ClassDesc.of("$groupId.$artifactId.Sample")) { cb ->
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
                            ).ldc(code.constantPool().stringEntry("id"))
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
            jos.putNextEntry(JarEntry("${groupId.replace('.', '/')}/$artifactId/Sample.class"))
            jos.write(bytes)
            jos.closeEntry()
        }
        return dest
    }

    private companion object {
        const val CLASSFILE_MAJOR_25 = 69
        const val HTTP_OK = 200
        const val HTTP_NOT_FOUND = 404
    }
}
