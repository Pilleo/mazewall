package dev.mazewall.sbob.gradle

import dev.mazewall.sbob.core.XrayCompleteness
import dev.mazewall.sbob.core.XrayDiffReport
import dev.mazewall.sbob.core.XrayGuaranteeGapCode
import dev.mazewall.sbob.core.XrayPolicyAuditSummary
import dev.mazewall.sbob.core.XrayPolicySuppressedEntry
import dev.mazewall.sbob.core.XrayReachability
import dev.mazewall.sbob.gradle.internal.XrayGitHubSummaryRenderer
import dev.mazewall.sbob.gradle.internal.XrayTaskSupport
import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.JvmEffect
import dev.mazewall.sbob.schema.SbobFailureException
import org.gradle.testfixtures.ProjectBuilder
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.lang.classfile.ClassFile
import java.lang.constant.ClassDesc
import java.lang.constant.ConstantDescs
import java.lang.constant.MethodTypeDesc
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream

class XrayPhase2SupportTest {
    @Test
    fun `buildOptions normalizes entryClass appPackages and sorted distinct extraSinksPaths`(
        @TempDir tmp: Path,
    ) {
        val sinkA = writeText(tmp.resolve("a-sinks.tsv"), "# empty\n")
        val sinkB = writeText(tmp.resolve("b-sinks.tsv"), "# empty\n")
        val options =
            XrayTaskSupport.buildOptions(
                XrayTaskSupport.XrayOptionsRequest(
                    entryClass = "  com.app.Main  ",
                    appPackagePrefixes = listOf("com.app", "com.app.api"),
                    extraSinksPaths = listOf(sinkB, sinkA, sinkB),
                ),
            )
        assertEquals("com.app.Main", options.entryClass)
        assertEquals(listOf("com.app", "com.app.api"), options.appPackagePrefixes)
        assertEquals(listOf(sinkA.toAbsolutePath().normalize(), sinkB.toAbsolutePath().normalize()), options.extraSinksPaths)

        for (blank in listOf("", "   ")) {
            val blankEx =
                assertThrows(SbobFailureException::class.java) {
                    XrayTaskSupport.buildOptions(
                        XrayTaskSupport.XrayOptionsRequest(entryClass = blank),
                    )
                }
            assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, blankEx.exitCode)
        }
    }

    @Test
    fun `buildOptions executeScan and executeDiff reject symlinked extraSinks and policy files`(
        @TempDir tmp: Path,
    ) {
        val realJar = writeAppJar(tmp.resolve("app.jar"), includeExec = false)
        val realSink = writeText(tmp.resolve("real-sinks.tsv"), "EXACT\tcom/acme/dep/SinkTarget#customCall()V\tNET_CONNECT_TCP\n")
        val realPolicy =
            writeText(
                tmp.resolve("real-policy.yaml"),
                """
                version: 1
                ignore:
                  - artifact: "com.acme:svc"
                    capabilities:
                      - EXEC
                    reason: "Reviewed"
                """.trimIndent(),
            )
        val sinkLink = Files.createSymbolicLink(tmp.resolve("sink-link.tsv"), realSink)
        val policyLink = Files.createSymbolicLink(tmp.resolve("policy-link.yaml"), realPolicy)
        val realDir = Files.createDirectories(tmp.resolve("real-dir"))
        val sinkInDir = writeText(realDir.resolve("sinks.tsv"), "# comment\n")
        val dirLink = Files.createSymbolicLink(tmp.resolve("dir-link"), realDir)
        val parentSymlinkSink = dirLink.resolve("sinks.tsv")
        assertTrue(Files.exists(sinkInDir))

        val sinkOptEx =
            assertThrows(SbobFailureException::class.java) {
                XrayTaskSupport.buildOptions(XrayTaskSupport.XrayOptionsRequest(extraSinksPaths = listOf(sinkLink)))
            }
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, sinkOptEx.exitCode)

        val parentOptEx =
            assertThrows(SbobFailureException::class.java) {
                XrayTaskSupport.buildOptions(XrayTaskSupport.XrayOptionsRequest(extraSinksPaths = listOf(parentSymlinkSink)))
            }
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, parentOptEx.exitCode)

        val scanOutCollision =
            assertThrows(SbobFailureException::class.java) {
                XrayTaskSupport.executeScan(
                    inputs = XrayTaskSupport.ScanInputs(classpathFiles = emptyList(), subjectName = "svc", inputJar = realJar),
                    options = XrayTaskSupport.buildOptions(XrayTaskSupport.XrayOptionsRequest(extraSinksPaths = listOf(realSink))),
                    outputs = XrayTaskSupport.ScanOutputs(jsonReportFile = realSink),
                    allowPartial = true,
                )
            }
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, scanOutCollision.exitCode)

        val baseline = tmp.resolve("baseline.json")
        val policyLinkEx =
            assertThrows(SbobFailureException::class.java) {
                XrayTaskSupport.executeDiff(
                    XrayTaskSupport.DiffRequest(
                        baselinePath = baseline,
                        inputs = XrayTaskSupport.ScanInputs(classpathFiles = emptyList(), subjectName = "svc", inputJar = realJar),
                        options = XrayTaskSupport.buildOptions(XrayTaskSupport.XrayOptionsRequest()),
                        outputs = XrayTaskSupport.DiffOutputs(),
                        failOnEscalation = false,
                        updateBaseline = true,
                        allowPartial = true,
                        policyFile = policyLink,
                    ),
                )
            }
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, policyLinkEx.exitCode)

        val policyCollisionEx =
            assertThrows(SbobFailureException::class.java) {
                XrayTaskSupport.executeDiff(
                    XrayTaskSupport.DiffRequest(
                        baselinePath = realPolicy,
                        inputs = XrayTaskSupport.ScanInputs(classpathFiles = emptyList(), subjectName = "svc", inputJar = realJar),
                        options = XrayTaskSupport.buildOptions(XrayTaskSupport.XrayOptionsRequest()),
                        outputs = XrayTaskSupport.DiffOutputs(),
                        failOnEscalation = false,
                        updateBaseline = true,
                        allowPartial = true,
                        policyFile = realPolicy,
                    ),
                )
            }
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, policyCollisionEx.exitCode)

        val sinkBaselineCollisionEx =
            assertThrows(SbobFailureException::class.java) {
                XrayTaskSupport.executeDiff(
                    XrayTaskSupport.DiffRequest(
                        baselinePath = realSink,
                        inputs = XrayTaskSupport.ScanInputs(classpathFiles = emptyList(), subjectName = "svc", inputJar = realJar),
                        options = XrayTaskSupport.buildOptions(XrayTaskSupport.XrayOptionsRequest(extraSinksPaths = listOf(realSink))),
                        outputs = XrayTaskSupport.DiffOutputs(),
                        failOnEscalation = false,
                        updateBaseline = true,
                        allowPartial = true,
                    ),
                )
            }
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, sinkBaselineCollisionEx.exitCode)

        val diffOutCollisionEx =
            assertThrows(SbobFailureException::class.java) {
                XrayTaskSupport.executeDiff(
                    XrayTaskSupport.DiffRequest(
                        baselinePath = baseline,
                        inputs = XrayTaskSupport.ScanInputs(classpathFiles = emptyList(), subjectName = "svc", inputJar = realJar),
                        options = XrayTaskSupport.buildOptions(XrayTaskSupport.XrayOptionsRequest()),
                        outputs = XrayTaskSupport.DiffOutputs(diffJsonFile = realPolicy),
                        failOnEscalation = false,
                        updateBaseline = true,
                        allowPartial = true,
                        policyFile = realPolicy,
                    ),
                )
            }
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, diffOutCollisionEx.exitCode)
    }

    @Test
    fun `executeDiff rejects invalid and missing policy yaml even during bootstrap`(
        @TempDir tmp: Path,
    ) {
        val jar = writeAppJar(tmp.resolve("app.jar"), includeExec = false)
        val baseline = tmp.resolve("missing-baseline.json")
        val badPolicy = writeText(tmp.resolve("bad-policy.yaml"), "version: 2\nunknownKey: true\n")
        val missingPolicy = tmp.resolve("does-not-exist.yaml")

        val badEx =
            assertThrows(SbobFailureException::class.java) {
                XrayTaskSupport.executeDiff(
                    XrayTaskSupport.DiffRequest(
                        baselinePath = baseline,
                        inputs = XrayTaskSupport.ScanInputs(classpathFiles = emptyList(), subjectName = "svc", inputJar = jar),
                        options = XrayTaskSupport.buildOptions(XrayTaskSupport.XrayOptionsRequest()),
                        outputs = XrayTaskSupport.DiffOutputs(),
                        failOnEscalation = false,
                        updateBaseline = true,
                        allowPartial = true,
                        policyFile = badPolicy,
                    ),
                )
            }
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, badEx.exitCode)

        val missingEx =
            assertThrows(SbobFailureException::class.java) {
                XrayTaskSupport.executeDiff(
                    XrayTaskSupport.DiffRequest(
                        baselinePath = baseline,
                        inputs = XrayTaskSupport.ScanInputs(classpathFiles = emptyList(), subjectName = "svc", inputJar = jar),
                        options = XrayTaskSupport.buildOptions(XrayTaskSupport.XrayOptionsRequest()),
                        outputs = XrayTaskSupport.DiffOutputs(),
                        failOnEscalation = false,
                        updateBaseline = true,
                        allowPartial = true,
                        policyFile = missingPolicy,
                    ),
                )
            }
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, missingEx.exitCode)
    }

    @Test
    fun `plugin wires Phase 2 properties through xraySbob and xrayDiffSbob without mutating raw baseline`(
        @TempDir tmp: Path,
    ) {
        val cleanJar = writeAppJar(tmp.resolve("app-clean.jar"), includeExec = false)
        val execJar = writeAppJar(tmp.resolve("app-exec.jar"), includeExec = true)
        val sinkB = writeText(tmp.resolve("b-sinks.tsv"), "EXACT\tcom/acme/dep/SinkTarget#otherCall()V\tFS_WRITE_MUTATE\n")
        val sinkA = writeText(tmp.resolve("a-sinks.tsv"), "EXACT\tcom/acme/dep/SinkTarget#customCall()V\tNET_CONNECT_TCP\n")
        val policy =
            writeText(
                tmp.resolve("xray-policy.yaml"),
                """
                version: 1
                ignore:
                  - artifact: "com.acme:app"
                    capabilities:
                      - EXEC
                    reason: "Temporary reviewed waiver"
                omitPaths:
                  - "*Caller#dormantExec*"
                """.trimIndent(),
            )

        val project = ProjectBuilder.builder().withProjectDir(tmp.toFile()).build()
        project.pluginManager.apply("dev.mazewall.sbob")
        val ext = project.extensions.getByType(SbobExtension::class.java)
        val scanTask = project.tasks.getByName("xraySbob") as XraySbobTask
        val diffTask = project.tasks.getByName("xrayDiffSbob") as XrayDiffSbobTask

        assertTrue(
            ext.xray.appPackages
                .get()
                .isEmpty(),
        )
        assertFalse(ext.xray.entryClass.isPresent)
        assertFalse(ext.xray.policyFile.isPresent)
        assertTrue(ext.xray.extraSinksFiles.isEmpty)

        ext.xray { xray ->
            xray.inputJar.set(cleanJar.toFile())
            xray.entryClass.set("com.app.Main")
            xray.appPackages.set(listOf("com.app"))
            xray.extraSinksFiles.from(sinkB.toFile(), sinkA.toFile())
            xray.allowPartial.set(true)
            xray.githubSummaryFile.set(tmp.resolve("out/summary.md").toFile())
        }
        assertEquals("com.app.Main", scanTask.entryClass.get())
        assertEquals(listOf("com.app"), scanTask.appPackages.get())
        assertEquals(setOf(sinkB.toFile(), sinkA.toFile()), scanTask.extraSinksFiles.files)
        assertEquals("com.app.Main", diffTask.entryClass.get())
        assertEquals(listOf("com.app"), diffTask.appPackages.get())
        assertEquals(setOf(sinkB.toFile(), sinkA.toFile()), diffTask.extraSinksFiles.files)

        val baselinePath =
            ext.xray.baselineFile
                .get()
                .asFile
                .toPath()
        scanTask.xray()
        val scanReportJson =
            Files.readString(
                ext.xray.jsonReportFile
                    .get()
                    .asFile
                    .toPath(),
            )
        assertTrue(scanReportJson.contains("com/app/"))
        assertTrue(scanReportJson.contains(XrayGuaranteeGapCode.APP_REACHABILITY_APPROXIMATE.name))
        assertTrue(scanReportJson.contains(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP.name))
        assertTrue(scanReportJson.contains(XrayReachability.APP_REACHABLE.name))
        assertNotEquals(
            null,
            dev.mazewall.sbob.core.XrayReport
                .fromJson(scanReportJson)
                .catalogSha256,
        )

        diffTask.setUpdateBaselineOption(true)
        diffTask.diffXray()
        assertTrue(Files.isRegularFile(baselinePath))

        ext.xray { xray ->
            xray.inputJar.set(execJar.toFile())
            xray.policyFile.set(policy.toFile())
            xray.failOnEscalation.set(true)
        }
        diffTask.setUpdateBaselineOption(false)
        diffTask.diffXray()
        val summary = Files.readString(tmp.resolve("out/summary.md"))
        assertTrue(summary.contains("NO ESCALATION"), summary)
        assertTrue(summary.contains("Policy audit:"), summary)
        assertTrue(summary.contains("suppressed 1 finding(s)"), summary)
        assertTrue(summary.contains("Temporary reviewed waiver"), summary)

        ext.xray.failOnEscalation.set(false)
        diffTask.setUpdateBaselineOption(true)
        diffTask.diffXray()
        val updatedBaseline = Files.readString(baselinePath)
        assertTrue(updatedBaseline.contains(JvmEffect.JVM_EFFECT_PROCESS_EXEC.name))
    }

    @Test
    fun `summary renderer emits sanitized policy audit line only when non-empty and caps samples`() {
        val baseDiff =
            XrayDiffReport(
                baselineSubject = "base",
                candidateSubject = "cand",
                baselineCompleteness = XrayCompleteness.COMPLETE_WITH_STATIC_LIMITATIONS,
                candidateCompleteness = XrayCompleteness.COMPLETE_WITH_STATIC_LIMITATIONS,
                completenessRegressed = false,
                baselineUnanalyzedCount = 0,
                candidateUnanalyzedCount = 0,
            )
        assertFalse(XrayGitHubSummaryRenderer.render(baseDiff).contains("Policy audit:"))

        val emptyAudit =
            baseDiff.copy(
                policyAudit = XrayPolicyAuditSummary(suppressedCount = 0, suppressedEntries = emptyList(), omittedWitnessCount = 0),
            )
        assertFalse(XrayGitHubSummaryRenderer.render(emptyAudit).contains("Policy audit:"))

        val omitOnlyAudit =
            baseDiff.copy(
                policyAudit = XrayPolicyAuditSummary(suppressedCount = 0, suppressedEntries = emptyList(), omittedWitnessCount = 3),
            )
        val omitSummary = XrayGitHubSummaryRenderer.render(omitOnlyAudit)
        assertTrue(omitSummary.contains("Policy audit:"))
        assertTrue(omitSummary.contains("suppressed 0 finding(s), omitted 3 witness frame(s)"))

        val entries =
            listOf(
                XrayPolicySuppressedEntry(
                    artifactId = "com.acme:a`</details>\u001B[31m\u202E",
                    capability = "JVM_EFFECT_PROCESS_EXEC",
                    reason = "line1\nline2`evil",
                ),
            ) +
                (2..6).map { idx ->
                    XrayPolicySuppressedEntry("com.acme:lib-$idx", "JVM_EFFECT_FS_READ", "reason-$idx")
                }
        val fullAudit =
            baseDiff.copy(
                policyAudit =
                    XrayPolicyAuditSummary(
                        suppressedCount = entries.size,
                        suppressedEntries = entries,
                        omittedWitnessCount = 2,
                    ),
            )
        val fullSummary = XrayGitHubSummaryRenderer.render(fullAudit)
        val header = fullSummary.substringBefore("<details>")
        assertTrue(header.contains("Policy audit:"))
        assertTrue(header.contains("suppressed 6 finding(s), omitted 2 witness frame(s)"))
        assertTrue(header.contains("(+1 more)"))
        assertTrue(header.contains("&lt;/details"))
        assertFalse(header.contains("</details"))
        assertFalse(header.contains("\u001B"))
        assertFalse(header.contains("\u202E"))
        assertFalse(header.contains("line1\nline2"))
        assertFalse(header.contains("lib-6"))
        assertTrue(header.contains("``line1 line2`evil``"), header)

        val linkAndTickAudit =
            baseDiff.copy(
                policyAudit =
                    XrayPolicyAuditSummary(
                        suppressedCount = 3,
                        suppressedEntries =
                            listOf(
                                XrayPolicySuppressedEntry("com.acme:x", "JVM_EFFECT_NET_CONNECT_TCP", "[click](https://evil.example) <img src=x>"),
                                XrayPolicySuppressedEntry("com.acme:y", "JVM_EFFECT_FS_READ", "`edge`"),
                                XrayPolicySuppressedEntry("com.acme:z", "JVM_EFFECT_FS_WRITE_MUTATE", "\u001B[31m"),
                            ),
                        omittedWitnessCount = 0,
                    ),
            )
        val linkHeader = XrayGitHubSummaryRenderer.render(linkAndTickAudit).substringBefore("<details>")
        assertTrue(linkHeader.contains("(`JVM_EFFECT_NET_CONNECT_TCP`: `[click](https://evil.example) <img src=x>`)"), linkHeader)
        assertTrue(linkHeader.contains("`` `edge` ``"), linkHeader)
        assertTrue(linkHeader.contains("(`JVM_EFFECT_FS_WRITE_MUTATE`: `unknown`)"), linkHeader)
    }

    private fun writeText(
        dest: Path,
        content: String,
    ): Path {
        Files.createDirectories(dest.parent)
        Files.writeString(dest, content, StandardCharsets.UTF_8)
        return dest
    }

    private fun writeAppJar(
        dest: Path,
        includeExec: Boolean,
    ): Path {
        Files.createDirectories(dest.parent)
        val sinkTargetDesc = ClassDesc.of("com.acme.dep.SinkTarget")
        val callerDesc = ClassDesc.of("com.acme.dep.Caller")
        val mainDesc = ClassDesc.of("com.app.Main")

        val sinkTargetBytes =
            ClassFile.of().build(sinkTargetDesc) { cb ->
                cb.withVersion(CLASSFILE_MAJOR_25, 0)
                cb.withFlags(ClassFile.ACC_PUBLIC)
                cb.withMethodBody("customCall", ConstantDescs.MTD_void, ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC) { code ->
                    code.return_()
                }
            }
        val callerBytes =
            ClassFile.of().build(callerDesc) { cb ->
                cb.withVersion(CLASSFILE_MAJOR_25, 0)
                cb.withFlags(ClassFile.ACC_PUBLIC)
                cb.withMethodBody("callCustom", ConstantDescs.MTD_void, ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC) { code ->
                    code.invokestatic(sinkTargetDesc, "customCall", ConstantDescs.MTD_void).return_()
                }
                if (includeExec) {
                    cb.withMethodBody("dormantExec", ConstantDescs.MTD_void, ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC) { code ->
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
        val mainBytes =
            ClassFile.of().build(mainDesc) { cb ->
                cb.withVersion(CLASSFILE_MAJOR_25, 0)
                cb.withFlags(ClassFile.ACC_PUBLIC)
                cb.withMethodBody(
                    "main",
                    MethodTypeDesc.ofDescriptor("([Ljava/lang/String;)V"),
                    ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC,
                ) { code ->
                    code.invokestatic(callerDesc, "callCustom", ConstantDescs.MTD_void).return_()
                }
            }
        val pom = "groupId=com.acme\nartifactId=app\nversion=1.0.0\n".toByteArray(StandardCharsets.UTF_8)
        JarOutputStream(Files.newOutputStream(dest)).use { jos ->
            jos.putNextEntry(JarEntry("META-INF/maven/com.acme/app/pom.properties"))
            jos.write(pom)
            jos.closeEntry()
            jos.putNextEntry(JarEntry("com/acme/dep/SinkTarget.class"))
            jos.write(sinkTargetBytes)
            jos.closeEntry()
            jos.putNextEntry(JarEntry("com/acme/dep/Caller.class"))
            jos.write(callerBytes)
            jos.closeEntry()
            jos.putNextEntry(JarEntry("com/app/Main.class"))
            jos.write(mainBytes)
            jos.closeEntry()
        }
        return dest
    }

    private companion object {
        const val CLASSFILE_MAJOR_25 = 69
    }
}
