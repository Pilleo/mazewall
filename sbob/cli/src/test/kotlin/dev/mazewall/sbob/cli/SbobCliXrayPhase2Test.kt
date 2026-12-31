package dev.mazewall.sbob.cli

import dev.mazewall.sbob.cli.internal.CliArgsParser
import dev.mazewall.sbob.cli.internal.CliXrayOptionsSupport
import dev.mazewall.sbob.core.XrayCompleteness
import dev.mazewall.sbob.core.XrayDiffReport
import dev.mazewall.sbob.core.XrayPolicyAuditSummary
import dev.mazewall.sbob.core.XrayPolicySuppressedEntry
import dev.mazewall.sbob.core.XrayReport
import dev.mazewall.sbob.schema.ExitCode
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.ByteArrayOutputStream
import java.io.PrintWriter
import java.io.StringWriter
import java.lang.classfile.ClassFile
import java.lang.constant.ClassDesc
import java.lang.constant.ConstantDescs
import java.lang.constant.MethodTypeDesc
import java.nio.file.Files
import java.nio.file.Path
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

class SbobCliXrayPhase2Test {
    @TempDir
    lateinit var tempDir: Path

    @Test
    fun `xray wires entry-class app-package and extra-sinks and rejects symlinked extra-sinks`() {
        val jar = tempDir.resolve("app-phase2.jar")
        writeJar(
            jar,
            mapOf(
                "META-INF/maven/com.demo/app/pom.properties" to "groupId=com.demo\nartifactId=app\nversion=1.0\n".toByteArray(),
                "com/demo/Main.class" to mainCalling("com/demo/Main", "com/vendor/CustomSink", "send"),
                "com/vendor/CustomSink.class" to benignClass("com/vendor/CustomSink", "send"),
                "com/demo/Dormant.class" to execClass("com/demo/Dormant"),
            ),
        )
        val extraSinks =
            Files.writeString(
                tempDir.resolve("custom-sinks.tsv"),
                "EXACT\tcom/vendor/CustomSink#send()V\tNET_CONNECT_TCP\n",
            )
        val defaultJson = tempDir.resolve("default.json")
        assertEquals(0, runCli("xray", "--jar", jar.toString(), "--format", "json", "--output", defaultJson.toString()).first)
        val defaultReport = XrayReport.readJson(defaultJson)

        val (code, out, err) =
            runCli(
                "xray",
                "--jar",
                jar.toString(),
                "--entry-class",
                "com.demo.Main",
                "--app-package",
                "com.demo",
                "--extra-sinks",
                extraSinks.toString(),
                "--format",
                "json",
            )
        assertEquals(0, code, err)
        assertTrue(out.contains("\"APP_REACHABILITY_APPROXIMATE\""))
        assertTrue(out.contains("\"JVM_EFFECT_NET_CONNECT_TCP\""))
        assertTrue(out.contains("\"APP_REACHABLE\""))
        assertTrue(out.contains("\"PRESENT_IN_JAR_ONLY\""))
        val phase2Report = XrayReport.fromJson(out)
        assertEquals(listOf("com/demo/"), phase2Report.appPackagePrefixes)
        assertTrue(phase2Report.catalogSha256 != defaultReport.catalogSha256)

        val symSinks = Files.createSymbolicLink(tempDir.resolve("sym-sinks.tsv"), extraSinks)
        val dirSinks = Files.createDirectories(tempDir.resolve("dir-sinks"))
        assertEquals(
            ExitCode.ERR_INVALID_CONFIGURATION.code,
            runCli("xray", "--jar", jar.toString(), "--extra-sinks", symSinks.toString()).first,
        )
        assertEquals(
            ExitCode.ERR_INVALID_CONFIGURATION.code,
            runCli("xray", "--jar", jar.toString(), "--extra-sinks", dirSinks.toString()).first,
        )
    }

    @Test
    fun `xray-diff wires entry-class app-package extra-sinks advisory policy summary and raw update-baseline`() {
        val v1Jar = tempDir.resolve("p2-1.0.jar")
        val v2Jar = tempDir.resolve("p2-2.0.jar")
        writeJar(
            v1Jar,
            mapOf(
                "META-INF/maven/com.demo/svc/pom.properties" to "groupId=com.demo\nartifactId=svc\nversion=1.0\n".toByteArray(),
                "com/demo/Main.class" to benignClass("com/demo/Main", "ping"),
            ),
        )
        writeJar(
            v2Jar,
            mapOf(
                "META-INF/maven/com.demo/svc/pom.properties" to "groupId=com.demo\nartifactId=svc\nversion=2.0\n".toByteArray(),
                "com/demo/Main.class" to mainCalling("com/demo/Main", "com/vendor/Hook", "call"),
                "com/vendor/Hook.class" to benignClass("com/vendor/Hook", "call"),
            ),
        )
        val extraSinks =
            Files.writeString(
                tempDir.resolve("hook-sinks.tsv"),
                "EXACT\tcom/vendor/Hook#call()V\tNET_CONNECT_TCP\n",
            )
        val extraSinks2 =
            Files.writeString(
                tempDir.resolve("hook-sinks-2.tsv"),
                "# additive comment\n",
            )
        val baseline = tempDir.resolve("baseline.json")
        assertEquals(0, runCli("xray", "--jar", v1Jar.toString(), "--format", "json", "--output", baseline.toString()).first)

        val policyFile =
            Files.writeString(
                tempDir.resolve("policy.yaml"),
                """
                version: 1
                ignore:
                  - artifact: "com.demo:*"
                    capabilities: ["NET"]
                    reason: "Approved egress hook"
                omitPaths:
                  - "com/vendor/*"
                """.trimIndent(),
            )
        val ghSummary = tempDir.resolve("summary.md")
        val (diffCode, diffOut, diffErr) =
            runCli(
                "xray-diff",
                "--baseline",
                baseline.toString(),
                "--jar",
                v2Jar.toString(),
                "--entry-class",
                "com.demo.Main",
                "--app-package",
                "com.demo",
                "--extra-sinks",
                extraSinks.toString(),
                "--extra-sinks",
                extraSinks2.toString(),
                "--policy",
                policyFile.toString(),
                "--github-summary",
                ghSummary.toString(),
                "--fail-on-escalation",
            )
        assertEquals(0, diffCode, diffErr)
        assertTrue(diffOut.contains("NO ESCALATION DETECTED"))
        val summaryText = Files.readString(ghSummary)
        assertTrue(summaryText.contains("Policy audit:"))
        assertTrue(summaryText.contains("com.demo:svc"))
        assertTrue(summaryText.contains("Approved egress hook"))

        val (updCode, _, updErr) =
            runCli(
                "xray-diff",
                "--baseline",
                baseline.toString(),
                "--jar",
                v2Jar.toString(),
                "--extra-sinks",
                extraSinks.toString(),
                "--policy",
                policyFile.toString(),
                "--update-baseline",
            )
        assertEquals(0, updCode, updErr)
        assertTrue(Files.readString(baseline).contains("\"JVM_EFFECT_NET_CONNECT_TCP\""))

        val symPolicy = Files.createSymbolicLink(tempDir.resolve("sym-policy.yaml"), policyFile)
        val dirPolicy = Files.createDirectories(tempDir.resolve("dir-policy"))
        val badPolicy = Files.writeString(tempDir.resolve("bad-policy.yaml"), "version: 99\n")
        val symSinks = Files.createSymbolicLink(tempDir.resolve("sym-hook.tsv"), extraSinks)
        val rejectedOut = tempDir.resolve("should-not-exist.md")
        for (flags in listOf(
            listOf("--policy", symPolicy.toString()),
            listOf("--policy", dirPolicy.toString()),
            listOf("--policy", badPolicy.toString()),
            listOf("--extra-sinks", symSinks.toString()),
        )) {
            val (badCode, _, _) =
                runCli(
                    *(
                        listOf("xray-diff", "--baseline", baseline.toString(), "--jar", v2Jar.toString(), "--output", rejectedOut.toString()) +
                            flags
                    ).toTypedArray(),
                )
            assertEquals(ExitCode.ERR_INVALID_CONFIGURATION.code, badCode, "Expected exit 18 for $flags")
        }
        assertFalse(Files.exists(rejectedOut))
    }

    @Test
    fun `formatGitHubSummary sanitizes policy audit lines handles preview cap and omits empty audits`() {
        val emptyAuditDiff =
            XrayDiffReport(
                baselineSubject = "base",
                candidateSubject = "cand",
                baselineCompleteness = XrayCompleteness.COMPLETE_WITH_STATIC_LIMITATIONS,
                candidateCompleteness = XrayCompleteness.COMPLETE_WITH_STATIC_LIMITATIONS,
                completenessRegressed = false,
                baselineUnanalyzedCount = 0,
                candidateUnanalyzedCount = 0,
                policyAudit = XrayPolicyAuditSummary(0, emptyList(), 0),
            )
        assertFalse(CliXrayOptionsSupport.formatGitHubSummary(emptyAuditDiff).contains("Policy audit:"))

        val omittedOnlyDiff =
            emptyAuditDiff.copy(
                policyAudit = XrayPolicyAuditSummary(0, emptyList(), 3),
            )
        val omittedOnlySummary = CliXrayOptionsSupport.formatGitHubSummary(omittedOnlyDiff)
        assertTrue(omittedOnlySummary.contains("Policy audit:"))
        assertTrue(omittedOnlySummary.contains("`0` suppressed finding(s), `3` omitted witness frame(s)."))

        val entries =
            (1..6).map { idx ->
                XrayPolicySuppressedEntry(
                    artifactId = "com.ex:lib-$idx\u001B[31m\u202E",
                    capability = "JVM_EFFECT_NET_CONNECT_TCP",
                    reason = "approved-$idx</details>`tick`",
                )
            }
        val manyAuditDiff =
            emptyAuditDiff.copy(
                policyAudit = XrayPolicyAuditSummary(entries.size, entries, 2),
            )
        val manySummary = CliXrayOptionsSupport.formatGitHubSummary(manyAuditDiff)
        assertTrue(manySummary.contains("Policy audit:"))
        assertTrue(manySummary.contains("+1 more"))
        assertTrue(manySummary.contains("&lt;/details>"))
        assertFalse(manySummary.contains("\u001B[31m"))
        assertFalse(manySummary.contains('\u202E'))

        val ansiBoundaryDiff =
            emptyAuditDiff.copy(
                policyAudit =
                    XrayPolicyAuditSummary(
                        suppressedCount = 1,
                        suppressedEntries =
                            listOf(
                                XrayPolicySuppressedEntry(
                                    artifactId = "a".repeat(79) + "\u001B[31m" + "b",
                                    capability = "c".repeat(79) + "\u001B[32m" + "d",
                                    reason = "r".repeat(79) + "\u001B[33m" + "e",
                                ),
                            ),
                        omittedWitnessCount = 0,
                    ),
            )
        val ansiSummary = CliXrayOptionsSupport.formatGitHubSummary(ansiBoundaryDiff)
        assertFalse(ansiSummary.contains("\u001B"))
        assertFalse(ansiSummary.contains("[31"))
        assertFalse(ansiSummary.contains("[32"))
        assertFalse(ansiSummary.contains("[33"))
        assertTrue(ansiSummary.contains("a".repeat(79) + "b"))
        assertTrue(ansiSummary.contains("c".repeat(79) + "d"))
        assertTrue(ansiSummary.contains("r".repeat(79) + "e"))
    }

    @Test
    fun `xray and xray-diff reject input-output collisions and deduplicate extra-sinks paths`() {
        val jar = tempDir.resolve("collision.jar")
        writeJar(
            jar,
            mapOf(
                "META-INF/maven/com.demo/col/pom.properties" to "groupId=com.demo\nartifactId=col\nversion=1.0\n".toByteArray(),
                "com/demo/Main.class" to benignClass("com/demo/Main", "ping"),
            ),
        )
        val sinksContent = "# extra sinks\n"
        val sinksFile = Files.writeString(tempDir.resolve("sinks.tsv"), sinksContent)
        val nestedDir = Files.createDirectories(tempDir.resolve("sub"))
        val dotDotSinks = nestedDir.resolve("..").resolve("sinks.tsv")
        val parsed =
            CliArgsParser.parse(
                listOf("xray", "--jar", jar.toString(), "--extra-sinks", sinksFile.toString(), "--extra-sinks", dotDotSinks.toString()),
            )
        val options = CliXrayOptionsSupport.parseOptions(parsed)
        assertEquals(listOf(sinksFile.toAbsolutePath().normalize()), options.extraSinksPaths)

        for (outFlag in listOf("--output", "--json-out", "--markdown-out", "--html-out", "--text-out")) {
            val (code, _, err) =
                runCli("xray", "--jar", jar.toString(), "--extra-sinks", sinksFile.toString(), outFlag, sinksFile.toString())
            assertEquals(ExitCode.ERR_INVALID_CONFIGURATION.code, code, "Expected exit 18 for xray $outFlag colliding with --extra-sinks: $err")
            assertEquals(sinksContent, Files.readString(sinksFile))
        }

        val baseline = tempDir.resolve("baseline-col.json")
        val baselineContent =
            run {
                assertEquals(0, runCli("xray", "--jar", jar.toString(), "--format", "json", "--output", baseline.toString()).first)
                Files.readString(baseline)
            }
        val policyContent = "version: 1\nignore: []\n"
        val policyFile = Files.writeString(tempDir.resolve("policy-col.yaml"), policyContent)
        val diffOutFlags =
            listOf("--output", "--write-candidate", "--json-out", "--markdown-out", "--sarif-out", "--text-out", "--github-summary")
        for ((inputFlag, inputFile, expectedContent) in listOf(
            Triple("--policy", policyFile, policyContent),
            Triple("--extra-sinks", sinksFile, sinksContent),
        )) {
            val (baseCode, _, baseErr) =
                runCli("xray-diff", "--baseline", inputFile.toString(), "--jar", jar.toString(), inputFlag, inputFile.toString())
            assertEquals(
                ExitCode.ERR_INVALID_CONFIGURATION.code,
                baseCode,
                "Expected exit 18 for xray-diff --baseline colliding with $inputFlag: $baseErr",
            )
            assertEquals(expectedContent, Files.readString(inputFile))
            for (outFlag in diffOutFlags) {
                val (code, _, err) =
                    runCli(
                        "xray-diff",
                        "--baseline",
                        baseline.toString(),
                        "--jar",
                        jar.toString(),
                        inputFlag,
                        inputFile.toString(),
                        outFlag,
                        inputFile.toString(),
                    )
                assertEquals(
                    ExitCode.ERR_INVALID_CONFIGURATION.code,
                    code,
                    "Expected exit 18 for xray-diff $outFlag colliding with $inputFlag: $err",
                )
                assertEquals(expectedContent, Files.readString(inputFile))
            }
        }
        assertEquals(baselineContent, Files.readString(baseline))
    }

    private fun runCli(vararg args: String): Triple<Int, String, String> {
        val out = StringWriter()
        val err = StringWriter()
        val code = SbobCli.execute(args.toList(), PrintWriter(out, true), PrintWriter(err, true))
        return Triple(code, out.toString(), err.toString())
    }

    private fun benignClass(
        internalName: String,
        methodName: String,
    ): ByteArray =
        ClassFile.of().build(ClassDesc.ofInternalName(internalName)) { cb ->
            cb.withFlags(ClassFile.ACC_PUBLIC)
            cb.withMethodBody("<init>", ConstantDescs.MTD_void, ClassFile.ACC_PUBLIC) { code ->
                code.aload(0)
                code.invokespecial(ConstantDescs.CD_Object, "<init>", ConstantDescs.MTD_void)
                code.return_()
            }
            cb.withMethodBody(methodName, ConstantDescs.MTD_void, ClassFile.ACC_PUBLIC) { it.return_() }
        }

    private fun mainCalling(
        internalName: String,
        targetOwner: String,
        targetMethod: String,
    ): ByteArray =
        ClassFile.of().build(ClassDesc.ofInternalName(internalName)) { cb ->
            cb.withFlags(ClassFile.ACC_PUBLIC)
            cb.withMethodBody(
                "main",
                MethodTypeDesc.ofDescriptor("([Ljava/lang/String;)V"),
                ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC,
            ) { code ->
                code.new_(ClassDesc.ofInternalName(targetOwner))
                code.dup()
                code.invokespecial(ClassDesc.ofInternalName(targetOwner), "<init>", ConstantDescs.MTD_void)
                code.invokevirtual(ClassDesc.ofInternalName(targetOwner), targetMethod, ConstantDescs.MTD_void)
                code.return_()
            }
        }

    private fun execClass(internalName: String): ByteArray =
        ClassFile.of().build(ClassDesc.ofInternalName(internalName)) { cb ->
            cb.withFlags(ClassFile.ACC_PUBLIC)
            cb.withMethodBody("go", ConstantDescs.MTD_void, ClassFile.ACC_PUBLIC) { code ->
                code.new_(ClassDesc.ofInternalName("java/lang/ProcessBuilder"))
                code.dup()
                code.iconst_0()
                code.anewarray(ConstantDescs.CD_String)
                code.invokespecial(
                    ClassDesc.ofInternalName("java/lang/ProcessBuilder"),
                    "<init>",
                    MethodTypeDesc.ofDescriptor("([Ljava/lang/String;)V"),
                )
                code.invokevirtual(
                    ClassDesc.ofInternalName("java/lang/ProcessBuilder"),
                    "start",
                    MethodTypeDesc.ofDescriptor("()Ljava/lang/Process;"),
                )
                code.pop()
                code.return_()
            }
        }

    private fun writeJar(
        dest: Path,
        entries: Map<String, ByteArray>,
    ) {
        val out = ByteArrayOutputStream()
        ZipOutputStream(out).use { zos ->
            for ((name, bytes) in entries.toSortedMap()) {
                zos.putNextEntry(ZipEntry(name))
                zos.write(bytes)
                zos.closeEntry()
            }
        }
        Files.write(dest, out.toByteArray())
    }
}
