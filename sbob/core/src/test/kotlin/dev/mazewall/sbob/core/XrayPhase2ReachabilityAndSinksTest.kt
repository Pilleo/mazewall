package dev.mazewall.sbob.core

import dev.mazewall.sbob.core.internal.SinkCatalog
import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.JvmEffect
import dev.mazewall.sbob.schema.SbobFailureException
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.boolean
import kotlinx.serialization.json.int
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.ByteArrayOutputStream
import java.lang.classfile.ClassFile
import java.lang.classfile.attribute.SourceFileAttribute
import java.lang.constant.ClassDesc
import java.lang.constant.ConstantDescs
import java.lang.constant.MethodTypeDesc
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

class XrayPhase2ReachabilityAndSinksTest {
    @TempDir
    lateinit var tempDir: Path

    @Test
    fun `extra sinks detect custom wrapper union across two TSV files and trigger non-escalating provenance drift`() {
        val wrapperJar = tempDir.resolve("custom-wrapper.jar")
        val callerJar = tempDir.resolve("caller.jar")
        val benignJar = tempDir.resolve("benign.jar")
        writeJar(
            wrapperJar,
            mapOf(
                "META-INF/maven/com.custom/wrapper/pom.properties" to pomProps("com.custom", "wrapper", "1.0.0"),
                "com/custom/NetWrapper.class" to buildEmptyStaticMethodClass("com/custom/NetWrapper", "NetWrapper.java", "call"),
            ),
        )
        writeJar(
            callerJar,
            mapOf(
                "META-INF/maven/com.custom/caller/pom.properties" to pomProps("com.custom", "caller", "1.0.0"),
                "com/custom/Caller.class" to buildCallerClass("com/custom/Caller", "Caller.java", "run", 12, "com/custom/NetWrapper", "call", "()V", isStatic = true),
            ),
        )
        writeJar(
            benignJar,
            mapOf(
                "META-INF/maven/com.custom/benign/pom.properties" to pomProps("com.custom", "benign", "1.0.0"),
                "com/custom/Benign.class" to buildEmptyStaticMethodClass("com/custom/Benign", "Benign.java", "noop"),
            ),
        )

        val tsv1 = tempDir.resolve("extra-1.tsv")
        val tsv2 = tempDir.resolve("extra-2.tsv")
        Files.writeString(tsv1, "# custom net wrapper\nEXACT\tcom/custom/NetWrapper#call()V\tNET_CONNECT_TCP\n", StandardCharsets.UTF_8)
        Files.writeString(tsv2, "EXACT\tcom/custom/NetWrapper#call()V\tPROCESS_EXEC\n", StandardCharsets.UTF_8)

        val defaultScan = DependencyXrayScanner.scanJar(callerJar)
        assertTrue(
            defaultScan.artifacts
                .single()
                .effects
                .isEmpty(),
        )
        assertEquals(SinkCatalog.catalogSha256, defaultScan.catalogSha256)

        val optsOne = DependencyXrayOptions(extraSinksPaths = listOf(tsv1))
        val scanJarReport = DependencyXrayScanner.scanJar(callerJar, optsOne)
        val callerOne = scanJarReport.artifacts.single { it.id == "com.custom:caller" }
        assertTrue(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP in callerOne.effects)
        assertFalse(JvmEffect.JVM_EFFECT_PROCESS_EXEC in callerOne.effects)
        assertNotEquals(SinkCatalog.catalogSha256, scanJarReport.catalogSha256)

        val optsUnion = DependencyXrayOptions(extraSinksPaths = listOf(tsv1, tsv2))
        val scanFilesReport = DependencyXrayScanner.scanFiles(listOf(wrapperJar, callerJar), "custom-cp", optsUnion)
        val callerUnion = scanFilesReport.artifacts.single { it.id == "com.custom:caller" }
        assertTrue(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP in callerUnion.effects)
        assertTrue(JvmEffect.JVM_EFFECT_PROCESS_EXEC in callerUnion.effects)
        assertNotEquals(scanJarReport.catalogSha256, scanFilesReport.catalogSha256)

        val baseBenign = DependencyXrayScanner.scanJar(benignJar)
        val candBenign = DependencyXrayScanner.scanJar(benignJar, optsUnion)
        val driftDiff = XrayReportDiffer.diff(baseBenign, candBenign)
        assertFalse(driftDiff.hasEscalation)
        assertTrue(driftDiff.provenanceDiff?.hasDrift == true)
        assertEquals(baseBenign.catalogSha256, driftDiff.provenanceDiff?.baselineCatalogSha256)
        assertEquals(candBenign.catalogSha256, driftDiff.provenanceDiff?.candidateCatalogSha256)
    }

    @Test
    fun `extra sinks reject overriding builtin JDK sink non-EXACT kinds symlink directory and invalid UTF-8`() {
        val overrideTsv = tempDir.resolve("override.tsv")
        Files.writeString(overrideTsv, "EXACT\tjava/lang/Runtime#exec(Ljava/lang/String;)Ljava/lang/Process;\tNET_CONNECT_TCP\n", StandardCharsets.UTF_8)
        assertConfigError { SinkCatalog.withExtraSinks(listOf(overrideTsv)) }

        val openOptionsTsv = tempDir.resolve("open-options.tsv")
        Files.writeString(openOptionsTsv, "OPEN_OPTIONS\tcom/custom/Fs#open()V\tFS_READ\n", StandardCharsets.UTF_8)
        assertConfigError { SinkCatalog.withExtraSinks(listOf(openOptionsTsv)) }

        val rafModeTsv = tempDir.resolve("raf-mode.tsv")
        Files.writeString(rafModeTsv, "RAF_MODE\tcom/custom/Fs#raf()V\tFS_WRITE_MUTATE\n", StandardCharsets.UTF_8)
        assertConfigError { SinkCatalog.withExtraSinks(listOf(rafModeTsv)) }

        val targetTsv = tempDir.resolve("target.tsv")
        Files.writeString(targetTsv, "EXACT\tcom/custom/A#m()V\tFS_READ\n", StandardCharsets.UTF_8)
        val symlinkTsv = tempDir.resolve("link.tsv")
        Files.createSymbolicLink(symlinkTsv, targetTsv)
        assertConfigError { SinkCatalog.withExtraSinks(listOf(symlinkTsv)) }

        val dirPath = tempDir.resolve("sinks-dir")
        Files.createDirectories(dirPath)
        assertConfigError { SinkCatalog.withExtraSinks(listOf(dirPath)) }

        val badUtf8 = tempDir.resolve("bad-utf8.tsv")
        Files.write(badUtf8, byteArrayOf(0xFF.toByte(), 0xFE.toByte(), 0x80.toByte()))
        assertConfigError { SinkCatalog.withExtraSinks(listOf(badUtf8)) }
    }

    @Test
    fun `app reachability classifies reachable vs jar-only keeps dormant findings renders badges and anchors SARIF on deepest app frame`() {
        val (appJar, depAJar, depBJar) = buildReachabilityJars(helperLine = 27)
        val opts = DependencyXrayOptions(entryClass = "com.myapp.App", appPackagePrefixes = listOf("com.myapp"))
        val report = DependencyXrayScanner.scanFiles(listOf(appJar, depAJar, depBJar), "sample-app", opts)

        assertEquals(listOf("com/myapp/"), report.appPackagePrefixes)
        val depA = report.artifacts.single { it.id == "com.dep:a" }
        val depB = report.artifacts.single { it.id == "com.dep:b" }

        assertTrue(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP in depA.effects)
        assertTrue(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP in depA.appReachableEffects)
        val depAWitness = depA.witnesses.single { it.category == JvmEffect.JVM_EFFECT_NET_CONNECT_TCP.name }
        assertEquals(XrayReachability.APP_REACHABLE, depAWitness.reachability)
        assertTrue(depAWitness.callChain.any { it.startsWith("com/myapp/App#main") })
        assertTrue(depAWitness.callChain.any { it.startsWith("com/myapp/Helper#fetch") })
        assertTrue(depAWitness.callChain.last().startsWith("com/depa/NetClient#connect"))
        assertEquals(depAWitness.callChain.size, depAWitness.callChainLocations.size)
        assertTrue(depAWitness.callChainLocations.contains("App.java:14"))
        assertTrue(depAWitness.callChainLocations.contains("Helper.java:27"))
        assertTrue(depAWitness.callChainLocations.last()?.startsWith("NetClient.java") == true)

        assertTrue(JvmEffect.JVM_EFFECT_PROCESS_EXEC in depB.effects)
        assertTrue(depB.appReachableEffects.isEmpty())
        val depBWitness = depB.witnesses.single { it.category == JvmEffect.JVM_EFFECT_PROCESS_EXEC.name }
        assertEquals(XrayReachability.PRESENT_IN_JAR_ONLY, depBWitness.reachability)

        val approxGap = report.guaranteeGaps.single { it.code == XrayGuaranteeGapCode.APP_REACHABILITY_APPROXIMATE }
        assertEquals(XrayGuaranteeGapSeverity.LIMITATION, approxGap.severity)

        val noGapReport = report.copy(guaranteeGaps = report.guaranteeGaps.filterNot { it.code == XrayGuaranteeGapCode.APP_REACHABILITY_APPROXIMATE })
        assertEquals(noGapReport.enforcementReadiness(), report.enforcementReadiness())
        val gapOnlyDiff = XrayReportDiffer.diff(noGapReport, report)
        assertFalse(gapOnlyDiff.hasEscalation)

        val roundTripped = XrayReport.fromJson(report.toJson())
        assertEquals(report, roundTripped)

        val text = report.toText()
        assertTrue(text.contains("App packages: com/myapp/"))
        assertTrue(text.contains("App-reachable effects: JVM_EFFECT_NET_CONNECT_TCP"))
        assertTrue(text.contains("App-reachable effects: (none)"))
        assertTrue(text.contains("[app-reachable]"))
        assertTrue(text.contains("[jar-only]"))

        val md = report.toMarkdown()
        assertTrue(md.contains("**App packages:** `com/myapp/`"))
        assertTrue(md.contains("| App-reachable effects |"))
        assertTrue(md.contains("`[app-reachable]`"))
        assertTrue(md.contains("`[jar-only]`"))

        val html = report.toHtml()
        assertTrue(html.contains("Content-Security-Policy"))
        assertFalse(html.contains("innerHTML"))
        assertTrue(html.contains("App-reachable effects"))
        assertTrue(html.contains("[app-reachable]"))
        assertTrue(html.contains("[jar-only]"))
        assertTrue(html.contains("appPackages="))
        assertTrue(html.contains("callChainLocations"))

        val emptyBase = XrayReport("empty", XrayCompleteness.COMPLETE_WITH_STATIC_LIMITATIONS)
        val diff = XrayReportDiffer.diff(emptyBase, report)
        assertTrue(diff.toText().contains("[app-reachable]"))
        assertTrue(diff.toText().contains("[jar-only]"))
        assertTrue(diff.toMarkdown().contains("`[app-reachable]`"))
        assertTrue(diff.toMarkdown().contains("`[jar-only]`"))
        val diffJson = Json.parseToJsonElement(diff.toJson()).jsonObject
        assertEquals(listOf("com/myapp/"), diffJson["appPackagePrefixes"]!!.jsonArray.map { it.jsonPrimitive.content })

        val depASarif = sarifResults(diff).single { ruleId(it) == "SBOB_XRAY_ADDED_HIGH_IMPACT_ARTIFACT" && "com.dep:a" in messageOf(it) }
        val depAPhys = physLoc(depASarif)
        assertEquals("com/myapp/Helper.java", uriOf(depAPhys))
        assertEquals(27, startLineOf(depAPhys))
        val depAFingerprint = fingerprintOf(depASarif)

        val (shiftedAppJar, _, _) = buildReachabilityJars(helperLine = 88)
        val shiftedReport = DependencyXrayScanner.scanFiles(listOf(shiftedAppJar, depAJar, depBJar), "sample-app", opts)
        val shiftedDiff = XrayReportDiffer.diff(emptyBase, shiftedReport)
        val shiftedSarif = sarifResults(shiftedDiff).single { ruleId(it) == "SBOB_XRAY_ADDED_HIGH_IMPACT_ARTIFACT" && "com.dep:a" in messageOf(it) }
        val shiftedPhys = physLoc(shiftedSarif)
        assertEquals("com/myapp/Helper.java", uriOf(shiftedPhys))
        assertEquals(88, startLineOf(shiftedPhys))
        assertEquals(depAFingerprint, fingerprintOf(shiftedSarif))
    }

    @Test
    fun `SARIF falls back to witness sourceFile lineNumber and then artifact location without region and rejects bad reachability options`() {
        val (appJar, depAJar, _) = buildReachabilityJars(helperLine = 19)
        val missingEntryOpts = DependencyXrayOptions(entryClass = "com.myapp.DoesNotExist", appPackagePrefixes = listOf("com.myapp"))
        val missingEx =
            assertThrows(SbobFailureException::class.java) {
                DependencyXrayScanner.scanFiles(listOf(appJar, depAJar), "sample-app", missingEntryOpts)
            }
        assertEquals(ExitCode.ERR_INVALID_INPUT, missingEx.exitCode)
        assertConfigError {
            DependencyXrayScanner.scanFiles(listOf(appJar), "sample-app", DependencyXrayOptions(appPackagePrefixes = listOf("com/../bad")))
        }

        val witnessNoAppLine =
            XrayWitness(
                category = JvmEffect.JVM_EFFECT_NET_CONNECT_TCP.name,
                caller = "com/dep/Net#open()V",
                detail = "Socket#<init>",
                callChain = listOf("com/myapp/App#main()V", "com/dep/Net#open()V"),
                sourceFile = "Net.java",
                lineNumber = 51,
                reachability = XrayReachability.APP_REACHABLE,
                callChainLocations = listOf("App.java", "Net.java:51"),
            )
        val witnessNoLoc =
            XrayWitness(
                category = JvmEffect.JVM_EFFECT_PROCESS_EXEC.name,
                caller = "com/other/Exec#go()V",
                detail = "ProcessBuilder#start",
                callChain = emptyList(),
                sourceFile = null,
                lineNumber = null,
                reachability = XrayReachability.PRESENT_IN_JAR_ONLY,
                callChainLocations = emptyList(),
            )
        val base = XrayReport("base", XrayCompleteness.COMPLETE_WITH_STATIC_LIMITATIONS)
        val cand =
            XrayReport(
                subjectName = "cand",
                completeness = XrayCompleteness.COMPLETE_WITH_STATIC_LIMITATIONS,
                appPackagePrefixes = listOf("com/myapp/"),
                artifacts =
                    listOf(
                        XrayArtifactReport(
                            id = "com.dep:fallback-line",
                            sha256 = "1".repeat(64),
                            location = "lib/fallback.jar",
                            roles = listOf(XrayArtifactRole.LIBRARY),
                            effects = listOf(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP),
                            witnesses = listOf(witnessNoAppLine),
                        ),
                        XrayArtifactReport(
                            id = "com.dep:no-loc",
                            sha256 = "2".repeat(64),
                            location = "lib/noloc.jar",
                            roles = listOf(XrayArtifactRole.LIBRARY),
                            effects = listOf(JvmEffect.JVM_EFFECT_PROCESS_EXEC),
                            witnesses = listOf(witnessNoLoc),
                        ),
                    ),
            )
        val results = sarifResults(XrayReportDiffer.diff(base, cand))
        val fallbackPhys = physLoc(results.single { ruleId(it) == "SBOB_XRAY_ADDED_HIGH_IMPACT_ARTIFACT" && "com.dep:fallback-line" in messageOf(it) })
        assertEquals("com/dep/Net.java", uriOf(fallbackPhys))
        assertEquals(51, startLineOf(fallbackPhys))

        val noLocPhys = physLoc(results.single { ruleId(it) == "SBOB_XRAY_ADDED_HIGH_IMPACT_ARTIFACT" && "com.dep:no-loc" in messageOf(it) })
        assertEquals("lib/noloc.jar", uriOf(noLocPhys))
        assertFalse(noLocPhys.containsKey("region"))
    }

    @Test
    fun `extra sinks union with builtin JDK superclass multi-supertypes and dispatch to concrete subtype overrides`() {
        val jar = tempDir.resolve("extra-hierarchy.jar")
        val customSocket =
            ClassFile.of().build(ClassDesc.ofInternalName("com/custom/CustomSocket")) { cb ->
                cb.withFlags(ClassFile.ACC_PUBLIC or ClassFile.ACC_SUPER)
                cb.withSuperclass(ClassDesc.ofInternalName("java/net/Socket"))
                cb.with(SourceFileAttribute.of("CustomSocket.java"))
                cb.withMethodBody(ConstantDescs.INIT_NAME, MethodTypeDesc.of(ConstantDescs.CD_void), ClassFile.ACC_PUBLIC) { code ->
                    code.aload(0)
                    code.invokespecial(ClassDesc.ofInternalName("java/net/Socket"), ConstantDescs.INIT_NAME, MethodTypeDesc.of(ConstantDescs.CD_void))
                    code.return_()
                }
                cb.withMethodBody(
                    "connect",
                    MethodTypeDesc.of(ConstantDescs.CD_void, ClassDesc.ofInternalName("java/net/SocketAddress")),
                    ClassFile.ACC_PUBLIC,
                ) { code ->
                    code.return_()
                }
            }
        val ifaceA =
            ClassFile.of().build(ClassDesc.ofInternalName("com/custom/IfaceA")) { cb ->
                cb.withFlags(ClassFile.ACC_PUBLIC or ClassFile.ACC_INTERFACE or ClassFile.ACC_ABSTRACT)
                cb.withMethod("send", MethodTypeDesc.of(ConstantDescs.CD_void), ClassFile.ACC_PUBLIC or ClassFile.ACC_ABSTRACT) {}
            }
        val baseB =
            ClassFile.of().build(ClassDesc.ofInternalName("com/custom/BaseB")) { cb ->
                cb.withFlags(ClassFile.ACC_PUBLIC or ClassFile.ACC_SUPER)
                cb.withMethodBody("send", MethodTypeDesc.of(ConstantDescs.CD_void), ClassFile.ACC_PUBLIC) { code -> code.return_() }
            }
        val multiImpl =
            ClassFile.of().build(ClassDesc.ofInternalName("com/custom/MultiImpl")) { cb ->
                cb.withFlags(ClassFile.ACC_PUBLIC or ClassFile.ACC_SUPER)
                cb.withSuperclass(ClassDesc.ofInternalName("com/custom/BaseB"))
                cb.withInterfaceSymbols(ClassDesc.ofInternalName("com/custom/IfaceA"))
                cb.withMethodBody(ConstantDescs.INIT_NAME, MethodTypeDesc.of(ConstantDescs.CD_void), ClassFile.ACC_PUBLIC) { code ->
                    code.aload(0)
                    code.invokespecial(ClassDesc.ofInternalName("com/custom/BaseB"), ConstantDescs.INIT_NAME, MethodTypeDesc.of(ConstantDescs.CD_void))
                    code.return_()
                }
                cb.withMethodBody("send", MethodTypeDesc.of(ConstantDescs.CD_void), ClassFile.ACC_PUBLIC) { code -> code.return_() }
            }
        val directCaller =
            ClassFile.of().build(ClassDesc.ofInternalName("com/custom/Driver")) { cb ->
                cb.withFlags(ClassFile.ACC_PUBLIC or ClassFile.ACC_SUPER)
                cb.with(SourceFileAttribute.of("Driver.java"))
                cb.withMethodBody("callCustomSocket", MethodTypeDesc.of(ConstantDescs.CD_void), ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC) { code ->
                    val cs = ClassDesc.ofInternalName("com/custom/CustomSocket")
                    code.new_(cs)
                    code.dup()
                    code.invokespecial(cs, ConstantDescs.INIT_NAME, MethodTypeDesc.of(ConstantDescs.CD_void))
                    code.aconst_null()
                    code.invokevirtual(
                        cs,
                        "connect",
                        MethodTypeDesc.of(ConstantDescs.CD_void, ClassDesc.ofInternalName("java/net/SocketAddress")),
                    )
                    code.return_()
                }
                cb.withMethodBody("callViaIface", MethodTypeDesc.of(ConstantDescs.CD_void), ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC) { code ->
                    val impl = ClassDesc.ofInternalName("com/custom/MultiImpl")
                    code.new_(impl)
                    code.dup()
                    code.invokespecial(impl, ConstantDescs.INIT_NAME, MethodTypeDesc.of(ConstantDescs.CD_void))
                    code.invokeinterface(ClassDesc.ofInternalName("com/custom/IfaceA"), "send", MethodTypeDesc.of(ConstantDescs.CD_void))
                    code.return_()
                }
            }
        writeJar(
            jar,
            mapOf(
                "META-INF/maven/com.custom/hierarchy/pom.properties" to pomProps("com.custom", "hierarchy", "1.0.0"),
                "com/custom/CustomSocket.class" to customSocket,
                "com/custom/IfaceA.class" to ifaceA,
                "com/custom/BaseB.class" to baseB,
                "com/custom/MultiImpl.class" to multiImpl,
                "com/custom/Driver.class" to directCaller,
            ),
        )
        val tsv = tempDir.resolve("hierarchy-extra.tsv")
        Files.writeString(
            tsv,
            buildString {
                appendLine("EXACT\tcom/custom/CustomSocket#connect(Ljava/net/SocketAddress;)V\tFS_READ")
                appendLine("EXACT\tcom/custom/IfaceA#send()V\tNET_DATAGRAM")
                appendLine("EXACT\tcom/custom/BaseB#send()V\tFS_WRITE_MUTATE")
                appendLine("EXACT\tcom/custom/MultiImpl#send()V\tPROCESS_EXEC")
            },
            StandardCharsets.UTF_8,
        )
        val report = DependencyXrayScanner.scanJar(jar, DependencyXrayOptions(extraSinksPaths = listOf(tsv)))
        val art = report.artifacts.single()
        assertTrue(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP in art.effects, "Expected inherited Socket#connect effect")
        assertTrue(JvmEffect.JVM_EFFECT_FS_READ in art.effects, "Expected extra CustomSocket#connect effect")
        assertTrue(JvmEffect.JVM_EFFECT_NET_DATAGRAM in art.effects, "Expected IfaceA#send effect")
        assertTrue(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE in art.effects, "Expected BaseB#send effect from multi-supertype union")
        assertTrue(JvmEffect.JVM_EFFECT_PROCESS_EXEC in art.effects, "Expected concrete subtype override MultiImpl#send effect")
    }

    @Test
    fun `extra sinks reject trailing tab leading tab and exceeding cumulative size budget`() {
        val trailingTab = tempDir.resolve("trailing-tab.tsv")
        Files.writeString(trailingTab, "EXACT\tcom/custom/A#m()V\tFS_READ\t\n", StandardCharsets.UTF_8)
        assertConfigError { SinkCatalog.withExtraSinks(listOf(trailingTab)) }

        val leadingTab = tempDir.resolve("leading-tab.tsv")
        Files.writeString(leadingTab, "\tEXACT\tcom/custom/A#m()V\tFS_READ\n", StandardCharsets.UTF_8)
        assertConfigError { SinkCatalog.withExtraSinks(listOf(leadingTab)) }

        val fourMiB = ByteArray(4 * 1024 * 1024) { '#'.code.toByte() }
        val p1 = tempDir.resolve("cap-1.tsv").also { Files.write(it, fourMiB) }
        val p2 = tempDir.resolve("cap-2.tsv").also { Files.write(it, fourMiB) }
        val p3 = tempDir.resolve("cap-3.tsv").also { Files.write(it, fourMiB) }
        val p4 = tempDir.resolve("cap-4.tsv").also { Files.write(it, fourMiB) }
        val p5 = tempDir.resolve("cap-5.tsv").also { Files.writeString(it, "EXACT\tcom/custom/A#m()V\tFS_READ\n", StandardCharsets.UTF_8) }
        assertTrue(SinkCatalog.MAX_TOTAL_EXTRA_SINK_BYTES == 16L * 1024L * 1024L)
        assertConfigError { SinkCatalog.withExtraSinks(listOf(p1, p2, p3, p4, p5)) }
        assertConfigError {
            SinkCatalog.withExtraSinkContents(
                listOf("a" to fourMiB, "b" to fourMiB, "c" to fourMiB, "d" to fourMiB, "e" to byteArrayOf('#'.code.toByte())),
            )
        }
    }

    @Test
    fun `waitlist replay avoids misattributing line entryClass-only renders none and prefix boundary excludes com apple`() {
        val appJar = tempDir.resolve("waitlist-app.jar")
        val iface =
            ClassFile.of().build(ClassDesc.ofInternalName("com/app/Worker")) { cb ->
                cb.withFlags(ClassFile.ACC_PUBLIC or ClassFile.ACC_INTERFACE or ClassFile.ACC_ABSTRACT)
                cb.withMethod("go", MethodTypeDesc.of(ConstantDescs.CD_void), ClassFile.ACC_PUBLIC or ClassFile.ACC_ABSTRACT) {}
            }
        val impl =
            ClassFile.of().build(ClassDesc.ofInternalName("com/app/WorkerImpl")) { cb ->
                cb.withFlags(ClassFile.ACC_PUBLIC or ClassFile.ACC_SUPER)
                cb.withInterfaceSymbols(ClassDesc.ofInternalName("com/app/Worker"))
                cb.with(SourceFileAttribute.of("WorkerImpl.java"))
                cb.withMethodBody(ConstantDescs.INIT_NAME, MethodTypeDesc.of(ConstantDescs.CD_void), ClassFile.ACC_PUBLIC) { code ->
                    code.aload(0)
                    code.invokespecial(ConstantDescs.CD_Object, ConstantDescs.INIT_NAME, MethodTypeDesc.of(ConstantDescs.CD_void))
                    code.return_()
                }
                cb.withMethodBody("go", MethodTypeDesc.of(ConstantDescs.CD_void), ClassFile.ACC_PUBLIC) { code ->
                    code.lineNumber(12)
                    code.invokestatic(ClassDesc.ofInternalName("com/dep/Net"), "open", MethodTypeDesc.of(ConstantDescs.CD_void))
                    code.return_()
                }
            }
        val entry =
            ClassFile.of().build(ClassDesc.ofInternalName("com/app/Entry")) { cb ->
                cb.withFlags(ClassFile.ACC_PUBLIC or ClassFile.ACC_SUPER)
                cb.with(SourceFileAttribute.of("Entry.java"))
                val workerDesc = ClassDesc.ofInternalName("com/app/Worker")
                val implDesc = ClassDesc.ofInternalName("com/app/WorkerImpl")
                val mainDesc = MethodTypeDesc.of(ConstantDescs.CD_void, ConstantDescs.CD_String.arrayType())
                cb.withMethodBody("main", mainDesc, ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC) { code ->
                    code.lineNumber(10)
                    code.aconst_null()
                    code.checkcast(workerDesc)
                    code.invokeinterface(workerDesc, "go", MethodTypeDesc.of(ConstantDescs.CD_void))
                    code.lineNumber(50)
                    code.new_(implDesc)
                    code.dup()
                    code.invokespecial(implDesc, ConstantDescs.INIT_NAME, MethodTypeDesc.of(ConstantDescs.CD_void))
                    code.pop()
                    code.return_()
                }
            }
        val appleClass = buildMainClass("com/apple/Other", "Other.java", 7, "com/dep/Exec", "run")
        writeJar(
            appJar,
            mapOf(
                "META-INF/maven/com.app/entry/pom.properties" to pomProps("com.app", "entry", "1.0.0"),
                "com/app/Worker.class" to iface,
                "com/app/WorkerImpl.class" to impl,
                "com/app/Entry.class" to entry,
                "com/apple/Other.class" to appleClass,
            ),
        )
        val depJar = tempDir.resolve("waitlist-dep.jar")
        writeJar(
            depJar,
            mapOf(
                "META-INF/maven/com.dep/io/pom.properties" to pomProps("com.dep", "io", "1.0.0"),
                "com/dep/Net.class" to buildNetWithEnvClass("com/dep/Net", "Net.java", "open", 9),
                "com/dep/Exec.class" to buildExecSinkClass("com/dep/Exec", "Exec.java", "run", 15),
            ),
        )

        val report =
            DependencyXrayScanner.scanFiles(
                listOf(appJar, depJar),
                "waitlist-scan",
                DependencyXrayOptions(appPackagePrefixes = listOf("com.app")),
            )
        val depArt = report.artifacts.single { it.id == "com.dep:io" }
        val netWitness = depArt.witnesses.single { it.category == JvmEffect.JVM_EFFECT_NET_CONNECT_TCP.name }
        assertEquals(XrayReachability.APP_REACHABLE, netWitness.reachability)
        assertFalse(
            netWitness.callChainLocations.contains("Entry.java:50"),
            "Waitlist replay must not attribute line 50 instantiation to waitlisted interface call: ${netWitness.callChainLocations}",
        )
        val execWitness = depArt.witnesses.single { it.category == JvmEffect.JVM_EFFECT_PROCESS_EXEC.name }
        assertEquals(XrayReachability.PRESENT_IN_JAR_ONLY, execWitness.reachability)

        val exfilWitness = depArt.witnesses.single { it.category == XrayRiskFlag.ENV_AND_NET_EXFIL_PAIR.name }
        assertTrue(exfilWitness.reachability == null, "Artifact-level ENV_AND_NET_EXFIL_PAIR must not be badged jar-only")
        val text = report.toText()
        assertFalse(text.contains("[ENV_AND_NET_EXFIL_PAIR] [jar-only]"))
        assertTrue(text.contains("App-reachable effects:"))
        assertTrue(text.contains("MR-JAR"))
        assertTrue(text.contains("first-wins"))
        assertTrue(text.contains("WorkerImpl.java:12"))
        assertTrue(report.toMarkdown().contains("(`WorkerImpl.java:12`)"))

        val entryOnly =
            DependencyXrayScanner.scanFiles(
                listOf(appJar, depJar),
                "entry-only",
                DependencyXrayOptions(entryClass = "com.app.Worker"),
            )
        assertTrue(entryOnly.toText().contains("App-reachable effects: (none)"))
    }

    @Test
    fun `deep callChain over 32 frames stays aligned with callChainLocations after tail cap`() {
        val totalHops = 36
        val appJar = tempDir.resolve("deep-app.jar")
        val entries = LinkedHashMap<String, ByteArray>()
        entries["META-INF/maven/com.myapp/deep/pom.properties"] = pomProps("com.myapp", "deep", "1.0.0")
        entries["com/myapp/App.class"] = buildMainClass("com/myapp/App", "App.java", 10, "com/deep/Hop0", "step")
        for (i in 0 until totalHops) {
            val nextOwner = if (i == totalHops - 1) "com/deep/Leaf" else "com/deep/Hop${i + 1}"
            val nextMethod = if (i == totalHops - 1) "sink" else "step"
            entries["com/deep/Hop$i.class"] =
                buildCallerClass("com/deep/Hop$i", "Hop$i.java", "step", 100 + i, nextOwner, nextMethod, "()V", isStatic = true)
        }
        entries["com/deep/Leaf.class"] = buildNetSinkClass("com/deep/Leaf", "Leaf.java", "sink", 55)
        writeJar(appJar, entries)

        val report =
            DependencyXrayScanner.scanJar(
                appJar,
                DependencyXrayOptions(entryClass = "com.myapp.App", appPackagePrefixes = listOf("com.myapp")),
            )
        val witness =
            report.artifacts
                .single()
                .witnesses
                .single { it.category == JvmEffect.JVM_EFFECT_NET_CONNECT_TCP.name }
        assertEquals(32, witness.callChain.size)
        assertEquals(32, witness.callChainLocations.size)
        assertTrue(witness.callChain.last().startsWith("com/deep/Leaf#sink"))
        assertEquals("Leaf.java:55", witness.callChainLocations.last())
        assertTrue(witness.callChain[witness.callChain.lastIndex - 1].startsWith("com/deep/Hop${totalHops - 1}#step"))
        assertEquals("Hop${totalHops - 1}.java:${100 + totalHops - 1}", witness.callChainLocations[witness.callChainLocations.lastIndex - 1])
        assertTrue(witness.callChain.first().startsWith("com/deep/Hop5#step"))
        assertEquals("Hop5.java:105", witness.callChainLocations.first())
    }

    private fun buildNetWithEnvClass(
        owner: String,
        sourceFile: String,
        methodName: String,
        line: Int,
    ): ByteArray =
        ClassFile.of().build(ClassDesc.ofInternalName(owner)) { cb ->
            cb.withFlags(ClassFile.ACC_PUBLIC or ClassFile.ACC_SUPER)
            cb.with(SourceFileAttribute.of(sourceFile))
            val socketDesc = ClassDesc.ofInternalName("java/net/Socket")
            val ctorDesc = MethodTypeDesc.of(ConstantDescs.CD_void, ConstantDescs.CD_String, ConstantDescs.CD_int)
            cb.withMethodBody(methodName, MethodTypeDesc.of(ConstantDescs.CD_void), ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC) { code ->
                code.lineNumber(line)
                code.ldc(code.constantPool().stringEntry("SECRET_TOKEN"))
                code.invokestatic(
                    ClassDesc.ofInternalName("java/lang/System"),
                    "getenv",
                    MethodTypeDesc.of(ConstantDescs.CD_String, ConstantDescs.CD_String),
                )
                code.pop()
                code.new_(socketDesc)
                code.dup()
                code.ldc(code.constantPool().stringEntry("example.com"))
                code.sipush(443)
                code.invokespecial(socketDesc, ConstantDescs.INIT_NAME, ctorDesc)
                code.pop()
                code.return_()
            }
        }

    private fun buildReachabilityJars(helperLine: Int): Triple<Path, Path, Path> {
        val appJar = tempDir.resolve("app-$helperLine.jar")
        val depAJar = tempDir.resolve("dep-a.jar")
        val depBJar = tempDir.resolve("dep-b.jar")
        writeJar(
            appJar,
            mapOf(
                "META-INF/maven/com.myapp/app/pom.properties" to pomProps("com.myapp", "app", "1.0.0"),
                "com/myapp/App.class" to buildMainClass("com/myapp/App", "App.java", 14, "com/myapp/Helper", "fetch"),
                "com/myapp/Helper.class" to buildCallerClass("com/myapp/Helper", "Helper.java", "fetch", helperLine, "com/depa/NetClient", "connect", "()V", isStatic = true),
            ),
        )
        writeJar(
            depAJar,
            mapOf(
                "META-INF/maven/com.dep/a/pom.properties" to pomProps("com.dep", "a", "1.0.0"),
                "com/depa/NetClient.class" to buildNetSinkClass("com/depa/NetClient", "NetClient.java", "connect", 9),
            ),
        )
        writeJar(
            depBJar,
            mapOf(
                "META-INF/maven/com.dep/b/pom.properties" to pomProps("com.dep", "b", "1.0.0"),
                "com/depb/UnusedExec.class" to buildExecSinkClass("com/depb/UnusedExec", "UnusedExec.java", "run", 31),
            ),
        )
        return Triple(appJar, depAJar, depBJar)
    }

    private fun buildEmptyStaticMethodClass(
        owner: String,
        sourceFile: String,
        methodName: String,
    ): ByteArray =
        ClassFile.of().build(ClassDesc.ofInternalName(owner)) { cb ->
            cb.withFlags(ClassFile.ACC_PUBLIC or ClassFile.ACC_SUPER)
            cb.with(SourceFileAttribute.of(sourceFile))
            cb.withMethodBody(methodName, MethodTypeDesc.of(ConstantDescs.CD_void), ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC) { code ->
                code.return_()
            }
        }

    private fun buildMainClass(
        owner: String,
        sourceFile: String,
        line: Int,
        targetOwner: String,
        targetMethod: String,
    ): ByteArray =
        ClassFile.of().build(ClassDesc.ofInternalName(owner)) { cb ->
            cb.withFlags(ClassFile.ACC_PUBLIC or ClassFile.ACC_SUPER)
            cb.with(SourceFileAttribute.of(sourceFile))
            val mainDesc = MethodTypeDesc.of(ConstantDescs.CD_void, ConstantDescs.CD_String.arrayType())
            cb.withMethodBody("main", mainDesc, ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC) { code ->
                code.lineNumber(line)
                code.invokestatic(ClassDesc.ofInternalName(targetOwner), targetMethod, MethodTypeDesc.of(ConstantDescs.CD_void))
                code.return_()
            }
        }

    private fun buildCallerClass(
        owner: String,
        sourceFile: String,
        methodName: String,
        line: Int,
        targetOwner: String,
        targetMethod: String,
        targetDescriptor: String,
        isStatic: Boolean,
    ): ByteArray =
        ClassFile.of().build(ClassDesc.ofInternalName(owner)) { cb ->
            cb.withFlags(ClassFile.ACC_PUBLIC or ClassFile.ACC_SUPER)
            cb.with(SourceFileAttribute.of(sourceFile))
            val flags = ClassFile.ACC_PUBLIC or if (isStatic) ClassFile.ACC_STATIC else 0
            cb.withMethodBody(methodName, MethodTypeDesc.of(ConstantDescs.CD_void), flags) { code ->
                code.lineNumber(line)
                if (isStatic) {
                    code.invokestatic(ClassDesc.ofInternalName(targetOwner), targetMethod, MethodTypeDesc.ofDescriptor(targetDescriptor))
                } else {
                    code.aload(0)
                    code.invokevirtual(ClassDesc.ofInternalName(targetOwner), targetMethod, MethodTypeDesc.ofDescriptor(targetDescriptor))
                }
                code.return_()
            }
        }

    private fun buildNetSinkClass(
        owner: String,
        sourceFile: String,
        methodName: String,
        line: Int,
    ): ByteArray =
        ClassFile.of().build(ClassDesc.ofInternalName(owner)) { cb ->
            cb.withFlags(ClassFile.ACC_PUBLIC or ClassFile.ACC_SUPER)
            cb.with(SourceFileAttribute.of(sourceFile))
            val socketDesc = ClassDesc.ofInternalName("java/net/Socket")
            val ctorDesc = MethodTypeDesc.of(ConstantDescs.CD_void, ConstantDescs.CD_String, ConstantDescs.CD_int)
            cb.withMethodBody(methodName, MethodTypeDesc.of(ConstantDescs.CD_void), ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC) { code ->
                code.lineNumber(line)
                code.new_(socketDesc)
                code.dup()
                code.ldc(code.constantPool().stringEntry("example.com"))
                code.bipush(80)
                code.invokespecial(socketDesc, ConstantDescs.INIT_NAME, ctorDesc)
                code.pop()
                code.return_()
            }
        }

    private fun buildExecSinkClass(
        owner: String,
        sourceFile: String,
        methodName: String,
        line: Int,
    ): ByteArray =
        ClassFile.of().build(ClassDesc.ofInternalName(owner)) { cb ->
            cb.withFlags(ClassFile.ACC_PUBLIC or ClassFile.ACC_SUPER)
            cb.with(SourceFileAttribute.of(sourceFile))
            val pbDesc = ClassDesc.ofInternalName("java/lang/ProcessBuilder")
            val ctorDesc = MethodTypeDesc.of(ConstantDescs.CD_void, ConstantDescs.CD_String.arrayType())
            val startDesc = MethodTypeDesc.of(ClassDesc.ofInternalName("java/lang/Process"))
            cb.withMethodBody(methodName, MethodTypeDesc.of(ConstantDescs.CD_void), ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC) { code ->
                code.lineNumber(line)
                code.new_(pbDesc)
                code.dup()
                code.iconst_0()
                code.anewarray(ConstantDescs.CD_String)
                code.invokespecial(pbDesc, ConstantDescs.INIT_NAME, ctorDesc)
                code.invokevirtual(pbDesc, "start", startDesc)
                code.pop()
                code.return_()
            }
        }

    private fun pomProps(
        groupId: String,
        artifactId: String,
        version: String,
    ): ByteArray = "groupId=$groupId\nartifactId=$artifactId\nversion=$version\n".toByteArray(StandardCharsets.UTF_8)

    private fun writeJar(
        target: Path,
        entries: Map<String, ByteArray>,
    ) {
        val out = ByteArrayOutputStream()
        ZipOutputStream(out).use { zos ->
            entries.forEach { (name, bytes) ->
                zos.putNextEntry(ZipEntry(name))
                zos.write(bytes)
                zos.closeEntry()
            }
        }
        Files.write(target, out.toByteArray())
    }

    private fun assertConfigError(block: () -> Unit) {
        val ex = assertThrows(SbobFailureException::class.java, block)
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, ex.exitCode)
    }

    private fun sarifResults(diff: XrayDiffReport): List<JsonObject> =
        Json
            .parseToJsonElement(diff.toSarif())
            .jsonObject["runs"]!!
            .jsonArray[0]
            .jsonObject["results"]!!
            .jsonArray
            .map { it.jsonObject }

    private fun physLoc(result: JsonObject): JsonObject =
        result["locations"]!!
            .jsonArray[0]
            .jsonObject["physicalLocation"]!!
            .jsonObject

    private fun uriOf(phys: JsonObject): String =
        phys["artifactLocation"]!!
            .jsonObject["uri"]!!
            .jsonPrimitive.content

    private fun startLineOf(phys: JsonObject): Int =
        phys["region"]!!
            .jsonObject["startLine"]!!
            .jsonPrimitive.int

    private fun ruleId(result: JsonObject): String = result["ruleId"]!!.jsonPrimitive.content

    private fun messageOf(result: JsonObject): String =
        result["message"]!!
            .jsonObject["text"]!!
            .jsonPrimitive.content

    private fun fingerprintOf(result: JsonObject): String =
        result["partialFingerprints"]!!
            .jsonObject["sbobXrayFindingV1"]!!
            .jsonPrimitive.content
}
