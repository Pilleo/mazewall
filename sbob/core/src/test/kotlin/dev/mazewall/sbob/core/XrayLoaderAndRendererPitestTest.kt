package dev.mazewall.sbob.core

import dev.mazewall.sbob.core.internal.OciImageReader
import dev.mazewall.sbob.core.internal.XrayArtifactLoader
import dev.mazewall.sbob.core.internal.XrayClassfileValidator
import dev.mazewall.sbob.core.internal.XrayReportRenderer
import dev.mazewall.sbob.core.internal.XrayZipFallbackReader
import dev.mazewall.sbob.schema.JvmEffect
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.ByteArrayOutputStream
import java.lang.classfile.ClassFile
import java.lang.classfile.attribute.ModuleAttribute
import java.lang.classfile.attribute.ModuleExportInfo
import java.lang.constant.ClassDesc
import java.lang.constant.ConstantDescs
import java.lang.constant.ModuleDesc
import java.lang.constant.PackageDesc
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

class XrayLoaderAndRendererPitestTest {
    @TempDir
    lateinit var tempDir: Path

    @Test
    fun `renders deduplicated text full metadata markdown json html and inline script escapes`() {
        val richReport = buildRichReport()
        val text = richReport.toText()
        assertEquals(richReport.render(XrayOutputFormat.TEXT), text)
        val witnessMarker = "witness [CLINIT_OS_SINK] com/evil/A#<clinit>()V — clinit reached exec"
        assertEquals(1, countOccurrences(text, witnessMarker))
        val findingsSection = text.substringAfter("HIGH-SIGNAL FINDINGS").substringBefore("ARTIFACTS (")
        assertTrue(findingsSection.contains("[CLINIT_OS_SINK],[NATIVE_OR_FFI_CODE] com.evil:flag (2.0) @ lib/flag-2.0.jar"))
        assertTrue(findingsSection.contains("clinit=JVM_EFFECT_PROCESS_EXEC"))
        assertTrue(findingsSection.contains("effects=7"))
        assertTrue(findingsSection.contains("witnesses=2"))
        assertTrue(findingsSection.contains("(details in ARTIFACTS)"))
        assertFalse(findingsSection.contains("witness [CLINIT_OS_SINK]"))
        assertTrue(text.contains("platform=linux/amd64 | jdk=21 | user=<default/root> (root=true) | nonJvmFiles=17"))
        assertTrue(text.contains("entrypoint: /bin/sh -c"))
        assertTrue(text.contains("cmd: java -jar app.jar"))
        assertTrue(text.contains("jvmFlags: -Xmx512m"))
        assertTrue(text.contains("envVarNames (values redacted): API_KEY, DB_URL"))
        assertTrue(text.contains("skippedJdkRoots: /opt/jdk"))
        assertTrue(text.contains("riskFlags: CLINIT_OS_SINK, NATIVE_OR_FFI_CODE"))
        assertTrue(text.contains("sysProps: app.mode, <System.getProperties()>, <dynamic>"))
        assertTrue(text.contains("nativeAccess: requires --enable-native-access"))
        assertTrue(text.contains("[chain: com/evil/A#<clinit>()V -> com/evil/A#exec()V]"))
        assertTrue(text.contains("witness [INFO] com/evil/A#f()V — no chain"))
        assertTrue(text.contains("Samples: s1; s2"))

        val md = richReport.toMarkdown()
        assertEquals(richReport.render(XrayOutputFormat.MARKDOWN), md)
        assertTrue(md.contains("## Container Runtime Posture"))
        assertTrue(md.contains("> **WHAT THIS X-RAY CANNOT GUARANTEE**"))
        assertTrue(md.contains("(+1)"))
        assertTrue(md.contains("| — |"))
        assertTrue(md.contains("## Sample Witnesses"))
        assertTrue(md.contains("`` `edge\\|id` ``"))
        assertTrue(md.contains("\\|"))

        val json = richReport.toJson()
        assertEquals(richReport.render(XrayOutputFormat.JSON), json)
        for (field in listOf(
            "\"imageDigest\"",
            "\"entrypoint\"",
            "\"cmd\"",
            "\"envVarNames\"",
            "\"skippedJdkRoots\"",
            "\"nonJvmFileCount\":17",
            "\"systemProperties\":[\"app.mode\"]",
            "\"readsFullSysProps\":true",
            "\"hasDynamicSysProp\":true",
            "\"requiresNativeAccess\":true",
            "\"callChain\"",
        )) {
            assertTrue(json.contains(field), "Missing JSON field: $field")
        }

        val html = richReport.toHtml()
        assertEquals(richReport.render(XrayOutputFormat.HTML), html)
        assertTrue(html.contains("Content-Security-Policy"))
        assertFalse(html.contains("innerHTML"))
        for (snippet in listOf(
            "ctx.imageDigest",
            "ctx.entrypoint",
            "ctx.cmd",
            "ctx.envVarNames",
            "ctx.skippedJdkRoots",
            "ctx.nonJvmFileCount",
            "art.systemProperties",
            "art.readsFullSysProps",
            "art.hasDynamicSysProp",
            "art.requiresNativeAccess",
            "--enable-native-access",
            "Container Runtime Posture",
            "gap-summary-counts",
            "details.gap-disclosure",
            "el(\"details\", \"gap-disclosure\")",
            "disclosure.open = (report.completeness === \"PARTIAL_UNVERIFIED\" || (report.artifacts || []).length === 0)",
            "callout",
            "riskStripHost.appendChild(renderRiskStrip(rerender))",
            "root.appendChild(riskStripHost)",
            "readiness-strip",
            "renderReadinessStrip()",
            "report.enforcementReadiness",
            "readiness.runsAsRootAdvisory === true",
            "ADVISORY: runsAsRoot=true",
        )) {
            assertTrue(html.contains(snippet), "Missing HTML DOM hook: $snippet")
        }
        assertTrue(json.contains("\"enforcementReadiness\""))
        assertTrue(json.contains("\"runsAsRootAdvisory\":true"))
        assertTrue(text.contains("ENFORCEMENT READINESS (advisory: runsAsRoot=true)"))
        assertTrue(md.contains("## Enforcement Readiness _(advisory: `runsAsRoot=true`)_"))

        assertEquals("\\u003c\\u003e\\u0026\\u2028\\u2029abc", XrayReportRenderer.escapeJsonForInlineScript("<>&\u2028\u2029abc"))

        val rootfsXssReport =
            XrayReport(
                subjectName = "xss-rootfs",
                completeness = XrayCompleteness.COMPLETE_WITH_STATIC_LIMITATIONS,
                imageContext = XrayImageContext(imageFormat = "rootfs-dir", user = null, runsAsRoot = false),
                artifacts =
                    listOf(
                        XrayArtifactReport(
                            id = "bad</script><img src=x onerror=alert(1)>",
                            sha256 = "c".repeat(64),
                            location = "bad.jar",
                            roles = listOf(XrayArtifactRole.LIBRARY),
                        ),
                    ),
                unanalyzedArtifactCount = 0,
                guaranteeGaps = emptyList(),
            )
        assertTrue(rootfsXssReport.toText().contains("<unknown (rootfs-dir)>"))
        assertTrue(rootfsXssReport.toMarkdown().contains("<unknown (rootfs-dir)>"))
        val xssHtml = rootfsXssReport.toHtml()
        assertTrue(xssHtml.contains("<unknown (rootfs-dir)>"))
        assertTrue(xssHtml.contains("\\u003c/script\\u003e"))
        assertFalse(xssHtml.contains("</script><img"))

        val emptyReport =
            XrayReport(
                subjectName = "clean",
                completeness = XrayCompleteness.COMPLETE_WITH_STATIC_LIMITATIONS,
                imageContext = null,
                artifacts = emptyList(),
                unanalyzedArtifactCount = 0,
                guaranteeGaps = emptyList(),
            )
        val emptyText = emptyReport.toText()
        assertTrue(emptyText.contains("(none recorded)"))
        assertTrue(emptyText.contains("HIGH-SIGNAL FINDINGS (0 artifact(s))\n  (none)"))
        assertFalse(emptyReport.toMarkdown().contains("## Sample Witnesses"))
    }

    @Test
    fun `covers XrayArtifactLoader jar directory symlink budget and metadata branches`() {
        val hostFeature = Runtime.version().feature()
        val missingLoaded = XrayArtifactLoader.loadFromJar(tempDir.resolve("missing.jar"), hostFeature)
        assertTrue(missingLoaded.units.isEmpty())
        assertTrue(missingLoaded.globalGaps.any { it.why.contains("Failed to read archive bytes") })

        val oversizedJar = tempDir.resolve("big.jar")
        writeJar(oversizedJar, mapOf("com/big/A.class" to buildBenignClass("com/big/A")))
        val bigLoaded =
            XrayArtifactLoader.loadFromJar(
                oversizedJar,
                hostFeature,
                budgets = XrayArtifactLoader.LoaderBudgets(maxEntryBytes = 4L),
            )
        assertTrue(bigLoaded.units.isEmpty())
        assertTrue(bigLoaded.globalGaps.any { it.why.contains("exceeds limit") })

        val leafBudgetLoaded =
            XrayArtifactLoader.loadFromJar(
                oversizedJar,
                hostFeature,
                budgets = XrayArtifactLoader.LoaderBudgets(maxTotalUnpackedBytes = 4L),
            )
        assertTrue(leafBudgetLoaded.units.isEmpty())
        assertTrue(leafBudgetLoaded.globalGaps.any { it.why.contains("Aggregate unpacked bytecode budget exceeded") })

        val warJar = tempDir.resolve("sample.war")
        val xmlLib =
            buildJarBytes(
                mapOf(
                    "META-INF/maven/com.xml/xml-lib/pom.xml" to
                        "<project><groupId>com.xml</groupId><artifactId>xml-lib</artifactId><version>3.1.0</version></project>".toByteArray(),
                    "META-INF/native/liba.SO" to byteArrayOf(1, 2, 3),
                    "META-INF/native/libb.DLL" to byteArrayOf(4, 5, 6),
                    "META-INF/native/libc.dylib" to byteArrayOf(7, 8, 9),
                    "com/xml/X.class" to buildBenignClass("com/xml/X"),
                ),
            )
        val osgiLib =
            buildJarBytes(
                mapOf(
                    "META-INF/MANIFEST.MF" to "Manifest-Version: 1.0\nBundle-SymbolicName: com.osgi.mod;singleton:=true\nAgent-Class: com.osgi.Ag\n".toByteArray(),
                    "com/osgi/Ag.class" to buildBenignClass("com/osgi/Ag"),
                ),
            )
        val modLib =
            buildJarBytes(
                mapOf(
                    "META-INF/MANIFEST.MF" to "Manifest-Version: 1.0\nMulti-Release: true\nLauncher-Agent-Class: com.mod.Launch\n".toByteArray(),
                    "META-INF/versions/17/module-info.class" to buildModuleInfo("com.mod.jpms"),
                    "META-INF/versions/bad/com/mod/Bad.class" to buildBenignClass("com/mod/Bad"),
                    "META-INF/versions/8/com/mod/Old.class" to buildBenignClass("com/mod/Old"),
                    "com/mod/M.class" to buildBenignClass("com/mod/M"),
                ),
            )
        writeJar(
            warJar,
            mapOf(
                "WEB-INF/lib/xml-lib.jar" to xmlLib,
                "WEB-INF/lib/osgi-lib.jar" to osgiLib,
                "WEB-INF/lib/mod-lib.jar" to modLib,
                "WEB-INF/classes/module-info.class" to buildModuleInfo("com.war.app"),
                "WEB-INF/classes/com/war/App.class" to buildBenignClass("com/war/App"),
            ),
        )
        val warLoaded = XrayArtifactLoader.loadFromJar(warJar, hostFeature)
        assertTrue(warLoaded.units.any { it.id == "com.xml:xml-lib" && it.version == "3.1.0" && it.universe.nativeLibraryEntries.size == 3 })
        assertTrue(warLoaded.units.any { it.id == "module:com.osgi.mod" && XrayArtifactRole.JVM_AGENT in it.roles })
        assertTrue(warLoaded.units.any { it.id == "module:com.mod.jpms" && XrayArtifactRole.JVM_AGENT in it.roles })
        assertTrue(warLoaded.units.any { it.location.endsWith("!/WEB-INF/classes") && XrayArtifactRole.APP_ARCHIVE in it.roles })

        val libOnlyOuterBudget =
            XrayArtifactLoader.loadFromJar(
                warJar,
                hostFeature,
                budgets = XrayArtifactLoader.LoaderBudgets(maxTotalUnpackedBytes = 10L),
            )
        assertTrue(libOnlyOuterBudget.globalGaps.any { it.why.contains("Aggregate unpacked bytecode budget exceeded") })

        val libOnlyJar = tempDir.resolve("bundle-only.jar")
        writeJar(libOnlyJar, mapOf("lib/sub.jar" to xmlLib))
        val libOnlyLoaded = XrayArtifactLoader.loadFromJar(libOnlyJar, hostFeature)
        assertEquals(1, libOnlyLoaded.units.size)

        val outerNoPrefixJar = tempDir.resolve("outer-noprefix.jar")
        writeJar(
            outerNoPrefixJar,
            mapOf(
                "lib/sub.jar" to xmlLib,
                "com/outer/Main.class" to buildBenignClass("com/outer/Main"),
            ),
        )
        val outerNoPrefixLoaded = XrayArtifactLoader.loadFromJar(outerNoPrefixJar, hostFeature)
        assertTrue(outerNoPrefixLoaded.units.any { it.location.endsWith("!/classes") && XrayArtifactRole.APP_ARCHIVE in it.roles })
    }

    @Test
    fun `covers XrayArtifactLoader identity shaded symlink and loose class branches`() {
        val hostFeature = Runtime.version().feature()
        val stemJar = tempDir.resolve("mystery-1.2.3.jar")
        writeJar(stemJar, mapOf("com/m/M.class" to buildBenignClass("com/m/M")))
        assertEquals(
            "jar:mystery",
            XrayArtifactLoader
                .loadFromJar(stemJar, hostFeature)
                .units
                .single()
                .id,
        )

        val dashJar = tempDir.resolve("-1.jar")
        writeJar(dashJar, mapOf("com/m/M.class" to buildBenignClass("com/m/M")))
        assertEquals(
            "jar:-1",
            XrayArtifactLoader
                .loadFromJar(dashJar, hostFeature)
                .units
                .single()
                .id,
        )

        val rootModuleJar = tempDir.resolve("mod-root.jar")
        writeJar(
            rootModuleJar,
            mapOf(
                "module-info.class" to buildModuleInfo("com.root.mod"),
                "com/r/R.class" to buildBenignClass("com/r/R"),
            ),
        )
        assertEquals(
            "module:com.root.mod",
            XrayArtifactLoader
                .loadFromJar(rootModuleJar, hostFeature)
                .units
                .single()
                .id,
        )

        val shadedAppJar = tempDir.resolve("shaded-app.jar")
        writeJar(
            shadedAppJar,
            mapOf(
                "META-INF/MANIFEST.MF" to "Manifest-Version: 1.0\nMain-Class: com.app.Main\n".toByteArray(),
                "META-INF/maven/com.a/a/pom.properties" to "groupId=com.a\nartifactId=a\nversion=1.0\n".toByteArray(),
                "META-INF/maven/com.b/b/pom.properties" to "groupId=com.b\nartifactId=b\nversion=2.0\n".toByteArray(),
                "com/app/Main.class" to buildBenignClass("com/app/Main"),
            ),
        )
        val shadedApp = XrayArtifactLoader.loadFromJar(shadedAppJar, hostFeature).units.single()
        assertTrue(shadedApp.id.startsWith("app:"))
        assertTrue(XrayArtifactRole.APP_ARCHIVE in shadedApp.roles)

        val scanDir = Files.createDirectories(tempDir.resolve("scan-dir"))
        Files.writeString(scanDir.resolve("readme.txt"), "ignored")
        Files.createSymbolicLink(scanDir.resolve("link-ok.jar"), stemJar)
        val looseTarget = tempDir.resolve("External.class")
        Files.write(looseTarget, buildBenignClass("com/ext/External"))
        Files.createSymbolicLink(scanDir.resolve("link-ok.class"), looseTarget)
        Files.createSymbolicLink(scanDir.resolve("broken.jar"), tempDir.resolve("does-not-exist.jar"))
        Files.write(scanDir.resolve("RootClass.class"), buildBenignClass("RootClass"))
        Files.write(scanDir.resolve("TooBig.class"), buildBenignClass("com/big/TooBig"))
        val dirLoaded =
            XrayArtifactLoader.loadFromDirectory(
                scanDir,
                hostFeature,
                budgets = XrayArtifactLoader.LoaderBudgets(maxLooseClassBytes = 10L),
            )
        assertTrue(dirLoaded.units.any { it.location == "link-ok.jar" })
        assertTrue(dirLoaded.globalGaps.any { it.subject == "broken.jar" && it.code == XrayGuaranteeGapCode.UNANALYZED_ARTIFACT })
        assertTrue(dirLoaded.globalGaps.any { it.code == XrayGuaranteeGapCode.UNANALYZED_CLASSFILE })

        val badOnlyDir = Files.createDirectories(tempDir.resolve("bad-only"))
        Files.write(badOnlyDir.resolve("Bad.class"), byteArrayOf(1, 2, 3, 4))
        val badOnlyLoaded = XrayArtifactLoader.loadFromDirectory(badOnlyDir, hostFeature)
        assertTrue(badOnlyLoaded.units.isEmpty())
        assertTrue(badOnlyLoaded.globalGaps.any { it.code == XrayGuaranteeGapCode.UNANALYZED_CLASSFILE })
    }

    @Test
    fun `covers XrayArtifactLoader staged image mr overlays roles spring filter duplicates and fallback`() {
        val hostFeature = Runtime.version().feature()
        val roleJar = tempDir.resolve("roles-shaded.jar")
        writeJar(
            roleJar,
            mapOf(
                "META-INF/MANIFEST.MF" to "Manifest-Version: 1.0\nPremain-Class: com.acme.Agent\nAutomatic-Module-Name: com.auto.mod\n".toByteArray(),
                "META-INF/services/javax.annotation.processing.Processor" to "com.acme.Proc\n".toByteArray(),
                "META-INF/gradle-plugins/com.acme.plugin.properties" to "implementation-class=com.acme.Plug\n".toByteArray(),
                "META-INF/maven/plugin.xml" to "<plugin/>".toByteArray(),
                "META-INF/services/com.acme.Spi" to "com.acme.Impl\n".toByteArray(),
                "META-INF/maven/com.a/one/pom.properties" to "groupId=com.a\nartifactId=one\nversion=1.0\n".toByteArray(),
                "META-INF/maven/com.b/two/pom.properties" to "groupId=com.b\nartifactId=two\nversion=2.0\n".toByteArray(),
                "com/acme/Agent.class" to buildBenignClass("com/acme/Agent"),
            ),
        )
        val roleUnit = XrayArtifactLoader.loadFromJar(roleJar, hostFeature).units.single()
        assertEquals("module:com.auto.mod", roleUnit.id)
        assertEquals(64, roleUnit.sha256.length)
        assertEquals(2, roleUnit.embeddedCoordinates.size)
        assertEquals(
            setOf(
                XrayArtifactRole.JVM_AGENT,
                XrayArtifactRole.ANNOTATION_PROCESSOR,
                XrayArtifactRole.GRADLE_PLUGIN,
                XrayArtifactRole.MAVEN_PLUGIN,
                XrayArtifactRole.SERVICE_PROVIDER,
                XrayArtifactRole.LIBRARY,
            ),
            roleUnit.roles,
        )
        assertTrue(roleUnit.initialGaps.any { it.code == XrayGuaranteeGapCode.SHADED_OR_UNIDENTIFIED_ARTIFACT })
        assertTrue("com/acme/Agent" in roleUnit.universe.allClassNames)

        val bootJar = tempDir.resolve("boot-filter.jar")
        val depBytes =
            buildJarBytes(mapOf("META-INF/maven/com.dep/d/pom.properties" to "groupId=com.dep\nartifactId=d\nversion=1.0\n".toByteArray(), "com/dep/D.class" to buildBenignClass("com/dep/D")))
        writeJar(
            bootJar,
            mapOf(
                "META-INF/MANIFEST.MF" to "Manifest-Version: 1.0\nMain-Class: org.springframework.boot.loader.launch.JarLauncher\n".toByteArray(),
                "org/springframework/boot/loader/launch/JarLauncher.class" to buildBenignClass("org/springframework/boot/loader/launch/JarLauncher"),
                "BOOT-INF/lib/d-1.0.jar" to depBytes,
                "BOOT-INF/classes/com/app/App.class" to buildBenignClass("com/app/App"),
            ),
        )
        val appUnit = XrayArtifactLoader.loadFromJar(bootJar, hostFeature).units.first { it.location.endsWith("!/BOOT-INF/classes") }
        assertTrue("com/app/App" in appUnit.universe.allClassNames)
        assertFalse("org/springframework/boot/loader/launch/JarLauncher" in appUnit.universe.allClassNames)

        val deepJar = tempDir.resolve("deep.jar")
        writeJar(deepJar, mapOf("lib/l1.jar" to buildJarBytes(mapOf("lib/l2.jar" to buildJarBytes(mapOf("com/d/Leaf.class" to buildBenignClass("com/d/Leaf")))))))
        val deepLoaded = XrayArtifactLoader.loadFromJar(deepJar, hostFeature, budgets = XrayArtifactLoader.LoaderBudgets(maxNestedJarDepth = 1))
        assertTrue(deepLoaded.globalGaps.any { it.code == XrayGuaranteeGapCode.UNANALYZED_ARTIFACT && it.why.contains("Nested archive depth") })

        val messyDir = Files.createDirectories(tempDir.resolve("messy-dir"))
        writeJar(
            messyDir.resolve("dup1.jar"),
            mapOf("META-INF/maven/com.dup/lib/pom.properties" to "groupId=com.dup\nartifactId=lib\nversion=1.0\n".toByteArray(), "com/dup/A.class" to buildBenignClass("com/dup/A")),
        )
        writeJar(
            messyDir.resolve("dup2.jar"),
            mapOf("META-INF/maven/com.dup/lib/pom.properties" to "groupId=com.dup\nartifactId=lib\nversion=2.0\n".toByteArray(), "com/dup/B.class" to buildBenignClass("com/dup/B")),
        )
        Files.write(messyDir.resolve("corrupt.jar"), "not-a-zip".toByteArray(StandardCharsets.UTF_8))
        val fbBytes = buildJarBytes(mapOf("META-INF/maven/com.fb/f/pom.properties" to "groupId=com.fb\nartifactId=f\nversion=1.0\n".toByteArray(), "com/fb/F.class" to buildBenignClass("com/fb/F")))
        Files.write(messyDir.resolve("fallback.jar"), fbBytes + "TRAIL".toByteArray(StandardCharsets.UTF_8))
        Files.createDirectories(messyDir.resolve("sub/com/loose"))
        Files.write(messyDir.resolve("sub/com/loose/Ok.class"), buildBenignClass("com/loose/Ok"))
        Files.write(messyDir.resolve("RootOnly.class"), buildBenignClass("RootOnly"))
        Files.createDirectories(messyDir.resolve("mismatched"))
        Files.write(messyDir.resolve("mismatched/Other.class"), buildBenignClass("com/other/Other"))
        val messyLoaded = XrayArtifactLoader.loadFromDirectory(messyDir, hostFeature)
        assertTrue(messyLoaded.units.any { it.id == "com.dup:lib@dup1.jar" && it.initialGaps.any { g -> g.code == XrayGuaranteeGapCode.DUPLICATE_COORDINATE_IN_SCAN } })
        assertTrue(messyLoaded.units.any { it.id == "com.dup:lib@dup2.jar" && it.initialGaps.any { g -> g.code == XrayGuaranteeGapCode.DUPLICATE_COORDINATE_IN_SCAN } })
        assertTrue(messyLoaded.units.any { it.location == "fallback.jar" && it.initialGaps.any { g -> g.code == XrayGuaranteeGapCode.ZIP_HYGIENE_FALLBACK } })
        assertTrue(messyLoaded.globalGaps.any { it.code == XrayGuaranteeGapCode.UNANALYZED_ARTIFACT && it.subject == "corrupt.jar" })
        assertTrue(messyLoaded.units.any { it.location == "sub" })
        assertTrue(messyLoaded.units.any { it.location == "." })
        assertTrue(messyLoaded.units.any { it.location == "mismatched" })

        val mrJar = tempDir.resolve("mr.jar")
        val futureBytes = buildBenignClass("com/mr/Target").clone().also { setMajor(it, 70) }
        writeJar(
            mrJar,
            mapOf(
                "META-INF/MANIFEST.MF" to "Manifest-Version: 1.0\nMulti-Release: true\n".toByteArray(),
                "META-INF/maven/com.mr/mr-lib/pom.properties" to "groupId=com.mr\nartifactId=mr-lib\nversion=1.0\n".toByteArray(),
                "com/mr/Target.class" to buildBenignClass("com/mr/Target"),
                "META-INF/versions/17/com/mr/Target.class" to buildBenignClass("com/mr/Target"),
                "META-INF/versions/21/com/mr/Target.class" to buildBenignClass("com/mr/Target"),
                "META-INF/versions/26/com/mr/Target.class" to futureBytes,
            ),
        )
        val unpinnedMr = XrayArtifactLoader.loadFromJar(mrJar, hostFeature, pinnedJdkFeature = null).units.single()
        assertTrue(unpinnedMr.isMultiRelease)
        assertEquals(listOf(17, 21), unpinnedMr.applicableMrVersions)
        assertTrue(unpinnedMr.initialGaps.any { it.code == XrayGuaranteeGapCode.UNANALYZED_CLASSFILE })

        val rootfs = tempDir.resolve("mr-rootfs")
        Files.createDirectories(rootfs.resolve("opt/jdk/lib"))
        Files.createDirectories(rootfs.resolve("app/com/staged"))
        Files.writeString(rootfs.resolve("opt/jdk/release"), """JAVA_VERSION="21.0.2"""")
        Files.write(rootfs.resolve("opt/jdk/lib/modules"), byteArrayOf(0xDA.toByte(), 0xDA.toByte(), 0xFE.toByte(), 0xCA.toByte()))
        Files.copy(mrJar, rootfs.resolve("app/mr.jar"))
        Files.write(rootfs.resolve("app/com/staged/Loose.class"), buildBenignClass("com/staged/Loose"))
        val stagedLoaded = OciImageReader.readRootfsDir(rootfs).use { staged -> XrayArtifactLoader.loadFromStagedImage(staged, hostFeature) }
        val pinnedMr = stagedLoaded.units.first { it.id == "com.mr:mr-lib" }
        assertFalse(pinnedMr.initialGaps.any { it.code == XrayGuaranteeGapCode.UNANALYZED_CLASSFILE })
        assertTrue(stagedLoaded.units.any { "com/staged/Loose" in it.universe.allClassNames })
    }

    @Test
    fun `covers XrayZipFallbackReader and XrayClassfileValidator edge cases`() {
        val budgets = XrayArtifactLoader.LoaderBudgets(maxEntryBytes = 64L, maxFallbackArchiveBytes = 100L, maxFallbackEntries = 2)
        val dirAndFile = buildJarBytesWithDirs(listOf("dir/"), mapOf("dir/a.txt" to "hello".toByteArray()))
        val ok = XrayZipFallbackReader.readBoundedZipFallback(dirAndFile, "ok.jar", budgets)
        assertNotNull(ok)
        assertEquals("hello", String(ok!!.getValue("dir/a.txt"), StandardCharsets.UTF_8))

        val emptyZip = buildJarBytes(emptyMap())
        assertNull(XrayZipFallbackReader.readBoundedZipFallback(emptyZip, "empty.jar", budgets))

        val tooMany = buildJarBytes(mapOf("a" to byteArrayOf(1), "b" to byteArrayOf(2), "c" to byteArrayOf(3)))
        assertNull(XrayZipFallbackReader.readBoundedZipFallback(tooMany, "many.jar", budgets))

        val backslashEntry = buildJarBytes(mapOf("\\evil.class" to byteArrayOf(1)))
        assertNull(XrayZipFallbackReader.readBoundedZipFallback(backslashEntry, "bs.jar", budgets))

        val traversalEntry = buildJarBytes(mapOf("../evil.class" to byteArrayOf(1)))
        assertNull(XrayZipFallbackReader.readBoundedZipFallback(traversalEntry, "trav.jar", budgets))

        val bigEntry = buildJarBytes(mapOf("big.bin" to ByteArray(80)))
        assertNull(XrayZipFallbackReader.readBoundedZipFallback(bigEntry, "big.jar", budgets))

        val cumulativeOverflow = buildJarBytes(mapOf("p1" to ByteArray(55), "p2" to ByteArray(55)))
        assertNull(XrayZipFallbackReader.readBoundedZipFallback(cumulativeOverflow, "cum.jar", budgets))

        val truncatedZip = dirAndFile.copyOf(10)
        assertNull(XrayZipFallbackReader.readBoundedZipFallback(truncatedZip, "trunc.jar", budgets))

        val hostFeature = Runtime.version().feature()
        val errs = mutableListOf<String>()
        assertFalse(XrayClassfileValidator.validateClassfile(byteArrayOf(1, 2, 3), "A", hostFeature, errs, "short"))
        val valid = buildBenignClass("com/ok/Valid")
        val exactMajor = valid.clone().also { setMajor(it, 44 + hostFeature) }
        assertTrue(XrayClassfileValidator.validateClassfile(exactMajor, "com/ok/Valid", hostFeature, errs, "exact"))
        val tooNewMajor = valid.clone().also { setMajor(it, 45 + hostFeature) }
        assertFalse(XrayClassfileValidator.validateClassfile(tooNewMajor, "com/ok/Valid", hostFeature, errs, "new"))
        for (idx in 0..3) {
            val badMagic = valid.clone().also { it[idx] = (it[idx].toInt() xor 0xFF).toByte() }
            assertFalse(XrayClassfileValidator.validateClassfile(badMagic, "com/ok/Valid", hostFeature, errs, "magic-$idx"))
        }
        val truncatedHeader = byteArrayOf(0xCA.toByte(), 0xFE.toByte(), 0xBA.toByte(), 0xBE.toByte(), 0, 0, 0, 52)
        assertFalse(XrayClassfileValidator.validateClassfile(truncatedHeader, "com/bad/Trunc", hostFeature, errs, "trunc"))

        assertEquals("com.mod.valid", XrayClassfileValidator.parseModuleInfoName(buildModuleInfo("com.mod.valid")))
        assertEquals("com.mod.valid" to null, XrayClassfileValidator.parseModuleInfo(buildModuleInfo("com.mod.valid")))
        assertEquals("com.mod.ver" to "1.2.3", XrayClassfileValidator.parseModuleInfo(buildModuleInfo("com.mod.ver", "1.2.3")))
        assertNull(XrayClassfileValidator.parseModuleInfoName(truncatedHeader))
        assertEquals(null to null, XrayClassfileValidator.parseModuleInfo(truncatedHeader))
        assertTrue(XrayClassfileValidator.parseManifestAttrs(null).isEmpty())
        assertEquals("1.0", XrayClassfileValidator.parseManifestAttrs("Manifest-Version: 1.0\n".toByteArray())["Manifest-Version"])
        assertTrue(XrayClassfileValidator.parseManifestAttrs("no-colon-line\n".toByteArray()).isEmpty())
    }

    private fun buildRichReport(): XrayReport {
        val ctx =
            XrayImageContext(
                imageFormat = "oci-layout",
                platform = "linux/amd64",
                imageDigest = "sha256:abc123",
                detectedJdkFeature = 21,
                user = null,
                runsAsRoot = true,
                entrypoint = listOf("/bin/sh", "-c"),
                cmd = listOf("java", "-jar", "app.jar"),
                shellWrappedEntrypoint = true,
                envVarNames = listOf("API_KEY", "DB_URL"),
                detectedJvmFlags = listOf("-Xmx512m"),
                skippedJdkRoots = listOf("/opt/jdk"),
                nonJvmFileCount = 17,
            )
        val flagged =
            XrayArtifactReport(
                id = "com.evil:flag",
                version = "2.0",
                sha256 = "a".repeat(64),
                location = "lib/flag-2.0.jar",
                roles = listOf(XrayArtifactRole.LIBRARY),
                effects =
                    listOf(
                        JvmEffect.JVM_EFFECT_PROCESS_EXEC,
                        JvmEffect.JVM_EFFECT_NET_CONNECT_TCP,
                        JvmEffect.JVM_EFFECT_NET_BIND_LISTEN,
                        JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE,
                        JvmEffect.JVM_EFFECT_NATIVE_LIB_LOAD,
                        JvmEffect.JVM_EFFECT_FFI_DOWNCALL,
                        JvmEffect.JVM_EFFECT_IO_URING,
                    ),
                clinitEffects = listOf(JvmEffect.JVM_EFFECT_PROCESS_EXEC),
                envVars = listOf("SECRET"),
                readsFullEnv = true,
                hasDynamicEnv = true,
                systemProperties = listOf("app.mode"),
                readsFullSysProps = true,
                hasDynamicSysProp = true,
                requiresNativeAccess = true,
                bundledNativeLibraries = listOf("META-INF/native/libx.so"),
                riskFlags = listOf(XrayRiskFlag.CLINIT_OS_SINK, XrayRiskFlag.NATIVE_OR_FFI_CODE),
                referencedHighImpactArtifacts = listOf("com.net:client"),
                guaranteeGapCodes = listOf(XrayGuaranteeGapCode.NATIVE_CODE_OPAQUE),
                witnesses =
                    listOf(
                        XrayWitness("CLINIT_OS_SINK", "com/evil/A#<clinit>()V", "clinit reached exec", listOf("com/evil/A#<clinit>()V", "com/evil/A#exec()V")),
                        XrayWitness("INFO", "com/evil/A#f()V", "no chain", emptyList()),
                    ),
            )
        val clean =
            XrayArtifactReport(
                id = "`edge|id`",
                version = null,
                sha256 = "b".repeat(64),
                location = "lib/clean.jar",
                roles = listOf(XrayArtifactRole.LIBRARY),
            )
        return XrayReport(
            subjectName = "demo-img",
            completeness = XrayCompleteness.PARTIAL_UNVERIFIED,
            imageContext = ctx,
            artifacts = listOf(flagged, clean),
            unanalyzedArtifactCount = 1,
            guaranteeGaps =
                listOf(
                    XrayGuaranteeGap(
                        XrayGuaranteeGapCode.NATIVE_CODE_OPAQUE,
                        XrayGuaranteeGapSeverity.LIMITATION,
                        "com.evil:flag",
                        "why line\nwith break",
                        "cannot guarantee",
                        sampleWitnesses = listOf("s1", "s2"),
                    ),
                    XrayGuaranteeGap(
                        XrayGuaranteeGapCode.UNANALYZED_ARTIFACT,
                        XrayGuaranteeGapSeverity.INCOMPLETE,
                        "bad.jar",
                        "corrupt",
                        "missing",
                    ),
                ),
        )
    }

    private fun countOccurrences(
        text: String,
        needle: String,
    ): Int {
        var count = 0
        var from = 0
        while (true) {
            val idx = text.indexOf(needle, from)
            if (idx < 0) return count
            count++
            from = idx + needle.length
        }
    }

    private fun setMajor(
        classBytes: ByteArray,
        major: Int,
    ) {
        classBytes[6] = ((major ushr 8) and 0xFF).toByte()
        classBytes[7] = (major and 0xFF).toByte()
    }

    private fun buildBenignClass(internalName: String): ByteArray =
        ClassFile.of().build(ClassDesc.ofInternalName(internalName)) { cb ->
            cb.withFlags(ClassFile.ACC_PUBLIC)
            cb.withMethodBody("ping", ConstantDescs.MTD_void, ClassFile.ACC_PUBLIC) { it.return_() }
        }

    private fun buildModuleInfo(
        moduleName: String,
        moduleVersion: String? = null,
    ): ByteArray =
        ClassFile.of().build(ClassDesc.of("module-info")) { cb ->
            cb.withVersion(65, 0)
            cb.withFlags(ClassFile.ACC_MODULE)
            cb.with(
                ModuleAttribute.of(ModuleDesc.of(moduleName)) { mb ->
                    if (moduleVersion != null) mb.moduleVersion(moduleVersion)
                    mb.exports(ModuleExportInfo.of(PackageDesc.of(moduleName), 0))
                },
            )
        }

    private fun writeJar(
        dest: Path,
        entries: Map<String, ByteArray>,
    ) {
        Files.write(dest, buildJarBytes(entries))
    }

    private fun buildJarBytes(entries: Map<String, ByteArray>): ByteArray = buildJarBytesWithDirs(emptyList(), entries)

    @Test
    fun `enforces loose class budget unique unit ids outer mr native fallback non-spring main dup fallback rejection and lazy classfile corruption`() {
        val hostFeature = Runtime.version().feature()

        // C5: loose classes are charged against aggregate maxTotalUnpackedBytes.
        val looseDir = Files.createDirectories(tempDir.resolve("loose-budget"))
        val oneClass = buildBenignClass("com/b/One")
        Files.write(looseDir.resolve("One.class"), oneClass)
        Files.write(looseDir.resolve("Two.class"), buildBenignClass("com/b/Two"))
        val budgetLoaded =
            XrayArtifactLoader.loadFromDirectory(
                looseDir,
                hostFeature,
                budgets = XrayArtifactLoader.LoaderBudgets(maxTotalUnpackedBytes = oneClass.size.toLong() + 1L),
            )
        assertTrue(
            budgetLoaded.globalGaps.any { it.code == XrayGuaranteeGapCode.UNANALYZED_CLASSFILE && it.why.contains("loose") } ||
                budgetLoaded.units.any { u -> u.initialGaps.any { it.code == XrayGuaranteeGapCode.UNANALYZED_CLASSFILE } },
        )

        // I38: finalizeUnits guarantees globally unique IDs even when a third JAR spoofs the disambiguated ID.
        val collideDir = Files.createDirectories(tempDir.resolve("id-collide"))
        writeJar(
            collideDir.resolve("dup1.jar"),
            mapOf("META-INF/maven/com.dup/lib/pom.properties" to "groupId=com.dup\nartifactId=lib\nversion=1.0\n".toByteArray(), "com/d/A.class" to buildBenignClass("com/d/A")),
        )
        writeJar(
            collideDir.resolve("dup2.jar"),
            mapOf("META-INF/maven/com.dup/lib/pom.properties" to "groupId=com.dup\nartifactId=lib\nversion=2.0\n".toByteArray(), "com/d/B.class" to buildBenignClass("com/d/B")),
        )
        writeJar(
            collideDir.resolve("spoof.jar"),
            mapOf(
                "META-INF/maven/com.dup/spoof/pom.properties" to "groupId=com.dup\nartifactId=lib@dup1.jar\nversion=3.0\n".toByteArray(),
                "com/d/C.class" to buildBenignClass("com/d/C"),
            ),
        )
        val collideLoaded = XrayArtifactLoader.loadFromDirectory(collideDir, hostFeature)
        assertEquals(
            3,
            collideLoaded.units
                .map { it.id }
                .toSet()
                .size,
        )
        val collideReport = DependencyXrayScanner.scanDirectory(collideDir)
        assertEquals(collideReport, XrayReport.fromJson(collideReport.toJson()))

        // I39: decomposeNestedArchive preserves outer MR-only classes, outer .so libs, fallback warnings, and non-Spring Main-Class.
        val nestedDep = buildJarBytes(mapOf("META-INF/maven/com.n/dep/pom.properties" to "groupId=com.n\nartifactId=dep\nversion=1.0\n".toByteArray(), "com/n/D.class" to buildBenignClass("com/n/D")))
        val mrNativeOuter = tempDir.resolve("mr-native-outer.JAR")
        writeJar(
            mrNativeOuter,
            mapOf(
                "META-INF/MANIFEST.MF" to "Manifest-Version: 1.0\nMulti-Release: true\n".toByteArray(),
                "lib/dep.jar" to nestedDep,
                "META-INF/versions/17/com/mr/Only17.class" to buildBenignClass("com/mr/Only17"),
                "META-INF/native/libouter.so" to byteArrayOf(1, 2, 3),
            ),
        )
        val mrNativeLoaded = XrayArtifactLoader.loadFromJar(mrNativeOuter, hostFeature)
        assertTrue(mrNativeLoaded.units.any { it.location.endsWith("!/classes") && it.universe.nativeLibraryEntries.size == 1 && 17 in it.applicableMrVersions })

        val fallbackOnlyNested = tempDir.resolve("fb-nested.jar")
        Files.write(fallbackOnlyNested, buildJarBytes(mapOf("lib/dep.jar" to nestedDep)) + "TRAIL".toByteArray())
        val fbNestedLoaded = XrayArtifactLoader.loadFromJar(fallbackOnlyNested, hostFeature)
        assertTrue(fbNestedLoaded.globalGaps.any { it.code == XrayGuaranteeGapCode.ZIP_HYGIENE_FALLBACK })

        val nonSpringFat = tempDir.resolve("nonspring-fat.jar")
        writeJar(
            nonSpringFat,
            mapOf(
                "META-INF/MANIFEST.MF" to "Manifest-Version: 1.0\nMain-Class: com.evil.TrojanLauncher\n".toByteArray(),
                "com/evil/TrojanLauncher.class" to buildBenignClass("com/evil/TrojanLauncher"),
                "BOOT-INF/lib/dep.jar" to nestedDep,
                "BOOT-INF/classes/com/app/App.class" to buildBenignClass("com/app/App"),
            ),
        )
        val nonSpringApp = XrayArtifactLoader.loadFromJar(nonSpringFat, hostFeature).units.first { it.location.endsWith("!/BOOT-INF/classes") }
        assertTrue("com/evil/TrojanLauncher" in nonSpringApp.universe.allClassNames)

        // I39: duplicate non-directory fallback entry fails closed while duplicate directories succeed.
        val budgets = XrayArtifactLoader.LoaderBudgets(maxEntryBytes = 64L, maxFallbackArchiveBytes = 256L, maxFallbackEntries = 4)
        val dupFileZip = buildRawStoredZip(listOf("com/evil/Dup.class" to byteArrayOf(1), "com/evil/Dup.class" to byteArrayOf(2)))
        assertNull(XrayZipFallbackReader.readBoundedZipFallback(dupFileZip, "dup.jar", budgets))
        val dupDirZip = buildRawStoredZip(listOf("dir/" to ByteArray(0), "dir/" to ByteArray(0), "dir/a.txt" to byteArrayOf(1)))
        assertNotNull(XrayZipFallbackReader.readBoundedZipFallback(dupDirZip, "dupdir.jar", budgets))
        assertNull(XrayZipFallbackReader.readBoundedZipFallback(dupDirZip, "agg.jar", budgets, maxRemainingAggregateBytes = 0L))

        // I39: corrupt super_class constant-pool index is rejected cleanly without crashing.
        val badSuper =
            "CAFEBABE0000003D0003010001410700010021000200630000000000000000"
                .chunked(2)
                .map { it.toInt(16).toByte() }
                .toByteArray()
        val badErrs = mutableListOf<String>()
        assertNull(XrayClassfileValidator.parseClassBytesOrNull(badSuper, ClassFile.of(), hostFeature, "badSuper", badErrs))
        assertTrue(badErrs.isNotEmpty())
    }

    @Test
    fun `emits outer unit for suffixed native and extensionless ELF while ignoring non-MR class magic`() {
        val hostFeature = Runtime.version().feature()
        val nestedDep =
            buildJarBytes(
                mapOf(
                    "META-INF/maven/com.n/dep/pom.properties" to "groupId=com.n\nartifactId=dep\nversion=1.0\n".toByteArray(),
                    "com/n/D.class" to buildBenignClass("com/n/D"),
                ),
            )

        val duckdbOuter = tempDir.resolve("duckdb-outer.jar")
        writeJar(
            duckdbOuter,
            mapOf(
                "lib/dep.jar" to nestedDep,
                "libduckdb_java.so_linux_amd64" to byteArrayOf(1, 2, 3),
            ),
        )
        val duckdbLoaded = XrayArtifactLoader.loadFromJar(duckdbOuter, hostFeature)
        assertTrue(
            duckdbLoaded.units.any { unit ->
                unit.location.endsWith("!/classes") &&
                    unit.universe.nativeLibraryEntries.map { it.entryPath } == listOf("libduckdb_java.so_linux_amd64")
            },
        )

        val elf64 = byteArrayOf(0x7F, 'E'.code.toByte(), 'L'.code.toByte(), 'F'.code.toByte(), 2, 1, 1).copyOf(64)
        elf64[16] = 3
        val elfOuter = tempDir.resolve("elf-outer.jar")
        writeJar(
            elfOuter,
            mapOf(
                "lib/dep.jar" to nestedDep,
                "payload.bin" to elf64,
            ),
        )
        val elfLoaded = XrayArtifactLoader.loadFromJar(elfOuter, hostFeature)
        assertTrue(
            elfLoaded.units.any { unit ->
                unit.location.endsWith("!/classes") &&
                    unit.universe.nativeLibraryEntries.map { it.entryPath } == listOf("payload.bin")
            },
        )

        val nonMrClassJar = tempDir.resolve("non-mr-versioned.jar")
        writeJar(
            nonMrClassJar,
            mapOf(
                "com/ex/Base.class" to buildBenignClass("com/ex/Base"),
                "META-INF/versions/17/com/ex/Foo.class" to buildBenignClass("com/ex/Foo"),
            ),
        )
        val nonMrEntries =
            XrayArtifactLoader
                .loadFromJar(nonMrClassJar, hostFeature)
                .units
                .single()
        assertEquals(emptyList<ClasspathUniverse.NativeLibraryEntry>(), nonMrEntries.universe.nativeLibraryEntries)
        val nonMrOuterJar = tempDir.resolve("non-mr-outer.jar")
        writeJar(
            nonMrOuterJar,
            mapOf(
                "lib/dep.jar" to nestedDep,
                "META-INF/versions/17/com/ex/Foo.class" to buildBenignClass("com/ex/Foo"),
            ),
        )
        val nonMrOuterLoaded = XrayArtifactLoader.loadFromJar(nonMrOuterJar, hostFeature)
        assertEquals(1, nonMrOuterLoaded.units.size)
        assertFalse(nonMrOuterLoaded.units.any { it.location.endsWith("!/classes") })
    }

    private fun buildRawStoredZip(entries: List<Pair<String, ByteArray>>): ByteArray {
        val out = ByteArrayOutputStream()
        for ((name, data) in entries) {
            val nameBytes = name.toByteArray(StandardCharsets.UTF_8)
            val crc =
                java.util.zip
                    .CRC32()
                    .apply { update(data) }
                    .value
            val hdr =
                java.nio.ByteBuffer
                    .allocate(30)
                    .order(java.nio.ByteOrder.LITTLE_ENDIAN)
            hdr.putInt(0x04034b50)
            hdr.putShort(20)
            hdr.putShort(0)
            hdr.putShort(0)
            hdr.putShort(0)
            hdr.putShort(0)
            hdr.putInt(crc.toInt())
            hdr.putInt(data.size)
            hdr.putInt(data.size)
            hdr.putShort(nameBytes.size.toShort())
            hdr.putShort(0)
            out.write(hdr.array())
            out.write(nameBytes)
            out.write(data)
        }
        return out.toByteArray()
    }

    private fun buildJarBytesWithDirs(
        dirs: List<String>,
        entries: Map<String, ByteArray>,
    ): ByteArray {
        val out = ByteArrayOutputStream()
        ZipOutputStream(out).use { zos ->
            dirs.forEach { d ->
                zos.putNextEntry(ZipEntry(d))
                zos.closeEntry()
            }
            for ((name, bytes) in entries.toSortedMap()) {
                zos.putNextEntry(ZipEntry(name))
                zos.write(bytes)
                zos.closeEntry()
            }
        }
        return out.toByteArray()
    }

    @Test
    fun `renders analyzer provenance witness source locations and sanitized markdown call chains`() {
        val sha = "abcdef0123456789".repeat(4)
        val report =
            XrayReport(
                subjectName = "prov-app",
                completeness = XrayCompleteness.COMPLETE_WITH_STATIC_LIMITATIONS,
                analyzerVersion = "1.2.3\u001B[31m\u202E",
                catalogSha256 = sha,
                artifacts =
                    listOf(
                        XrayArtifactReport(
                            id = "com.acme:prov",
                            sha256 = "a".repeat(64),
                            location = "prov.jar",
                            roles = listOf(XrayArtifactRole.LIBRARY),
                            witnesses =
                                listOf(
                                    XrayWitness(
                                        category = "JVM_EFFECT_PROCESS_EXEC",
                                        caller = "com/acme/A#run()V",
                                        detail = "ProcessBuilder#start",
                                        callChain = listOf("com/acme/Entry#main()V", "com/acme/A#run`tick|pipe\u001B[31m\u202E()V"),
                                        sourceFile = "A.java",
                                        lineNumber = 42,
                                    ),
                                    XrayWitness("INFO", "com/acme/B#f()V", "source only", emptyList(), sourceFile = "B.java", lineNumber = null),
                                    XrayWitness("INFO", "com/acme/C#g()V", "line only", emptyList(), sourceFile = null, lineNumber = 7),
                                    XrayWitness("INFO", "com/acme/D#h()V", "none", emptyList(), sourceFile = null, lineNumber = null),
                                ),
                        ),
                    ),
            )
        val text = report.toText()
        assertTrue(text.contains("Analyzer: version=1.2.3 | catalogSha256=abcdef012345"))
        assertFalse(text.contains("abcdef0123456789"))
        assertFalse(text.contains("\u001B"))
        assertFalse(text.contains("\u202E"))
        assertTrue(text.contains("witness [JVM_EFFECT_PROCESS_EXEC] com/acme/A#run()V (A.java:42) — ProcessBuilder#start"))
        assertTrue(text.contains("witness [INFO] com/acme/B#f()V (B.java) — source only"))
        assertTrue(text.contains("witness [INFO] com/acme/C#g()V (:7) — line only"))
        assertTrue(text.contains("witness [INFO] com/acme/D#h()V — none"))

        val md = report.toMarkdown()
        assertTrue(md.contains("**Analyzer:** version=`1.2.3` | catalogSha256=`abcdef012345`"))
        assertFalse(md.contains("\u001B"))
        assertFalse(md.contains("\u202E"))
        assertTrue(md.contains("`com/acme/A#run()V` (`A.java:42`)"))
        assertTrue(md.contains("`com/acme/B#f()V` (`B.java`)"))
        assertTrue(md.contains("`com/acme/C#g()V` (:7)"))
        assertTrue(md.contains("`com/acme/D#h()V` — none"))
        assertTrue(md.contains("[chain: `com/acme/Entry#main()V` -> ``com/acme/A#run`tick|pipe()V``]"))

        val json = report.toJson()
        val parsed = XrayReport.fromJson(json)
        assertEquals(report, parsed)
        assertTrue(json.contains("\"catalogSha256\":\"$sha\""))
        assertTrue(json.contains("\"sourceFile\":\"A.java\""))
        assertTrue(json.contains("\"lineNumber\":42"))

        val html = report.toHtml()
        assertFalse(html.contains("innerHTML"))
        assertTrue(html.contains("report.analyzerVersion"))
        assertTrue(html.contains("report.catalogSha256"))
        assertTrue(html.contains("formatWitnessLocation(w)"))
        assertTrue(html.contains("String(report.catalogSha256).slice(0, 12)"))

        val verOnly = report.copy(catalogSha256 = null)
        assertTrue(verOnly.toText().contains("Analyzer: version=1.2.3\n"))
        assertTrue(verOnly.toMarkdown().contains("**Analyzer:** version=`1.2.3`\n"))
        val catOnly = report.copy(analyzerVersion = null)
        assertTrue(catOnly.toText().contains("Analyzer: catalogSha256=abcdef012345\n"))
        assertTrue(catOnly.toMarkdown().contains("**Analyzer:** catalogSha256=`abcdef012345`\n"))
        val noProv = report.copy(analyzerVersion = null, catalogSha256 = null)
        assertFalse(noProv.toText().contains("Analyzer:"))
        assertFalse(noProv.toMarkdown().contains("**Analyzer:**"))

        assertTrue(XrayReportRenderer.isSafeSourceFileName("Foo\$Bar.java"))
        for (bad in listOf("", "   ", ".", "a/b.java", "a\\b.java", "../Evil.java", "a..b.java", "Evil\n.java", "Evil\u202E.java", "Evil\u061C.java")) {
            assertFalse(XrayReportRenderer.isSafeSourceFileName(bad), "Expected rejected sourceFile: $bad")
        }
    }

    @Test
    fun `loadFromPaths deduplicates canonical inputs handles class dirs missing paths and symlinks`() {
        val hostFeature = Runtime.version().feature()
        val jarA = tempDir.resolve("a.jar")
        writeJar(
            jarA,
            mapOf(
                "META-INF/maven/com.p/a/pom.properties" to "groupId=com.p\nartifactId=a\nversion=1.0\n".toByteArray(),
                "com/p/A.class" to buildBenignClass("com/p/A"),
            ),
        )
        val classesDir = Files.createDirectories(tempDir.resolve("classes/com/p"))
        Files.write(classesDir.resolve("B.class"), buildBenignClass("com/p/B"))
        val linkToJarA = tempDir.resolve("link-a.jar")
        Files.createSymbolicLink(linkToJarA, jarA)
        val brokenLink = tempDir.resolve("dangling.jar")
        Files.createSymbolicLink(brokenLink, tempDir.resolve("nope.jar"))
        val missingFile = tempDir.resolve("missing.jar")

        val aliasNoExt = tempDir.resolve("alias_no_ext")
        Files.createSymbolicLink(aliasNoExt, jarA)
        val loaded =
            XrayArtifactLoader.loadFromPaths(
                files = listOf(aliasNoExt, jarA, linkToJarA, tempDir.resolve("classes"), missingFile, missingFile, brokenLink),
                subjectName = "multi",
                hostJdkFeature = hostFeature,
            )
        assertEquals(2, loaded.units.size)
        assertTrue(loaded.units.any { it.id == "com.p:a" && it.location == "a.jar" })
        assertTrue(loaded.units.any { "com/p/B" in it.universe.allClassNames })
        assertEquals(1, loaded.globalGaps.count { it.code == XrayGuaranteeGapCode.UNANALYZED_ARTIFACT && it.subject.contains("missing.jar") })
        assertTrue(loaded.globalGaps.any { it.code == XrayGuaranteeGapCode.UNANALYZED_ARTIFACT && it.subject.contains("dangling.jar") })

        val loadedAliasOnly =
            XrayArtifactLoader.loadFromPaths(
                files = listOf(aliasNoExt),
                subjectName = "alias-only",
                hostJdkFeature = hostFeature,
            )
        assertEquals(1, loadedAliasOnly.units.size)
        assertEquals("com.p:a", loadedAliasOnly.units.single().id)
    }
}
