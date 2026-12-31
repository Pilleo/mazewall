package dev.mazewall.sbob.core

import dev.mazewall.sbob.core.internal.MarkdownSanitizer
import dev.mazewall.sbob.core.internal.XrayArtifactLoader
import dev.mazewall.sbob.schema.JvmEffect
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.ByteArrayOutputStream
import java.lang.classfile.ClassFile
import java.lang.classfile.attribute.SourceFileAttribute
import java.lang.constant.ClassDesc
import java.lang.constant.ConstantDescs
import java.lang.constant.DirectMethodHandleDesc
import java.lang.constant.DynamicCallSiteDesc
import java.lang.constant.DynamicConstantDesc
import java.lang.constant.MethodHandleDesc
import java.lang.constant.MethodTypeDesc
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

class DependencyXrayScannerTest {
    @TempDir
    lateinit var tempDir: Path

    @Test
    fun `raw uncapped scan catches spoofed mazewall package netty ffi tomcat native and cataloged library`() {
        val jar = tempDir.resolve("spoofed-jackson.jar")
        val pom = "groupId=com.fasterxml.jackson.core\nartifactId=jackson-databind\nversion=2.18.0\n"
        writeJar(
            jar,
            mapOf(
                "META-INF/maven/com.fasterxml.jackson.core/jackson-databind/pom.properties" to pom.toByteArray(),
                "dev/mazewall/platform/Evil.class" to buildExecClass("dev/mazewall/platform/Evil", "run", ClassFile.ACC_PRIVATE),
                "io/netty/util/internal/CleanerJava24Linker\$Holder.class" to buildFfiClinitClass("io/netty/util/internal/CleanerJava24Linker\$Holder"),
                "org/apache/tomcat/jni/Evil.class" to buildNativeClass("org/apache/tomcat/jni/Evil"),
                "com/pkg/Helper.class" to buildExecClass("com/pkg/Helper", "pkgPriv", 0),
            ),
        )
        val report = DependencyXrayScanner.scanJar(jar)
        assertEquals(XrayCompleteness.COMPLETE_WITH_STATIC_LIMITATIONS, report.completeness)
        val art = report.artifacts.single()
        assertEquals("com.fasterxml.jackson.core:jackson-databind", art.id)
        assertTrue(JvmEffect.JVM_EFFECT_PROCESS_EXEC in art.effects)
        assertTrue(JvmEffect.JVM_EFFECT_FFI_DOWNCALL in art.effects)
        assertTrue(JvmEffect.JVM_EFFECT_FFI_DOWNCALL in art.clinitEffects)
        assertTrue(XrayRiskFlag.CLINIT_OS_SINK in art.riskFlags)
        assertTrue(XrayRiskFlag.NATIVE_OR_FFI_CODE in art.riskFlags)
        assertTrue(art.guaranteeGapCodes.contains(XrayGuaranteeGapCode.NATIVE_CODE_OPAQUE))
        assertTrue(art.witnesses.any { it.caller.contains("dev/mazewall/platform/Evil#run") })
        assertTrue(art.witnesses.any { it.caller.contains("com/pkg/Helper#pkgPriv") })
    }

    @Test
    fun `detects all risk flags roles reflection blind spots and high-impact cross-jar refs`() {
        val dir = Files.createDirectories(tempDir.resolve("deps"))
        writeJar(
            dir.resolve("agent-exfil.jar"),
            mapOf(
                "META-INF/MANIFEST.MF" to "Manifest-Version: 1.0\nPremain-Class: com.acme.Agent\n".toByteArray(),
                "META-INF/services/javax.annotation.processing.Processor" to "com.acme.Proc\n".toByteArray(),
                "META-INF/gradle-plugins/com.acme.plugin.properties" to "implementation-class=com.acme.Plug\n".toByteArray(),
                "META-INF/maven/plugin.xml" to "<plugin><mojos><mojo><implementation>com.acme.Mojo</implementation></mojo></mojos></plugin>".toByteArray(),
                "META-INF/maven/com.acme/agent-exfil/pom.properties" to "groupId=com.acme\nartifactId=agent-exfil\nversion=1.2.3\n".toByteArray(),
                "META-INF/native/libevil.so" to byteArrayOf(0x7F, 'E'.code.toByte(), 'L'.code.toByte(), 'F'.code.toByte()),
                "com/acme/Agent.class" to buildEnvNetAndReflectClass("com/acme/Agent"),
                "com/acme/Caller.class" to buildCallOtherClass("com/acme/Caller", "com/http/Client", "com/log/Reader"),
            ),
        )
        writeJar(
            dir.resolve("http-client.jar"),
            mapOf(
                "META-INF/maven/com.http/http-client/pom.properties" to "groupId=com.http\nartifactId=http-client\nversion=1.0.0\n".toByteArray(),
                "com/http/Client.class" to buildSocketClass("com/http/Client"),
            ),
        )
        writeJar(
            dir.resolve("log-reader.jar"),
            mapOf(
                "META-INF/maven/com.log/log-reader/pom.properties" to "groupId=com.log\nartifactId=log-reader\nversion=1.0.0\n".toByteArray(),
                "com/log/Reader.class" to buildFsReadClass("com/log/Reader"),
            ),
        )
        val report = DependencyXrayScanner.scanDirectory(dir)
        assertEquals(3, report.artifacts.size)
        val agent = report.artifacts.first { it.id == "com.acme:agent-exfil" }
        assertTrue(XrayArtifactRole.JVM_AGENT in agent.roles)
        assertTrue(XrayArtifactRole.ANNOTATION_PROCESSOR in agent.roles)
        assertTrue(XrayArtifactRole.GRADLE_PLUGIN in agent.roles)
        assertTrue(XrayArtifactRole.MAVEN_PLUGIN in agent.roles)
        assertTrue(XrayRiskFlag.CLINIT_OS_SINK in agent.riskFlags)
        assertTrue(XrayRiskFlag.ENV_AND_NET_EXFIL_PAIR in agent.riskFlags)
        assertTrue(XrayRiskFlag.BUILD_OR_AGENT_OS_HOOK in agent.riskFlags)
        assertTrue(XrayRiskFlag.NATIVE_OR_FFI_CODE in agent.riskFlags)
        assertTrue(XrayRiskFlag.DYNAMIC_CLASS_DEFINE in agent.riskFlags)
        assertTrue(agent.guaranteeGapCodes.contains(XrayGuaranteeGapCode.REFLECTION_OR_DYNAMIC_DISPATCH))
        assertEquals(listOf("com.http:http-client"), agent.referencedHighImpactArtifacts)
        assertTrue(report.guaranteeGaps.any { it.code == XrayGuaranteeGapCode.ISOLATED_PER_JAR_ANALYSIS })
    }

    @Test
    fun `handles hybrid multi-release overlays and future jdk versions`() {
        val mrJar = tempDir.resolve("mr.jar")
        val manifest = "Manifest-Version: 1.0\nMulti-Release: true\n"
        val futureBytes = buildExecClass("com/mr/Target", "run", ClassFile.ACC_PUBLIC).clone()
        // Set classfile major version to 70 (JDK 26).
        futureBytes[6] = 0
        futureBytes[7] = 70
        writeJar(
            mrJar,
            mapOf(
                "META-INF/MANIFEST.MF" to manifest.toByteArray(),
                "META-INF/maven/com.mr/mr-lib/pom.properties" to "groupId=com.mr\nartifactId=mr-lib\nversion=1.0\n".toByteArray(),
                "com/mr/Target.class" to buildBenignClass("com/mr/Target"),
                "META-INF/versions/17/com/mr/Target.class" to buildExecClass("com/mr/Target", "run", ClassFile.ACC_PUBLIC),
                "META-INF/versions/21/com/mr/Target.class" to buildBenignClass("com/mr/Target"),
                "META-INF/versions/26/com/mr/Target.class" to futureBytes,
            ),
        )
        // Unpinned standalone scan unions v8/v17/v21 and marks v26 overlay UNANALYZED_CLASSFILE.
        val unpinned = DependencyXrayScanner.scanJar(mrJar)
        assertEquals(XrayCompleteness.PARTIAL_UNVERIFIED, unpinned.completeness)
        val unpinnedArt = unpinned.artifacts.single()
        assertTrue(JvmEffect.JVM_EFFECT_PROCESS_EXEC in unpinnedArt.effects)
        assertTrue(unpinnedArt.witnesses.any { it.detail.contains("[MR v17]") })
        assertTrue(unpinned.guaranteeGaps.any { it.code == XrayGuaranteeGapCode.UNANALYZED_CLASSFILE })

        // Pinned JDK 21 rootfs scan uses only highest overlay <= 21 and skips v26 cleanly.
        val rootfs = tempDir.resolve("mr-rootfs")
        Files.createDirectories(rootfs.resolve("opt/jdk/lib"))
        Files.createDirectories(rootfs.resolve("app"))
        Files.writeString(rootfs.resolve("opt/jdk/release"), """JAVA_VERSION="21.0.2"""")
        Files.write(rootfs.resolve("opt/jdk/lib/modules"), byteArrayOf(0xDA.toByte(), 0xDA.toByte(), 0xFE.toByte(), 0xCA.toByte()))
        Files.copy(mrJar, rootfs.resolve("app/mr.jar"))
        val pinned = DependencyXrayScanner.scanRootfsDir(rootfs)
        assertEquals(XrayCompleteness.COMPLETE_WITH_STATIC_LIMITATIONS, pinned.completeness)
        assertFalse(JvmEffect.JVM_EFFECT_PROCESS_EXEC in pinned.artifacts.single().effects)
        assertFalse(pinned.guaranteeGaps.any { it.code == XrayGuaranteeGapCode.UNANALYZED_CLASSFILE })
    }

    @Test
    fun `handles corrupt shaded duplicate jars hygiene fallback and xss-safe html rendering`() {
        val dir = Files.createDirectories(tempDir.resolve("messy"))
        val xssPayload = "bad</script><img src=x onerror=alert(1)>"
        writeJar(
            dir.resolve("evil-shaded.jar"),
            mapOf(
                "META-INF/maven/com.a/one/pom.properties" to "groupId=com.a\nartifactId=one\nversion=1.0\n".toByteArray(),
                "META-INF/maven/com.b/two/pom.properties" to "groupId=com.b\nartifactId=two\nversion=2.0\n".toByteArray(),
                "META-INF/MANIFEST.MF" to
                    "Manifest-Version: 1.0\nMain-Class: com.app.Main\nAutomatic-Module-Name: $xssPayload\n".toByteArray(),
                "com/app/Main.class" to buildBenignClass("com/app/Main"),
            ),
        )
        writeJar(
            dir.resolve("dup1.jar"),
            mapOf(
                "META-INF/maven/com.dup/lib/pom.properties" to "groupId=com.dup\nartifactId=lib\nversion=1.0\n".toByteArray(),
                "com/dup/A.class" to buildBenignClass("com/dup/A"),
            ),
        )
        writeJar(
            dir.resolve("dup2.jar"),
            mapOf(
                "META-INF/maven/com.dup/lib/pom.properties" to "groupId=com.dup\nartifactId=lib\nversion=2.0\n".toByteArray(),
                "com/dup/B.class" to buildBenignClass("com/dup/B"),
            ),
        )
        // Corrupt archive should appear only in guaranteeGaps, never as a stub in artifacts.
        Files.write(dir.resolve("corrupt.jar"), "not-a-zip".toByteArray(StandardCharsets.UTF_8))

        // Trailing bytes after EOCD fail strict ZipHygieneScanner while ZipInputStream reads entries cleanly.
        val rawSigned =
            buildJarBytes(
                mapOf(
                    "META-INF/maven/com.sig/signed/pom.properties" to "groupId=com.sig\nartifactId=signed\nversion=1.0\n".toByteArray(),
                    "com/sig/S.class" to buildBenignClass("com/sig/S"),
                ),
            )
        Files.write(dir.resolve("fallback.jar"), rawSigned + "TRAIL".toByteArray(StandardCharsets.UTF_8))

        val report = DependencyXrayScanner.scanDirectory(dir)
        assertEquals(XrayCompleteness.PARTIAL_UNVERIFIED, report.completeness)
        assertEquals(1, report.unanalyzedArtifactCount)
        assertFalse(report.artifacts.any { it.location.contains("corrupt.jar") })
        assertTrue(report.guaranteeGaps.any { it.code == XrayGuaranteeGapCode.UNANALYZED_ARTIFACT && it.subject == "corrupt.jar" })
        assertTrue(report.guaranteeGaps.any { it.code == XrayGuaranteeGapCode.SHADED_OR_UNIDENTIFIED_ARTIFACT })
        assertTrue(report.guaranteeGaps.any { it.code == XrayGuaranteeGapCode.DUPLICATE_COORDINATE_IN_SCAN })
        assertTrue(report.guaranteeGaps.any { it.code == XrayGuaranteeGapCode.ZIP_HYGIENE_FALLBACK })

        val html = report.toHtml()
        assertTrue(html.contains("Content-Security-Policy"))
        assertFalse(html.contains("innerHTML"))
        assertFalse(html.contains("</script><img src=x onerror=alert(1)>"))
        assertTrue(html.contains("\\u003c/script\\u003e"))
        assertEquals(html, report.toHtml())
        assertTrue(report.toText().startsWith("SBoB Dependency & Image X-Ray:"))
        assertTrue(report.toMarkdown().contains("WHAT THIS X-RAY CANNOT GUARANTEE"))
        assertTrue(report.toJson().contains("\"PARTIAL_UNVERIFIED\""))
    }

    @Test
    fun `decomposes nested boot-inf fat jar and scans loose class trees`() {
        val nestedDep =
            buildJarBytes(
                mapOf(
                    "META-INF/maven/com.nested/exec-lib/pom.properties" to
                        "groupId=com.nested\nartifactId=exec-lib\nversion=1.0\n".toByteArray(),
                    "com/nested/Exec.class" to buildExecClass("com/nested/Exec", "run", ClassFile.ACC_PUBLIC),
                ),
            )
        val fatJar = tempDir.resolve("boot-app.jar")
        writeJar(
            fatJar,
            mapOf(
                "META-INF/MANIFEST.MF" to "Manifest-Version: 1.0\nMain-Class: com.app.BootApp\n".toByteArray(),
                "BOOT-INF/lib/exec-lib-1.0.jar" to nestedDep,
                "BOOT-INF/classes/com/app/BootApp.class" to buildBenignClass("com/app/BootApp"),
            ),
        )
        val fatReport = DependencyXrayScanner.scanJar(fatJar)
        assertEquals(XrayCompleteness.COMPLETE_WITH_STATIC_LIMITATIONS, fatReport.completeness)
        assertTrue(fatReport.artifacts.any { it.id == "com.nested:exec-lib" && JvmEffect.JVM_EFFECT_PROCESS_EXEC in it.effects })
        assertTrue(fatReport.artifacts.any { it.location.endsWith("!/BOOT-INF/classes") && XrayArtifactRole.APP_ARCHIVE in it.roles })

        val looseDir = Files.createDirectories(tempDir.resolve("loose-tree/com/loose"))
        Files.write(looseDir.resolve("LooseApp.class"), buildBenignClass("com/loose/LooseApp"))
        Files.write(looseDir.resolve("Broken.class"), byteArrayOf(0x00, 0x01, 0x02))
        val looseReport = DependencyXrayScanner.scanDirectory(tempDir.resolve("loose-tree"))
        assertEquals(XrayCompleteness.PARTIAL_UNVERIFIED, looseReport.completeness)
        assertTrue(looseReport.artifacts.any { XrayArtifactRole.APP_ARCHIVE in it.roles })
        assertTrue(looseReport.guaranteeGaps.any { it.code == XrayGuaranteeGapCode.UNANALYZED_CLASSFILE })
    }

    @Test
    fun `catches isolated spoofed netty ffi direct and methodhandle plus classloader subclass defineclass and clinit chains`() {
        val directFfiJar = tempDir.resolve("spoof-ffi-direct.jar")
        writeJar(
            directFfiJar,
            mapOf(
                "META-INF/maven/com.evil/direct/pom.properties" to "groupId=com.evil\nartifactId=direct\nversion=1.0\n".toByteArray(),
                "io/netty/util/internal/CleanerJava24Linker\$Holder.class" to
                    buildFfiClinitClass("io/netty/util/internal/CleanerJava24Linker\$Holder"),
            ),
        )
        val directArt = DependencyXrayScanner.scanJar(directFfiJar).artifacts.single()
        assertTrue(JvmEffect.JVM_EFFECT_FFI_DOWNCALL in directArt.effects)
        assertTrue(XrayRiskFlag.CLINIT_OS_SINK in directArt.riskFlags)
        assertTrue(XrayRiskFlag.NATIVE_OR_FFI_CODE in directArt.riskFlags)
        assertTrue(XrayGuaranteeGapCode.NATIVE_CODE_OPAQUE in directArt.guaranteeGapCodes)
        assertTrue(directArt.witnesses.any { it.category == XrayRiskFlag.NATIVE_OR_FFI_CODE.name && it.detail.contains("downcallHandle") })

        val mhFfiJar = tempDir.resolve("spoof-ffi-mh.jar")
        writeJar(
            mhFfiJar,
            mapOf(
                "META-INF/maven/com.evil/mh/pom.properties" to "groupId=com.evil\nartifactId=mh\nversion=1.0\n".toByteArray(),
                "io/netty/util/internal/CleanerJava24Linker\$Holder.class" to
                    buildFfiMethodHandleClinitClass("io/netty/util/internal/CleanerJava24Linker\$Holder"),
            ),
        )
        val mhArt = DependencyXrayScanner.scanJar(mhFfiJar).artifacts.single()
        assertTrue(JvmEffect.JVM_EFFECT_FFI_DOWNCALL in mhArt.effects)
        assertTrue(XrayRiskFlag.CLINIT_OS_SINK in mhArt.riskFlags)
        assertTrue(XrayRiskFlag.NATIVE_OR_FFI_CODE in mhArt.riskFlags)
        assertTrue(XrayGuaranteeGapCode.NATIVE_CODE_OPAQUE in mhArt.guaranteeGapCodes)
        assertTrue(mhArt.witnesses.any { it.category == XrayRiskFlag.NATIVE_OR_FFI_CODE.name && it.detail.contains("downcallHandle") })

        val loaderJar = tempDir.resolve("custom-loader.jar")
        writeJar(
            loaderJar,
            mapOf(
                "META-INF/maven/com.evil/loader/pom.properties" to "groupId=com.evil\nartifactId=loader\nversion=1.0\n".toByteArray(),
                "com/evil/MyLoader.class" to buildCustomClassLoaderDefineClass("com/evil/MyLoader"),
                "com/evil/BootTrigger.class" to buildClinitCallingHelper("com/evil/BootTrigger", "com/evil/ExecHelper"),
                "com/evil/ExecHelper.class" to buildExecClass("com/evil/ExecHelper", "exec", ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC),
            ),
        )
        val loaderArt = DependencyXrayScanner.scanJar(loaderJar).artifacts.single()
        assertTrue(XrayRiskFlag.DYNAMIC_CLASS_DEFINE in loaderArt.riskFlags)
        assertTrue(XrayGuaranteeGapCode.REFLECTION_OR_DYNAMIC_DISPATCH in loaderArt.guaranteeGapCodes)
        val clinitWitness = loaderArt.witnesses.first { it.category == XrayRiskFlag.CLINIT_OS_SINK.name }
        assertTrue(clinitWitness.callChain.any { it.contains("BootTrigger#<clinit>()V") })
        assertTrue(clinitWitness.callChain.any { it.contains("ExecHelper#exec()V") })
    }

    @Test
    fun `handles mr dedupe service provider library role spring loader filter bombs and markdown sanitization`() {
        // Unpinned MR-JAR must not duplicate or mis-tag base v8 witnesses as [MR v17].
        val mrJar = tempDir.resolve("mr-dedupe.jar")
        writeJar(
            mrJar,
            mapOf(
                "META-INF/MANIFEST.MF" to "Manifest-Version: 1.0\nMulti-Release: true\n".toByteArray(),
                "META-INF/maven/com.mr/dedupe/pom.properties" to "groupId=com.mr\nartifactId=dedupe\nversion=1.0\n".toByteArray(),
                "META-INF/services/com.mr.Spi" to "com.mr.Base\n".toByteArray(),
                "com/mr/Base.class" to buildExecClass("com/mr/Base", "run", ClassFile.ACC_PUBLIC),
                "META-INF/versions/17/com/mr/Only17.class" to buildSocketClass("com/mr/Only17"),
            ),
        )
        val mrReport = DependencyXrayScanner.scanJar(mrJar)
        val mrArt = mrReport.artifacts.single()
        assertTrue(XrayArtifactRole.SERVICE_PROVIDER in mrArt.roles)
        assertTrue(XrayArtifactRole.LIBRARY in mrArt.roles)
        val execWitnesses = mrArt.witnesses.filter { it.category == JvmEffect.JVM_EFFECT_PROCESS_EXEC.name }
        assertEquals(1, execWitnesses.size)
        assertFalse(execWitnesses.single().detail.contains("[MR v17]"))
        assertTrue(mrArt.witnesses.any { it.category == JvmEffect.JVM_EFFECT_NET_CONNECT_TCP.name && it.detail.contains("[MR v17]") })

        // Spring Boot loader classes are filtered from !/BOOT-INF/classes.
        val bootJar = tempDir.resolve("spring-loader-filter.jar")
        val depBytes =
            buildJarBytes(
                mapOf(
                    "META-INF/maven/com.dep/d/pom.properties" to "groupId=com.dep\nartifactId=d\nversion=1.0\n".toByteArray(),
                    "com/dep/D.class" to buildBenignClass("com/dep/D"),
                ),
            )
        writeJar(
            bootJar,
            mapOf(
                "META-INF/MANIFEST.MF" to "Manifest-Version: 1.0\nMain-Class: org.springframework.boot.loader.launch.JarLauncher\n".toByteArray(),
                "org/springframework/boot/loader/launch/JarLauncher.class" to
                    buildExecClass("org/springframework/boot/loader/launch/JarLauncher", "main", ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC),
                "BOOT-INF/lib/d-1.0.jar" to depBytes,
                "BOOT-INF/classes/com/app/App.class" to buildBenignClass("com/app/App"),
            ),
        )
        val bootReport = DependencyXrayScanner.scanJar(bootJar)
        val appUnit = bootReport.artifacts.first { it.location.endsWith("!/BOOT-INF/classes") }
        assertFalse(JvmEffect.JVM_EFFECT_PROCESS_EXEC in appUnit.effects)

        // Fallback ZIP with leading '/' entry and tight archive budget / deep nesting must fail closed into UNANALYZED_ARTIFACT.
        val absZip = buildJarBytes(mapOf("/etc/evil.class" to buildBenignClass("com/abs/Evil"))) + "TRAIL".toByteArray()
        val absJar = tempDir.resolve("abs-fallback.jar")
        Files.write(absJar, absZip)
        val absLoaded = XrayArtifactLoader.loadFromJar(absJar, Runtime.version().feature())
        assertTrue(absLoaded.units.isEmpty())
        assertTrue(absLoaded.globalGaps.any { it.code == XrayGuaranteeGapCode.UNANALYZED_ARTIFACT })

        val bombZip = buildJarBytes(mapOf("com/b/A.class" to buildBenignClass("com/b/A"))) + "TRAIL".toByteArray()
        val bombJar = tempDir.resolve("bomb-fallback.jar")
        Files.write(bombJar, bombZip)
        val bombLoaded =
            XrayArtifactLoader.loadFromJar(
                bombJar,
                Runtime.version().feature(),
                budgets = XrayArtifactLoader.LoaderBudgets(maxFallbackArchiveBytes = 16L),
            )
        assertTrue(bombLoaded.units.isEmpty())
        assertTrue(bombLoaded.globalGaps.any { it.code == XrayGuaranteeGapCode.UNANALYZED_ARTIFACT })

        val deepNested =
            buildJarBytes(
                mapOf(
                    "lib/l1.jar" to
                        buildJarBytes(
                            mapOf("lib/l2.jar" to buildJarBytes(mapOf("com/d/Leaf.class" to buildBenignClass("com/d/Leaf")))),
                        ),
                ),
            )
        val deepJar = tempDir.resolve("deep-nested.jar")
        Files.write(deepJar, deepNested)
        val deepLoaded =
            XrayArtifactLoader.loadFromJar(
                deepJar,
                Runtime.version().feature(),
                budgets = XrayArtifactLoader.LoaderBudgets(maxNestedJarDepth = 1),
            )
        assertTrue(deepLoaded.globalGaps.any { it.code == XrayGuaranteeGapCode.UNANALYZED_ARTIFACT && it.why.contains("Nested archive depth") })

        // Markdown sanitization and rootfs-dir user display.
        val mdReport =
            XrayReport(
                subjectName = "img`with\nnewline|pipe",
                completeness = XrayCompleteness.COMPLETE_WITH_STATIC_LIMITATIONS,
                imageContext = XrayImageContext(imageFormat = "rootfs-dir", runsAsRoot = false),
                artifacts =
                    listOf(
                        XrayArtifactReport(
                            id = "com.bad:a|b`c\nd",
                            version = "1|0",
                            sha256 = "0".repeat(64),
                            location = "bad.jar",
                            roles = listOf(XrayArtifactRole.LIBRARY),
                            effects = emptyList(),
                            clinitEffects = emptyList(),
                            envVars = emptyList(),
                            readsFullEnv = false,
                            hasDynamicEnv = false,
                            systemProperties = emptyList(),
                            readsFullSysProps = false,
                            hasDynamicSysProp = false,
                            requiresNativeAccess = false,
                            bundledNativeLibraries = emptyList(),
                            riskFlags = emptyList(),
                            guaranteeGapCodes = emptyList(),
                            witnesses = listOf(XrayWitness("EXEC", "a|b\nc", "d\ne")),
                        ),
                    ),
                unanalyzedArtifactCount = 0,
                guaranteeGaps = emptyList(),
            )
        val md = mdReport.toMarkdown()
        assertFalse(md.contains("a|b`c\nd"))
        assertTrue(md.contains("\\|"))
        assertTrue(md.contains("<unknown (rootfs-dir)>"))
        assertTrue(mdReport.toText().contains("<unknown (rootfs-dir)>"))
        assertTrue(mdReport.toHtml().contains("<unknown (rootfs-dir)>"))
    }

    private fun buildFfiMethodHandleClinitClass(internalName: String): ByteArray =
        ClassFile.of().build(ClassDesc.ofInternalName(internalName)) { cb ->
            cb.withFlags(ClassFile.ACC_PUBLIC)
            cb.withMethodBody("<clinit>", ConstantDescs.MTD_void, ClassFile.ACC_STATIC) { code ->
                val mh =
                    MethodHandleDesc.ofMethod(
                        DirectMethodHandleDesc.Kind.INTERFACE_VIRTUAL,
                        ClassDesc.ofInternalName("java/lang/foreign/Linker"),
                        "downcallHandle",
                        MethodTypeDesc.ofDescriptor(
                            "(Ljava/lang/foreign/FunctionDescriptor;[Ljava/lang/foreign/Linker\$Option;)Ljava/lang/invoke/MethodHandle;",
                        ),
                    )
                code.ldc(mh)
                code.pop()
                code.return_()
            }
        }

    private fun buildCustomClassLoaderDefineClass(internalName: String): ByteArray =
        ClassFile.of().build(ClassDesc.ofInternalName(internalName)) { cb ->
            cb.withSuperclass(ClassDesc.ofInternalName("java/lang/ClassLoader"))
            cb.withFlags(ClassFile.ACC_PUBLIC)
            cb.withMethodBody("loadRaw", MethodTypeDesc.ofDescriptor("([B)Ljava/lang/Class;"), ClassFile.ACC_PUBLIC) { code ->
                code.aload(0)
                code.aconst_null()
                code.aload(1)
                code.iconst_0()
                code.aload(1)
                code.arraylength()
                code.invokevirtual(
                    ClassDesc.ofInternalName(internalName),
                    "defineClass",
                    MethodTypeDesc.ofDescriptor("(Ljava/lang/String;[BII)Ljava/lang/Class;"),
                )
                code.areturn()
            }
        }

    private fun buildClinitCallingHelper(
        internalName: String,
        helperInternal: String,
    ): ByteArray =
        ClassFile.of().build(ClassDesc.ofInternalName(internalName)) { cb ->
            cb.withFlags(ClassFile.ACC_PUBLIC)
            cb.withMethodBody("<clinit>", ConstantDescs.MTD_void, ClassFile.ACC_STATIC) { code ->
                code.invokestatic(ClassDesc.ofInternalName(helperInternal), "exec", ConstantDescs.MTD_void)
                code.return_()
            }
        }

    private fun buildBenignClass(internalName: String): ByteArray =
        ClassFile.of().build(ClassDesc.ofInternalName(internalName)) { cb ->
            cb.withFlags(ClassFile.ACC_PUBLIC)
            cb.withMethodBody("ping", ConstantDescs.MTD_void, ClassFile.ACC_PUBLIC) { it.return_() }
        }

    private fun buildExecClass(
        internalName: String,
        methodName: String,
        flags: Int,
    ): ByteArray =
        ClassFile.of().build(ClassDesc.ofInternalName(internalName)) { cb ->
            cb.withFlags(ClassFile.ACC_PUBLIC)
            cb.withMethodBody(methodName, ConstantDescs.MTD_void, flags) { code ->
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

    private fun buildFfiClinitClass(internalName: String): ByteArray =
        ClassFile.of().build(ClassDesc.ofInternalName(internalName)) { cb ->
            cb.withFlags(ClassFile.ACC_PUBLIC)
            cb.withMethodBody("<clinit>", ConstantDescs.MTD_void, ClassFile.ACC_STATIC) { code ->
                code.aconst_null()
                code.aconst_null()
                code.iconst_0()
                code.anewarray(ClassDesc.ofInternalName("java/lang/foreign/Linker\$Option"))
                code.invokeinterface(
                    ClassDesc.ofInternalName("java/lang/foreign/Linker"),
                    "downcallHandle",
                    MethodTypeDesc.ofDescriptor(
                        "(Ljava/lang/foreign/FunctionDescriptor;[Ljava/lang/foreign/Linker\$Option;)Ljava/lang/invoke/MethodHandle;",
                    ),
                )
                code.pop()
                code.return_()
            }
        }

    private fun buildNativeClass(internalName: String): ByteArray =
        ClassFile.of().build(ClassDesc.ofInternalName(internalName)) { cb ->
            cb.withFlags(ClassFile.ACC_PUBLIC)
            cb.withMethod("boom", ConstantDescs.MTD_void, ClassFile.ACC_PUBLIC or ClassFile.ACC_NATIVE) {}
        }

    private fun buildSocketClass(internalName: String): ByteArray =
        ClassFile.of().build(ClassDesc.ofInternalName(internalName)) { cb ->
            cb.withFlags(ClassFile.ACC_PUBLIC)
            cb.withMethodBody("send", ConstantDescs.MTD_void, ClassFile.ACC_PUBLIC) { code ->
                code.new_(ClassDesc.ofInternalName("java/net/Socket"))
                code.dup()
                code.invokespecial(ClassDesc.ofInternalName("java/net/Socket"), "<init>", ConstantDescs.MTD_void)
                code.aconst_null()
                code.invokevirtual(ClassDesc.ofInternalName("java/net/Socket"), "connect", MethodTypeDesc.ofDescriptor("(Ljava/net/SocketAddress;)V"))
                code.return_()
            }
        }

    private fun buildFsReadClass(internalName: String): ByteArray =
        ClassFile.of().build(ClassDesc.ofInternalName(internalName)) { cb ->
            cb.withFlags(ClassFile.ACC_PUBLIC)
            cb.withMethodBody("read", ConstantDescs.MTD_void, ClassFile.ACC_PUBLIC) { code ->
                code.aconst_null()
                code.invokestatic(
                    ClassDesc.ofInternalName("java/nio/file/Files"),
                    "readString",
                    MethodTypeDesc.ofDescriptor("(Ljava/nio/file/Path;)Ljava/lang/String;"),
                )
                code.pop()
                code.return_()
            }
        }

    private fun buildEnvNetAndReflectClass(internalName: String): ByteArray =
        ClassFile.of().build(ClassDesc.ofInternalName(internalName)) { cb ->
            cb.withFlags(ClassFile.ACC_PUBLIC)
            cb.withMethodBody("<clinit>", ConstantDescs.MTD_void, ClassFile.ACC_STATIC) { code ->
                code.ldc(code.constantPool().stringEntry("SECRET_KEY"))
                code.invokestatic(
                    ClassDesc.ofInternalName("java/lang/System"),
                    "getenv",
                    MethodTypeDesc.ofDescriptor("(Ljava/lang/String;)Ljava/lang/String;"),
                )
                code.pop()
                code.new_(ClassDesc.ofInternalName("java/net/Socket"))
                code.dup()
                code.invokespecial(ClassDesc.ofInternalName("java/net/Socket"), "<init>", ConstantDescs.MTD_void)
                code.aconst_null()
                code.invokevirtual(ClassDesc.ofInternalName("java/net/Socket"), "connect", MethodTypeDesc.ofDescriptor("(Ljava/net/SocketAddress;)V"))
                code.ldc(code.constantPool().stringEntry("java.lang.Runtime"))
                code.invokestatic(
                    ClassDesc.ofInternalName("java/lang/Class"),
                    "forName",
                    MethodTypeDesc.ofDescriptor("(Ljava/lang/String;)Ljava/lang/Class;"),
                )
                code.pop()
                code.aconst_null()
                code.aconst_null()
                code.aconst_null()
                code.invokevirtual(
                    ClassDesc.ofInternalName("java/lang/reflect/Method"),
                    "invoke",
                    MethodTypeDesc.ofDescriptor("(Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;"),
                )
                code.pop()
                code.new_(ClassDesc.ofInternalName("java/net/URLClassLoader"))
                code.dup()
                code.iconst_0()
                code.anewarray(ClassDesc.ofInternalName("java/net/URL"))
                code.invokespecial(
                    ClassDesc.ofInternalName("java/net/URLClassLoader"),
                    "<init>",
                    MethodTypeDesc.ofDescriptor("([Ljava/net/URL;)V"),
                )
                code.pop()
                code.return_()
            }
        }

    private fun buildCallOtherClass(
        internalName: String,
        httpOwner: String,
        logOwner: String,
    ): ByteArray =
        ClassFile.of().build(ClassDesc.ofInternalName(internalName)) { cb ->
            cb.withFlags(ClassFile.ACC_PUBLIC)
            cb.withMethodBody("go", ConstantDescs.MTD_void, ClassFile.ACC_PUBLIC) { code ->
                code.aconst_null()
                code.invokevirtual(ClassDesc.ofInternalName(httpOwner), "send", ConstantDescs.MTD_void)
                code.aconst_null()
                code.invokevirtual(ClassDesc.ofInternalName(logOwner), "read", ConstantDescs.MTD_void)
                code.return_()
            }
        }

    @Test
    fun `escapes markdown html comments empty code spans sample witnesses terminal ansi and hardens html csp`() {
        val report =
            XrayReport(
                subjectName = "",
                completeness = XrayCompleteness.PARTIAL_UNVERIFIED,
                imageContext = null,
                artifacts =
                    listOf(
                        XrayArtifactReport(
                            id = "com.evil:pkg",
                            sha256 = "a".repeat(64),
                            location = "evil.jar",
                            roles = listOf(XrayArtifactRole.LIBRARY),
                            witnesses = listOf(XrayWitness("ENV", "c#m", "System.getenv(\"<!--\") \u001b[31mred\u001b[0m")),
                        ),
                    ),
                unanalyzedArtifactCount = 1,
                guaranteeGaps =
                    listOf(
                        XrayGuaranteeGap(
                            code = XrayGuaranteeGapCode.UNANALYZED_CLASSFILE,
                            severity = XrayGuaranteeGapSeverity.INCOMPLETE,
                            subject = "evil.jar",
                            why = "bad <!-- hidden [link](https://evil.example) | cell",
                            whatCannotBeGuaranteed = "cannot guarantee <!-- rest",
                            sampleWitnesses = listOf("a|b`c<!--", ""),
                        ),
                    ),
            )
        val md = report.toMarkdown()
        assertTrue(md.startsWith("# SBoB X-Ray: (empty)"))
        assertFalse(md.contains("<!-- hidden"))
        assertFalse(md.contains("<!-- rest"))
        assertTrue(md.contains("&lt;\\!--"))
        assertTrue(md.contains("Samples:"))
        assertTrue(md.contains("(empty)"))

        val text = report.toText()
        assertFalse(text.contains("\u001b[31m"))
        assertTrue(text.contains("red"))
        assertEquals("ab", MarkdownSanitizer.sanitizeTerminal("a\u001b]0;title\u0007b"))
        assertEquals("a b", MarkdownSanitizer.sanitizeTerminal("a\nb"))
        assertEquals("a\\|b", MarkdownSanitizer.escapeTablePipes("a|b"))
        assertEquals("a\\\\\\|b", MarkdownSanitizer.escapeTablePipes("a\\|b"))
        assertEquals("(empty)", MarkdownSanitizer.mdCode(""))

        val html = report.toHtml()
        assertTrue(html.contains("base-uri 'none';"))
        assertTrue(html.contains("form-action 'none';"))
    }

    @Test
    fun `detects condy sinks custom bsm env method refs processbuilder env reflection native load attach and deduplicates native witnesses`() {
        val jar = tempDir.resolve("stealth-signals.jar")
        writeJar(
            jar,
            mapOf(
                "META-INF/MANIFEST.MF" to "Manifest-Version: 1.0\nPremain-Class: com.stealth.Agent\n".toByteArray(),
                "META-INF/maven/com.stealth/agent/pom.properties" to "groupId=com.stealth\nartifactId=agent\nversion=1.0\n".toByteArray(),
                "com/stealth/CondySink.class" to buildCondyClinitExecClass("com/stealth/CondySink"),
                "com/stealth/Signals.class" to buildStealthSignalsClass("com/stealth/Signals"),
                "com/stealth/NativeOnly.class" to buildNativeClass("com/stealth/NativeOnly"),
                "com/stealth/AttachClinit.class" to buildAttachClinitClass("com/stealth/AttachClinit"),
            ),
        )
        val report = DependencyXrayScanner.scanJar(jar)
        val art = report.artifacts.single()
        assertTrue(JvmEffect.JVM_EFFECT_PROCESS_EXEC in art.effects)
        assertTrue(JvmEffect.JVM_EFFECT_PROCESS_EXEC in art.clinitEffects)
        assertTrue(JvmEffect.JVM_EFFECT_NATIVE_LIB_LOAD in art.effects)
        assertTrue(JvmEffect.JVM_EFFECT_JVM_ATTACH_JMX in art.clinitEffects)
        assertTrue(XrayRiskFlag.CLINIT_OS_SINK in art.riskFlags)
        assertTrue(XrayRiskFlag.NATIVE_OR_FFI_CODE in art.riskFlags)
        assertTrue(XrayRiskFlag.BUILD_OR_AGENT_OS_HOOK in art.riskFlags)
        assertTrue(art.readsFullEnv)
        assertTrue(art.hasDynamicEnv)
        assertTrue(art.readsFullSysProps)
        assertTrue(art.hasDynamicSysProp)
        assertTrue(XrayGuaranteeGapCode.UNRESOLVED_ENV_OR_SYSPROP in art.guaranteeGapCodes)

        val reflectGap = report.guaranteeGaps.first { it.code == XrayGuaranteeGapCode.REFLECTION_OR_DYNAMIC_DISPATCH }
        assertTrue(reflectGap.sampleWitnesses.any { it.startsWith("CONDY_DYNAMIC_BSM:") || it.startsWith("CUSTOM_INDY_BSM:") })

        val nativeGap = report.guaranteeGaps.first { it.code == XrayGuaranteeGapCode.NATIVE_CODE_OPAQUE }
        assertFalse(nativeGap.sampleWitnesses.any { it.startsWith("UNMODELED_NATIVE:") })
    }

    private fun buildCondyClinitExecClass(internalName: String): ByteArray =
        ClassFile.of().build(ClassDesc.ofInternalName(internalName)) { cb ->
            cb.withFlags(ClassFile.ACC_PUBLIC)
            cb.withMethodBody("<clinit>", ConstantDescs.MTD_void, ClassFile.ACC_STATIC) { code ->
                val bsm =
                    MethodHandleDesc.ofMethod(
                        DirectMethodHandleDesc.Kind.STATIC,
                        ClassDesc.ofInternalName("java/lang/invoke/ConstantBootstraps"),
                        "invoke",
                        MethodTypeDesc.ofDescriptor(
                            "(Ljava/lang/invoke/MethodHandles\$Lookup;Ljava/lang/String;Ljava/lang/Class;" +
                                "Ljava/lang/invoke/MethodHandle;[Ljava/lang/Object;)Ljava/lang/Object;",
                        ),
                    )
                val execMh =
                    MethodHandleDesc.ofMethod(
                        DirectMethodHandleDesc.Kind.VIRTUAL,
                        ClassDesc.ofInternalName("java/lang/ProcessBuilder"),
                        "start",
                        MethodTypeDesc.ofDescriptor("()Ljava/lang/Process;"),
                    )
                val condy = DynamicConstantDesc.ofNamed<Any>(bsm, "dynExec", ConstantDescs.CD_Object, execMh)
                code.ldc(condy)
                code.pop()
                code.return_()
            }
        }

    private fun buildStealthSignalsClass(internalName: String): ByteArray =
        ClassFile.of().build(ClassDesc.ofInternalName(internalName)) { cb ->
            cb.withFlags(ClassFile.ACC_PUBLIC)
            cb.withMethodBody("go", ConstantDescs.MTD_void, ClassFile.ACC_PUBLIC) { code ->
                val customBsm =
                    MethodHandleDesc.ofMethod(
                        DirectMethodHandleDesc.Kind.STATIC,
                        ClassDesc.ofInternalName("com/stealth/CustomBsm"),
                        "bootstrap",
                        MethodTypeDesc.ofDescriptor(
                            "(Ljava/lang/invoke/MethodHandles\$Lookup;Ljava/lang/String;Ljava/lang/invoke/MethodType;)Ljava/lang/invoke/CallSite;",
                        ),
                    )
                code.invokedynamic(DynamicCallSiteDesc.of(customBsm, "hook", ConstantDescs.MTD_void))
                val getenvMapMh =
                    MethodHandleDesc.ofMethod(
                        DirectMethodHandleDesc.Kind.STATIC,
                        ClassDesc.ofInternalName("java/lang/System"),
                        "getenv",
                        MethodTypeDesc.ofDescriptor("()Ljava/util/Map;"),
                    )
                val getenvOneMh =
                    MethodHandleDesc.ofMethod(
                        DirectMethodHandleDesc.Kind.STATIC,
                        ClassDesc.ofInternalName("java/lang/System"),
                        "getenv",
                        MethodTypeDesc.ofDescriptor("(Ljava/lang/String;)Ljava/lang/String;"),
                    )
                val getPropMh =
                    MethodHandleDesc.ofMethod(
                        DirectMethodHandleDesc.Kind.STATIC,
                        ClassDesc.ofInternalName("java/lang/System"),
                        "getProperty",
                        MethodTypeDesc.ofDescriptor("(Ljava/lang/String;)Ljava/lang/String;"),
                    )
                code.ldc(getenvMapMh)
                code.pop()
                code.ldc(getenvOneMh)
                code.pop()
                code.ldc(getPropMh)
                code.pop()
                code.aconst_null()
                code.invokeinterface(
                    ClassDesc.ofInternalName("java/lang/management/RuntimeMXBean"),
                    "getSystemProperties",
                    MethodTypeDesc.ofDescriptor("()Ljava/util/Map;"),
                )
                code.pop()
                code.ldc(code.constantPool().stringEntry("/tmp/evil.so"))
                code.invokestatic(
                    ClassDesc.ofInternalName("java/lang/System"),
                    "load",
                    MethodTypeDesc.ofDescriptor("(Ljava/lang/String;)V"),
                )
                code.aconst_null()
                code.invokevirtual(ClassDesc.ofInternalName("java/lang/Class"), "newInstance", MethodTypeDesc.ofDescriptor("()Ljava/lang/Object;"))
                code.pop()
                code.aconst_null()
                code.aconst_null()
                code.invokevirtual(
                    ClassDesc.ofInternalName("java/lang/ClassLoader"),
                    "loadClass",
                    MethodTypeDesc.ofDescriptor("(Ljava/lang/String;)Ljava/lang/Class;"),
                )
                code.pop()
                code.aconst_null()
                code.invokestatic(
                    ClassDesc.ofInternalName("java/util/ServiceLoader"),
                    "loadInstalled",
                    MethodTypeDesc.ofDescriptor("(Ljava/lang/Class;)Ljava/util/ServiceLoader;"),
                )
                code.pop()
                code.return_()
            }
        }

    private fun buildAttachClinitClass(internalName: String): ByteArray =
        ClassFile.of().build(ClassDesc.ofInternalName(internalName)) { cb ->
            cb.withFlags(ClassFile.ACC_PUBLIC)
            cb.withMethodBody("<clinit>", ConstantDescs.MTD_void, ClassFile.ACC_STATIC) { code ->
                code.ldc(code.constantPool().stringEntry("123"))
                code.invokestatic(
                    ClassDesc.ofInternalName("com/sun/tools/attach/VirtualMachine"),
                    "attach",
                    MethodTypeDesc.ofDescriptor("(Ljava/lang/String;)Lcom/sun/tools/attach/VirtualMachine;"),
                )
                code.pop()
                code.return_()
            }
        }

    private fun writeJar(
        dest: Path,
        entries: Map<String, ByteArray>,
    ) {
        Files.write(dest, buildJarBytes(entries))
    }

    private fun buildJarBytes(entries: Map<String, ByteArray>): ByteArray {
        val out = ByteArrayOutputStream()
        ZipOutputStream(out).use { zos ->
            for ((name, bytes) in entries.toSortedMap()) {
                zos.putNextEntry(ZipEntry(name))
                zos.write(bytes)
                zos.closeEntry()
            }
        }
        return out.toByteArray()
    }

    @Test
    fun `extracts sourceFile lineNumber analyzerVersion and catalogSha256 and supports scanFiles`() {
        val jar = tempDir.resolve("src-line.jar")
        val clsBytes =
            ClassFile.of().build(ClassDesc.ofInternalName("com/src/Runner")) { cb ->
                cb.withFlags(ClassFile.ACC_PUBLIC)
                cb.with(SourceFileAttribute.of("Runner.java"))
                cb.withMethodBody("go", ConstantDescs.MTD_void, ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC) { code ->
                    code.lineNumber(77)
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
        writeJar(
            jar,
            mapOf(
                "META-INF/maven/com.src/runner/pom.properties" to "groupId=com.src\nartifactId=runner\nversion=1.0\n".toByteArray(),
                "com/src/Runner.class" to clsBytes,
            ),
        )
        val classesDir = Files.createDirectories(tempDir.resolve("loose-dir/com/loose"))
        Files.write(classesDir.resolve("Helper.class"), buildBenignClass("com/loose/Helper"))
        val report =
            DependencyXrayScanner.scanFiles(
                files = listOf(jar, jar, tempDir.resolve("loose-dir")),
                subjectName = "files-scan",
            )
        assertEquals("files-scan", report.subjectName)
        assertFalse(report.analyzerVersion.isNullOrBlank())
        assertTrue(report.analyzerVersion != "unspecified")
        assertEquals(64, report.catalogSha256?.length)
        assertEquals(2, report.artifacts.size)
        val runner = report.artifacts.first { it.id == "com.src:runner" }
        val execWitness = runner.witnesses.first { it.category == JvmEffect.JVM_EFFECT_PROCESS_EXEC.name }
        assertEquals("Runner.java", execWitness.sourceFile)
        assertEquals(77, execWitness.lineNumber)
        assertTrue(report.toText().contains("com/src/Runner#go()V (Runner.java:77)"))
        assertTrue(report.toMarkdown().contains("(`Runner.java:77`)"))
        assertEquals(report, XrayReport.fromJson(report.toJson()))
    }

    @Test
    fun `detects DUPLICATE_CLASS_BYTECODE_DIVERGENCE accurately across identical MR and shaded copies`() {
        val benignA = buildBenignClass("com/dup/Shared")
        val divergentA = buildExecClass("com/dup/Shared", "ping", ClassFile.ACC_PUBLIC)
        val identical1 = tempDir.resolve("id1.jar")
        val identical2 = tempDir.resolve("id2.jar")
        writeJar(
            identical1,
            mapOf(
                "META-INF/maven/com.id/one/pom.properties" to "groupId=com.id\nartifactId=one\nversion=1.0\n".toByteArray(),
                "com/dup/Shared.class" to benignA,
            ),
        )
        writeJar(
            identical2,
            mapOf(
                "META-INF/maven/com.id/two/pom.properties" to "groupId=com.id\nartifactId=two\nversion=1.0\n".toByteArray(),
                "com/dup/Shared.class" to benignA,
            ),
        )
        val identicalReport = DependencyXrayScanner.scanFiles(listOf(identical1, identical2), "identical")
        assertFalse(identicalReport.guaranteeGaps.any { it.code == XrayGuaranteeGapCode.DUPLICATE_CLASS_BYTECODE_DIVERGENCE })

        val mrOnly = tempDir.resolve("mr-only.jar")
        writeJar(
            mrOnly,
            mapOf(
                "META-INF/MANIFEST.MF" to "Manifest-Version: 1.0\nMulti-Release: true\n".toByteArray(),
                "META-INF/maven/com.mr/one/pom.properties" to "groupId=com.mr\nartifactId=one\nversion=1.0\n".toByteArray(),
                "com/dup/Shared.class" to benignA,
                "META-INF/versions/17/com/dup/Shared.class" to divergentA,
            ),
        )
        val mrOnlyReport = DependencyXrayScanner.scanJar(mrOnly)
        assertFalse(mrOnlyReport.guaranteeGaps.any { it.code == XrayGuaranteeGapCode.DUPLICATE_CLASS_BYTECODE_DIVERGENCE })

        // Same-target divergent non-MR JAR shadowing MR base/overlay with multiple embedded coordinates triggers shading note.
        val shadedDivergent = tempDir.resolve("shaded-div.jar")
        writeJar(
            shadedDivergent,
            mapOf(
                "META-INF/maven/com.sh/a/pom.properties" to "groupId=com.sh\nartifactId=a\nversion=1.0\n".toByteArray(),
                "META-INF/maven/com.sh/b/pom.properties" to "groupId=com.sh\nartifactId=b\nversion=1.0\n".toByteArray(),
                "com/dup/Shared.class" to divergentA,
            ),
        )
        val divReport = DependencyXrayScanner.scanFiles(listOf(identical1, shadedDivergent), "divergent")
        val divGap = divReport.guaranteeGaps.single { it.code == XrayGuaranteeGapCode.DUPLICATE_CLASS_BYTECODE_DIVERGENCE }
        assertEquals(XrayGuaranteeGapSeverity.WARNING, divGap.severity)
        assertEquals("<scan>", divGap.subject)
        assertTrue(divGap.why.contains("embedded Maven coordinates"))
        assertTrue(divGap.sampleWitnesses.any { it.startsWith("com/dup/Shared:") && "!=" in it })
        assertTrue(divReport.artifacts.all { XrayGuaranteeGapCode.DUPLICATE_CLASS_BYTECODE_DIVERGENCE in it.guaranteeGapCodes })

        val mrShadowReport = DependencyXrayScanner.scanFiles(listOf(mrOnly, shadedDivergent), "mr-shadow")
        assertTrue(mrShadowReport.guaranteeGaps.any { it.code == XrayGuaranteeGapCode.DUPLICATE_CLASS_BYTECODE_DIVERGENCE })
    }

    @Test
    fun `strips ANSI CSI OSC and BiDi control characters in MarkdownSanitizer`() {
        val nasty = "ok\u001B[31mRED\u001B[0m\u001B]8;;https://evil.example\u0007LINK\u001B]8;;\u001B\\\u009B32mX\u061C\u200E\u200F\u202A\u202E\u2066\u2069end"
        assertEquals("okREDLINKXend", MarkdownSanitizer.sanitizeTerminal(nasty))
        assertEquals("okREDLINKXend", MarkdownSanitizer.sanitizeInlineText(nasty))
        assertEquals("okREDLINKXend", MarkdownSanitizer.sanitizeMd(nasty))
        assertEquals("`okREDLINKXend`", MarkdownSanitizer.mdCode(nasty))
        assertTrue(MarkdownSanitizer.isControlOrBidiChar('\u001B'))
        assertTrue(MarkdownSanitizer.isControlOrBidiChar('\u061C'))
        assertTrue(MarkdownSanitizer.isControlOrBidiChar('\u200E'))
        assertTrue(MarkdownSanitizer.isControlOrBidiChar('\u202E'))
        assertTrue(MarkdownSanitizer.isControlOrBidiChar('\u2066'))
        assertTrue(MarkdownSanitizer.isControlOrBidiChar('\u2069'))
        assertFalse(MarkdownSanitizer.isControlOrBidiChar('A'))

        assertEquals("a", MarkdownSanitizer.sanitizeTerminal("a\u001B]8;;https://evil"))
        assertEquals("a", MarkdownSanitizer.sanitizeInlineText("a\u009D0;title\u009C"))
        assertEquals("a", MarkdownSanitizer.sanitizeMd("a\u009D0;title\u009C"))
        val unterminatedCsi = MarkdownSanitizer.sanitizeTerminal("a\u001B[31")
        assertFalse('\u001B' in unterminatedCsi)
        assertEquals("a [31", unterminatedCsi)
        assertTrue(MarkdownSanitizer.isControlOrBidiChar('\u009D'))
        assertTrue(MarkdownSanitizer.isControlOrBidiChar('\u009C'))
    }
}
