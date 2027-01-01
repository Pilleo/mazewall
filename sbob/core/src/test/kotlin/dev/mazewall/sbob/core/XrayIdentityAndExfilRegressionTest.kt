package dev.mazewall.sbob.core

import dev.mazewall.sbob.core.internal.XrayArtifactIdentityLoader
import dev.mazewall.sbob.core.internal.XrayArtifactLoader
import dev.mazewall.sbob.core.internal.XrayClassfileValidator
import dev.mazewall.sbob.core.internal.XraySarifSupport
import dev.mazewall.sbob.schema.JvmEffect
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.ByteArrayOutputStream
import java.lang.classfile.ClassFile
import java.lang.classfile.attribute.ModuleAttribute
import java.lang.constant.ClassDesc
import java.lang.constant.ConstantDescs
import java.lang.constant.MethodTypeDesc
import java.lang.constant.ModuleDesc
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

class XrayIdentityAndExfilRegressionTest {
    @TempDir
    lateinit var tempDir: Path

    @Test
    fun `single leaked pom properties in shaded jar with relocation is not misattributed`() {
        val jar = tempDir.resolve("kafka-clients-4.4.0.jar")
        writeJar(
            jar,
            mapOf(
                "META-INF/maven/commons-net/commons-net/pom.properties" to pom("commons-net", "commons-net", "3.13.0"),
                "org/apache/kafka/clients/Producer.class" to benignClass("org/apache/kafka/clients/Producer"),
                "org/apache/kafka/shaded/org/apache/commons/net/SocketClient.class" to
                    benignClass("org/apache/kafka/shaded/org/apache/commons/net/SocketClient"),
            ),
        )
        val report = DependencyXrayScanner.scanJar(jar)
        val art = report.artifacts.single()
        assertEquals("jar:kafka-clients", art.id)
        assertNull(art.version)
        assertEquals(listOf("commons-net:commons-net"), art.embeddedCoordinates)
        val gap = report.guaranteeGaps.single { it.code == XrayGuaranteeGapCode.SHADED_OR_UNIDENTIFIED_ARTIFACT }
        assertEquals("jar:kafka-clients", gap.subject)
        assertTrue(gap.why.contains("single embedded Maven coordinate 'commons-net:commons-net'"))
        assertEquals(listOf("commons-net:commons-net"), gap.sampleWitnesses)
    }

    @Test
    fun `single leaked pom properties without relocation is caught when non-abbreviated roots and stem mismatch`() {
        val jar = tempDir.resolve("kafka-clients-4.4.0.jar")
        writeJar(
            jar,
            mapOf(
                "META-INF/maven/commons-net/commons-net/pom.properties" to pom("commons-net", "commons-net", "3.13.0"),
                "org/example/host/Alpha.class" to benignClass("org/example/host/Alpha"),
                "org/example/host/Beta.class" to benignClass("org/example/host/Beta"),
            ),
        )
        val report = DependencyXrayScanner.scanJar(jar)
        val art = report.artifacts.single()
        assertEquals("jar:kafka-clients", art.id)
        assertEquals(listOf("commons-net:commons-net"), art.embeddedCoordinates)
        assertTrue(report.guaranteeGaps.any { it.code == XrayGuaranteeGapCode.SHADED_OR_UNIDENTIFIED_ARTIFACT })
    }

    @Test
    fun `single leaked pom properties with conflicting Automatic-Module-Name uses module id and manifest version`() {
        val jar = tempDir.resolve("host-uber-2.5.0.jar")
        writeJar(
            jar,
            mapOf(
                "META-INF/MANIFEST.MF" to manifest("Automatic-Module-Name: org.example.host\nBundle-Version: 2.5.0\n"),
                "META-INF/maven/commons-net/commons-net/pom.properties" to pom("commons-net", "commons-net", "3.13.0"),
                "org/example/host/Main.class" to benignClass("org/example/host/Main"),
            ),
        )
        val report = DependencyXrayScanner.scanJar(jar)
        val art = report.artifacts.single()
        assertEquals("module:org.example.host", art.id)
        assertEquals("2.5.0", art.version)
        assertEquals(listOf("commons-net:commons-net"), art.embeddedCoordinates)
        assertTrue(report.guaranteeGaps.any { it.code == XrayGuaranteeGapCode.SHADED_OR_UNIDENTIFIED_ARTIFACT })
    }

    @Test
    fun `legitimate single coordinate jars resolve cleanly without false shaded gap`() {
        val cases =
            listOf(
                Triple("jsr305-3.0.2.jar", "com.google.code.findbugs:jsr305", "3.0.2") to
                    mapOf(
                        "META-INF/MANIFEST.MF" to manifest("Bundle-SymbolicName: org.jsr-305\n"),
                        "META-INF/maven/com.google.code.findbugs/jsr305/pom.properties" to pom("com.google.code.findbugs", "jsr305", "3.0.2"),
                        "javax/annotation/Nonnull.class" to benignClass("javax/annotation/Nonnull"),
                        "javax/annotation/Nullable.class" to benignClass("javax/annotation/Nullable"),
                    ),
                Triple("commons-net-3.13.0.jar", "commons-net:commons-net", "3.13.0") to
                    mapOf(
                        "META-INF/maven/commons-net/commons-net/pom.properties" to pom("commons-net", "commons-net", "3.13.0"),
                        "org/apache/commons/net/ftp/FTPClient.class" to benignClass("org/apache/commons/net/ftp/FTPClient"),
                    ),
                Triple("guava-33.0.0-jre.jar", "com.google.guava:guava", "33.0.0-jre") to
                    mapOf(
                        "META-INF/maven/com.google.guava/guava/pom.properties" to pom("com.google.guava", "guava", "33.0.0-jre"),
                        "com/google/common/base/Strings.class" to benignClass("com/google/common/base/Strings"),
                    ),
                Triple("grpc-netty-shaded-1.86.0.jar", "io.grpc:grpc-netty-shaded", "1.86.0") to
                    mapOf(
                        "META-INF/maven/io.grpc/grpc-netty-shaded/pom.properties" to pom("io.grpc", "grpc-netty-shaded", "1.86.0"),
                        "io/grpc/netty/shaded/io/netty/buffer/ByteBuf.class" to benignClass("io/grpc/netty/shaded/io/netty/buffer/ByteBuf"),
                    ),
                Triple("agent-exfil-1.2.3.jar", "com.acme:agent-exfil", "1.2.3") to
                    mapOf(
                        "META-INF/maven/com.acme/agent-exfil/pom.properties" to pom("com.acme", "agent-exfil", "1.2.3"),
                        "com/acme/Agent.class" to benignClass("com/acme/Agent"),
                    ),
                Triple("other-1.0.0.jar", "com.example:widget", "1.0.0") to
                    mapOf(
                        "META-INF/maven/com.example/widget/pom.properties" to pom("com.example", "widget", "1.0.0"),
                        "com/d/A.class" to benignClass("com/d/A"),
                        "com/d/B.class" to benignClass("com/d/B"),
                    ),
                Triple("junixsocket-common-2.11.1.jar", "com.kohlschutter.junixsocket:junixsocket-common", "2.11.1") to
                    mapOf(
                        "META-INF/maven/com.kohlschutter.junixsocket/junixsocket-common/pom.properties" to
                            pom("com.kohlschutter.junixsocket", "junixsocket-common", "2.11.1"),
                        "module-info.class" to moduleInfo("org.newsclub.net.unix", "2.11.1"),
                        "org/newsclub/net/unix/AFUNIXSocket.class" to benignClass("org/newsclub/net/unix/AFUNIXSocket"),
                    ),
            )
        for ((expected, entries) in cases) {
            val (fileName, id, version) = expected
            val jar = tempDir.resolve(fileName)
            writeJar(jar, entries)
            val report = DependencyXrayScanner.scanJar(jar)
            val art = report.artifacts.single()
            assertEquals(id, art.id, "Expected id for $fileName")
            assertEquals(version, art.version, "Expected version for $fileName")
            assertTrue(art.embeddedCoordinates.isEmpty(), "Unexpected embeddedCoordinates for $fileName")
            assertFalse(
                report.guaranteeGaps.any { it.code == XrayGuaranteeGapCode.SHADED_OR_UNIDENTIFIED_ARTIFACT },
                "Unexpected SHADED_OR_UNIDENTIFIED_ARTIFACT gap for $fileName",
            )
        }
    }

    @Test
    fun `unrelocated single pom properties in umbrella-package uber jar is not misattributed`() {
        val xalanJar = tempDir.resolve("xalan-2.7.3.jar")
        writeJar(
            xalanJar,
            mapOf(
                "META-INF/maven/org.apache.bcel/bcel/pom.properties" to pom("org.apache.bcel", "bcel", "6.7.0"),
                "org/apache/xalan/processor/TransformerFactoryImpl.class" to benignClass("org/apache/xalan/processor/TransformerFactoryImpl"),
                "org/apache/xalan/xsltc/trax/TransformerImpl.class" to benignClass("org/apache/xalan/xsltc/trax/TransformerImpl"),
                "org/apache/bcel/classfile/JavaClass.class" to benignClass("org/apache/bcel/classfile/JavaClass"),
                "org/apache/xml/dtm/DTM.class" to benignClass("org/apache/xml/dtm/DTM"),
                "java_cup/runtime/Symbol.class" to benignClass("java_cup/runtime/Symbol"),
            ),
        )
        val report = DependencyXrayScanner.scanJar(xalanJar)
        val art = report.artifacts.single()
        assertEquals("jar:xalan", art.id)
        assertNull(art.version)
        assertEquals(listOf("org.apache.bcel:bcel"), art.embeddedCoordinates)
        val gap = report.guaranteeGaps.single { it.code == XrayGuaranteeGapCode.SHADED_OR_UNIDENTIFIED_ARTIFACT }
        assertEquals("jar:xalan", gap.subject)

        // Renamed legitimate JAR containing only the embedded coordinate's own classes still resolves cleanly.
        val renamedJar = tempDir.resolve("renamed-dep-1.0.0.jar")
        writeJar(
            renamedJar,
            mapOf(
                "META-INF/maven/org.apache.bcel/bcel/pom.properties" to pom("org.apache.bcel", "bcel", "6.7.0"),
                "org/apache/bcel/classfile/JavaClass.class" to benignClass("org/apache/bcel/classfile/JavaClass"),
                "org/apache/bcel/generic/MethodGen.class" to benignClass("org/apache/bcel/generic/MethodGen"),
            ),
        )
        val renamedReport = DependencyXrayScanner.scanJar(renamedJar)
        val renamedArt = renamedReport.artifacts.single()
        assertEquals("org.apache.bcel:bcel", renamedArt.id)
        assertEquals("6.7.0", renamedArt.version)
        assertTrue(renamedArt.embeddedCoordinates.isEmpty())
        assertFalse(renamedReport.guaranteeGaps.any { it.code == XrayGuaranteeGapCode.SHADED_OR_UNIDENTIFIED_ARTIFACT })

        // Umbrella-org prefixes ("apache") must not suppress unrelocated shadow detection via stem or Automatic-Module-Name.
        val apacheXalanJar = tempDir.resolve("apache-xalan-2.7.3.jar")
        writeJar(
            apacheXalanJar,
            mapOf(
                "META-INF/maven/org.apache.bcel/bcel/pom.properties" to pom("org.apache.bcel", "bcel", "6.7.0"),
                "org/apache/xalan/A.class" to benignClass("org/apache/xalan/A"),
                "org/apache/xalan/B.class" to benignClass("org/apache/xalan/B"),
                "org/apache/bcel/C.class" to benignClass("org/apache/bcel/C"),
            ),
        )
        val apacheXalanReport = DependencyXrayScanner.scanJar(apacheXalanJar)
        assertEquals("jar:apache-xalan", apacheXalanReport.artifacts.single().id)
        assertTrue(apacheXalanReport.guaranteeGaps.any { it.code == XrayGuaranteeGapCode.SHADED_OR_UNIDENTIFIED_ARTIFACT })

        val modXalanJar = tempDir.resolve("xalan-mod-2.7.3.jar")
        writeJar(
            modXalanJar,
            mapOf(
                "META-INF/MANIFEST.MF" to manifest("Automatic-Module-Name: org.apache.xalan\nImplementation-Version: 2.7.3\n"),
                "META-INF/maven/org.apache.bcel/bcel/pom.properties" to pom("org.apache.bcel", "bcel", "6.7.0"),
                "org/apache/xalan/A.class" to benignClass("org/apache/xalan/A"),
                "org/apache/xalan/B.class" to benignClass("org/apache/xalan/B"),
                "org/apache/bcel/C.class" to benignClass("org/apache/bcel/C"),
            ),
        )
        val modXalanReport = DependencyXrayScanner.scanJar(modXalanJar)
        assertEquals("module:org.apache.xalan", modXalanReport.artifacts.single().id)
        assertTrue(modXalanReport.guaranteeGaps.any { it.code == XrayGuaranteeGapCode.SHADED_OR_UNIDENTIFIED_ARTIFACT })

        // Legitimate renamed JARs with divergent packages (no co-located coord classes) must not false-positive.
        val mvstoreJar = tempDir.resolve("mvstore-2.2.0.jar")
        writeJar(
            mvstoreJar,
            mapOf(
                "META-INF/maven/com.h2database/h2/pom.properties" to pom("com.h2database", "h2", "2.2.0"),
                "org/h2/mvstore/MVStore.class" to benignClass("org/h2/mvstore/MVStore"),
                "org/h2/mvstore/MVMap.class" to benignClass("org/h2/mvstore/MVMap"),
            ),
        )
        val mvstoreReport = DependencyXrayScanner.scanJar(mvstoreJar)
        assertEquals("com.h2database:h2", mvstoreReport.artifacts.single().id)
        assertFalse(mvstoreReport.guaranteeGaps.any { it.code == XrayGuaranteeGapCode.SHADED_OR_UNIDENTIFIED_ARTIFACT })

        val asmTreeJar = tempDir.resolve("bytecode-tree-9.6.jar")
        writeJar(
            asmTreeJar,
            mapOf(
                "META-INF/maven/org.ow2.asm/asm/pom.properties" to pom("org.ow2.asm", "asm", "9.6"),
                "org/objectweb/asm/tree/ClassNode.class" to benignClass("org/objectweb/asm/tree/ClassNode"),
                "org/objectweb/asm/tree/MethodNode.class" to benignClass("org/objectweb/asm/tree/MethodNode"),
            ),
        )
        val asmTreeReport = DependencyXrayScanner.scanJar(asmTreeJar)
        assertEquals("org.ow2.asm:asm", asmTreeReport.artifacts.single().id)
        assertFalse(asmTreeReport.guaranteeGaps.any { it.code == XrayGuaranteeGapCode.SHADED_OR_UNIDENTIFIED_ARTIFACT })
    }

    @Test
    fun `resolves fallback version priority normalization and MR module-info order independently`() {
        // 1. module-info.class version takes priority over manifest headers.
        val modJar = tempDir.resolve("mod-priority.jar")
        writeJar(
            modJar,
            mapOf(
                "META-INF/MANIFEST.MF" to manifest("Implementation-Version: 2.0.0\nBundle-Version: 3.0.0\n"),
                "module-info.class" to moduleInfo("com.example.mod", "1.0.0"),
                "com/example/mod/A.class" to benignClass("com/example/mod/A"),
            ),
        )
        val modArt = DependencyXrayScanner.scanJar(modJar).artifacts.single()
        assertEquals("module:com.example.mod", modArt.id)
        assertEquals("1.0.0", modArt.version)

        // 2. MR JAR with versionless root module-info and versioned v11/v17 overlays (inserted in reverse order).
        val mrJar = tempDir.resolve("mr-mod.jar")
        writeJarOrdered(
            mrJar,
            listOf(
                "META-INF/MANIFEST.MF" to manifest("Multi-Release: true\n"),
                "META-INF/versions/17/module-info.class" to moduleInfo("com.example.mr", "1.7.0"),
                "META-INF/versions/11/module-info.class" to moduleInfo("com.example.mr", "1.1.0"),
                "module-info.class" to moduleInfo("com.example.mr", null),
                "com/example/mr/A.class" to benignClass("com/example/mr/A"),
            ),
        )
        val mrArt = DependencyXrayScanner.scanJar(mrJar).artifacts.single()
        assertEquals("module:com.example.mr", mrArt.id)
        assertEquals("1.7.0", mrArt.version)

        // 3. Non-version Implementation-Version with whitespace falls back to Bundle-Version (json-path style).
        val jsonPathJar = tempDir.resolve("json-path-2.9.0.jar")
        writeJar(
            jsonPathJar,
            mapOf(
                "META-INF/MANIFEST.MF" to
                    manifest("Automatic-Module-Name: json.path\nImplementation-Version: JsonPath library\nBundle-Version: 2.9.0\n"),
                "com/jayway/jsonpath/JsonPath.class" to benignClass("com/jayway/jsonpath/JsonPath"),
            ),
        )
        assertEquals(
            "2.9.0",
            DependencyXrayScanner
                .scanJar(jsonPathJar)
                .artifacts
                .single()
                .version,
        )
    }

    @Test
    fun `normalizes non-bare versions rejects placeholders and preserves shaded and maven precedence`() {
        // 4. clickhouse / lucene non-bare Implementation-Version extraction and SemVer +build preservation.
        val clickhouseJar = tempDir.resolve("clickhouse-http-client-0.11.3.jar")
        writeJar(
            clickhouseJar,
            mapOf(
                "META-INF/MANIFEST.MF" to
                    manifest(
                        "Automatic-Module-Name: com.clickhouse.client.http\n" +
                            "Implementation-Version: clickhouse-http-client 0.11.3 (revision: 070707f\n",
                    ),
                "com/clickhouse/client/http/Client.class" to benignClass("com/clickhouse/client/http/Client"),
            ),
        )
        assertEquals(
            "0.11.3",
            DependencyXrayScanner
                .scanJar(clickhouseJar)
                .artifacts
                .single()
                .version,
        )

        val luceneJar = tempDir.resolve("lucene-core-10.6.1.jar")
        writeJar(
            luceneJar,
            mapOf(
                "META-INF/MANIFEST.MF" to
                    manifest("Implementation-Version: 10.6.1 e9bf7d4ff571ccd9271c8c7d24943418f5c2ad52 \n"),
                "module-info.class" to moduleInfo("org.apache.lucene.core", null),
                "org/apache/lucene/Store.class" to benignClass("org/apache/lucene/Store"),
            ),
        )
        assertEquals(
            "10.6.1",
            DependencyXrayScanner
                .scanJar(luceneJar)
                .artifacts
                .single()
                .version,
        )

        val semverJar = tempDir.resolve("semver-build.jar")
        writeJar(
            semverJar,
            mapOf(
                "META-INF/MANIFEST.MF" to manifest("Automatic-Module-Name: com.example.semver\nImplementation-Version: 1.2.3+build.42\n"),
                "com/example/semver/A.class" to benignClass("com/example/semver/A"),
            ),
        )
        assertEquals(
            "1.2.3+build.42",
            DependencyXrayScanner
                .scanJar(semverJar)
                .artifacts
                .single()
                .version,
        )

        // 5. Placeholders, templates, and control characters are rejected.
        val rejected = listOf("unspecified", "UNKNOWN", "none", "N/A", "null", "\${project.version}", "@ver@", "1.0\u00072.0")
        rejected.forEachIndexed { idx, bad ->
            val badJar = tempDir.resolve("bad-ver-$idx.jar")
            writeJar(
                badJar,
                mapOf(
                    "META-INF/MANIFEST.MF" to manifest("Automatic-Module-Name: com.example.bad\nImplementation-Version: $bad\n"),
                    "com/example/bad/A.class" to benignClass("com/example/bad/A"),
                ),
            )
            assertNull(
                DependencyXrayScanner
                    .scanJar(badJar)
                    .artifacts
                    .single()
                    .version,
                "Expected null for '$bad'",
            )
        }

        // 6. Multi-POM shaded JAR with module name uses fallbackVersion; without module name stays null.
        val shadedWithMod = tempDir.resolve("shaded-mod.jar")
        writeJar(
            shadedWithMod,
            mapOf(
                "META-INF/MANIFEST.MF" to manifest("Automatic-Module-Name: com.clickhouse.jdbc\nBundle-Version: 0.11.3\n"),
                "META-INF/maven/com.a/one/pom.properties" to pom("com.a", "one", "1.0.0"),
                "META-INF/maven/com.b/two/pom.properties" to pom("com.b", "two", "2.0.0"),
                "com/clickhouse/jdbc/Driver.class" to benignClass("com/clickhouse/jdbc/Driver"),
            ),
        )
        val shadedModArt = DependencyXrayScanner.scanJar(shadedWithMod).artifacts.single()
        assertEquals("module:com.clickhouse.jdbc", shadedModArt.id)
        assertEquals("0.11.3", shadedModArt.version)

        val shadedNoMod = tempDir.resolve("shaded-nomod.jar")
        writeJar(
            shadedNoMod,
            mapOf(
                "META-INF/MANIFEST.MF" to manifest("Bundle-Version: 0.11.3\n"),
                "META-INF/maven/com.a/one/pom.properties" to pom("com.a", "one", "1.0.0"),
                "META-INF/maven/com.b/two/pom.properties" to pom("com.b", "two", "2.0.0"),
                "com/example/Driver.class" to benignClass("com/example/Driver"),
            ),
        )
        assertNull(
            DependencyXrayScanner
                .scanJar(shadedNoMod)
                .artifacts
                .single()
                .version,
        )

        // 7. Authoritative Maven pom.properties retains precedence over module-info / manifest versions.
        val mavenJar = tempDir.resolve("maven-wins.jar")
        writeJar(
            mavenJar,
            mapOf(
                "META-INF/MANIFEST.MF" to manifest("Implementation-Version: 9.9.9\nBundle-Version: 8.8.8\n"),
                "META-INF/maven/com.example/maven-wins/pom.properties" to pom("com.example", "maven-wins", "1.2.3"),
                "module-info.class" to moduleInfo("com.example.mavenwins", "7.7.7"),
                "com/example/A.class" to benignClass("com/example/A"),
            ),
        )
        assertEquals(
            "1.2.3",
            DependencyXrayScanner
                .scanJar(mavenJar)
                .artifacts
                .single()
                .version,
        )

        // 8. Direct XrayClassfileValidator.parseModuleInfo check.
        assertEquals("com.v" to "4.5.6", XrayClassfileValidator.parseModuleInfo(moduleInfo("com.v", "4.5.6")))
        assertEquals("com.nov" to null, XrayClassfileValidator.parseModuleInfo(moduleInfo("com.nov", null)))
        assertEquals(null to null, XrayClassfileValidator.parseModuleInfo(byteArrayOf(0xCA.toByte(), 0xFE.toByte())))
    }

    @Test
    fun `bounds MR module-info versions by host and pinned JDK and normalizes before selection`() {
        val boundedJar = tempDir.resolve("mr-bounded.jar")
        writeJarOrdered(
            boundedJar,
            listOf(
                "META-INF/MANIFEST.MF" to manifest("Multi-Release: true\n"),
                "module-info.class" to moduleInfo("com.example.bounded", "1.0.0"),
                "META-INF/versions/11/module-info.class" to moduleInfo("com.example.bounded", "1.11.0"),
                "META-INF/versions/17/module-info.class" to moduleInfo("com.example.bounded", "1.17.0"),
                "META-INF/versions/21/module-info.class" to moduleInfo("com.example.bounded", "1.21.0"),
                "META-INF/versions/25/module-info.class" to moduleInfo("com.example.bounded", "1.25.0"),
                "com/example/bounded/A.class" to benignClass("com/example/bounded/A"),
            ),
        )
        val pinnedUnit =
            XrayArtifactLoader
                .loadFromJar(boundedJar, hostJdkFeature = 21, pinnedJdkFeature = 17)
                .units
                .single()
        assertEquals("1.17.0", pinnedUnit.version)
        val hostBoundedUnit =
            XrayArtifactLoader
                .loadFromJar(boundedJar, hostJdkFeature = 21, pinnedJdkFeature = null)
                .units
                .single()
        assertEquals("1.21.0", hostBoundedUnit.version)

        val placeholderOverlayJar = tempDir.resolve("mr-placeholder.jar")
        writeJarOrdered(
            placeholderOverlayJar,
            listOf(
                "META-INF/MANIFEST.MF" to manifest("Multi-Release: true\n"),
                "module-info.class" to moduleInfo("com.example.ph", "unspecified"),
                "META-INF/versions/11/module-info.class" to moduleInfo("com.example.ph", "1.1.0"),
                "META-INF/versions/17/module-info.class" to moduleInfo("com.example.ph", "\${project.version}"),
                "com/example/ph/A.class" to benignClass("com/example/ph/A"),
            ),
        )
        assertEquals(
            "1.1.0",
            DependencyXrayScanner
                .scanJar(placeholderOverlayJar)
                .artifacts
                .single()
                .version,
        )

        val blankOverlayJar = tempDir.resolve("mr-blank-overlay.jar")
        writeJarOrdered(
            blankOverlayJar,
            listOf(
                "META-INF/MANIFEST.MF" to manifest("Multi-Release: true\n"),
                "module-info.class" to moduleInfo("com.example.rootok", "1.0.0"),
                "META-INF/versions/17/module-info.class" to moduleInfo("com.example.rootok", "   "),
                "com/example/rootok/A.class" to benignClass("com/example/rootok/A"),
            ),
        )
        assertEquals(
            "1.0.0",
            DependencyXrayScanner
                .scanJar(blankOverlayJar)
                .artifacts
                .single()
                .version,
        )
    }

    @Test
    fun `rejects DEL C1 and overlong versions and blocks generic token shadow bypasses`() {
        assertNull(XrayArtifactIdentityLoader.normalizeVersionValue("1.0\u007F0"))
        assertNull(XrayArtifactIdentityLoader.normalizeVersionValue("1.0\u00850"))
        val overlong = "1." + "0".repeat(127)
        assertNull(XrayArtifactIdentityLoader.normalizeVersionValue(overlong))
        val exactMax = "1." + "0".repeat(126)
        assertEquals(exactMax, XrayArtifactIdentityLoader.normalizeVersionValue(exactMax))

        val delModJar = tempDir.resolve("del-mod.jar")
        writeJar(
            delModJar,
            mapOf(
                "module-info.class" to moduleInfo("com.example.del", "1.0\u007F0"),
                "com/example/del/A.class" to benignClass("com/example/del/A"),
            ),
        )
        assertNull(
            DependencyXrayScanner
                .scanJar(delModJar)
                .artifacts
                .single()
                .version,
        )

        val overlongModJar = tempDir.resolve("overlong-mod.jar")
        writeJar(
            overlongModJar,
            mapOf(
                "module-info.class" to moduleInfo("com.example.long", overlong),
                "com/example/long/A.class" to benignClass("com/example/long/A"),
            ),
        )
        assertNull(
            DependencyXrayScanner
                .scanJar(overlongModJar)
                .artifacts
                .single()
                .version,
        )

        val genericStemJar = tempDir.resolve("http-host-1.0.0.jar")
        writeJar(
            genericStemJar,
            mapOf(
                "META-INF/maven/com.example/http-client/pom.properties" to pom("com.example", "http-client", "1.0.0"),
                "org/acme/host/Alpha.class" to benignClass("org/acme/host/Alpha"),
                "org/acme/host/Beta.class" to benignClass("org/acme/host/Beta"),
            ),
        )
        val genericStemReport = DependencyXrayScanner.scanJar(genericStemJar)
        assertEquals("jar:http-host", genericStemReport.artifacts.single().id)
        assertTrue(genericStemReport.guaranteeGaps.any { it.code == XrayGuaranteeGapCode.SHADED_OR_UNIDENTIFIED_ARTIFACT })

        val stopWordModJar = tempDir.resolve("host-service-1.0.0.jar")
        writeJar(
            stopWordModJar,
            mapOf(
                "META-INF/MANIFEST.MF" to manifest("Automatic-Module-Name: org.acme.host.core\n"),
                "META-INF/maven/com.other/core/pom.properties" to pom("com.other", "core", "1.0.0"),
                "org/acme/host/Main.class" to benignClass("org/acme/host/Main"),
            ),
        )
        val stopWordReport = DependencyXrayScanner.scanJar(stopWordModJar)
        assertEquals("module:org.acme.host.core", stopWordReport.artifacts.single().id)
        assertTrue(stopWordReport.guaranteeGaps.any { it.code == XrayGuaranteeGapCode.SHADED_OR_UNIDENTIFIED_ARTIFACT })
    }

    @Test
    fun `splits ENV_AND_EXEC_PAIR from ENV_AND_NET_EXFIL_PAIR with disjoint witnesses and updates sarif and html`() {
        assertTrue(XrayRiskFlag.ENV_AND_EXEC_PAIR.ordinal > XrayRiskFlag.DYNAMIC_CLASS_DEFINE.ordinal)
        assertEquals(
            setOf(XrayRiskFlag.ENV_AND_NET_EXFIL_PAIR.name, XrayRiskFlag.ENV_AND_EXEC_PAIR.name),
            XraySarifSupport.envWitnessCategories,
        )

        val execOnlyJar = tempDir.resolve("exec-only.jar")
        writeJar(
            execOnlyJar,
            mapOf(
                "META-INF/maven/com.example/exec-only/pom.properties" to pom("com.example", "exec-only", "1.0.0"),
                "com/example/ExecOnly.class" to envAndExecClass("com/example/ExecOnly"),
            ),
        )
        val execReport = DependencyXrayScanner.scanJar(execOnlyJar)
        val execArt = execReport.artifacts.single()
        assertTrue(XrayRiskFlag.ENV_AND_EXEC_PAIR in execArt.riskFlags)
        assertFalse(XrayRiskFlag.ENV_AND_NET_EXFIL_PAIR in execArt.riskFlags)
        val execWitness = execArt.witnesses.single { it.category == XrayRiskFlag.ENV_AND_EXEC_PAIR.name }
        assertTrue(execWitness.detail.contains("JVM_EFFECT_PROCESS_EXEC"))
        assertFalse(execWitness.detail.contains("NET_"))

        val netOnlyJar = tempDir.resolve("net-only.jar")
        writeJar(
            netOnlyJar,
            mapOf(
                "META-INF/maven/com.example/net-only/pom.properties" to pom("com.example", "net-only", "1.0.0"),
                "com/example/NetOnly.class" to envAndNetClass("com/example/NetOnly"),
            ),
        )
        val netArt = DependencyXrayScanner.scanJar(netOnlyJar).artifacts.single()
        assertTrue(XrayRiskFlag.ENV_AND_NET_EXFIL_PAIR in netArt.riskFlags)
        assertFalse(XrayRiskFlag.ENV_AND_EXEC_PAIR in netArt.riskFlags)
        val netWitness = netArt.witnesses.single { it.category == XrayRiskFlag.ENV_AND_NET_EXFIL_PAIR.name }
        assertTrue(netWitness.detail.contains("JVM_EFFECT_NET_CONNECT_TCP"))
        assertFalse(netWitness.detail.contains("PROCESS_EXEC"))

        val bothJar = tempDir.resolve("both.jar")
        writeJar(
            bothJar,
            mapOf(
                "META-INF/maven/com.example/both/pom.properties" to pom("com.example", "both", "1.0.0"),
                "com/example/ExecOnly.class" to envAndExecClass("com/example/ExecOnly"),
                "com/example/NetOnly.class" to envAndNetClass("com/example/NetOnly"),
            ),
        )
        val bothReport = DependencyXrayScanner.scanJar(bothJar)
        val bothArt = bothReport.artifacts.single()
        assertTrue(XrayRiskFlag.ENV_AND_EXEC_PAIR in bothArt.riskFlags)
        assertTrue(XrayRiskFlag.ENV_AND_NET_EXFIL_PAIR in bothArt.riskFlags)
        val bothExecWitness = bothArt.witnesses.single { it.category == XrayRiskFlag.ENV_AND_EXEC_PAIR.name }
        val bothNetWitness = bothArt.witnesses.single { it.category == XrayRiskFlag.ENV_AND_NET_EXFIL_PAIR.name }
        assertEquals("Reads environment (APP_MODE,APP_URL) and reaches [JVM_EFFECT_PROCESS_EXEC]", bothExecWitness.detail)
        assertEquals("Reads environment (APP_MODE,APP_URL) and reaches [JVM_EFFECT_NET_CONNECT_TCP]", bothNetWitness.detail)

        val html = bothReport.toHtml()
        assertTrue(html.contains("\"ENV_AND_EXEC_PAIR\""))
        assertTrue(html.contains("minmax(155px, 1fr)"))
    }

    private fun pom(
        groupId: String,
        artifactId: String,
        version: String,
    ): ByteArray = "groupId=$groupId\nartifactId=$artifactId\nversion=$version\n".toByteArray(StandardCharsets.UTF_8)

    private fun manifest(extraHeaders: String): ByteArray = "Manifest-Version: 1.0\n$extraHeaders".toByteArray(StandardCharsets.UTF_8)

    private fun writeJar(
        path: Path,
        entries: Map<String, ByteArray>,
    ) {
        writeJarOrdered(path, entries.entries.map { it.key to it.value })
    }

    private fun writeJarOrdered(
        path: Path,
        entries: List<Pair<String, ByteArray>>,
    ) {
        val baos = ByteArrayOutputStream()
        ZipOutputStream(baos).use { zos ->
            entries.forEach { (name, bytes) ->
                zos.putNextEntry(ZipEntry(name))
                zos.write(bytes)
                zos.closeEntry()
            }
        }
        Files.write(path, baos.toByteArray())
    }

    private fun benignClass(internalName: String): ByteArray =
        ClassFile.of().build(ClassDesc.ofInternalName(internalName)) { cb ->
            cb.withMethodBody("noop", ConstantDescs.MTD_void, ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC) { it.return_() }
        }

    private fun moduleInfo(
        name: String,
        version: String?,
    ): ByteArray =
        ClassFile.of().build(ClassDesc.of("module-info")) { cb ->
            cb.withFlags(ClassFile.ACC_MODULE)
            cb.with(
                ModuleAttribute.of(ModuleDesc.of(name)) { mb ->
                    if (version != null) {
                        mb.moduleVersion(version)
                    }
                },
            )
        }

    private fun envAndExecClass(internalName: String): ByteArray =
        ClassFile.of().build(ClassDesc.ofInternalName(internalName)) { cb ->
            cb.withMethodBody("run", ConstantDescs.MTD_void, ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC) { code ->
                code.ldc(code.constantPool().stringEntry("APP_MODE"))
                code.invokestatic(
                    ClassDesc.of("java.lang.System"),
                    "getenv",
                    MethodTypeDesc.of(ConstantDescs.CD_String, ConstantDescs.CD_String),
                )
                code.pop()
                code.invokestatic(
                    ClassDesc.of("java.lang.Runtime"),
                    "getRuntime",
                    MethodTypeDesc.of(ClassDesc.of("java.lang.Runtime")),
                )
                code.ldc(code.constantPool().stringEntry("id"))
                code.invokevirtual(
                    ClassDesc.of("java.lang.Runtime"),
                    "exec",
                    MethodTypeDesc.of(ClassDesc.of("java.lang.Process"), ConstantDescs.CD_String),
                )
                code.pop()
                code.return_()
            }
        }

    private fun envAndNetClass(internalName: String): ByteArray =
        ClassFile.of().build(ClassDesc.ofInternalName(internalName)) { cb ->
            cb.withMethodBody("connect", ConstantDescs.MTD_void, ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC) { code ->
                code.ldc(code.constantPool().stringEntry("APP_URL"))
                code.invokestatic(
                    ClassDesc.of("java.lang.System"),
                    "getenv",
                    MethodTypeDesc.of(ConstantDescs.CD_String, ConstantDescs.CD_String),
                )
                code.pop()
                code.new_(ClassDesc.of("java.net.Socket"))
                code.dup()
                code.ldc(code.constantPool().stringEntry("example.com"))
                code.bipush(80)
                code.invokespecial(
                    ClassDesc.of("java.net.Socket"),
                    "<init>",
                    MethodTypeDesc.of(ConstantDescs.CD_void, ConstantDescs.CD_String, ConstantDescs.CD_int),
                )
                code.pop()
                code.return_()
            }
        }
}
