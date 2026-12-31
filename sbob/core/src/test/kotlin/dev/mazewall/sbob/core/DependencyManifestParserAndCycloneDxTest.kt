package dev.mazewall.sbob.core

import dev.mazewall.sbob.core.internal.DependencyManifestParser
import dev.mazewall.sbob.core.internal.GavCoordinate
import dev.mazewall.sbob.core.internal.MavenGavResolutionOptions
import dev.mazewall.sbob.core.internal.MavenGavResolver
import dev.mazewall.sbob.core.internal.MavenPomParser
import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.JvmEffect
import dev.mazewall.sbob.schema.SbobFailureException
import dev.mazewall.sbob.schema.Sha256
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream

class DependencyManifestParserAndCycloneDxTest {
    @Test
    fun `parses gradle lockfile filtering runtime and compile configs and rejects invalid inputs`(
        @TempDir tmp: Path,
    ) {
        val lockfile = tmp.resolve("gradle.lockfile")
        Files.writeString(
            lockfile,
            """
            # This is a Gradle generated file for dependency locking.
            com.acme:alpha:1.2.3=compileClasspath,runtimeClasspath
            com.acme:beta:2.0.0=runtimeClasspath
            com.acme:test-only:3.0.0=testRuntimeClasspath
            empty=annotationProcessor
            """.trimIndent(),
            StandardCharsets.UTF_8,
        )
        val parsed = DependencyManifestParser.parseGradleLockfile(lockfile)
        assertEquals("gradle.lockfile", parsed.subjectName)
        assertEquals(listOf("com.acme:alpha:1.2.3", "com.acme:beta:2.0.0"), parsed.coordinates.map { it.displayCoordinates })

        val badLock = tmp.resolve("bad.lockfile")
        Files.writeString(badLock, "com.acme:snap:1.0.0-SNAPSHOT=runtimeClasspath\n")
        assertEquals(
            ExitCode.ERR_INVALID_CONFIGURATION,
            assertThrows(SbobFailureException::class.java) { DependencyManifestParser.parseGradleLockfile(badLock) }.exitCode,
        )

        val linkLock = tmp.resolve("link.lockfile")
        Files.createSymbolicLink(linkLock, lockfile)
        assertEquals(
            ExitCode.ERR_INVALID_CONFIGURATION,
            assertThrows(SbobFailureException::class.java) { DependencyManifestParser.parseGradleLockfile(linkLock) }.exitCode,
        )

        val nonPreferred = tmp.resolve("custom.lockfile")
        Files.writeString(
            nonPreferred,
            """
            com.acme:main:1.0.0=appClasspath
            com.acme:ignored-test:1.0.0=unitTestClasspath
            com.acme:ignored-ap:1.0.0=annotationProcessor
            """.trimIndent(),
        )
        val customParsed = DependencyManifestParser.parseGradleLockfile(nonPreferred)
        assertEquals(listOf("com.acme:main:1.0.0"), customParsed.coordinates.map { it.displayCoordinates })
    }

    @Test
    fun `parses CycloneDX JSON SBOM handling maven purls classifiers and skipped non-maven components`(
        @TempDir tmp: Path,
    ) {
        val sbom = tmp.resolve("bom.cdx.json")
        Files.writeString(
            sbom,
            """
            {
              "bomFormat": "CycloneDX",
              "specVersion": "1.5",
              "metadata": {
                "component": { "type": "application", "group": "com.acme", "name": "orders", "version": "1.2.0" }
              },
              "components": [
                { "type": "library", "purl": "pkg:maven/com.acme/core@1.0.0?classifier=linux" },
                { "type": "library", "purl": "pkg:maven/com.acme/bom@1.0.0?type=pom" },
                { "type": "library", "group": "com.acme", "name": "plain", "version": "2.0.0" },
                { "type": "library", "purl": "pkg:npm/lodash@4.17.21" }
              ]
            }
            """.trimIndent(),
        )
        val parsed = DependencyManifestParser.parseCycloneDxJson(sbom)
        assertEquals("com.acme:orders:1.2.0", parsed.subjectName)
        assertEquals(
            listOf("com.acme:core:1.0.0:linux", "com.acme:plain:2.0.0"),
            parsed.coordinates.map { it.displayCoordinates },
        )
        assertEquals(listOf("pkg:maven/com.acme/bom@1.0.0?type=pom", "pkg:npm/lodash@4.17.21"), parsed.skippedNonMavenComponents)

        val wrongFormat = tmp.resolve("bad.cdx.json")
        Files.writeString(wrongFormat, """{"bomFormat":"SPDX","components":[]}""")
        assertEquals(
            ExitCode.ERR_INVALID_CONFIGURATION,
            assertThrows(SbobFailureException::class.java) { DependencyManifestParser.parseCycloneDxJson(wrongFormat) }.exitCode,
        )
    }

    @Test
    fun `parses local project pom with SNAPSHOT self version relativePath parent and BOM import`(
        @TempDir tmp: Path,
    ) {
        val repoDir = tmp.resolve("m2")
        val parentDir = Files.createDirectories(tmp.resolve("parent"))
        val childDir = Files.createDirectories(parentDir.resolve("service"))
        val depJar = buildEmptyJar(tmp.resolve("dep.jar"))
        stageLocalArtifact(repoDir, "com.acme", "dep", "1.4.0", depJar)
        stageLocalPom(
            repoDir,
            "com.acme",
            "acme-bom",
            "2.0.0",
            """
            <project>
              <modelVersion>4.0.0</modelVersion>
              <groupId>com.acme</groupId>
              <artifactId>acme-bom</artifactId>
              <version>2.0.0</version>
              <packaging>pom</packaging>
              <dependencyManagement>
                <dependencies>
                  <dependency>
                    <groupId>com.acme</groupId>
                    <artifactId>dep</artifactId>
                    <version>1.4.0</version>
                  </dependency>
                </dependencies>
              </dependencyManagement>
            </project>
            """.trimIndent(),
        )
        Files.writeString(
            parentDir.resolve("pom.xml"),
            """
            <project>
              <modelVersion>4.0.0</modelVersion>
              <groupId>com.acme</groupId>
              <artifactId>acme-parent</artifactId>
              <version>1.0.0-SNAPSHOT</version>
              <packaging>pom</packaging>
              <dependencyManagement>
                <dependencies>
                  <dependency>
                    <groupId>com.acme</groupId>
                    <artifactId>acme-bom</artifactId>
                    <version>2.0.0</version>
                    <type>pom</type>
                    <scope>import</scope>
                  </dependency>
                </dependencies>
              </dependencyManagement>
            </project>
            """.trimIndent(),
        )
        val childPom = childDir.resolve("pom.xml")
        Files.writeString(
            childPom,
            """
            <project>
              <modelVersion>4.0.0</modelVersion>
              <parent>
                <groupId>com.acme</groupId>
                <artifactId>acme-parent</artifactId>
                <version>1.0.0-SNAPSHOT</version>
                <relativePath>../pom.xml</relativePath>
              </parent>
              <artifactId>orders-service</artifactId>
              <dependencies>
                <dependency>
                  <groupId>com.acme</groupId>
                  <artifactId>dep</artifactId>
                </dependency>
              </dependencies>
            </project>
            """.trimIndent(),
        )
        val (subject, jars) =
            MavenGavResolver.resolveLocalPom(
                childPom,
                MavenGavResolutionOptions(repositories = listOf(repoDir.toUri().toASCIIString()), m2CacheDir = tmp.resolve("cache")),
            )
        assertEquals("com.acme:orders-service:1.0.0-SNAPSHOT", subject)
        assertEquals(1, jars.size)

        val snapDepPom = tmp.resolve("snap-dep-pom.xml")
        Files.writeString(
            snapDepPom,
            """
            <project>
              <modelVersion>4.0.0</modelVersion>
              <groupId>com.acme</groupId>
              <artifactId>app</artifactId>
              <version>1.0.0-SNAPSHOT</version>
              <dependencies>
                <dependency>
                  <groupId>com.acme</groupId>
                  <artifactId>bad</artifactId>
                  <version>1.0.0-SNAPSHOT</version>
                </dependency>
              </dependencies>
            </project>
            """.trimIndent(),
        )
        assertEquals(
            ExitCode.ERR_INVALID_CONFIGURATION,
            assertThrows(SbobFailureException::class.java) {
                MavenPomParser.parseLocalProjectPom(snapDepPom) { error("unexpected remote fetch") }
            }.exitCode,
        )
    }

    @Test
    fun `renders deterministic timestamp-free CycloneDX 1_5 JSON enriched with SBoB capability properties`() {
        val report =
            XrayReport(
                subjectName = "orders-app",
                completeness = XrayCompleteness.COMPLETE_WITH_STATIC_LIMITATIONS,
                analyzerVersion = "0.2.0",
                artifacts =
                    listOf(
                        XrayArtifactReport(
                            id = "com.acme:http-client",
                            version = "1.2.3",
                            sha256 = "a".repeat(64),
                            location = "http-client.jar",
                            roles = listOf(XrayArtifactRole.LIBRARY),
                            effects = listOf(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP),
                            clinitEffects = listOf(JvmEffect.JVM_EFFECT_FS_READ),
                            appReachableEffects = setOf(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP),
                            riskFlags = listOf(XrayRiskFlag.CLINIT_OS_SINK),
                            envVars = listOf("HTTP_PROXY"),
                            readsFullEnv = true,
                            requiresNativeAccess = true,
                        ),
                    ),
            )
        val cdx1 = report.toCycloneDxJson()
        assertEquals(cdx1, report.render(XrayOutputFormat.CYCLONEDX))
        assertEquals(cdx1, report.toCycloneDxJson())

        val root = Json.parseToJsonElement(cdx1).jsonObject
        assertEquals("CycloneDX", root["bomFormat"]!!.jsonPrimitive.content)
        assertEquals("1.5", root["specVersion"]!!.jsonPrimitive.content)
        val comp = root["components"]!!.jsonArray.single().jsonObject
        assertEquals("pkg:maven/com.acme/http-client@1.2.3", comp["purl"]!!.jsonPrimitive.content)
        assertEquals(
            "a".repeat(64),
            comp["hashes"]!!
                .jsonArray
                .single()
                .jsonObject["content"]!!
                .jsonPrimitive
                .content,
        )
        val propNames =
            comp["properties"]!!
                .jsonArray
                .map { it.jsonObject["name"]!!.jsonPrimitive.content }
                .toSet()
        assertTrue("mazewall:sbob:effect" in propNames)
        assertTrue("mazewall:sbob:clinitEffect" in propNames)
        assertTrue("mazewall:sbob:appReachableEffect" in propNames)
        assertTrue("mazewall:sbob:riskFlag" in propNames)
        assertTrue("mazewall:sbob:envVar" in propNames)
        assertTrue("mazewall:sbob:readsFullEnv" in propNames)
        assertTrue("mazewall:sbob:requiresNativeAccess" in propNames)
    }

    @Test
    fun `manifest parser traverses nested CycloneDX preserves skipped count rejects colons and filters non-jar purls`(
        @TempDir tmp: Path,
    ) {
        val skippedEntries = (1..30).joinToString(",") { """{ "type": "library", "purl": "pkg:npm/pkg-$it@1.0.0" }""" }
        val nestedSbom = tmp.resolve("nested.cdx.json")
        Files.writeString(
            nestedSbom,
            """
            {
              "bomFormat": "CycloneDX",
              "specVersion": "1.5",
              "components": [
                {
                  "type": "application",
                  "name": "outer",
                  "components": [
                    { "type": "library", "purl": "PKG:MAVEN/com.acme/inner@1.2.3" },
                    { "type": "library", "purl": "pkg:maven/com.acme/web@1.0.0?type=war" },
                    { "type": "library", "purl": "pkg:maven/com.acme/src@1.0.0?classifier=sources" }
                  ]
                },
                $skippedEntries
              ]
            }
            """.trimIndent(),
        )
        val parsed = DependencyManifestParser.parseCycloneDxJson(nestedSbom)
        assertEquals(listOf(GavCoordinate("com.acme", "inner", "1.2.3")), parsed.coordinates)
        assertEquals(33, parsed.skippedNonMavenCount)
        assertEquals(25, parsed.skippedNonMavenComponents.size)

        val colonSbom = tmp.resolve("colon.cdx.json")
        Files.writeString(
            colonSbom,
            """
            {
              "bomFormat": "CycloneDX",
              "components": [
                { "type": "library", "group": "com.acme", "name": "foo:1.0.0", "version": "linux" }
              ]
            }
            """.trimIndent(),
        )
        assertEquals(
            ExitCode.ERR_INVALID_CONFIGURATION,
            assertThrows(SbobFailureException::class.java) { DependencyManifestParser.parseCycloneDxJson(colonSbom) }.exitCode,
        )

        val escapedBidiSbom = tmp.resolve("bidi.cdx.json")
        Files.writeString(
            escapedBidiSbom,
            """
            {
              "bomFormat": "CycloneDX",
              "metadata": { "component": { "name": "app\u202E" } },
              "components": [
                { "type": "library", "purl": "pkg:maven/com.acme/inner@1.2.3" }
              ]
            }
            """.trimIndent(),
        )
        assertEquals(
            ExitCode.ERR_INVALID_CONFIGURATION,
            assertThrows(SbobFailureException::class.java) { DependencyManifestParser.parseCycloneDxJson(escapedBidiSbom) }.exitCode,
        )
    }

    @Test
    fun `local POM rejects absolute and symlinked relativePath inherits parent deps and handles DM override after BOM`(
        @TempDir tmp: Path,
    ) {
        val repoDir = tmp.resolve("repo")
        val cacheDir = tmp.resolve("cache")
        val jar = buildEmptyJar(tmp.resolve("empty.jar"))
        stageLocalArtifact(repoDir, "com.acme", "parent-dep", "1.0.0", jar)
        stageLocalArtifact(repoDir, "com.acme", "override-lib", "2.0.0", jar)
        stageLocalArtifact(repoDir, "com.acme", "override-lib", "1.0.0", jar)
        stageLocalPom(
            repoDir,
            "com.acme",
            "my-bom",
            "1.0.0",
            """
            <project>
              <modelVersion>4.0.0</modelVersion>
              <groupId>com.acme</groupId>
              <artifactId>my-bom</artifactId>
              <version>1.0.0</version>
              <packaging>pom</packaging>
              <dependencyManagement>
                <dependencies>
                  <dependency>
                    <groupId>com.acme</groupId>
                    <artifactId>override-lib</artifactId>
                    <version>1.0.0</version>
                  </dependency>
                </dependencies>
              </dependencyManagement>
            </project>
            """.trimIndent(),
        )

        val absParentPom = tmp.resolve("abs/pom.xml")
        Files.createDirectories(absParentPom.parent)
        Files.writeString(
            absParentPom,
            """
            <project>
              <modelVersion>4.0.0</modelVersion>
              <groupId>com.acme</groupId>
              <artifactId>app</artifactId>
              <version>1.0.0</version>
              <parent>
                <groupId>com.acme</groupId>
                <artifactId>parent</artifactId>
                <version>1.0.0</version>
                <relativePath>/etc/passwd</relativePath>
              </parent>
            </project>
            """.trimIndent(),
        )
        assertEquals(
            ExitCode.ERR_INVALID_CONFIGURATION,
            assertThrows(SbobFailureException::class.java) {
                MavenGavResolver.resolveLocalPom(
                    absParentPom,
                    MavenGavResolutionOptions(repositories = listOf(repoDir.toUri().toASCIIString()), m2CacheDir = cacheDir),
                )
            }.exitCode,
        )

        val projectRoot = Files.createDirectories(tmp.resolve("reactor"))
        val realDir = Files.createDirectories(tmp.resolve("outside"))
        Files.writeString(realDir.resolve("pom.xml"), "<project><groupId>com.acme</groupId><artifactId>parent</artifactId><version>1.0.0</version></project>")
        val linkDir = projectRoot.resolve("linkdir")
        Files.createSymbolicLink(linkDir, realDir)
        val symChildPom = projectRoot.resolve("child-sym.xml")
        Files.writeString(
            symChildPom,
            """
            <project>
              <modelVersion>4.0.0</modelVersion>
              <parent>
                <groupId>com.acme</groupId>
                <artifactId>parent</artifactId>
                <version>1.0.0</version>
                <relativePath>linkdir/pom.xml</relativePath>
              </parent>
              <artifactId>child</artifactId>
            </project>
            """.trimIndent(),
        )
        assertEquals(
            ExitCode.ERR_INVALID_CONFIGURATION,
            assertThrows(SbobFailureException::class.java) {
                MavenGavResolver.resolveLocalPom(
                    symChildPom,
                    MavenGavResolutionOptions(repositories = listOf(repoDir.toUri().toASCIIString()), m2CacheDir = cacheDir),
                )
            }.exitCode,
        )
    }

    @Test
    fun `local POM inherits parent dependencies and applies direct DM override declared after BOM import`(
        @TempDir tmp: Path,
    ) {
        val repoDir = tmp.resolve("repo")
        val cacheDir = tmp.resolve("cache")
        val jar = buildEmptyJar(tmp.resolve("empty.jar"))
        stageLocalArtifact(repoDir, "com.acme", "parent-dep", "1.0.0", jar)
        stageLocalArtifact(repoDir, "com.acme", "override-lib", "2.0.0", jar)
        stageLocalArtifact(repoDir, "com.acme", "override-lib", "1.0.0", jar)
        stageLocalPom(
            repoDir,
            "com.acme",
            "my-bom",
            "1.0.0",
            """
            <project>
              <modelVersion>4.0.0</modelVersion>
              <groupId>com.acme</groupId>
              <artifactId>my-bom</artifactId>
              <version>1.0.0</version>
              <packaging>pom</packaging>
              <dependencyManagement>
                <dependencies>
                  <dependency>
                    <groupId>com.acme</groupId>
                    <artifactId>override-lib</artifactId>
                    <version>1.0.0</version>
                  </dependency>
                </dependencies>
              </dependencyManagement>
            </project>
            """.trimIndent(),
        )
        val projectRoot = Files.createDirectories(tmp.resolve("reactor"))
        Files.writeString(
            projectRoot.resolve("pom.xml"),
            """
            <project>
              <modelVersion>4.0.0</modelVersion>
              <groupId>com.acme</groupId>
              <artifactId>parent</artifactId>
              <version>1.0.0</version>
              <packaging>pom</packaging>
              <dependencies>
                <dependency>
                  <groupId>com.acme</groupId>
                  <artifactId>parent-dep</artifactId>
                  <version>1.0.0</version>
                </dependency>
              </dependencies>
            </project>
            """.trimIndent(),
        )
        val childDir = Files.createDirectories(projectRoot.resolve("child"))
        val childPom = childDir.resolve("pom.xml")
        Files.writeString(
            childPom,
            """
            <project>
              <modelVersion>4.0.0</modelVersion>
              <parent>
                <groupId>com.acme</groupId>
                <artifactId>parent</artifactId>
                <version>1.0.0</version>
                <relativePath>../pom.xml</relativePath>
              </parent>
              <artifactId>child</artifactId>
              <dependencyManagement>
                <dependencies>
                  <dependency>
                    <groupId>com.acme</groupId>
                    <artifactId>my-bom</artifactId>
                    <version>1.0.0</version>
                    <type>pom</type>
                    <scope>import</scope>
                  </dependency>
                  <dependency>
                    <groupId>com.acme</groupId>
                    <artifactId>override-lib</artifactId>
                    <version>2.0.0</version>
                  </dependency>
                </dependencies>
              </dependencyManagement>
              <dependencies>
                <dependency>
                  <groupId>com.acme</groupId>
                  <artifactId>override-lib</artifactId>
                </dependency>
              </dependencies>
            </project>
            """.trimIndent(),
        )
        val (_, jars) =
            MavenGavResolver.resolveLocalPom(
                childPom,
                MavenGavResolutionOptions(repositories = listOf(repoDir.toUri().toASCIIString()), m2CacheDir = cacheDir),
            )
        val names = jars.map { it.fileName.toString() }.toSet()
        assertTrue("parent-dep-1.0.0.jar" in names)
        assertTrue("override-lib-2.0.0.jar" in names)
        assertFalse("override-lib-1.0.0.jar" in names)
    }

    @Test
    fun `resolveAll no-transitive scans multiple versions ignores dep ranges and exporter ensures unique bom-ref without synthetic purls`(
        @TempDir tmp: Path,
    ) {
        val repoDir = tmp.resolve("repo")
        val cacheDir = tmp.resolve("cache")
        val jar = buildEmptyJar(tmp.resolve("empty.jar"))
        stageLocalArtifact(repoDir, "com.acme", "multi", "1.0.0", jar)
        stageLocalPom(
            repoDir,
            "com.acme",
            "multi",
            "2.0.0",
            """
            <project>
              <modelVersion>4.0.0</modelVersion>
              <groupId>com.acme</groupId>
              <artifactId>multi</artifactId>
              <version>2.0.0</version>
              <dependencies>
                <dependency>
                  <groupId>com.acme</groupId>
                  <artifactId>unresolvable</artifactId>
                  <version>[1.0,2.0)</version>
                </dependency>
              </dependencies>
            </project>
            """.trimIndent(),
        )
        val multi2Dir = repoDir.resolve("com/acme/multi/2.0.0")
        val bytes = Files.readAllBytes(jar)
        Files.write(multi2Dir.resolve("multi-2.0.0.jar"), bytes)
        Files.writeString(multi2Dir.resolve("multi-2.0.0.jar.sha256"), Sha256.hex(bytes))

        val jars =
            MavenGavResolver.resolveAll(
                listOf(GavCoordinate("com.acme", "multi", "1.0.0"), GavCoordinate("com.acme", "multi", "2.0.0")),
                MavenGavResolutionOptions(repositories = listOf(repoDir.toUri().toASCIIString()), m2CacheDir = cacheDir, transitive = false),
            )
        assertEquals(setOf("multi-1.0.0.jar", "multi-2.0.0.jar"), jars.map { it.fileName.toString() }.toSet())

        val report =
            XrayReport(
                subjectName = "multi",
                completeness = XrayCompleteness.COMPLETE_WITH_STATIC_LIMITATIONS,
                artifacts =
                    listOf(
                        XrayArtifactReport(
                            id = "com.acme:dup",
                            version = "1.0.0",
                            sha256 = "A".repeat(64),
                            location = "a.jar",
                            systemProperties = listOf("java.home"),
                            readsFullSysProps = true,
                            hasDynamicSysProp = true,
                        ),
                        XrayArtifactReport(
                            id = "com.acme:dup",
                            version = "1.0.0",
                            sha256 = "B".repeat(64),
                            location = "b.jar",
                        ),
                        XrayArtifactReport(
                            id = "jar:my-shaded",
                            version = "1.0.0",
                            sha256 = "c".repeat(64),
                            location = "my-shaded.jar",
                        ),
                    ),
            )
        val root = Json.parseToJsonElement(report.toCycloneDxJson()).jsonObject
        val components = root["components"]!!.jsonArray.map { it.jsonObject }
        val bomRefs = components.map { it["bom-ref"]!!.jsonPrimitive.content }
        assertEquals(bomRefs.size, bomRefs.toSet().size)
        val dupComp = components.first { it["name"]!!.jsonPrimitive.content == "dup" }
        val hashContent =
            dupComp["hashes"]!!
                .jsonArray
                .single()
                .jsonObject["content"]!!
                .jsonPrimitive
                .content
        assertEquals("a".repeat(64), hashContent)
        val props =
            dupComp["properties"]!!
                .jsonArray
                .map { it.jsonObject["name"]!!.jsonPrimitive.content }
                .toSet()
        assertTrue("mazewall:sbob:systemProperty" in props)
        assertTrue("mazewall:sbob:readsFullSysProps" in props)
        assertTrue("mazewall:sbob:hasDynamicSysProp" in props)
        val synthetic = components.single { it["bom-ref"]!!.jsonPrimitive.content == "jar:my-shaded" }
        assertTrue("group" !in synthetic)
        assertTrue("purl" !in synthetic)
    }

    private fun buildEmptyJar(path: Path): Path {
        JarOutputStream(Files.newOutputStream(path)).use { jos ->
            jos.putNextEntry(JarEntry("META-INF/MANIFEST.MF"))
            jos.write("Manifest-Version: 1.0\n".toByteArray(StandardCharsets.UTF_8))
            jos.closeEntry()
        }
        return path
    }

    private fun stageLocalPom(
        repoRoot: Path,
        group: String,
        artifact: String,
        version: String,
        pomXml: String,
    ) {
        val dir = Files.createDirectories(repoRoot.resolve(group.replace('.', '/')).resolve(artifact).resolve(version))
        val pomFile = dir.resolve("$artifact-$version.pom")
        Files.writeString(pomFile, pomXml, StandardCharsets.UTF_8)
        Files.writeString(dir.resolve("$artifact-$version.pom.sha256"), Sha256.hex(pomXml.toByteArray(StandardCharsets.UTF_8)))
    }

    private fun stageLocalArtifact(
        repoRoot: Path,
        group: String,
        artifact: String,
        version: String,
        jarPath: Path,
    ) {
        val pom =
            """
            <project>
              <modelVersion>4.0.0</modelVersion>
              <groupId>$group</groupId>
              <artifactId>$artifact</artifactId>
              <version>$version</version>
            </project>
            """.trimIndent()
        stageLocalPom(repoRoot, group, artifact, version, pom)
        val dir = repoRoot.resolve(group.replace('.', '/')).resolve(artifact).resolve(version)
        val bytes = Files.readAllBytes(jarPath)
        Files.write(dir.resolve("$artifact-$version.jar"), bytes)
        Files.writeString(dir.resolve("$artifact-$version.jar.sha256"), Sha256.hex(bytes))
    }
}
