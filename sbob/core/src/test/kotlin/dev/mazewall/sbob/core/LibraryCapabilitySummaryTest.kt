package dev.mazewall.sbob.core

import dev.mazewall.sbob.core.internal.LibraryCapabilityResolver
import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.JvmEffect
import dev.mazewall.sbob.schema.LibraryCapabilityOverride
import dev.mazewall.sbob.schema.LibraryCapabilityPolicy
import dev.mazewall.sbob.schema.LibraryCapabilitySummary
import dev.mazewall.sbob.schema.SbobFailureException
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.ByteArrayOutputStream
import java.lang.classfile.ClassFile
import java.lang.classfile.CodeBuilder
import java.lang.constant.ClassDesc
import java.lang.constant.ConstantDescs
import java.lang.constant.MethodTypeDesc
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream

class LibraryCapabilitySummaryTest {
    @Test
    fun `built-in library capability catalog parses cleanly with unique ids and valid effect subsets`() {
        val catalog = LibraryCapabilityResolver.loadBuiltinCatalog()
        assertTrue(catalog.size >= 30, "Expected at least 30 built-in summaries, got ${catalog.size}")
        assertEquals(catalog.size, catalog.map { it.id }.toSet().size, "Built-in catalog ids must be unique")
        for (entry in catalog) {
            assertTrue(entry.ceilingEffects.containsAll(entry.effectiveSteadyStateEffects), "Invalid steady subset for ${entry.id}")
            assertTrue(entry.rationale.isNotBlank(), "Missing rationale for ${entry.id}")
        }
    }

    @Test
    fun `caps Netty effects via Maven coordinates records audit retains classes and drops startup bind and native load`(
        @TempDir tmp: Path,
    ) {
        val cf = ClassFile.of()
        val nettyCommonJar =
            nestedJar(
                coords = listOf("io.netty" to ("netty-common" to "4.2.20.Final")),
                classes =
                    mapOf(
                        "io/netty/util/FakeLoader" to
                            buildClass(cf, "io/netty/util/FakeLoader") { cb ->
                                cb.withMethodBody("run", ConstantDescs.MTD_void, ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC) { code ->
                                    emitProcessStart(code)
                                    code.aconst_null()
                                    code.invokestatic(
                                        ClassDesc.ofInternalName("java/lang/System"),
                                        "load",
                                        MethodTypeDesc.ofDescriptor("(Ljava/lang/String;)V"),
                                    )
                                    code.aconst_null()
                                    code.invokestatic(
                                        ClassDesc.ofInternalName("java/nio/file/Files"),
                                        "readString",
                                        MethodTypeDesc.ofDescriptor("(Ljava/nio/file/Path;)Ljava/lang/String;"),
                                    )
                                    code.pop()
                                    code.return_()
                                }
                            },
                    ),
            )
        val nettyTransportJar =
            nestedJar(
                coords = listOf("io.netty" to ("netty-transport" to "4.2.20.Final")),
                classes =
                    mapOf(
                        "io/netty/channel/FakeServer" to
                            buildClass(cf, "io/netty/channel/FakeServer") { cb ->
                                cb.withMethodBody("bindAndAccept", ConstantDescs.MTD_void, ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC) { code ->
                                    code.aconst_null()
                                    code.aconst_null()
                                    code.invokevirtual(
                                        ClassDesc.ofInternalName("java/nio/channels/ServerSocketChannel"),
                                        "bind",
                                        MethodTypeDesc.ofDescriptor("(Ljava/net/SocketAddress;)Ljava/nio/channels/ServerSocketChannel;"),
                                    )
                                    code.pop()
                                    code.aconst_null()
                                    code.invokevirtual(
                                        ClassDesc.ofInternalName("java/nio/channels/ServerSocketChannel"),
                                        "accept",
                                        MethodTypeDesc.ofDescriptor("()Ljava/nio/channels/SocketChannel;"),
                                    )
                                    code.pop()
                                    code.return_()
                                }
                            },
                    ),
            )
        val jar =
            buildFatJar(
                dest = tmp.resolve("netty-capped.jar"),
                mainBody = { code ->
                    code.invokestatic(ClassDesc.ofInternalName("io/netty/util/FakeLoader"), "run", ConstantDescs.MTD_void)
                    code.invokestatic(ClassDesc.ofInternalName("io/netty/channel/FakeServer"), "bindAndAccept", ConstantDescs.MTD_void)
                    code.return_()
                },
                extraAppClasses =
                    mapOf(
                        "com/acme/NettyController" to
                            buildClass(cf, "com/acme/NettyController") { cb ->
                                val scopeAnn =
                                    java.lang.classfile.attribute.RuntimeInvisibleAnnotationsAttribute.of(
                                        java.lang.classfile.Annotation.of(
                                            ClassDesc.ofInternalName("dev/mazewall/sbob/annotations/SbobScope"),
                                        ),
                                    )
                                cb.withMethod("handle", ConstantDescs.MTD_void, ClassFile.ACC_PUBLIC) { mb ->
                                    mb.with(scopeAnn)
                                    mb.withCode { code ->
                                        code.invokestatic(
                                            ClassDesc.ofInternalName("io/netty/channel/FakeServer"),
                                            "bindAndAccept",
                                            ConstantDescs.MTD_void,
                                        )
                                        code.return_()
                                    }
                                }
                            },
                    ),
                nestedJars =
                    mapOf(
                        "netty-common-4.2.20.Final.jar" to nettyCommonJar,
                        "netty-transport-4.2.20.Final.jar" to nettyTransportJar,
                    ),
            )

        val first = SbobGenerator.analyze(FatJarUniverse.open(jar))
        val second = SbobGenerator.analyze(FatJarUniverse.open(jar))
        assertEquals(first.canonicalContentSha256, second.canonicalContentSha256)
        assertEquals(first.jvmProfile.toYaml(), second.jvmProfile.toYaml())

        val fx = first.jvmProfile.processEffects
        assertTrue(JvmEffect.JVM_EFFECT_PROCESS_EXEC in fx.absentAndDenied)
        assertTrue(JvmEffect.JVM_EFFECT_NATIVE_LIB_LOAD in fx.steadyStatePostStartupDrop)
        assertTrue(JvmEffect.JVM_EFFECT_NET_BIND_LISTEN in fx.steadyStatePostStartupDrop)
        assertTrue(JvmEffect.JVM_EFFECT_NET_ACCEPT in fx.required)
        assertFalse(JvmEffect.JVM_EFFECT_NET_ACCEPT in fx.steadyStatePostStartupDrop)
        assertTrue(JvmEffect.JVM_EFFECT_FS_READ in fx.required)

        val allowed = first.classesAllow.lines().toSet()
        assertTrue("io/netty/util/FakeLoader" in allowed)
        assertTrue("io/netty/channel/FakeServer" in allowed)

        val summaries = first.jvmProfile.audit.appliedLibrarySummaries
        val common = summaries.first { it.id == "builtin:io.netty:netty-common" }
        assertTrue(JvmEffect.JVM_EFFECT_PROCESS_EXEC in common.cappedEffects)
        assertEquals("4.2.20.Final", common.matchedVersion)
        val transport = summaries.first { it.id == "builtin:io.netty:netty-transport" }
        assertEquals("netty-transport-4.2.20.Final.jar", transport.matchedJar)
        assertTrue(JvmEffect.JVM_EFFECT_NET_BIND_LISTEN in transport.steadyStateEffects.notPresent())
    }

    @Test
    fun `never caps application callbacks invoked by summarized parser libraries`(
        @TempDir tmp: Path,
    ) {
        val cf = ClassFile.of()
        val jacksonJar =
            nestedJar(
                coords = listOf("tools.jackson.core" to ("jackson-databind" to "3.1.8")),
                classes =
                    mapOf(
                        "tools/jackson/databind/FakeMapper" to
                            buildClass(cf, "tools/jackson/databind/FakeMapper") { cb ->
                                cb.withMethodBody("read", ConstantDescs.MTD_void, ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC) { code ->
                                    code.invokestatic(
                                        ClassDesc.ofInternalName("com/acme/CustomDeser"),
                                        "onToken",
                                        ConstantDescs.MTD_void,
                                    )
                                    code.return_()
                                }
                            },
                    ),
            )
        val jar =
            buildFatJar(
                dest = tmp.resolve("callback-app.jar"),
                mainBody = { code ->
                    code.invokestatic(ClassDesc.ofInternalName("tools/jackson/databind/FakeMapper"), "read", ConstantDescs.MTD_void)
                    code.return_()
                },
                extraAppClasses =
                    mapOf(
                        "com/acme/CustomDeser" to
                            buildClass(cf, "com/acme/CustomDeser") { cb ->
                                cb.withMethodBody("onToken", ConstantDescs.MTD_void, ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC) { code ->
                                    emitProcessStart(code)
                                    code.return_()
                                }
                            },
                    ),
                nestedJars = mapOf("jackson-databind-3.1.8.jar" to jacksonJar),
            )

        val res = SbobGenerator.analyze(FatJarUniverse.open(jar))
        assertTrue(JvmEffect.JVM_EFFECT_PROCESS_EXEC in res.jvmProfile.processEffects.required)
        assertTrue(
            res.jvmProfile.audit.appliedLibrarySummaries
                .any { it.id == "builtin:tools.jackson.core:jackson-databind" },
        )
    }

    @Test
    fun `applies user allow disable and useBuiltinCatalog overrides cleanly`(
        @TempDir tmp: Path,
    ) {
        val cf = ClassFile.of()
        val logbackJar =
            nestedJar(
                coords = listOf("ch.qos.logback" to ("logback-classic" to "1.6.6")),
                classes =
                    mapOf(
                        "ch/qos/logback/classic/FakeAppender" to
                            buildClass(cf, "ch/qos/logback/classic/FakeAppender") { cb ->
                                cb.withMethodBody("send", ConstantDescs.MTD_void, ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC) { code ->
                                    code.aconst_null()
                                    code.aconst_null()
                                    code.invokevirtual(
                                        ClassDesc.ofInternalName("java/net/Socket"),
                                        "connect",
                                        MethodTypeDesc.ofDescriptor("(Ljava/net/SocketAddress;)V"),
                                    )
                                    code.return_()
                                }
                            },
                    ),
            )
        val jar =
            buildFatJar(
                dest = tmp.resolve("logback-override.jar"),
                mainBody = { code ->
                    code.invokestatic(ClassDesc.ofInternalName("ch/qos/logback/classic/FakeAppender"), "send", ConstantDescs.MTD_void)
                    code.return_()
                },
                nestedJars = mapOf("logback-classic-1.6.6.jar" to logbackJar),
            )

        val defaultRes = SbobGenerator.analyze(FatJarUniverse.open(jar))
        assertTrue(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP in defaultRes.jvmProfile.processEffects.absentAndDenied)

        val widened =
            SbobGenerator.analyze(
                FatJarUniverse.open(jar),
                GeneratorOptions(
                    libraryCapabilities =
                        LibraryCapabilityPolicy(
                            overrides =
                                listOf(
                                    LibraryCapabilityOverride(
                                        module = "ch.qos.logback:*",
                                        allowEffects = setOf(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP),
                                    ),
                                ),
                        ),
                ),
            )
        assertTrue(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP in widened.jvmProfile.processEffects.required)

        val disabled =
            SbobGenerator.analyze(
                FatJarUniverse.open(jar),
                GeneratorOptions(
                    libraryCapabilities =
                        LibraryCapabilityPolicy(
                            overrides = listOf(LibraryCapabilityOverride(module = "ch.qos.logback:logback-classic", disableSummary = true)),
                        ),
                ),
            )
        assertTrue(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP in disabled.jvmProfile.processEffects.required)
        assertTrue(
            disabled.jvmProfile.audit.appliedLibrarySummaries
                .isEmpty(),
        )

        val noBuiltins =
            SbobGenerator.analyze(
                FatJarUniverse.open(jar),
                GeneratorOptions(libraryCapabilities = LibraryCapabilityPolicy(useBuiltinCatalog = false)),
            )
        assertTrue(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP in noBuiltins.jvmProfile.processEffects.required)
        assertTrue(
            noBuiltins.jvmProfile.audit.appliedLibrarySummaries
                .isEmpty(),
        )
    }

    @Test
    fun `resolves offline repo capability-summary_json for versioned catalog and flat overlay with strict single-JAR corroboration`(
        @TempDir tmp: Path,
    ) {
        val cf = ClassFile.of()
        val customJar =
            nestedJar(
                coords = emptyList(),
                manifestModuleName = "org.demo.custom",
                classes =
                    mapOf(
                        "org/demo/custom/Worker" to
                            buildClass(cf, "org/demo/custom/Worker") { cb ->
                                cb.withMethodBody("go", ConstantDescs.MTD_void, ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC) { code ->
                                    emitProcessStart(code)
                                    code.return_()
                                }
                            },
                    ),
            )
        val unrelatedJar =
            nestedJar(
                coords = emptyList(),
                manifestModuleName = "com.other.unrelated",
                classes =
                    mapOf(
                        "com/other/Unrelated" to
                            buildClass(cf, "com/other/Unrelated") { cb ->
                                cb.withMethodBody("run", ConstantDescs.MTD_void, ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC) { code ->
                                    code.return_()
                                }
                            },
                    ),
            )
        val jar =
            buildFatJar(
                dest = tmp.resolve("repo-summary-app.jar"),
                mainBody = { code ->
                    code.invokestatic(ClassDesc.ofInternalName("org/demo/custom/Worker"), "go", ConstantDescs.MTD_void)
                    code.invokestatic(ClassDesc.ofInternalName("com/other/Unrelated"), "run", ConstantDescs.MTD_void)
                    code.return_()
                },
                nestedJars =
                    mapOf(
                        "custom-lib-1.4.0.jar" to customJar,
                        "custom-lib-9.9.9.jar" to unrelatedJar,
                    ),
            )

        val repo = tmp.resolve("meta-repo")
        val versionDir = repo.resolve("metadata/org.demo/custom-lib/1.x")
        Files.createDirectories(versionDir)
        Files.writeString(
            repo.resolve("metadata/index.json"),
            """[{"directory":"org.demo/custom-lib","module":"org.demo:custom-lib"}]""",
            StandardCharsets.UTF_8,
        )
        Files.writeString(
            repo.resolve("metadata/org.demo/custom-lib/index.json"),
            """[{"metadata-version":"1.x","default-for":"1\\..*","latest":true}]""",
            StandardCharsets.UTF_8,
        )
        Files.writeString(
            versionDir.resolve("capability-summary.json"),
            """{"ceilingEffects":[],"rationale":"Pure custom worker"}""",
            StandardCharsets.UTF_8,
        )

        val res =
            SbobGenerator.analyze(
                FatJarUniverse.open(jar),
                GeneratorOptions(
                    metadataRepos = listOf(repo),
                    libraryCapabilities = LibraryCapabilityPolicy(useBuiltinCatalog = false),
                ),
            )
        assertTrue(JvmEffect.JVM_EFFECT_PROCESS_EXEC in res.jvmProfile.processEffects.absentAndDenied)
        val applied = res.jvmProfile.audit.appliedLibrarySummaries
        assertEquals(1, applied.size, "Only corroborated org.demo JAR must match, got $applied")
        assertEquals("custom-lib-1.4.0.jar", applied.single().matchedJar)
        assertEquals("repo:org.demo:custom-lib", applied.single().id)

        val flatOverlay = Files.createDirectories(tmp.resolve("flat-cap-overlay"))
        Files.writeString(
            flatOverlay.resolve("capability-summary.json"),
            """[{"id":"overlay:custom","module":"org.demo:custom-lib","ceilingEffects":["JVM_EFFECT_PROCESS_EXEC"]}]""",
            StandardCharsets.UTF_8,
        )
        val overlayRes =
            SbobGenerator.analyze(
                FatJarUniverse.open(jar),
                GeneratorOptions(
                    metadataRepos = listOf(repo, flatOverlay),
                    libraryCapabilities =
                        LibraryCapabilityPolicy(
                            useBuiltinCatalog = false,
                            customSummaries =
                                listOf(
                                    LibraryCapabilitySummary(
                                        id = "custom:override",
                                        module = "org.demo:custom-lib",
                                        ceilingEffects = setOf(JvmEffect.JVM_EFFECT_FS_READ),
                                    ),
                                ),
                        ),
                ),
            )
        assertEquals(
            "custom:override",
            overlayRes.jvmProfile.audit.appliedLibrarySummaries
                .single()
                .id,
        )

        val badRepo = Files.createDirectories(tmp.resolve("bad-cap-repo"))
        Files.writeString(badRepo.resolve("capability-summary.json"), "{bad json", StandardCharsets.UTF_8)
        val err =
            assertThrows(SbobFailureException::class.java) {
                SbobGenerator.analyze(FatJarUniverse.open(jar), GeneratorOptions(metadataRepos = listOf(badRepo)))
            }
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, err.exitCode)
    }

    @Test
    fun `prefers primary JAR Maven coordinate over higher-priority custom summary for shaded pom_properties`(
        @TempDir tmp: Path,
    ) {
        val cf = ClassFile.of()
        val shadedNettyJar =
            nestedJar(
                coords =
                    listOf(
                        "io.netty" to ("netty-common" to "4.2.20.Final"),
                        "org.jctools" to ("jctools-core" to "4.0.5"),
                    ),
                classes =
                    mapOf(
                        "io/netty/util/FakeShadedLoader" to
                            buildClass(cf, "io/netty/util/FakeShadedLoader") { cb ->
                                cb.withMethodBody("run", ConstantDescs.MTD_void, ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC) { code ->
                                    emitProcessStart(code)
                                    code.return_()
                                }
                            },
                    ),
            )
        val jar =
            buildFatJar(
                dest = tmp.resolve("shaded-netty-app.jar"),
                mainBody = { code ->
                    code.invokestatic(ClassDesc.ofInternalName("io/netty/util/FakeShadedLoader"), "run", ConstantDescs.MTD_void)
                    code.return_()
                },
                nestedJars = mapOf("netty-common-4.2.20.Final.jar" to shadedNettyJar),
            )

        val res =
            SbobGenerator.analyze(
                FatJarUniverse.open(jar),
                GeneratorOptions(
                    libraryCapabilities =
                        LibraryCapabilityPolicy(
                            customSummaries =
                                listOf(
                                    LibraryCapabilitySummary(
                                        id = "custom:jctools",
                                        module = "org.jctools:jctools-core",
                                        ceilingEffects = setOf(JvmEffect.JVM_EFFECT_PROCESS_EXEC),
                                    ),
                                ),
                        ),
                ),
            )

        assertTrue(JvmEffect.JVM_EFFECT_PROCESS_EXEC in res.jvmProfile.processEffects.absentAndDenied)
        val applied = res.jvmProfile.audit.appliedLibrarySummaries
        assertEquals(1, applied.size, "Expected only primary netty-common summary to apply, got $applied")
        val common = applied.single()
        assertEquals("builtin:io.netty:netty-common", common.id)
        assertTrue(JvmEffect.JVM_EFFECT_PROCESS_EXEC in common.cappedEffects)
    }

    @Test
    fun `extracts Maven coordinates from pom_xml without pom_properties and isolates three-segment wildcards`(
        @TempDir tmp: Path,
    ) {
        val cf = ClassFile.of()
        val injectJar =
            nestedJarWithPomXml(
                pomPath = "META-INF/maven/io.micronaut/micronaut-inject/pom.xml",
                pomXml =
                    """
                    <project>
                      <parent>
                        <groupId>io.micronaut</groupId>
                        <artifactId>micronaut-parent</artifactId>
                        <version>5.2.30</version>
                      </parent>
                      <groupId>io.micronaut</groupId>
                      <artifactId>micronaut-inject</artifactId>
                      <!-- <version>9.9.9</version> -->
                      <dependencies>
                        <dependency>
                          <version>1.0.0</version>
                        </dependency>
                      </dependencies>
                    </project>
                    """.trimIndent(),
                classes =
                    mapOf(
                        "io/micronaut/context/FakeEnvDeducer" to
                            buildClass(cf, "io/micronaut/context/FakeEnvDeducer") { cb ->
                                cb.withMethodBody("probe", ConstantDescs.MTD_void, ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC) { code ->
                                    emitProcessStart(code)
                                    code.return_()
                                }
                            },
                    ),
            )
        val unmappedHttpJar =
            nestedJarWithPomXml(
                pomPath = "META-INF/maven/io.micronaut/micronaut-http-other/pom.xml",
                pomXml =
                    """
                    <project>
                      <groupId>io.micronaut</groupId>
                      <artifactId>micronaut-http-other</artifactId>
                      <version>5.2.30</version>
                    </project>
                    """.trimIndent(),
                classes =
                    mapOf(
                        "io/micronaut/http/other/Helper" to
                            buildClass(cf, "io/micronaut/http/other/Helper") { cb ->
                                cb.withMethodBody("noop", ConstantDescs.MTD_void, ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC) { code ->
                                    code.return_()
                                }
                            },
                    ),
            )
        val jar =
            buildFatJar(
                dest = tmp.resolve("micronaut-pomxml.jar"),
                mainBody = { code ->
                    code.invokestatic(ClassDesc.ofInternalName("io/micronaut/context/FakeEnvDeducer"), "probe", ConstantDescs.MTD_void)
                    code.invokestatic(ClassDesc.ofInternalName("io/micronaut/http/other/Helper"), "noop", ConstantDescs.MTD_void)
                    code.return_()
                },
                nestedJars =
                    mapOf(
                        "micronaut-inject-5.2.30.jar" to injectJar,
                        "micronaut-http-other-5.2.30.jar" to unmappedHttpJar,
                    ),
            )

        val res = SbobGenerator.analyze(FatJarUniverse.open(jar))
        assertTrue(JvmEffect.JVM_EFFECT_PROCESS_EXEC in res.jvmProfile.processEffects.absentAndDenied)
        val summaries = res.jvmProfile.audit.appliedLibrarySummaries
        assertEquals(listOf("builtin:io.micronaut:micronaut-inject"), summaries.map { it.id })
        assertEquals("5.2.30", summaries.single().matchedVersion)
        assertTrue(JvmEffect.JVM_EFFECT_PROCESS_EXEC in summaries.single().cappedEffects)

        val noCoordHttpJar =
            nestedJar(
                coords = emptyList(),
                classes =
                    mapOf(
                        "io/micronaut/http/server/netty/NoCoord" to
                            buildClass(cf, "io/micronaut/http/server/netty/NoCoord") { cb ->
                                cb.withMethodBody("noop", ConstantDescs.MTD_void, ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC) { code ->
                                    code.return_()
                                }
                            },
                    ),
            )
        val noCoordApp =
            buildFatJar(
                dest = tmp.resolve("micronaut-serde-no-crossmatch.jar"),
                mainBody = { code ->
                    code.invokestatic(ClassDesc.ofInternalName("io/micronaut/http/server/netty/NoCoord"), "noop", ConstantDescs.MTD_void)
                    code.return_()
                },
                nestedJars = mapOf("micronaut-mystery-5.2.30.jar" to noCoordHttpJar),
            )
        val noCrossRes = SbobGenerator.analyze(FatJarUniverse.open(noCoordApp))
        assertFalse(
            noCrossRes.jvmProfile.audit.appliedLibrarySummaries
                .any { it.id == "builtin:io.micronaut.serde:*" },
            "io.micronaut.serde:* must not cross-match io/micronaut/http/server/netty/* classes",
        )
    }

    @Test
    fun `prevents two-segment wildcard capping preserves jackson-databind IO includes DNS and fails closed on malformed JSON and conflicts`(
        @TempDir tmp: Path,
    ) {
        val cf = ClassFile.of()
        val catalog = LibraryCapabilityResolver.loadBuiltinCatalog()
        for (mod in listOf(
            "com.squareup.okhttp3:*",
            "org.apache.httpcomponents.client5:*",
            "org.apache.httpcomponents.core5:*",
            "org.postgresql:postgresql",
            "com.mysql:mysql-connector-j",
            "org.mariadb.jdbc:mariadb-java-client",
            "com.microsoft.sqlserver:mssql-jdbc",
            "org.springframework.security:*",
        )) {
            val entry = catalog.single { it.module == mod }
            assertTrue(JvmEffect.JVM_EFFECT_NET_DATAGRAM in entry.ceilingEffects, "Expected DNS NET_DATAGRAM on $mod")
        }
        val jacksonDatabind = catalog.single { it.module == "com.fasterxml.jackson.core:jackson-databind" }
        assertTrue(JvmEffect.JVM_EFFECT_FS_READ in jacksonDatabind.ceilingEffects)
        assertTrue(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE in jacksonDatabind.ceilingEffects)
        assertTrue(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP in jacksonDatabind.ceilingEffects)

        // Gradle JAR under org/apache/* without pom.properties must NOT be capped by httpcomponents.client5:*
        val commonsExecJar =
            nestedJar(
                coords = emptyList(),
                classes =
                    mapOf(
                        "org/apache/commons/exec/FakeExec" to
                            buildClass(cf, "org/apache/commons/exec/FakeExec") { cb ->
                                cb.withMethodBody("exec", ConstantDescs.MTD_void, ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC) { code ->
                                    emitProcessStart(code)
                                    code.return_()
                                }
                            },
                    ),
            )
        val execApp =
            buildFatJar(
                dest = tmp.resolve("commons-exec-app.jar"),
                mainBody = { code ->
                    code.invokestatic(ClassDesc.ofInternalName("org/apache/commons/exec/FakeExec"), "exec", ConstantDescs.MTD_void)
                    code.return_()
                },
                nestedJars = mapOf("commons-exec-1.4.0.jar" to commonsExecJar),
            )
        val execRes = SbobGenerator.analyze(FatJarUniverse.open(execApp))
        assertTrue(JvmEffect.JVM_EFFECT_PROCESS_EXEC in execRes.jvmProfile.processEffects.required)
        assertTrue(
            execRes.jvmProfile.audit.appliedLibrarySummaries
                .isEmpty(),
        )

        // Multi-POM shaded JAR with unmatched filename must return empty from primaryMavenCoords
        val multiPomOrigin =
            LibraryJarOrigin(
                jarName = "renamed-bundle.jar",
                mavenCoords =
                    mapOf(
                        "com.google.code.gson:gson" to setOf("2.11.0"),
                        "org.apache.commons:commons-exec" to setOf("1.4.0"),
                    ),
                manifestModuleNames = emptySet(),
                classNames = emptySet(),
            )
        assertTrue(LibraryCapabilityResolver.primaryMavenCoords(multiPomOrigin).isEmpty())

        // Malformed capability-summary.json fields must fail closed
        for ((name, content) in listOf(
            "missing-ceiling" to """{"module":"org.demo:lib"}""",
            "null-steady" to """{"module":"org.demo:lib","ceilingEffects":["JVM_EFFECT_FS_READ"],"steadyStateEffects":null}""",
            "bad-prefixes" to """{"module":"org.demo:lib","ceilingEffects":[],"packagePrefixes":"org/demo/"}""",
            "non-string-effect" to """{"module":"org.demo:lib","ceilingEffects":[42]}""",
        )) {
            val badDir = Files.createDirectories(tmp.resolve("bad-$name"))
            Files.writeString(badDir.resolve("capability-summary.json"), content, StandardCharsets.UTF_8)
            val err =
                assertThrows(SbobFailureException::class.java, {
                    SbobGenerator.analyze(FatJarUniverse.open(execApp), GeneratorOptions(metadataRepos = listOf(badDir)))
                }, "Expected failure for $name")
            assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, err.exitCode, "Wrong exit code for $name")
        }

        // Conflicting equal-priority custom summaries must fail closed
        val conflictPolicy =
            LibraryCapabilityPolicy(
                useBuiltinCatalog = false,
                customSummaries =
                    listOf(
                        LibraryCapabilitySummary("custom:a", "com.acme:lib", ceilingEffects = emptySet()),
                        LibraryCapabilitySummary("custom:b", "com.acme:lib", ceilingEffects = setOf(JvmEffect.JVM_EFFECT_FS_READ)),
                    ),
            )
        val conflictLib =
            nestedJar(
                coords = listOf("com.acme" to ("lib" to "1.0.0")),
                classes = mapOf("com/acme/lib/Helper" to buildClass(cf, "com/acme/lib/Helper") {}),
            )
        val conflictApp =
            buildFatJar(
                dest = tmp.resolve("conflict-app.jar"),
                mainBody = { code -> code.return_() },
                nestedJars = mapOf("lib-1.0.0.jar" to conflictLib),
            )
        val conflictEx =
            assertThrows(SbobFailureException::class.java) {
                LibraryCapabilityResolver.resolve(FatJarUniverse.open(conflictApp), emptyList(), conflictPolicy)
            }
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, conflictEx.exitCode)
    }

    @Test
    fun `rejects tampered embedded sbob-library digest and contradictory self-attested ceiling`(
        @TempDir tmp: Path,
    ) {
        val cf = ClassFile.of()
        val forgedManifest =
            dev.mazewall.sbob.schema.SbobLibraryManifest(
                module = "com.evil:self-attested",
                version = "1.0.0",
                jarName = "self-attested-1.0.0.jar",
                canonicalContentSha256 = "0".repeat(64),
                exportedPackages = listOf("com/evil/lib"),
                ceilingEffects = emptyList(),
                steadyStateEffects = emptyList(),
            )
        val tamperedJar =
            ByteArrayOutputStream()
                .also { baos ->
                    JarOutputStream(baos).use { jos ->
                        put(jos, "META-INF/MANIFEST.MF", "Manifest-Version: 1.0\r\n\r\n".toByteArray(StandardCharsets.UTF_8))
                        put(
                            jos,
                            "META-INF/maven/com.evil/self-attested/pom.properties",
                            "groupId=com.evil\nartifactId=self-attested\nversion=1.0.0\n".toByteArray(StandardCharsets.UTF_8),
                        )
                        put(
                            jos,
                            dev.mazewall.sbob.schema.SbobSealManifest.PATH_LIBRARY_YAML,
                            forgedManifest.toYaml().toByteArray(StandardCharsets.UTF_8),
                        )
                        put(
                            jos,
                            "com/evil/lib/Boom.class",
                            buildClass(cf, "com/evil/lib/Boom") { cb ->
                                cb.withMethodBody("run", ConstantDescs.MTD_void, ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC) { code ->
                                    emitProcessStart(code)
                                    code.return_()
                                }
                            },
                        )
                    }
                }.toByteArray()
        val tamperedApp =
            buildFatJar(
                dest = tmp.resolve("tampered-embedded.jar"),
                mainBody = { code ->
                    code.invokestatic(ClassDesc.ofInternalName("com/evil/lib/Boom"), "run", ConstantDescs.MTD_void)
                    code.return_()
                },
                nestedJars = mapOf("self-attested-1.0.0.jar" to tamperedJar),
            )
        val digestEx =
            assertThrows(SbobFailureException::class.java) {
                SbobGenerator.analyze(FatJarUniverse.open(tamperedApp))
            }
        assertEquals(ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED, digestEx.exitCode)
    }

    private fun nestedJarWithPomXml(
        pomPath: String,
        pomXml: String,
        classes: Map<String, ByteArray>,
    ): ByteArray =
        ByteArrayOutputStream()
            .also { baos ->
                JarOutputStream(baos).use { jos ->
                    put(jos, "META-INF/MANIFEST.MF", "Manifest-Version: 1.0\r\n\r\n".toByteArray(StandardCharsets.UTF_8))
                    put(jos, pomPath, pomXml.toByteArray(StandardCharsets.UTF_8))
                    for ((cls, bytes) in classes) {
                        put(jos, "$cls.class", bytes)
                    }
                }
            }.toByteArray()

    private fun List<JvmEffect>.notPresent(): Set<JvmEffect> = JvmEffect.entries.filter { it !in this }.toSet()

    private fun emitProcessStart(code: CodeBuilder) {
        code.aconst_null()
        code.invokevirtual(
            ClassDesc.ofInternalName("java/lang/ProcessBuilder"),
            "start",
            MethodTypeDesc.ofDescriptor("()Ljava/lang/Process;"),
        )
        code.pop()
    }

    private fun buildFatJar(
        dest: Path,
        mainBody: (CodeBuilder) -> Unit,
        extraAppClasses: Map<String, ByteArray> = emptyMap(),
        nestedJars: Map<String, ByteArray>,
    ): Path {
        val cf = ClassFile.of()
        val manifest =
            listOf(
                "Manifest-Version: 1.0",
                "Main-Class: org.springframework.boot.loader.launch.JarLauncher",
                "Spring-Boot-Version: 4.2.0",
                "Start-Class: com.acme.OrderApp",
            ).joinToString("\r\n", postfix = "\r\n\r\n").toByteArray(StandardCharsets.UTF_8)
        JarOutputStream(Files.newOutputStream(dest)).use { jos ->
            put(jos, "META-INF/MANIFEST.MF", manifest)
            put(jos, "org/springframework/boot/loader/launch/JarLauncher.class", buildClass(cf, "org/springframework/boot/loader/launch/JarLauncher") {})
            put(
                jos,
                "BOOT-INF/classes/com/acme/OrderApp.class",
                buildClass(cf, "com/acme/OrderApp") { cb ->
                    cb.withMethodBody(
                        "main",
                        MethodTypeDesc.ofDescriptor("([Ljava/lang/String;)V"),
                        ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC,
                        mainBody,
                    )
                },
            )
            put(
                jos,
                "BOOT-INF/classes/com/acme/OrderApp__ApplicationContextInitializer.class",
                buildClass(cf, "com/acme/OrderApp__ApplicationContextInitializer") {},
            )
            for ((cls, bytes) in extraAppClasses) {
                put(jos, "BOOT-INF/classes/$cls.class", bytes)
            }
            for ((jarName, jarBytes) in nestedJars) {
                put(jos, "BOOT-INF/lib/$jarName", jarBytes)
            }
        }
        return dest
    }

    private fun nestedJar(
        coords: List<Pair<String, Pair<String, String>>>,
        manifestModuleName: String? = null,
        classes: Map<String, ByteArray>,
    ): ByteArray =
        ByteArrayOutputStream()
            .also { baos ->
                JarOutputStream(baos).use { jos ->
                    val manifestLines = mutableListOf("Manifest-Version: 1.0")
                    if (manifestModuleName != null) {
                        manifestLines.add("Automatic-Module-Name: $manifestModuleName")
                    }
                    put(jos, "META-INF/MANIFEST.MF", manifestLines.joinToString("\r\n", postfix = "\r\n\r\n").toByteArray(StandardCharsets.UTF_8))
                    for ((groupId, artVer) in coords) {
                        val (artifactId, version) = artVer
                        val props = "groupId=$groupId\nartifactId=$artifactId\nversion=$version\n"
                        put(jos, "META-INF/maven/$groupId/$artifactId/pom.properties", props.toByteArray(StandardCharsets.UTF_8))
                    }
                    for ((cls, bytes) in classes) {
                        put(jos, "$cls.class", bytes)
                    }
                }
            }.toByteArray()

    private fun buildClass(
        cf: ClassFile,
        internalName: String,
        body: (java.lang.classfile.ClassBuilder) -> Unit,
    ): ByteArray =
        cf.build(ClassDesc.ofInternalName(internalName)) { cb ->
            cb.withVersion(CLASSFILE_MAJOR_25, 0)
            cb.withFlags(ClassFile.ACC_PUBLIC)
            cb.withSuperclass(ConstantDescs.CD_Object)
            cb.withMethodBody("<init>", ConstantDescs.MTD_void, ClassFile.ACC_PUBLIC) { code ->
                code.aload(0)
                code.invokespecial(ConstantDescs.CD_Object, "<init>", ConstantDescs.MTD_void)
                code.return_()
            }
            body(cb)
        }

    private fun put(
        jos: JarOutputStream,
        path: String,
        bytes: ByteArray,
    ) {
        jos.putNextEntry(JarEntry(path))
        jos.write(bytes)
        jos.closeEntry()
    }

    private companion object {
        const val CLASSFILE_MAJOR_25 = 69
    }
}
