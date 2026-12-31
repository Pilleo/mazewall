package dev.mazewall.sbob.core

import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.JvmEffect
import dev.mazewall.sbob.schema.SbobFailureException
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.junit.jupiter.api.io.TempDir
import java.io.ByteArrayOutputStream
import java.lang.classfile.ClassFile
import java.lang.classfile.CodeBuilder
import java.lang.classfile.attribute.RuntimeVisibleAnnotationsAttribute
import java.lang.classfile.attribute.SourceFileAttribute
import java.lang.constant.ClassDesc
import java.lang.constant.ConstantDescs
import java.lang.constant.MethodTypeDesc
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream

class SbobExplainTest {
    @Test
    fun `emits deterministic text and JSON reports attributing app summarized and unsummarized JAR witnesses`(
        @TempDir tmp: Path,
    ) {
        val jar = buildExplainFixtureJar(tmp)

        val first = SbobGenerator.explain(FatJarUniverse.open(jar), maxWitnessesPerEffect = 5)
        val second = SbobGenerator.explain(FatJarUniverse.open(jar), maxWitnessesPerEffect = 5)
        assertEquals(first.toText(), second.toText())
        assertEquals(first.toJson(), second.toJson())

        assertTrue(JvmEffect.JVM_EFFECT_PROCESS_EXEC in first.requiredEffects)
        assertTrue(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE in first.requiredEffects)
        assertTrue(
            first.effectWitnesses.any {
                it.phase == ExplanationWindow.STARTUP_CEILING &&
                    it.effect == JvmEffect.JVM_EFFECT_NET_CONNECT_TCP &&
                    it.origin == "application"
            },
        )
        assertTrue(
            first.effectWitnesses.any {
                it.phase == ExplanationWindow.STEADY_STATE &&
                    it.effect == JvmEffect.JVM_EFFECT_PROCESS_EXEC &&
                    it.origin == "jar:custom-exec-1.2.3.jar"
            },
        )
        assertTrue(
            first.effectWitnesses.any {
                it.effect == JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE &&
                    it.emitterMethod == "synthetic:logging-config"
            },
        )
        assertTrue(first.appliedLibrarySummaries.any { it.id == "builtin:io.netty:netty-common" })

        val unsummarizedByJar = first.unsummarizedLibraries.associateBy { it.jarName }
        assertEquals("org.acme:custom-exec", unsummarizedByJar["custom-exec-1.2.3.jar"]?.suggestedModule)
        assertEquals("com.vendor.helper:*", unsummarizedByJar["vendor-helper-2.0.0.jar"]?.suggestedModule)
        assertTrue("netty-common-4.2.20.Final.jar" !in unsummarizedByJar)

        val text = first.toText()
        assertTrue(text.contains("SBoB Explain Report"))
        assertTrue(text.contains("Startup Effect Witnesses"))
        assertTrue(text.contains("Steady-State Retained Witnesses"))
        assertTrue(text.contains("Applied Library Summaries"))
        assertTrue(text.contains("Unsummarized Libraries Emitting Effects"))
        assertTrue(text.contains("sbob.libraryCapabilities"))

        val json = first.toJson()
        assertTrue(json.contains("\"canonicalContentSha256\""))
        assertTrue(json.contains("\"suggestedModule\": \"org.acme:custom-exec\""))
    }

    private fun buildExplainFixtureJar(tmp: Path): Path {
        val cf = ClassFile.of()
        val nettyJar =
            nestedJar(
                coords = listOf("io.netty" to ("netty-common" to "4.2.20.Final")),
                classes =
                    mapOf(
                        "io/netty/util/FakeCommon" to
                            buildClass(cf, "io/netty/util/FakeCommon") { cb ->
                                cb.withMethodBody("run", ConstantDescs.MTD_void, ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC) { code ->
                                    emitProcessStart(code)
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
        val rawMavenJar =
            nestedJar(
                coords = listOf("org.acme" to ("custom-exec" to "1.2.3")),
                classes =
                    mapOf(
                        "org/acme/exec/Runner" to
                            buildClass(cf, "org/acme/exec/Runner") { cb ->
                                cb.withMethodBody("exec", ConstantDescs.MTD_void, ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC) { code ->
                                    emitProcessStart(code)
                                    code.return_()
                                }
                            },
                    ),
            )
        val rawGradleJar =
            nestedJar(
                coords = emptyList(),
                manifestModuleName = "com.vendor.helper",
                classes =
                    mapOf(
                        "com/vendor/helper/Tool" to
                            buildClass(cf, "com/vendor/helper/Tool") { cb ->
                                cb.withMethodBody("read", ConstantDescs.MTD_void, ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC) { code ->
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
        val logbackXml =
            """
            <configuration>
              <appender name="F" class="ch.qos.logback.core.rolling.RollingFileAppender"/>
            </configuration>
            """.trimIndent().toByteArray(StandardCharsets.UTF_8)
        return buildFatJar(
            dest = tmp.resolve("explain-app.jar"),
            mainBody = { code ->
                code.invokestatic(ClassDesc.ofInternalName("io/netty/util/FakeCommon"), "run", ConstantDescs.MTD_void)
                code.invokestatic(ClassDesc.ofInternalName("org/acme/exec/Runner"), "exec", ConstantDescs.MTD_void)
                code.invokestatic(ClassDesc.ofInternalName("com/vendor/helper/Tool"), "read", ConstantDescs.MTD_void)
                code.invokestatic(ClassDesc.ofInternalName("com/acme/AppHelper"), "connect", ConstantDescs.MTD_void)
                code.return_()
            },
            extraAppClasses =
                mapOf(
                    "com/acme/AppHelper" to
                        buildClass(cf, "com/acme/AppHelper") { cb ->
                            cb.withMethodBody("connect", ConstantDescs.MTD_void, ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC) { code ->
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
                    "com/acme/OrderController" to
                        buildClass(cf, "com/acme/OrderController") { cb ->
                            val scopeAnn =
                                java.lang.classfile.attribute.RuntimeInvisibleAnnotationsAttribute.of(
                                    java.lang.classfile.Annotation.of(
                                        ClassDesc.ofInternalName("dev/mazewall/sbob/annotations/SbobScope"),
                                    ),
                                )
                            cb.withMethod("handle", ConstantDescs.MTD_void, ClassFile.ACC_PUBLIC) { mb ->
                                mb.with(scopeAnn)
                                mb.withCode { code ->
                                    code.invokestatic(ClassDesc.ofInternalName("org/acme/exec/Runner"), "exec", ConstantDescs.MTD_void)
                                    code.return_()
                                }
                            }
                        },
                ),
            nestedJars =
                mapOf(
                    "netty-common-4.2.20.Final.jar" to nettyJar,
                    "custom-exec-1.2.3.jar" to rawMavenJar,
                    "vendor-helper-2.0.0.jar" to rawGradleJar,
                ),
            extraResources = mapOf("BOOT-INF/classes/logback.xml" to logbackXml),
        )
    }

    @Test
    fun `rejects non-positive maxWitnessesPerEffect with ERR_INVALID_CONFIGURATION`(
        @TempDir tmp: Path,
    ) {
        val jar = buildFatJar(tmp.resolve("min.jar"), mainBody = { it.return_() })
        val ex =
            assertThrows<SbobFailureException> {
                SbobGenerator.explain(FatJarUniverse.open(jar), maxWitnessesPerEffect = 0)
            }
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, ex.exitCode)
    }

    @Test
    fun `includes JMX attach in outputChannels and sorts sampleCallers before truncating`(
        @TempDir tmp: Path,
    ) {
        val cf = ClassFile.of()
        val extraApp =
            ('a'..'g').associate { letter ->
                val cls = "com/acme/caller/Caller$letter"
                cls to
                    buildClass(cf, cls) { cb ->
                        cb.withMethodBody("go", ConstantDescs.MTD_void, ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC) { code ->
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
            }
        val jar =
            buildFatJar(
                dest = tmp.resolve("jmx-explain.jar"),
                mainBody = { code ->
                    // Call in reverse alphabetical order so pre-sort truncation would drop Callera/Callerb.
                    for (letter in 'g' downTo 'a') {
                        code.invokestatic(ClassDesc.ofInternalName("com/acme/caller/Caller$letter"), "go", ConstantDescs.MTD_void)
                    }
                    code.invokestatic(
                        ClassDesc.ofInternalName("java/lang/management/ManagementFactory"),
                        "getPlatformMBeanServer",
                        MethodTypeDesc.ofDescriptor("()Ljavax/management/MBeanServer;"),
                    )
                    code.pop()
                    code.return_()
                },
                extraAppClasses = extraApp,
            )
        val report = SbobGenerator.explain(FatJarUniverse.open(jar))
        assertTrue(report.ioSurface.outputChannels.any { it.effect == JvmEffect.JVM_EFFECT_JVM_ATTACH_JMX })
        val readChannel = report.ioSurface.inputChannels.single { it.effect == JvmEffect.JVM_EFFECT_FS_READ }
        assertEquals(
            ('a'..'e').map { "com/acme/caller/Caller$it#go()V" },
            readChannel.sampleCallers,
        )
    }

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
        nestedJars: Map<String, ByteArray> = emptyMap(),
        extraResources: Map<String, ByteArray> = emptyMap(),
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
            for ((resPath, resBytes) in extraResources) {
                put(jos, resPath, resBytes)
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

    @Test
    fun `emits sourceFile and lineNumber in explain witnesses and SinkSite manifest and strips ANSI and BiDi`(
        @TempDir tmp: Path,
    ) {
        val cf = ClassFile.of()
        val jarWithCaller =
            buildFatJar(
                dest = tmp.resolve("sbob-explain-src.jar"),
                mainBody = { code ->
                    code.invokestatic(ClassDesc.ofInternalName("com/acme/SrcCaller"), "go", ConstantDescs.MTD_void)
                    code.return_()
                },
                extraAppClasses =
                    mapOf(
                        "com/acme/SrcCaller" to
                            cf.build(ClassDesc.ofInternalName("com/acme/SrcCaller")) { cb ->
                                cb.withVersion(CLASSFILE_MAJOR_25, 0)
                                cb.withFlags(ClassFile.ACC_PUBLIC)
                                cb.withSuperclass(ConstantDescs.CD_Object)
                                cb.with(SourceFileAttribute.of("SrcCaller.java"))
                                cb.withMethodBody("go", ConstantDescs.MTD_void, ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC) { code ->
                                    code.lineNumber(88)
                                    emitProcessStart(code)
                                    code.return_()
                                }
                            },
                    ),
            )
        val report = SbobGenerator.explain(FatJarUniverse.open(jarWithCaller))
        val execWitness = report.effectWitnesses.first { it.effect == JvmEffect.JVM_EFFECT_PROCESS_EXEC }
        assertEquals("SrcCaller.java", execWitness.sourceFile)
        assertEquals(88, execWitness.lineNumber)
        assertTrue(report.toText().contains("SrcCaller.java:88"))
        assertTrue(report.toJson().contains("\"sourceFile\": \"SrcCaller.java\""))
        assertTrue(report.toJson().contains("\"lineNumber\": 88"))

        val manifest = SbobGenerator.sinkSites(FatJarUniverse.open(jarWithCaller))
        val sinkSite = manifest.sinkSites.first { it.callerMethod.contains("SrcCaller#go") }
        assertEquals("SrcCaller.java", sinkSite.sourceFile)
        assertEquals(88, sinkSite.lineNumber)
        assertTrue(manifest.toText().contains("line=88, source=SrcCaller.java"))
        assertEquals(manifest, SinkSiteManifest.fromJson(manifest.toJson()))

        val nastyReport =
            report.copy(
                jarName = "evil\u001B[31m\u001B]8;;http://bad\u0007\u202E.jar",
                profileName = "prof\u2066\u061C",
                ioSurface =
                    SbobIoSurface(
                        inboundEndpoints = listOf("/ep\u001B[31m\u202E"),
                        environmentReads =
                            listOf(
                                DiscoveredConfigAccess(
                                    source = ConfigSourceKind.ENV_VAR,
                                    resolution = ConfigResolutionKind.LITERAL,
                                    key = "TOK\u001B]8;;http://x\u0007\u200E",
                                    tier = SinkSiteTier.APPLICATION,
                                    callerMethods = listOf("C#m\u202E()V"),
                                ),
                            ),
                    ),
            )
        val sanitizedText = nastyReport.toText()
        assertFalse('\u001B' in sanitizedText)
        assertFalse('\u202E' in sanitizedText)
        assertFalse('\u2066' in sanitizedText)
        assertFalse('\u061C' in sanitizedText)
        assertFalse('\u200E' in sanitizedText)
        val ioSb = StringBuilder()
        nastyReport.ioSurface.appendText(ioSb)
        assertFalse('\u001B' in ioSb.toString())
        assertFalse('\u202E' in ioSb.toString())
    }

    @Test
    fun `normalizes LineNumber(0) to null across explain sinkSites and X-Ray JSON and rejects unsafe SinkSiteManifest sourceFile`(
        @TempDir tmp: Path,
    ) {
        val cf = ClassFile.of()
        val appDesc = ClassDesc.ofInternalName("com/example/ZeroLine")
        val appBytes =
            cf.build(appDesc) { cb ->
                cb.withFlags(ClassFile.ACC_PUBLIC)
                cb.with(SourceFileAttribute.of("ZeroLine.java"))
                cb.withMethodBody("main", MethodTypeDesc.ofDescriptor("([Ljava/lang/String;)V"), ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC) { code ->
                    code
                        .lineNumber(0)
                        .invokestatic(ClassDesc.ofInternalName("java/lang/Runtime"), "getRuntime", MethodTypeDesc.ofDescriptor("()Ljava/lang/Runtime;"))
                        .ldc(code.constantPool().stringEntry("/bin/echo"))
                        .invokevirtual(
                            ClassDesc.ofInternalName("java/lang/Runtime"),
                            "exec",
                            MethodTypeDesc.ofDescriptor("(Ljava/lang/String;)Ljava/lang/Process;"),
                        ).pop()
                        .return_()
                }
            }
        val jar = tmp.resolve("zero-line.jar")
        JarOutputStream(Files.newOutputStream(jar)).use { jos ->
            jos.putNextEntry(JarEntry("META-INF/MANIFEST.MF"))
            jos.write("Manifest-Version: 1.0\r\nMain-Class: com.example.ZeroLine\r\n\r\n".toByteArray(StandardCharsets.UTF_8))
            jos.closeEntry()
            jos.putNextEntry(JarEntry("com/example/ZeroLine.class"))
            jos.write(appBytes)
            jos.closeEntry()
        }

        val explain = SbobGenerator.explain(FatJarUniverse.open(jar))
        assertTrue(explain.effectWitnesses.filter { it.emitterMethod.contains("ZeroLine#main") }.all { it.lineNumber == null })

        val manifest = SbobGenerator.sinkSites(FatJarUniverse.open(jar))
        val zeroSite = manifest.sinkSites.first { it.callerMethod.contains("ZeroLine#main") }
        assertEquals(null, zeroSite.lineNumber)
        val badManifestJson = manifest.toJson().replace("\"ZeroLine.java\"", "\"../Evil.java\"")
        assertThrows<IllegalArgumentException> { SinkSiteManifest.fromJson(badManifestJson) }

        val xray = DependencyXrayScanner.scanJar(jar)
        assertTrue(
            xray.artifacts
                .single()
                .witnesses
                .all { it.lineNumber == null },
        )
        assertEquals(xray, XrayReport.fromJson(xray.toJson()))
    }
}
