package dev.mazewall.sbob.adapters

import dev.mazewall.sbob.adapters.internal.SpringLoggingConfigAnalyzer
import dev.mazewall.sbob.adapters.internal.SpringPropertiesMergeSupport
import dev.mazewall.sbob.core.AttributionRootKind
import dev.mazewall.sbob.core.FatJarUniverse
import dev.mazewall.sbob.core.JarSealer
import dev.mazewall.sbob.core.SbobGenerator
import dev.mazewall.sbob.core.SealVerifier
import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.JvmEffect
import dev.mazewall.sbob.schema.SbobFailureException
import dev.mazewall.sbob.schema.TriggerType
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.junit.jupiter.api.io.TempDir
import java.io.StringReader
import java.lang.classfile.Annotation
import java.lang.classfile.AnnotationElement
import java.lang.classfile.AnnotationValue
import java.lang.classfile.ClassBuilder
import java.lang.classfile.ClassFile
import java.lang.classfile.CodeBuilder
import java.lang.classfile.attribute.RuntimeVisibleAnnotationsAttribute
import java.lang.constant.ClassDesc
import java.lang.constant.ConstantDescs
import java.lang.constant.MethodTypeDesc
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.util.Properties
import java.util.jar.JarFile
import java.util.jar.JarOutputStream
import java.util.zip.ZipEntry

class SpringBootAdapterHardeningTest {
    @Test
    fun `escapes spring properties merge against newline and delimiter injection and wraps malformed unicode`(
        @TempDir tmp: Path,
    ) {
        val rawProps = "zzz=ok\\nspring.aot.enabled=false\nkey\\=one=val:two#three!four\nlead=\\ hello\nutf=zażółć\n"
        val rawJar =
            buildArchive(tmp.resolve("inject.jar")) {
                resource("BOOT-INF/classes/spring.properties", rawProps)
            }
        val sealedJar = tmp.resolve("inject-sealed.jar")
        JarSealer.sealFatJar(rawJar, sealedJar)

        val verified = SealVerifier.loadVerifiedFatJar(sealedJar)
        assertEquals("true", verified.archiveRuntimeProperties["spring.aot.enabled"])

        val reloaded = Properties()
        JarFile(sealedJar.toFile()).use { jf ->
            val entry = checkNotNull(jf.getJarEntry("BOOT-INF/classes/spring.properties"))
            val text = String(jf.getInputStream(entry).readAllBytes(), StandardCharsets.UTF_8)
            reloaded.load(StringReader(text))
        }
        assertEquals("true", reloaded.getProperty("spring.aot.enabled"))
        assertEquals("ok\nspring.aot.enabled=false", reloaded.getProperty("zzz"))
        assertEquals("val:two#three!four", reloaded.getProperty("key=one"))
        assertEquals(" hello", reloaded.getProperty("lead"))
        assertEquals("zażółć", reloaded.getProperty("utf"))

        val malformed = "\\uZZZZ=bad\n".toByteArray(StandardCharsets.UTF_8)
        val badEx = assertThrows<SbobFailureException> { SpringPropertiesMergeSupport.mergeSpringAotProperty(malformed) }
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, badEx.exitCode)
    }

    @Test
    fun `supports WarLauncher WEB-INF classes spring properties, rejects shadowed disabled flag, and ignores spring factories bak`(
        @TempDir tmp: Path,
    ) {
        val warJar =
            buildArchive(tmp.resolve("app.war"), classesPrefix = "WEB-INF/classes/") {
                mainClass = "org.springframework.boot.loader.launch.WarLauncher"
                resource("WEB-INF/classes/spring.properties", "custom.flag=yes\n")
            }
        val sealedWar = tmp.resolve("app-sealed.war")
        JarSealer.sealFatJar(warJar, sealedWar)
        JarFile(sealedWar.toFile()).use { jf ->
            assertNotNull(jf.getJarEntry("WEB-INF/classes/spring.properties"))
            assertNull(jf.getJarEntry("BOOT-INF/classes/spring.properties"))
        }

        val disabledWar =
            buildArchive(tmp.resolve("disabled.war"), classesPrefix = "WEB-INF/classes/") {
                mainClass = "org.springframework.boot.loader.launch.WarLauncher"
                resource("WEB-INF/classes/spring.properties", "spring.aot.enabled=false\n")
            }
        val exWar = assertThrows<SbobFailureException> { SbobGenerator.analyze(FatJarUniverse.open(disabledWar)) }
        assertEquals(ExitCode.ERR_MISSING_ENTRYPOINT_CONTRACT, exWar.exitCode)

        val shadowedJar =
            buildArchive(tmp.resolve("shadowed.jar")) {
                resource("BOOT-INF/classes/spring.properties", "spring.aot.enabled=true\n")
                resource("spring.properties", "spring.aot.enabled=false\n")
            }
        val exShadow = assertThrows<SbobFailureException> { SbobGenerator.analyze(FatJarUniverse.open(shadowedJar)) }
        assertEquals(ExitCode.ERR_MISSING_ENTRYPOINT_CONTRACT, exShadow.exitCode)

        val bakFactoriesJar =
            buildArchive(tmp.resolve("factories-bak.jar")) {
                appClass("com/acme/orders/BakOnlyListener")
                resource(
                    "BOOT-INF/classes/META-INF/spring.factories.bak",
                    "org.springframework.context.ApplicationListener=com.acme.orders.BakOnlyListener\n",
                )
            }
        val bakRes = SbobGenerator.analyze(FatJarUniverse.open(bakFactoriesJar))
        assertFalse("com/acme/orders/BakOnlyListener" in bakRes.callGraph.reachableClasses)
    }

    @Test
    fun `detects config directory YAML, flow mappings, dotted child keys, BOM, anchors, escaped quotes, and rejects unsafe YAML`(
        @TempDir tmp: Path,
    ) {
        val configDirJar =
            buildArchive(tmp.resolve("config-dir.jar")) {
                resource("BOOT-INF/classes/config/application.yml", "\uFEFF  logging:\n    file.name: /var/log/cfg.log\n")
            }
        assertTrue(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE in SbobGenerator.analyze(FatJarUniverse.open(configDirJar)).processEffects)

        val flowJar =
            buildArchive(tmp.resolve("flow.jar")) {
                resource("BOOT-INF/classes/application.yml", "logging: { config: \"file:///tmp/evil.xml\" }\n")
            }
        assertTrue(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE in SbobGenerator.analyze(FatJarUniverse.open(flowJar)).processEffects)

        assertTrue(SpringLoggingConfigAnalyzer.yamlWritesLogFile("logging: { file: { name: \"a\\\"b # keep\" } } # trail\n"))
        assertTrue(SpringLoggingConfigAnalyzer.yamlWritesLogFile("defaults: &d\n  name: /var/log/a.log\nlogging:\n  file:\n    <<: *d\n"))
        assertTrue(SpringLoggingConfigAnalyzer.yamlWritesLogFile("logging:\n  file:\n    name: |\n      /var/log/block.log\n"))
        assertFalse(SpringLoggingConfigAnalyzer.yamlWritesLogFile("app:\n  banner: |\n    logging.file.name: /tmp/fake.log\n"))
        assertFalse(SpringLoggingConfigAnalyzer.yamlWritesLogFile("logging:\n  file:\n    name: null\n    path: ~\n"))

        val propsUtf8 = "logging.file-name=/tmp/zażółć.log\n".toByteArray(StandardCharsets.UTF_8)
        assertTrue(SpringLoggingConfigAnalyzer.configWritesLogFile("config/application.properties", propsUtf8))

        val badProps = "x=\\u12ZZ\n".toByteArray(StandardCharsets.UTF_8)
        assertEquals(
            ExitCode.ERR_INVALID_CONFIGURATION,
            assertThrows<SbobFailureException> { SpringLoggingConfigAnalyzer.configWritesLogFile("application.properties", badProps) }.exitCode,
        )

        val oversized = ByteArray(SpringLoggingConfigAnalyzer.MAX_CONFIG_BYTES + 1)
        assertEquals(
            ExitCode.ERR_INVALID_CONFIGURATION,
            assertThrows<SbobFailureException> { SpringLoggingConfigAnalyzer.configWritesLogFile("application.yml", oversized) }.exitCode,
        )
        assertFalse(SpringLoggingConfigAnalyzer.configWritesLogFile("application-notes.txt", oversized))

        val recursiveYaml = "a: &a { b: *a }\n"
        assertEquals(
            ExitCode.ERR_INVALID_CONFIGURATION,
            assertThrows<SbobFailureException> { SpringLoggingConfigAnalyzer.yamlWritesLogFile(recursiveYaml) }.exitCode,
        )
        val duplicateYaml = "logging:\n  level: INFO\n  level: DEBUG\n"
        assertEquals(
            ExitCode.ERR_INVALID_CONFIGURATION,
            assertThrows<SbobFailureException> { SpringLoggingConfigAnalyzer.yamlWritesLogFile(duplicateYaml) }.exitCode,
        )
        val manyAliases = "a: &a { k: v }\n" + (1..51).joinToString("\n") { i -> "x$i: *a" } + "\n"
        assertEquals(
            ExitCode.ERR_INVALID_CONFIGURATION,
            assertThrows<SbobFailureException> { SpringLoggingConfigAnalyzer.yamlWritesLogFile(manyAliases) }.exitCode,
        )
        val warCfgJar =
            buildArchive(tmp.resolve("war-cfg.war"), classesPrefix = "WEB-INF/classes/") {
                mainClass = "org.springframework.boot.loader.launch.WarLauncher"
                resource("WEB-INF/classes/config/application.yml", "logging:\n  file:\n    path: /var/log/war\n")
            }
        assertTrue(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE in SbobGenerator.analyze(FatJarUniverse.open(warCfgJar)).processEffects)
    }

    @Test
    fun `handles bare RequestMapping, leading slash normalization, repeatable containers, Phase B roots, and spoofed AOT markers`(
        @TempDir tmp: Path,
    ) {
        val jar =
            buildArchive(tmp.resolve("handlers.jar")) {
                appClass(
                    "com/acme/orders/NoSlashController",
                    classAnnotations =
                        listOf(
                            annotation("org/springframework/web/bind/annotation/RequestMapping", stringArrayElement("value", "api")),
                        ),
                ) { cb ->
                    addVoidMethod(
                        cb,
                        "anyMethod",
                        "()V",
                        visibleAnnotations =
                            listOf(
                                annotation("org/springframework/web/bind/annotation/RequestMapping", stringArrayElement("value", "items")),
                            ),
                    ) { it.return_() }
                }
                appClass("com/acme/orders/RepeatableJobs") { cb ->
                    addVoidMethod(
                        cb,
                        "multiSchedule",
                        "()V",
                        visibleAnnotations =
                            listOf(
                                annotation(
                                    "org/springframework/scheduling/annotation/Schedules",
                                    annotationArrayElement(
                                        "value",
                                        annotation("org/springframework/scheduling/annotation/Scheduled"),
                                    ),
                                ),
                            ),
                    ) { it.return_() }
                    addVoidMethod(
                        cb,
                        "multiKafka",
                        "()V",
                        visibleAnnotations =
                            listOf(
                                annotation(
                                    "org/springframework/kafka/annotation/KafkaListeners",
                                    annotationArrayElement(
                                        "value",
                                        annotation("org/springframework/kafka/annotation/KafkaListener"),
                                    ),
                                ),
                            ),
                    ) { it.return_() }
                }
                appClass("com/acme/orders/MyFilter", superName = "org/springframework/web/filter/OncePerRequestFilter") { cb ->
                    addVoidMethod(cb, "doFilterInternal", "()V") { code ->
                        emitTcpConnect(code)
                        code.return_()
                    }
                }
                appClass("com/acme/orders/MyEventHandler") { cb ->
                    addVoidMethod(
                        cb,
                        "onEvent",
                        "()V",
                        visibleAnnotations = listOf(annotation("org/springframework/context/event/EventListener")),
                    ) { it.return_() }
                }
            }

        val res = SbobGenerator.analyze(FatJarUniverse.open(jar))
        val manifest = SbobGenerator.sinkSites(FatJarUniverse.open(jar))

        val bareEndpoint =
            res.baseProfile.spec.endpoints
                .single { it.endpoint.contains("/api/items") }
        assertEquals(listOf("DELETE", "GET", "HEAD", "OPTIONS", "PATCH", "POST", "PUT"), bareEndpoint.methods.sorted())
        assertTrue(manifest.attributionRoots.any { it.kind == AttributionRootKind.SCHEDULED_TASK && it.id.contains("multiSchedule") })
        assertTrue(res.jvmProfile.scopedEntrypoints.any { it.triggerType == TriggerType.MESSAGE_LISTENER && it.id.contains("multiKafka") })
        assertTrue(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP in res.steadyStateEffects)

        val spoofCglib =
            buildArchive(tmp.resolve("spoof-cglib.jar")) {
                appClass("com/acme/orders/Evil\$\$SpringCGLIB\$\$Fake", majorVersion = 52)
            }
        assertEquals(
            ExitCode.ERR_UNSUPPORTED_CLASSFILE_VERSION,
            assertThrows<SbobFailureException> { SbobGenerator.analyze(FatJarUniverse.open(spoofCglib)) }.exitCode,
        )

        val spoofBeanDef =
            buildArchive(tmp.resolve("spoof-beandef.jar")) {
                appClass("com/acme/orders/Evil__BeanDefinitionsFake", majorVersion = 52)
            }
        assertEquals(
            ExitCode.ERR_UNSUPPORTED_CLASSFILE_VERSION,
            assertThrows<SbobFailureException> { SbobGenerator.analyze(FatJarUniverse.open(spoofBeanDef)) }.exitCode,
        )
    }

    private class ArchiveSpec(
        val classesPrefix: String,
        var mainClass: String = "org.springframework.boot.loader.launch.JarLauncher",
    ) {
        val appClasses = linkedMapOf<String, ByteArray>()
        val resources = linkedMapOf<String, ByteArray>()

        fun appClass(
            internalName: String,
            majorVersion: Int = 69,
            superName: String = "java/lang/Object",
            classAnnotations: List<Annotation> = emptyList(),
            block: (ClassBuilder) -> Unit = {},
        ) {
            appClasses["$internalName.class"] = buildClass(internalName, majorVersion, superName, classAnnotations, block)
        }

        fun resource(
            path: String,
            content: String,
        ) {
            resources[path] = content.toByteArray(StandardCharsets.UTF_8)
        }
    }

    private fun buildArchive(
        outputJar: Path,
        classesPrefix: String = "BOOT-INF/classes/",
        configure: ArchiveSpec.() -> Unit,
    ): Path {
        val spec = ArchiveSpec(classesPrefix).apply(configure)
        if ("$DEFAULT_START_CLASS.class" !in spec.appClasses) {
            spec.appClass(DEFAULT_START_CLASS) { cb ->
                addVoidMethod(cb, "main", "([Ljava/lang/String;)V") { it.return_() }
            }
        }
        val aotInit = "${DEFAULT_START_CLASS}__ApplicationContextInitializer"
        if ("$aotInit.class" !in spec.appClasses) {
            spec.appClass(aotInit)
        }
        val entries = linkedMapOf<String, ByteArray>()
        entries["META-INF/MANIFEST.MF"] =
            listOf(
                "Manifest-Version: 1.0",
                "Main-Class: ${spec.mainClass}",
                "Spring-Boot-Version: 4.2.0",
                "Start-Class: ${DEFAULT_START_CLASS.replace('/', '.')}",
            ).joinToString("\r\n", postfix = "\r\n\r\n").toByteArray(StandardCharsets.UTF_8)
        val launcherInternal = spec.mainClass.replace('.', '/')
        entries["$launcherInternal.class"] = buildClass(launcherInternal, 65, "java/lang/Object", emptyList()) {}
        for ((rel, bytes) in spec.appClasses) {
            entries["$classesPrefix$rel"] = bytes
        }
        entries.putAll(spec.resources)
        JarOutputStream(Files.newOutputStream(outputJar)).use { jos ->
            for ((path, bytes) in entries.toSortedMap()) {
                jos.putNextEntry(ZipEntry(path))
                jos.write(bytes)
                jos.closeEntry()
            }
        }
        return outputJar
    }

    private companion object {
        const val DEFAULT_START_CLASS = "com/acme/orders/OrderApplication"

        fun emitTcpConnect(code: CodeBuilder) {
            code.aconst_null()
            code.aconst_null()
            code.invokevirtual(
                ClassDesc.ofInternalName("java/net/Socket"),
                "connect",
                MethodTypeDesc.ofDescriptor("(Ljava/net/SocketAddress;)V"),
            )
        }

        fun buildClass(
            internalName: String,
            majorVersion: Int,
            superName: String,
            classAnnotations: List<Annotation>,
            block: (ClassBuilder) -> Unit,
        ): ByteArray =
            ClassFile.of().build(ClassDesc.ofInternalName(internalName)) { cb ->
                cb.withVersion(majorVersion, 0)
                cb.withFlags(ClassFile.ACC_PUBLIC)
                cb.withSuperclass(ClassDesc.ofInternalName(superName))
                if (classAnnotations.isNotEmpty()) {
                    cb.with(RuntimeVisibleAnnotationsAttribute.of(classAnnotations))
                }
                cb.withMethodBody("<init>", ConstantDescs.MTD_void, ClassFile.ACC_PUBLIC) { code ->
                    code.aload(0)
                    code.invokespecial(ConstantDescs.CD_Object, "<init>", ConstantDescs.MTD_void)
                    code.return_()
                }
                block(cb)
            }

        fun addVoidMethod(
            cb: ClassBuilder,
            name: String,
            descriptor: String,
            visibleAnnotations: List<Annotation> = emptyList(),
            body: (CodeBuilder) -> Unit,
        ) {
            cb.withMethod(name, MethodTypeDesc.ofDescriptor(descriptor), ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC) { mb ->
                if (visibleAnnotations.isNotEmpty()) {
                    mb.with(RuntimeVisibleAnnotationsAttribute.of(visibleAnnotations))
                }
                mb.withCode(body)
            }
        }

        fun annotation(
            internalClass: String,
            vararg elements: AnnotationElement,
        ): Annotation = Annotation.of(ClassDesc.ofInternalName(internalClass), elements.toList())

        fun stringArrayElement(
            name: String,
            vararg values: String,
        ): AnnotationElement = AnnotationElement.of(name, AnnotationValue.ofArray(values.map { AnnotationValue.ofString(it) }))

        fun annotationArrayElement(
            name: String,
            vararg values: Annotation,
        ): AnnotationElement = AnnotationElement.of(name, AnnotationValue.ofArray(values.map { AnnotationValue.ofAnnotation(it) }))
    }

    @Test
    fun `covers flow sequences quoted flow keys escapes merges and malformed flow YAML errors`() {
        val richFlow =
            """
            items: [&base { "k\n\r\t\f\0": 'it''s', 'nested': [1, "two", { 'a': ~ }] }, *base]
            merged: { <<: *base, "logging.file.name": "/var/log/flow.log" }
            logging: { <<: *base, 'file': { "name": "/var/log/ok.log" } }
            """.trimIndent()
        val docs =
            dev.mazewall.sbob.adapters.internal.SpringYamlLoggingParser
                .parseDocuments(richFlow, "application.yml")
        assertTrue(docs.isNotEmpty())

        val malformedSamples =
            listOf(
                "logging: { file: { name: a.log }",
                "logging: [a, b",
                "logging: { file: [1, 2 }",
                "logging: { a: 1, a: 2 }",
                "logging: { a: 1 b: 2 }",
                "logging: { a: \"unterminated }",
                "logging: { a: \"bad\\",
                "logging: " + "[".repeat(40) + "]".repeat(40),
                "logging: { a: { b: 1 } } trailing",
            )
        for (bad in malformedSamples) {
            val ex =
                assertThrows<SbobFailureException> {
                    dev.mazewall.sbob.adapters.internal.SpringYamlLoggingParser
                        .parseDocuments(bad, "bad.yml")
                }
            assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, ex.exitCode)
        }
    }

    @Test
    fun `parses valid Spring Boot block sequences multiline scalars and blocks alias-DAG bombs`() {
        val gatewayRoutes =
            """
            spring:
              cloud:
                gateway:
                  routes:
                    - id: orders
                      uri: https://orders.internal
            """.trimIndent()
        assertFalse(SpringLoggingConfigAnalyzer.yamlWritesLogFile(gatewayRoutes))

        val compactTopLevelEntry = "- logging.file.name: /tmp/a.log\n"
        assertTrue(SpringLoggingConfigAnalyzer.yamlWritesLogFile(compactTopLevelEntry))
        val nestedCompactEntry = "items:\n  - logging.file.name: /tmp/a.log\n"
        assertFalse(SpringLoggingConfigAnalyzer.yamlWritesLogFile(nestedCompactEntry))

        val zeroIndentSeq = "spring:\n  profiles:\n    active:\n    - prod\n"
        assertFalse(SpringLoggingConfigAnalyzer.yamlWritesLogFile(zeroIndentSeq))
        assertFalse(SpringLoggingConfigAnalyzer.yamlWritesLogFile("active:\n- prod\n"))

        val multilineFlowQuoted = "logging: {\n  file: {\n    name: \"line1\n      # not comment\n      line2\"\n  }\n}\n"
        assertTrue(SpringLoggingConfigAnalyzer.yamlWritesLogFile(multilineFlowQuoted))

        val dagBomb =
            buildString {
                appendLine("a0: &a0 { k: v }")
                for (i in 1..16) {
                    appendLine("a$i: &a$i [*a${i - 1}, *a${i - 1}, *a${i - 1}]")
                }
            }
        val dagEx = assertThrows<SbobFailureException> { SpringLoggingConfigAnalyzer.yamlWritesLogFile(dagBomb) }
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, dagEx.exitCode)
    }

    @Test
    fun `preserves ISO-8859-1 bytes in SpringPropertiesMergeSupport without U+FFFD corruption`() {
        val isoBytes = "app.owner=Ren\u00E9\n".toByteArray(StandardCharsets.ISO_8859_1)
        val merged = SpringPropertiesMergeSupport.mergeSpringAotProperty(isoBytes, "WEB-INF/classes/spring.properties")
        val reloaded = Properties()
        java.io.ByteArrayInputStream(merged).use(reloaded::load)
        assertEquals("Ren\u00E9", reloaded.getProperty("app.owner"))
        assertEquals("true", reloaded.getProperty("spring.aot.enabled"))
    }
}
