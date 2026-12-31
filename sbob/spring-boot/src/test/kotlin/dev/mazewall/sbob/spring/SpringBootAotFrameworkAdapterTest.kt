package dev.mazewall.sbob.spring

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
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.ByteArrayOutputStream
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
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream
import java.util.zip.CRC32
import java.util.zip.ZipEntry

class SpringBootAotFrameworkAdapterTest {
    @Test
    fun `rejects missing AOT initializer, spring aot disabled, Boot 3, and PropertiesLauncher via ServiceLoader discovery`(
        @TempDir tmp: Path,
    ) {
        val noAotJar = buildBootJar(tmp.resolve("no-aot.jar")) { includeAotInitializer = false }
        val exNoAot = assertThrows(SbobFailureException::class.java) {
            SbobGenerator.analyze(FatJarUniverse.open(noAotJar))
        }
        assertEquals(ExitCode.ERR_MISSING_ENTRYPOINT_CONTRACT, exNoAot.exitCode)

        val disabledAotJar =
            buildBootJar(tmp.resolve("disabled-aot.jar")) {
                resource("BOOT-INF/classes/spring.properties", "spring.aot.enabled=false\n")
            }
        val exDisabledAnalyze = assertThrows(SbobFailureException::class.java) {
            SbobGenerator.analyze(FatJarUniverse.open(disabledAotJar))
        }
        assertEquals(ExitCode.ERR_MISSING_ENTRYPOINT_CONTRACT, exDisabledAnalyze.exitCode)
        val exDisabledSeal = assertThrows(SbobFailureException::class.java) {
            JarSealer.sealFatJar(disabledAotJar, tmp.resolve("never.jar"))
        }
        assertEquals(ExitCode.ERR_MISSING_ENTRYPOINT_CONTRACT, exDisabledSeal.exitCode)

        val boot3Jar = buildBootJar(tmp.resolve("boot3.jar")) { springBootVersion = "3.4.5" }
        val exBoot3 = assertThrows(SbobFailureException::class.java) {
            SbobGenerator.analyze(FatJarUniverse.open(boot3Jar))
        }
        assertEquals(ExitCode.ERR_UNSUPPORTED_FRAMEWORK_CONTRACT, exBoot3.exitCode)

        val propsLauncherJar =
            buildBootJar(tmp.resolve("props-launcher.jar")) {
                mainClass = "org.springframework.boot.loader.launch.PropertiesLauncher"
            }
        val exLauncher = assertThrows(SbobFailureException::class.java) {
            SbobGenerator.analyze(FatJarUniverse.open(propsLauncherJar))
        }
        assertEquals(ExitCode.ERR_UNSUPPORTED_LAUNCHER, exLauncher.exitCode)
    }

    @Test
    fun `seals Spring Boot 4 AOT JAR injecting spring properties, invariants, and CGLIB major-52 exemptions`(
        @TempDir tmp: Path,
    ) {
        val authoredLegacy =
            buildBootJar(tmp.resolve("authored-legacy.jar")) {
                appClass("com/acme/orders/AuthoredLegacy", majorVersion = 52)
            }
        val exLegacy = assertThrows(SbobFailureException::class.java) {
            SbobGenerator.analyze(FatJarUniverse.open(authoredLegacy))
        }
        assertEquals(ExitCode.ERR_UNSUPPORTED_CLASSFILE_VERSION, exLegacy.exitCode)

        val cglibJar =
            buildBootJar(tmp.resolve("cglib-aot.jar")) {
                appClass("com/acme/orders/OrderApplication\$\$SpringCGLIB\$\$0", majorVersion = 52)
                appClass("com/acme/orders/ItemEntity__Accessor_abc", majorVersion = 52)
                appClass("com/acme/orders/ItemEntity__Instantiator_xyz", majorVersion = 52)
                appClass("com/acme/orders/JpaDialectProxy", majorVersion = 52) { cb ->
                    cb.withInterfaceSymbols(ClassDesc.ofInternalName("org/springframework/cglib/proxy/Factory"))
                }
            }
        val sealedJar = tmp.resolve("cglib-sealed.jar")
        val res = JarSealer.sealFatJar(cglibJar, sealedJar)

        assertEquals("spring-boot-aot", res.jvmProfile.subject.frameworkMetadata["framework"])
        assertEquals("4.2.0", res.jvmProfile.subject.frameworkMetadata["frameworkVersion"])
        assertEquals(
            "com/acme/orders/OrderApplication__ApplicationContextInitializer",
            res.jvmProfile.subject.frameworkMetadata["aotInitializer"],
        )
        assertEquals(mapOf("spring.aot.enabled" to "true"), res.jvmProfile.runtimeInvariants.requiredRuntimeProperties)
        assertTrue(
            res.baseProfile.spec.subtract
                ?.execs
                .orEmpty()
                .any { exec -> exec.args?.contains("-Dspring.aot.enabled=false") == true },
        )

        val verified = SealVerifier.loadVerifiedFatJar(sealedJar)
        assertEquals("true", verified.archiveRuntimeProperties["spring.aot.enabled"])
        assertTrue("com/acme/orders/OrderApplication" in verified.allowedClasses)
    }

    @Test
    fun `discovers Spring annotations, factories, AutoConfiguration imports, and endpoints`(
        @TempDir tmp: Path,
    ) {
        val jar =
            buildBootJar(tmp.resolve("spring-annotations.jar")) {
                appClass("com/acme/orders/FactoryListener")
                appClass("com/acme/orders/AutoConfiguredBean")
                appClass(
                    "com/acme/orders/OrderController",
                    classAnnotations =
                        listOf(
                            annotation("org/springframework/web/bind/annotation/RequestMapping", stringArrayElement("value", "/api")),
                        ),
                ) { cb ->
                    addVoidMethod(
                        cb,
                        "listOrders",
                        "()V",
                        visibleAnnotations =
                            listOf(
                                annotation("org/springframework/web/bind/annotation/GetMapping", stringArrayElement("value", "/orders")),
                            ),
                    ) { code ->
                        code.aconst_null()
                        code.aconst_null()
                        code.invokevirtual(
                            ClassDesc.ofInternalName("java/net/Socket"),
                            "connect",
                            MethodTypeDesc.ofDescriptor("(Ljava/net/SocketAddress;)V"),
                        )
                        code.return_()
                    }
                }
                appClass("com/acme/orders/OrderListener") { cb ->
                    addVoidMethod(
                        cb,
                        "onMessage",
                        "()V",
                        visibleAnnotations = listOf(annotation("org/springframework/kafka/annotation/KafkaListener")),
                    ) { code -> code.return_() }
                }
                appClass("com/acme/orders/CleanupJob") { cb ->
                    addVoidMethod(
                        cb,
                        "run",
                        "()V",
                        visibleAnnotations = listOf(annotation("org/springframework/scheduling/annotation/Scheduled")),
                    ) { code -> code.return_() }
                }
                appClass("com/acme/orders/SanitizerTool") { cb ->
                    addVoidMethod(
                        cb,
                        "clean",
                        "()V",
                        visibleAnnotations = listOf(annotation("org/springframework/ai/tool/annotation/Tool")),
                    ) { code -> code.return_() }
                }
                resource(
                    "BOOT-INF/classes/META-INF/spring.factories",
                    "org.springframework.context.ApplicationListener=com.acme.orders.FactoryListener\n",
                )
                resource(
                    "BOOT-INF/classes/META-INF/spring/org.springframework.boot.autoconfigure.AutoConfiguration.imports",
                    "# auto-config\ncom.acme.orders.AutoConfiguredBean\n",
                )
            }

        val res = SbobGenerator.analyze(FatJarUniverse.open(jar))
        val manifest = SbobGenerator.sinkSites(FatJarUniverse.open(jar))

        assertTrue(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP in res.steadyStateEffects)
        assertTrue("com/acme/orders/FactoryListener" in res.callGraph.reachableClasses)
        assertTrue("com/acme/orders/AutoConfiguredBean" in res.callGraph.reachableClasses)
        assertTrue(res.jvmProfile.scopedEntrypoints.any { it.triggerType == TriggerType.WEB_ENDPOINT })
        assertTrue(res.jvmProfile.scopedEntrypoints.any { it.triggerType == TriggerType.MESSAGE_LISTENER })
        val aiTool = res.jvmProfile.scopedEntrypoints.single { it.triggerType == TriggerType.AI_TOOL }
        assertEquals(JvmEffect.entries.toSet(), aiTool.deniedEffects.toSet())
        assertTrue(manifest.attributionRoots.any { it.kind == AttributionRootKind.SCHEDULED_TASK && it.id.contains("CleanupJob#run") })
        assertTrue(
            res.baseProfile.spec.endpoints.any {
                it.endpoint.contains("/api/orders") && "GET" in it.methods
            },
        )
    }

    @Test
    fun `recognizes ClassUtils lookup, SynthesizedAnnotation proxy, and build-tool isolation`(
        @TempDir tmp: Path,
    ) {
        val jar =
            buildBootJar(tmp.resolve("spring-hooks.jar")) {
                libClass("lib.jar", "com/acme/lib/MyAnn") { cb ->
                    cb.withFlags(ClassFile.ACC_PUBLIC or ClassFile.ACC_INTERFACE or ClassFile.ACC_ABSTRACT or ClassFile.ACC_ANNOTATION)
                }
                libClass("lib.jar", "org/springframework/core/annotation/SynthesizedAnnotation") { cb ->
                    cb.withFlags(ClassFile.ACC_PUBLIC or ClassFile.ACC_INTERFACE or ClassFile.ACC_ABSTRACT)
                }
                libClass("spring-boot.jar", "org/springframework/boot/SpringApplicationAotProcessor") { cb ->
                    addVoidMethod(cb, "run", "()V") { code ->
                        code.invokestatic(ClassDesc.ofInternalName("com/acme/buildonly/Tool"), "exec", ConstantDescs.MTD_void)
                        code.return_()
                    }
                }
                libClass("spring-boot.jar", "com/acme/buildonly/Tool") { cb ->
                    addVoidMethod(cb, "exec", "()V") { code ->
                        code.aconst_null()
                        code.invokevirtual(
                            ClassDesc.ofInternalName("java/lang/ProcessBuilder"),
                            "start",
                            MethodTypeDesc.ofDescriptor("()Ljava/lang/Process;"),
                        )
                        code.pop()
                        code.return_()
                    }
                }
                libClass("sbob-spring-boot.jar", "dev/mazewall/sbob/spring/SbobStageK1RatchetListener") { cb ->
                    addVoidMethod(cb, "touch", "()V") { code ->
                        code.ldc(code.constantPool().stringEntry("unused"))
                        code.invokestatic(
                            ClassDesc.ofInternalName("java/lang/Class"),
                            "forName",
                            MethodTypeDesc.ofDescriptor("(Ljava/lang/String;)Ljava/lang/Class;"),
                        )
                        code.pop()
                        code.return_()
                    }
                }
                appClass("com/acme/orders/TargetViaClassUtils")
                appClass(
                    DEFAULT_START_CLASS,
                    classAnnotations = listOf(annotation("com/acme/lib/MyAnn")),
                ) { cb ->
                    addVoidMethod(cb, "main", "([Ljava/lang/String;)V") { code ->
                        code.ldc(code.constantPool().stringEntry("com.acme.orders.TargetViaClassUtils"))
                        code.aconst_null()
                        code.invokestatic(
                            ClassDesc.ofInternalName("org/springframework/util/ClassUtils"),
                            "isPresent",
                            MethodTypeDesc.ofDescriptor("(Ljava/lang/String;Ljava/lang/ClassLoader;)Z"),
                        )
                        code.pop()
                        code.aconst_null()
                        code.checkcast(ClassDesc.ofInternalName("org/springframework/core/annotation/SynthesizedAnnotation"))
                        code.pop()
                        code.invokestatic(
                            ClassDesc.ofInternalName("org/springframework/boot/SpringApplicationAotProcessor"),
                            "run",
                            ConstantDescs.MTD_void,
                        )
                        code.invokestatic(
                            ClassDesc.ofInternalName("dev/mazewall/sbob/spring/SbobStageK1RatchetListener"),
                            "touch",
                            ConstantDescs.MTD_void,
                        )
                        code.return_()
                    }
                }
            }

        val res = SbobGenerator.analyze(FatJarUniverse.open(jar))

        assertFalse(JvmEffect.JVM_EFFECT_PROCESS_EXEC in res.processEffects)
        assertTrue("com/acme/orders/TargetViaClassUtils" in res.callGraph.reachableClasses)
        assertTrue("dev/mazewall/sbob/spring/SbobStageK1RatchetListener" in res.callGraph.reachableClasses)
        assertFalse("com/acme/buildonly/Tool" in res.callGraph.reachableClasses)
        assertTrue(
            listOf("com/acme/lib/MyAnn", "org/springframework/core/annotation/SynthesizedAnnotation") in
                res.callGraph.dynamicProxyTuples,
        )
    }

    @Test
    fun `detects file logging in logback-spring xml, log4j2-spring xml, properties, and multi-document application yml`(
        @TempDir tmp: Path,
    ) {
        val logbackJar =
            buildBootJar(tmp.resolve("logback-spring.jar")) {
                resource(
                    "BOOT-INF/classes/logback-spring.xml",
                    "<configuration><appender name=\"FILE\" class=\"ch.qos.logback.core.FileAppender\"><file>/var/log/app.log</file></appender></configuration>",
                )
            }
        assertTrue(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE in SbobGenerator.analyze(FatJarUniverse.open(logbackJar)).processEffects)

        val log4jJar =
            buildBootJar(tmp.resolve("log4j-spring.jar")) {
                resource(
                    "BOOT-INF/classes/log4j2-spring.xml",
                    "<Configuration><Appenders><RollingFile name=\"R\" fileName=\"app.log\"/></Appenders></Configuration>",
                )
            }
        assertTrue(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE in SbobGenerator.analyze(FatJarUniverse.open(log4jJar)).processEffects)

        val log4jRandomJar =
            buildBootJar(tmp.resolve("log4j-random.jar")) {
                resource(
                    "BOOT-INF/classes/log4j2-spring.xml",
                    "<Configuration><Appenders><RollingRandomAccessFile name=\"R\" fileName=\"app.log\"/></Appenders></Configuration>",
                )
            }
        assertTrue(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE in SbobGenerator.analyze(FatJarUniverse.open(log4jRandomJar)).processEffects)

        val propsNameJar =
            buildBootJar(tmp.resolve("app-props-name.jar")) {
                resource("BOOT-INF/classes/application.properties", "logging.file.name=/tmp/a.log\n")
            }
        assertTrue(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE in SbobGenerator.analyze(FatJarUniverse.open(propsNameJar)).processEffects)

        val propsPathJar =
            buildBootJar(tmp.resolve("app-props-path.jar")) {
                resource("BOOT-INF/classes/application.properties", "logging.file.path=/tmp/logs\n")
            }
        assertTrue(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE in SbobGenerator.analyze(FatJarUniverse.open(propsPathJar)).processEffects)

        val propsCleanJar =
            buildBootJar(tmp.resolve("app-props-clean.jar")) {
                resource("BOOT-INF/classes/application.properties", "server.port=8080\n")
                resource("BOOT-INF/classes/application-extra.txt", "ignored=true\n")
            }
        assertFalse(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE in SbobGenerator.analyze(FatJarUniverse.open(propsCleanJar)).processEffects)

        val multiDocYaml =
            """
            # top-level comment
            spring:
              application:
                name: 'demo#1' # inline comment
            logging:
              level:
                root: INFO
              file:
                empty: ""
            server:
              port: 8080
            ---
            spring:
              config:
                activate:
                  on-profile: "prod"
            logging:
              file:
                name: /var/log/demo.log
            """.trimIndent()
        val yamlJar =
            buildBootJar(tmp.resolve("app-yml.jar")) {
                resource("BOOT-INF/classes/application.yml", multiDocYaml)
            }
        assertTrue(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE in SbobGenerator.analyze(FatJarUniverse.open(yamlJar)).processEffects)

        val flatYamlJar =
            buildBootJar(tmp.resolve("app-flat-yml.jar")) {
                resource("BOOT-INF/classes/application.yaml", "logging.file.path: \"/var/log/flat\"\n")
            }
        assertTrue(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE in SbobGenerator.analyze(FatJarUniverse.open(flatYamlJar)).processEffects)

        val dottedFileYamlJar =
            buildBootJar(tmp.resolve("app-dotted-yml.jar")) {
                resource("BOOT-INF/classes/application.yml", "logging.file:\n  path: /var/log/dotted\n")
            }
        assertTrue(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE in SbobGenerator.analyze(FatJarUniverse.open(dottedFileYamlJar)).processEffects)

        val cleanYamlJar =
            buildBootJar(tmp.resolve("app-clean-yml.jar")) {
                resource(
                    "BOOT-INF/classes/application.yml",
                    "logging:\n  file:\n    # comment only\n  level:\n    root: INFO\n---\nserver:\n  port: 8080\n",
                )
            }
        assertFalse(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE in SbobGenerator.analyze(FatJarUniverse.open(cleanYamlJar)).processEffects)
    }

    private class BootSpec(
        var mainClass: String = "org.springframework.boot.loader.launch.JarLauncher",
        var springBootVersion: String = "4.2.0",
        var includeAotInitializer: Boolean = true,
    ) {
        val appClasses = linkedMapOf<String, ByteArray>()
        val libJars = linkedMapOf<String, MutableMap<String, ByteArray>>()
        val resources = linkedMapOf<String, ByteArray>()

        fun appClass(
            internalName: String,
            majorVersion: Int = 69,
            classAnnotations: List<Annotation> = emptyList(),
            block: (ClassBuilder) -> Unit = {},
        ) {
            appClasses["$internalName.class"] = buildClass(internalName, majorVersion, classAnnotations, block)
        }

        fun libClass(
            jarName: String,
            internalName: String,
            block: (ClassBuilder) -> Unit = {},
        ) {
            libJars.computeIfAbsent(jarName) { linkedMapOf() }["$internalName.class"] = buildClass(internalName, 65, emptyList(), block)
        }

        fun resource(
            path: String,
            content: String,
        ) {
            resources[path] = content.toByteArray(StandardCharsets.UTF_8)
        }
    }

    private fun buildBootJar(
        outputJar: Path,
        configure: BootSpec.() -> Unit,
    ): Path {
        val spec = BootSpec().apply(configure)
        if ("$DEFAULT_START_CLASS.class" !in spec.appClasses) {
            spec.appClass(DEFAULT_START_CLASS) { cb ->
                addVoidMethod(cb, "main", "([Ljava/lang/String;)V") { it.return_() }
            }
        }
        val aotInit = "${DEFAULT_START_CLASS}__ApplicationContextInitializer"
        if (spec.includeAotInitializer && "$aotInit.class" !in spec.appClasses) {
            spec.appClass(aotInit)
        }
        val entries = linkedMapOf<String, ByteArray>()
        entries["META-INF/MANIFEST.MF"] =
            listOf(
                "Manifest-Version: 1.0",
                "Main-Class: ${spec.mainClass}",
                "Spring-Boot-Version: ${spec.springBootVersion}",
                "Start-Class: ${DEFAULT_START_CLASS.replace('/', '.')}",
            ).joinToString("\r\n", postfix = "\r\n\r\n").toByteArray(StandardCharsets.UTF_8)
        entries["org/springframework/boot/loader/launch/JarLauncher.class"] =
            buildClass("org/springframework/boot/loader/launch/JarLauncher", 65)
        for ((rel, bytes) in spec.appClasses) {
            entries["BOOT-INF/classes/$rel"] = bytes
        }
        for ((jarName, contents) in spec.libJars) {
            val baos = ByteArrayOutputStream()
            JarOutputStream(baos).use { jos ->
                for ((p, b) in contents.toSortedMap()) {
                    jos.putNextEntry(JarEntry(p))
                    jos.write(b)
                    jos.closeEntry()
                }
            }
            entries["BOOT-INF/lib/$jarName"] = baos.toByteArray()
        }
        entries.putAll(spec.resources)
        JarOutputStream(Files.newOutputStream(outputJar)).use { jos ->
            for ((p, b) in entries.toSortedMap()) {
                val entry =
                    ZipEntry(p).apply {
                        if (p.endsWith(".jar")) {
                            method = ZipEntry.STORED
                            size = b.size.toLong()
                            compressedSize = b.size.toLong()
                            crc = CRC32().apply { update(b) }.value
                        }
                    }
                jos.putNextEntry(entry)
                jos.write(b)
                jos.closeEntry()
            }
        }
        return outputJar
    }

    private companion object {
        const val DEFAULT_START_CLASS = "com/acme/orders/OrderApplication"

        fun buildClass(
            internalName: String,
            majorVersion: Int,
            classAnnotations: List<Annotation> = emptyList(),
            block: (ClassBuilder) -> Unit = {},
        ): ByteArray =
            ClassFile.of().build(ClassDesc.ofInternalName(internalName)) { cb ->
                cb.withVersion(majorVersion, 0)
                cb.withFlags(ClassFile.ACC_PUBLIC)
                cb.withSuperclass(ConstantDescs.CD_Object)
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
    }
}
