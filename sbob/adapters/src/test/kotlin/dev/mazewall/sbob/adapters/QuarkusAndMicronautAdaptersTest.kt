package dev.mazewall.sbob.adapters

import dev.mazewall.sbob.core.ClasspathDirSealer
import dev.mazewall.sbob.core.ClasspathUniverse
import dev.mazewall.sbob.core.ExplodedAotUniverse
import dev.mazewall.sbob.core.FatJarUniverse
import dev.mazewall.sbob.core.GeneratorOptions
import dev.mazewall.sbob.core.SbobGenerator
import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.JvmEffect
import dev.mazewall.sbob.schema.PackagingLayout
import dev.mazewall.sbob.schema.RuntimeKind
import dev.mazewall.sbob.schema.SbobFailureException
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.lang.classfile.ClassFile
import java.lang.constant.ClassDesc
import java.lang.constant.MethodTypeDesc
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream

class QuarkusAndMicronautAdaptersTest {
    @Test
    fun `auto-discovers Quarkus adapter for FAT_JAR and CLASSPATH_DIR with major-52 Gizmo bean`(
        @TempDir tmp: Path,
    ) {
        val jarPath = buildQuarkusFatJar(tmp.resolve("quarkus-app.jar"))
        val universe = FatJarUniverse.open(jarPath)
        val result = SbobGenerator.analyze(universe, GeneratorOptions())

        assertEquals("quarkus-app", result.baseProfile.metadata.name)
        assertEquals("quarkus", result.jvmProfile.subject.frameworkMetadata["framework"])
        assertTrue(JvmEffect.JVM_EFFECT_FS_READ in result.jvmProfile.processEffects.required)
        assertTrue(result.classesAllow.contains("com/acme/quarkus/GreetingResource_Bean"))

        val appRoot = tmp.resolve("quarkus-dist")
        val classes = Files.createDirectories(appRoot.resolve("classes"))
        Files.createDirectories(classes.resolve("io/quarkus/runner"))
        Files.createDirectories(classes.resolve("com/acme/quarkus"))
        Files.write(classes.resolve("io/quarkus/runner/GeneratedMain.class"), buildQuarkusMain())
        Files.write(classes.resolve("com/acme/quarkus/GreetingResource_Bean.class"), buildFsReadClass("com.acme.quarkus.GreetingResource_Bean", 52))
        val sealedDir = tmp.resolve("quarkus-sealed")
        val dirRes =
            ClasspathDirSealer.sealClasspathDir(
                appRoot = appRoot,
                outputDir = sealedDir,
                options = GeneratorOptions(packagingLayout = PackagingLayout.CLASSPATH_DIR),
            )
        assertEquals("quarkus", dirRes.jvmProfile.subject.frameworkMetadata["framework"])
        assertTrue(JvmEffect.JVM_EFFECT_FS_READ in dirRes.jvmProfile.processEffects.required)
    }

    @Test
    fun `auto-discovers Micronaut adapter for directory and flat descriptors and fails closed without Main-Class`(
        @TempDir tmp: Path,
    ) {
        val okJar = buildMicronautJar(tmp.resolve("micronaut-app.jar"), includeMainClass = true)
        val result = SbobGenerator.analyze(FatJarUniverse.open(okJar), GeneratorOptions())

        assertEquals("micronaut-app", result.baseProfile.metadata.name)
        assertEquals("micronaut", result.jvmProfile.subject.frameworkMetadata["framework"])
        assertTrue(JvmEffect.JVM_EFFECT_FS_READ in result.jvmProfile.processEffects.required)
        assertTrue(result.classesAllow.contains("com/acme/mn/\$HelloController\$Definition"))
        assertTrue(result.classesAllow.contains("com/acme/mn/AotConfigurer"))

        val badJar = buildMicronautJar(tmp.resolve("micronaut-bad.jar"), includeMainClass = false)
        val ex =
            assertThrows(SbobFailureException::class.java) {
                SbobGenerator.analyze(FatJarUniverse.open(badJar), GeneratorOptions())
            }
        assertEquals(ExitCode.ERR_MISSING_ENTRYPOINT_CONTRACT, ex.exitCode)
        assertEquals(PackagingLayout.CLASSPATH_DIR, ExplodedAotUniverse.openClasspathDir(tmp).packagingLayout)
    }

    private fun buildQuarkusFatJar(target: Path): Path {
        JarOutputStream(Files.newOutputStream(target)).use { jos ->
            jos.putNextEntry(JarEntry("META-INF/MANIFEST.MF"))
            jos.write("Manifest-Version: 1.0\nMain-Class: io.quarkus.runner.GeneratedMain\n\n".toByteArray(StandardCharsets.UTF_8))
            jos.closeEntry()
            jos.putNextEntry(JarEntry("io/quarkus/runner/GeneratedMain.class"))
            jos.write(buildQuarkusMain())
            jos.closeEntry()
            jos.putNextEntry(JarEntry("com/acme/quarkus/GreetingResource_Bean.class"))
            jos.write(buildFsReadClass("com.acme.quarkus.GreetingResource_Bean", 52))
            jos.closeEntry()
        }
        return target
    }

    private fun buildMicronautJar(
        target: Path,
        includeMainClass: Boolean,
    ): Path {
        val manifest =
            if (includeMainClass) {
                "Manifest-Version: 1.0\nMain-Class: com.acme.mn.Application\n\n"
            } else {
                "Manifest-Version: 1.0\n\n"
            }
        JarOutputStream(Files.newOutputStream(target)).use { jos ->
            jos.putNextEntry(JarEntry("META-INF/MANIFEST.MF"))
            jos.write(manifest.toByteArray(StandardCharsets.UTF_8))
            jos.closeEntry()
            jos.putNextEntry(JarEntry("com/acme/mn/Application.class"))
            jos.write(buildQuarkusMain("com.acme.mn.Application"))
            jos.closeEntry()
            jos.putNextEntry(JarEntry("com/acme/mn/\$HelloController\$Definition.class"))
            jos.write(buildFsReadClass("com.acme.mn.\$HelloController\$Definition", 52))
            jos.closeEntry()
            jos.putNextEntry(JarEntry("com/acme/mn/AotConfigurer.class"))
            jos.write(buildEmptyClass("com.acme.mn.AotConfigurer"))
            jos.closeEntry()
            jos.putNextEntry(JarEntry("META-INF/micronaut/io.micronaut.inject.BeanDefinitionReference/com.acme.mn.\$HelloController\$Definition"))
            jos.write(ByteArray(0))
            jos.closeEntry()
            jos.putNextEntry(JarEntry("META-INF/services/io.micronaut.context.ApplicationContextConfigurer"))
            jos.write("com.acme.mn.AotConfigurer\n".toByteArray(StandardCharsets.UTF_8))
            jos.closeEntry()
        }
        return target
    }

    private fun buildQuarkusMain(name: String = "io.quarkus.runner.GeneratedMain"): ByteArray =
        ClassFile.of().build(ClassDesc.of(name)) { cb ->
            cb.withVersion(69, 0)
            cb.withFlags(ClassFile.ACC_PUBLIC)
            cb.withMethodBody("main", MethodTypeDesc.ofDescriptor("([Ljava/lang/String;)V"), ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC) { code ->
                code.return_()
            }
        }

    private fun buildEmptyClass(name: String): ByteArray =
        ClassFile.of().build(ClassDesc.of(name)) { cb ->
            cb.withVersion(69, 0)
            cb.withFlags(ClassFile.ACC_PUBLIC)
            cb.withMethodBody("<init>", MethodTypeDesc.ofDescriptor("()V"), ClassFile.ACC_PUBLIC) { code ->
                code.aload(0).invokespecial(ClassDesc.of("java.lang.Object"), "<init>", MethodTypeDesc.ofDescriptor("()V")).return_()
            }
        }

    private fun buildFsReadClass(
        name: String,
        major: Int,
    ): ByteArray =
        ClassFile.of().build(ClassDesc.of(name)) { cb ->
            cb.withVersion(major, 0)
            cb.withFlags(ClassFile.ACC_PUBLIC)
            cb.withMethodBody("read", MethodTypeDesc.ofDescriptor("(Ljava/lang/String;)V"), ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC) { code ->
                code
                    .aload(0)
                    .iconst_0()
                    .anewarray(ClassDesc.of("java.lang.String"))
                    .invokestatic(
                        ClassDesc.of("java.nio.file.Path"),
                        "of",
                        MethodTypeDesc.ofDescriptor("(Ljava/lang/String;[Ljava/lang/String;)Ljava/nio/file/Path;"),
                    ).invokestatic(
                        ClassDesc.of("java.nio.file.Files"),
                        "readAllBytes",
                        MethodTypeDesc.ofDescriptor("(Ljava/nio/file/Path;)[B"),
                    ).pop()
                    .return_()
            }
        }

    @Test
    fun `discovers Micronaut Exec companions BeanConfiguration and Helidon service registry adapters`(
        @TempDir tmp: Path,
    ) {
        val mnJar = tmp.resolve("micronaut-exec.jar")
        JarOutputStream(Files.newOutputStream(mnJar)).use { jos ->
            jos.putNextEntry(JarEntry("META-INF/MANIFEST.MF"))
            jos.write("Manifest-Version: 1.0\nMain-Class: com.acme.mn.Application\n\n".toByteArray(StandardCharsets.UTF_8))
            jos.closeEntry()
            jos.putNextEntry(JarEntry("com/acme/mn/Application.class"))
            jos.write(buildQuarkusMain("com.acme.mn.Application"))
            jos.closeEntry()
            jos.putNextEntry(JarEntry("com/acme/mn/HelloController.class"))
            jos.write(buildEmptyClass("com.acme.mn.HelloController"))
            jos.closeEntry()
            jos.putNextEntry(JarEntry("com/acme/mn/\$HelloController\$Definition.class"))
            jos.write(buildEmptyClass("com.acme.mn.\$HelloController\$Definition"))
            jos.closeEntry()
            jos.putNextEntry(JarEntry("com/acme/mn/\$HelloController\$Definition\$Exec.class"))
            jos.write(buildFsReadClass("com.acme.mn.\$HelloController\$Definition\$Exec", 52))
            jos.closeEntry()
            jos.putNextEntry(JarEntry("com/acme/mn/\$BeanConfiguration.class"))
            jos.write(buildEmptyClass("com.acme.mn.\$BeanConfiguration"))
            jos.closeEntry()
            jos.putNextEntry(JarEntry("META-INF/micronaut/io.micronaut.inject.BeanDefinitionReference/com.acme.mn.\$HelloController\$Definition"))
            jos.write(ByteArray(0))
            jos.closeEntry()
            jos.putNextEntry(JarEntry("META-INF/micronaut/io.micronaut.inject.BeanConfiguration/com.acme.mn.\$BeanConfiguration"))
            jos.write(ByteArray(0))
            jos.closeEntry()
        }
        val mnRes = SbobGenerator.analyze(FatJarUniverse.open(mnJar), GeneratorOptions())
        assertEquals("micronaut", mnRes.jvmProfile.subject.frameworkMetadata["framework"])
        val mnAllowed = mnRes.classesAllow.lines().toSet()
        assertTrue("com/acme/mn/HelloController" in mnAllowed)
        assertTrue("com/acme/mn/\$HelloController\$Definition\$Exec" in mnAllowed)
        assertTrue("com/acme/mn/\$BeanConfiguration" in mnAllowed)

        val helidonJar = tmp.resolve("helidon-app.jar")
        JarOutputStream(Files.newOutputStream(helidonJar)).use { jos ->
            jos.putNextEntry(JarEntry("META-INF/MANIFEST.MF"))
            jos.write("Manifest-Version: 1.0\nMain-Class: com.acme.helidon.Main\n\n".toByteArray(StandardCharsets.UTF_8))
            jos.closeEntry()
            jos.putNextEntry(JarEntry("com/acme/helidon/Main.class"))
            jos.write(buildQuarkusMain("com.acme.helidon.Main"))
            jos.closeEntry()
            jos.putNextEntry(JarEntry("com/acme/helidon/Greeting__ServiceDescriptor.class"))
            jos.write(buildFsReadClass("com.acme.helidon.Greeting__ServiceDescriptor", 52))
            jos.closeEntry()
            jos.putNextEntry(JarEntry("META-INF/helidon/service-registry.json"))
            jos.write("[]".toByteArray(StandardCharsets.UTF_8))
            jos.closeEntry()
        }
        val helidonRes = SbobGenerator.analyze(FatJarUniverse.open(helidonJar), GeneratorOptions())
        assertEquals("helidon-app", helidonRes.baseProfile.metadata.name)
        assertEquals("helidon", helidonRes.jvmProfile.subject.frameworkMetadata["framework"])
        assertTrue(JvmEffect.JVM_EFFECT_FS_READ in helidonRes.jvmProfile.processEffects.required)
        assertTrue("com/acme/helidon/Greeting__ServiceDescriptor" in helidonRes.classesAllow.lines())
    }

    @Test
    fun `tightens generated class markers across Micronaut Quarkus and Helidon`() {
        val mnAdapter = MicronautAotFrameworkAdapter()
        val mnPositive =
            listOf(
                "com/acme/mn/\$HelloController\$Definition",
                "com/acme/mn/\$HelloController\$Definition\$Exec",
                "com/acme/mn/\$HelloController\$Definition\$Intercepted",
                "com/acme/mn/\$HelloController\$Definition\$Intercepted\$Definition",
                "com/acme/mn/\$HelloController\$Definition\$Reference",
                "com/acme/mn/\$HelloController\$Introspection",
                "com/acme/mn/\$HelloController\$Intercepted",
                "com/acme/mn/\$HelloController\$ReflectConfig",
                "com/acme/mn/\$BeanConfiguration",
                "io/micronaut/aot/generated/AotContext",
            )
        val mnNegative =
            listOf(
                "io/micronaut/aop/chain/ConstructorInterceptorChain\$InterceptedTargetConstructor",
                "io/micronaut/aop/runtime/RuntimeProxyDefinition\$InterceptedMethod",
                "io/micronaut/core/annotation/Introspected\$IntrospectionBuilder",
                "io/micronaut/inject/beans/AbstractInitializableBeanIntrospection\$IntrospectionBuilderData",
                "com/evil/Foo\$DefinitionSpoof",
                "com/evil/\$Definition",
            )
        mnPositive.forEach { assertTrue(mnAdapter.isFrameworkGeneratedAppClass(it, 52, ByteArray(0)), "Expected match: $it") }
        mnNegative.forEach { assertFalse(mnAdapter.isFrameworkGeneratedAppClass(it, 52, ByteArray(0)), "Expected reject: $it") }

        val qAdapter = QuarkusFastJarFrameworkAdapter()
        val qPositive =
            listOf(
                "com/acme/quarkus/GreetingResource_Bean",
                "com/acme/quarkus/Orders_ClientProxy",
                "com/acme/quarkus/Orders_SubClass",
                "com/acme/quarkus/Orders_AutoProxy",
                "com/acme/quarkus/Orders_Synthetic_Bean",
                "com/acme/quarkus/Orders_SubResources",
                "com/acme/quarkus/Orders_Observer_onStart_deadbeef01",
                "com/acme/quarkus/Orders_ProducerMethod_cfg_0123456789abcdef",
                "com/acme/quarkus/Orders_ProducerField_fld_abcdef12",
                "com/acme/quarkus/Orders_Route_hello_12345678",
                "com/acme/quarkus/Orders\$\$QuarkusImpl",
                "com/acme/quarkus/Greeting\$quarkusrestinvoker\$hello_deadbeef",
            )
        val qNegative =
            listOf(
                "com/evil/_Bean",
                "com/evil/My_Route_Controller",
                "com/evil/My_Observer_Handler",
                "com/evil/My_ProducerMethod_Helper",
                "com/evil/Foo\$\$QuarkusImplFake",
                "com/evil/Foo\$quarkusrestFake",
                "com/evil/Foo_SubResourcesFake",
            )
        qPositive.forEach { assertTrue(qAdapter.isFrameworkGeneratedAppClass(it, 52, ByteArray(0)), "Expected match: $it") }
        qNegative.forEach { assertFalse(qAdapter.isFrameworkGeneratedAppClass(it, 52, ByteArray(0)), "Expected reject: $it") }

        val hAdapter = HelidonFrameworkAdapter()
        assertTrue(hAdapter.isFrameworkGeneratedAppClass("com/acme/helidon/Greeting__ServiceDescriptor", 52, ByteArray(0)))
        assertTrue(hAdapter.isFrameworkGeneratedAppClass("com/acme/helidon/Greeting__ServiceProvider", 52, ByteArray(0)))
        assertFalse(hAdapter.isFrameworkGeneratedAppClass("io/helidon/config/BuilderImpl\$HelidonMapperWrapper", 52, ByteArray(0)))
        assertFalse(hAdapter.isFrameworkGeneratedAppClass("com/evil/Foo__ServiceDescriptorFake", 52, ByteArray(0)))
        assertFalse(hAdapter.isFrameworkGeneratedAppClass("com/evil/__ServiceDescriptor", 52, ByteArray(0)))
    }

    @Test
    fun `tightens exempt bootstrap owners and includes Quarkus launcher in loaderClassNames`() {
        val mnAdapter = MicronautAotFrameworkAdapter()
        val mnUniverse =
            InMemoryUniverse(
                appClasses = mapOf("com/acme/mn/Application" to buildQuarkusMain("com.acme.mn.Application")),
                mainAttributes = mapOf("Main-Class" to "com.acme.mn.Application"),
            )
        val mnContrib = mnAdapter.extract(mnUniverse, GeneratorOptions())
        assertEquals(
            setOf(
                "io/micronaut/core/io/service/SoftServiceLoader",
                "io/micronaut/core/io/service/MicronautMetaServiceLoaderUtils",
            ),
            mnContrib.exemptReflectiveBootstrapOwners,
        )

        val qAdapter = QuarkusFastJarFrameworkAdapter()
        val qUniverse =
            InMemoryUniverse(
                appClasses = mapOf("io/quarkus/runner/GeneratedMain" to buildQuarkusMain()),
                loaderClasses = mapOf("io/quarkus/bootstrap/runner/QuarkusEntryPoint" to buildEmptyClass("io.quarkus.bootstrap.runner.QuarkusEntryPoint")),
                mainAttributes = mapOf("Main-Class" to " io.quarkus.bootstrap.runner.QuarkusEntryPoint "),
            )
        val qContrib = qAdapter.extract(qUniverse, GeneratorOptions())
        assertEquals(
            setOf(
                "io/quarkus/runner/ApplicationImpl",
                "io/quarkus/bootstrap/runner/QuarkusEntryPoint",
                "io/quarkus/bootstrap/runner/AotQuarkusEntryPoint",
                "io/quarkus/bootstrap/runner/RunnerClassLoader",
                "io/quarkus/bootstrap/runner/AotRunnerClassLoader",
            ),
            qContrib.exemptReflectiveBootstrapOwners,
        )
        assertTrue("io/quarkus/bootstrap/runner/QuarkusEntryPoint" in qContrib.phaseARootClasses)
        assertEquals("io.quarkus.bootstrap.runner.QuarkusEntryPoint", qContrib.launcherMainClass)
    }

    @Test
    fun `parses Helidon service-registry json descriptors verifies library subtypes and rejects malformed payloads`() {
        val adapter = HelidonFrameworkAdapter()
        val registryJson =
            """
            [
              {
                "module": "com.acme.helidon",
                "services": [
                  {
                    "descriptor": "com.acme.helidon.PlainRegistryService",
                    "contracts": ["java.lang.Runnable"]
                  }
                ]
              }
            ]
            """.trimIndent()
        val universe =
            InMemoryUniverse(
                appClasses =
                    mapOf(
                        "com/acme/helidon/Main" to buildQuarkusMain("com.acme.helidon.Main"),
                        "com/acme/helidon/PlainRegistryService" to buildEmptyClass("com.acme.helidon.PlainRegistryService"),
                    ),
                libraryClasses =
                    mapOf(
                        "com/lib/Unrelated__ServiceDescriptor" to buildEmptyClass("com.lib.Unrelated__ServiceDescriptor"),
                        "com/lib/Real__ServiceDescriptor" to
                            buildEmptyClassImplementing("com.lib.Real__ServiceDescriptor", "io.helidon.service.registry.ServiceDescriptor"),
                    ),
                resources =
                    mapOf(
                        "META-INF/helidon/com.acme.helidon/service-registry.json" to listOf(registryJson.toByteArray(StandardCharsets.UTF_8)),
                    ),
                mainAttributes = mapOf("Main-Class" to "com.acme.helidon.Main"),
            )
        val contrib = adapter.extract(universe, GeneratorOptions())
        assertTrue("com/acme/helidon/PlainRegistryService" in contrib.phaseARootClasses)
        assertTrue("com/acme/helidon/PlainRegistryService" in contrib.phaseAInstantiatedClasses)
        assertFalse("com/acme/helidon/PlainRegistryService" in contrib.syntheticGlueClasses)
        assertTrue("com/lib/Real__ServiceDescriptor" in contrib.phaseARootClasses)
        assertFalse("com/lib/Unrelated__ServiceDescriptor" in contrib.phaseARootClasses)

        val invalidPayloads =
            listOf(
                "{not-json".toByteArray(StandardCharsets.UTF_8),
                "{}".toByteArray(StandardCharsets.UTF_8),
                """[{"services":[{"descriptor":"com..Bad"}]}]""".toByteArray(StandardCharsets.UTF_8),
                """[{"services":[],"services":[]}]""".toByteArray(StandardCharsets.UTF_8),
                ("[".repeat(40) + "]".repeat(40)).toByteArray(StandardCharsets.UTF_8),
                byteArrayOf(0xFF.toByte(), 0xFE.toByte()),
                ByteArray(AdapterEntrypointSupport.MAX_CONFIG_BYTES + 1) { ' '.code.toByte() },
            )
        for (payload in invalidPayloads) {
            val badUniverse =
                InMemoryUniverse(
                    appClasses = mapOf("com/acme/helidon/Main" to buildQuarkusMain("com.acme.helidon.Main")),
                    resources = mapOf("META-INF/helidon/service-registry.json" to listOf(payload)),
                    mainAttributes = mapOf("Main-Class" to "com.acme.helidon.Main"),
                )
            val ex = assertThrows(SbobFailureException::class.java) { adapter.extract(badUniverse, GeneratorOptions()) }
            assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, ex.exitCode)
        }
    }

    @Test
    fun `detects Quarkus file logging across properties and YAML formats and rejects malformed configs`() {
        val adapter = QuarkusFastJarFrameworkAdapter()
        val positiveConfigs =
            listOf(
                "application.properties" to "quarkus.log.file.enable=true\n",
                "application.properties" to "quarkus.log.file.enabled=true\n",
                "application.properties" to "quarkus.log.file.path=/var/log/orders.log\n",
                "application.properties" to "quarkus.log.file.enable=false\n%prod.quarkus.log.file.enable=true\n",
                "config/application.yaml" to "\uFEFFquarkus: { log: { file: { enable: true } } }\n",
                "application-prod.yml" to "quarkus:\n  log.file.path: \"/var/log/a#b.log\" # comment\n",
            )
        for ((path, content) in positiveConfigs) {
            val universe =
                InMemoryUniverse(
                    appClasses = mapOf("io/quarkus/runner/GeneratedMain" to buildQuarkusMain()),
                    resources = mapOf(path to listOf(content.toByteArray(StandardCharsets.UTF_8))),
                    mainAttributes = mapOf("Main-Class" to "io.quarkus.runner.GeneratedMain"),
                )
            val contrib = adapter.extract(universe, GeneratorOptions())
            assertTrue(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE in contrib.additionalEffects, "Expected FS_WRITE_MUTATE for $path")
        }

        val negativeConfigs =
            listOf(
                "application.properties" to "quarkus.log.file.enable=false\nquarkus.log.file.path=/var/log/orders.log\n",
                "application.properties.bak" to "quarkus.log.file.enable=true\n",
                "application.yml" to "quarkus:\n  log:\n    file:\n      path: null\n",
            )
        for ((path, content) in negativeConfigs) {
            val universe =
                InMemoryUniverse(
                    appClasses = mapOf("io/quarkus/runner/GeneratedMain" to buildQuarkusMain()),
                    resources = mapOf(path to listOf(content.toByteArray(StandardCharsets.UTF_8))),
                    mainAttributes = mapOf("Main-Class" to "io.quarkus.runner.GeneratedMain"),
                )
            val contrib = adapter.extract(universe, GeneratorOptions())
            assertFalse(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE in contrib.additionalEffects, "Did not expect FS_WRITE_MUTATE for $path")
        }

        val malformedConfigs =
            listOf(
                "application.properties" to "bad=\\uZZZZ\n".toByteArray(StandardCharsets.UTF_8),
                "application.yaml" to "quarkus: { log: { file: true }\n".toByteArray(StandardCharsets.UTF_8),
                "application.yaml" to "quarkus: { log: { file: true } } trailing\n".toByteArray(StandardCharsets.UTF_8),
                "application.properties" to ByteArray(AdapterEntrypointSupport.MAX_CONFIG_BYTES + 1) { 'a'.code.toByte() },
            )
        for ((path, bytes) in malformedConfigs) {
            val universe =
                InMemoryUniverse(
                    appClasses = mapOf("io/quarkus/runner/GeneratedMain" to buildQuarkusMain()),
                    resources = mapOf(path to listOf(bytes)),
                    mainAttributes = mapOf("Main-Class" to "io.quarkus.runner.GeneratedMain"),
                )
            val ex = assertThrows(SbobFailureException::class.java) { adapter.extract(universe, GeneratorOptions()) }
            assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, ex.exitCode)
        }
    }

    @Test
    fun `guards Micronaut descriptor prefixes validates Java class names and finds library Intercepted companions`() {
        val adapter = MicronautAotFrameworkAdapter()
        val bakOnly =
            InMemoryUniverse(
                appClasses = mapOf("com/acme/mn/Application" to buildQuarkusMain("com.acme.mn.Application")),
                resources =
                    mapOf(
                        "META-INF/micronaut/io.micronaut.inject.BeanDefinitionReference.bak" to listOf(ByteArray(0)),
                    ),
                mainAttributes = mapOf("Main-Class" to "com.acme.mn.Application"),
            )
        assertFalse(adapter.matches(bakOnly, GeneratorOptions()))

        assertFalse(AdapterEntrypointSupport.isValidJavaClassName("..."))
        assertFalse(AdapterEntrypointSupport.isValidJavaClassName("$"))
        assertFalse(AdapterEntrypointSupport.isValidJavaClassName("123"))
        assertFalse(AdapterEntrypointSupport.isValidJavaClassName("com.123.Foo"))
        assertTrue(AdapterEntrypointSupport.isValidJavaClassName("com.acme.mn.\$HelloController\$Definition"))

        val libBean =
            InMemoryUniverse(
                appClasses = mapOf("com/acme/mn/Application" to buildQuarkusMain("com.acme.mn.Application")),
                libraryClasses =
                    mapOf(
                        "com/lib/RemoteService" to buildEmptyClass("com.lib.RemoteService"),
                        "com/lib/\$RemoteService\$Definition" to buildEmptyClass("com.lib.\$RemoteService\$Definition"),
                        "com/lib/RemoteService\$Intercepted" to buildEmptyClass("com.lib.RemoteService\$Intercepted"),
                    ),
                resources =
                    mapOf(
                        "META-INF/micronaut/io.micronaut.inject.BeanDefinitionReference/com.lib.\$RemoteService\$Definition" to listOf(ByteArray(0)),
                    ),
                mainAttributes = mapOf("Main-Class" to "com.acme.mn.Application"),
            )
        val contrib = adapter.extract(libBean, GeneratorOptions())
        assertTrue("com/lib/RemoteService" in contrib.phaseARootClasses)
        assertTrue("com/lib/RemoteService\$Intercepted" in contrib.phaseARootClasses)
        assertTrue("com/lib/RemoteService\$Intercepted" in contrib.syntheticGlueClasses)
    }

    @Test
    fun `trims entrypoint and normalizes slash entryClass to dot launcherMain in AdapterEntrypointSupport`() {
        val universe =
            InMemoryUniverse(
                appClasses = mapOf("com/acme/app/Main" to buildQuarkusMain("com.acme.app.Main")),
                mainAttributes = emptyMap(),
            )
        val resolved =
            AdapterEntrypointSupport.resolve(
                universe = universe,
                options = GeneratorOptions(entryClass = "  com/acme/app/Main  "),
                frameworkLabel = "Test",
            )
        assertEquals("com/acme/app/Main", resolved.entryInternal)
        assertEquals("com.acme.app.Main", resolved.launcherMain)
    }

    @Test
    fun `handles Quarkus multi-profile BOM named handlers placeholders flow arrays aliases and Helidon strict unicode escapes`() {
        val adapter = QuarkusFastJarFrameworkAdapter()
        val positiveConfigs =
            listOf(
                "application.properties" to "\uFEFF%prod,dev.quarkus.log.file.enable=true\n",
                "application.properties" to "quarkus.log.handler.file.audit.enable=true\n",
                "application.properties" to "quarkus.log.handler.file.audit.path=/var/log/audit.log\n",
                "application.properties" to "quarkus.log.file.enable=\${LOG_FILE:true}\n",
                "application.properties" to "quarkus.log.file.enable=\${LOG_FILE}\n",
                "application.yaml" to "defaults: &cfg\n  enable: true\nquarkus:\n  log:\n    file:\n      <<: *cfg\n",
                "application.yml" to "quarkus:\n  profiles: [prod, dev,]\n  log: { file: { path: /var/log/flow.log, }, }\n",
                "application.yml" to "quarkus:\n  log:\n    file:\n      path: |\n        /var/log/block.log\n",
            )
        for ((path, content) in positiveConfigs) {
            val universe =
                InMemoryUniverse(
                    appClasses = mapOf("io/quarkus/bootstrap/runner/AotQuarkusEntryPoint" to buildQuarkusMain("io.quarkus.bootstrap.runner.AotQuarkusEntryPoint")),
                    resources = mapOf(path to listOf(content.toByteArray(StandardCharsets.UTF_8))),
                    mainAttributes = mapOf("Main-Class" to "io.quarkus.bootstrap.runner.AotQuarkusEntryPoint"),
                )
            assertTrue(adapter.matches(universe, GeneratorOptions()), "Expected Quarkus match for AotQuarkusEntryPoint")
            val contrib = adapter.extract(universe, GeneratorOptions())
            assertTrue(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE in contrib.additionalEffects, "Expected FS_WRITE_MUTATE for $content")
        }

        val disabledNamed =
            InMemoryUniverse(
                appClasses = mapOf("io/quarkus/runner/GeneratedMain" to buildQuarkusMain()),
                resources =
                    mapOf(
                        "application.properties" to
                            listOf("quarkus.log.handler.file.audit.enable=false\nquarkus.log.handler.file.audit.path=/var/log/a.log\n".toByteArray(StandardCharsets.UTF_8)),
                    ),
                mainAttributes = mapOf("Main-Class" to "io.quarkus.runner.GeneratedMain"),
            )
        assertFalse(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE in adapter.extract(disabledNamed, GeneratorOptions()).additionalEffects)

        val dagBomb =
            buildString {
                appendLine("a0: &a0 { k: v }")
                for (i in 1..16) {
                    appendLine("a$i: &a$i [*a${i - 1}, *a${i - 1}, *a${i - 1}]")
                }
            }
        val bombUniverse =
            InMemoryUniverse(
                appClasses = mapOf("io/quarkus/runner/GeneratedMain" to buildQuarkusMain()),
                resources = mapOf("application.yml" to listOf(dagBomb.toByteArray(StandardCharsets.UTF_8))),
                mainAttributes = mapOf("Main-Class" to "io.quarkus.runner.GeneratedMain"),
            )
        val bombEx = assertThrows(SbobFailureException::class.java) { adapter.extract(bombUniverse, GeneratorOptions()) }
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, bombEx.exitCode)

        assertFalse(AdapterEntrypointSupport.isValidJavaClassName("com.acme.Foo\u200B"))
        for (badEscape in listOf("""[{"services":[{"descriptor":"com.acme.\u+041"}]}]""", """[{"services":[{"descriptor":"com.acme.\u-001"}]}]""")) {
            val ex =
                assertThrows(SbobFailureException::class.java) {
                    HelidonServiceRegistryParser.parseDescriptors(badEscape.toByteArray(StandardCharsets.UTF_8), "META-INF/helidon/service-registry.json")
                }
            assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, ex.exitCode)
        }
    }

    @Test
    fun `handles nested Quarkus placeholders quoted dotted handlers SmallRye booleans and slashed entryClass`() {
        val adapter = QuarkusFastJarFrameworkAdapter()
        val positiveConfigs =
            listOf(
                "quarkus.log.file.enable=\${LOG_FILE:\${FALLBACK:true}}\n",
                "quarkus.log.file.enable=\${LOG_FILE:\${OTHER}}\n",
                "quarkus.log.file.enable=\${A:tr}\${B:ue}\n",
                "quarkus.log.handler.file.\"audit.log\".enable=true\n",
                "quarkus.log.file.enable=1\n",
                "quarkus.log.file.enable=yes\n",
                "quarkus.log.file.enable=y\n",
                "quarkus.log.file.enable=on\n",
            )
        for (content in positiveConfigs) {
            val universe =
                InMemoryUniverse(
                    appClasses = mapOf("io/quarkus/runner/GeneratedMain" to buildQuarkusMain()),
                    resources = mapOf("application.properties" to listOf(content.toByteArray(StandardCharsets.UTF_8))),
                    mainAttributes = mapOf("Main-Class" to "io.quarkus.runner.GeneratedMain"),
                )
            val contrib = adapter.extract(universe, GeneratorOptions(entryClass = " /io/quarkus/runner/GeneratedMain/ "))
            assertEquals("io/quarkus/runner/GeneratedMain", contrib.entryClassInternal)
            assertTrue(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE in contrib.additionalEffects, "Expected FS_WRITE_MUTATE for $content")
        }

        val negativeConfigs =
            listOf(
                "quarkus.log.handler.file.\"audit\".enable=false\nquarkus.log.handler.file.audit.path=/var/log/audit.log\n",
                "quarkus.log.handler.file.audit.enable=false\nquarkus.log.handler.file.\"audit\".path=/var/log/audit.log\n",
                "quarkus.log.file.enable=0\nquarkus.log.file.path=/var/log/app.log\n",
                "quarkus.log.file.enable=no\nquarkus.log.file.path=/var/log/app.log\n",
                "quarkus.log.file.enable=n\nquarkus.log.file.path=/var/log/app.log\n",
                "quarkus.log.file.enable=off\nquarkus.log.file.path=/var/log/app.log\n",
            )
        for (content in negativeConfigs) {
            val universe =
                InMemoryUniverse(
                    appClasses = mapOf("io/quarkus/runner/GeneratedMain" to buildQuarkusMain()),
                    resources = mapOf("application.properties" to listOf(content.toByteArray(StandardCharsets.UTF_8))),
                    mainAttributes = mapOf("Main-Class" to "io.quarkus.runner.GeneratedMain"),
                )
            val contrib = adapter.extract(universe, GeneratorOptions())
            assertFalse(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE in contrib.additionalEffects, "Did not expect FS_WRITE_MUTATE for $content")
        }
    }

    @Test
    fun `handles nested Quarkus dotted YAML handlers interior-quoted properties and empty placeholder defaults`() {
        val adapter = QuarkusFastJarFrameworkAdapter()
        val positiveConfigs =
            listOf(
                "application.yml" to
                    "quarkus: { log: { handler: { file: { \"audit.log\": { enable: true, path: /var/log/audit.log } } } } }\n",
                "application.yaml" to
                    "\"%prod\": { quarkus: { log: { handler: { file: { \"audit.log\": { path: /var/log/audit.log } } } } } }\n",
                "application.yml" to "quarkus: { \"log.file.enable\": true }\n",
                "application.properties" to "quarkus.log.handler.file.\"a\\\"b.c\".enable=true\n",
                "application.properties" to "quarkus.log.file.enable=\${ENABLE_LOG:}\n",
                "application.properties" to "quarkus.log.file.path=\${LOG_PATH:}\n",
                "application.properties" to
                    "quarkus.log.handler.file.audit.path=/var/log/audit.log\nquarkus.log.handler.file.audit.async.enable=false\n",
            )
        for ((path, content) in positiveConfigs) {
            val universe =
                InMemoryUniverse(
                    appClasses = mapOf("io/quarkus/runner/GeneratedMain" to buildQuarkusMain()),
                    resources = mapOf(path to listOf(content.toByteArray(StandardCharsets.UTF_8))),
                    mainAttributes = mapOf("Main-Class" to "io.quarkus.runner.GeneratedMain"),
                )
            val contrib = adapter.extract(universe, GeneratorOptions())
            assertTrue(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE in contrib.additionalEffects, "Expected FS_WRITE_MUTATE for $path: $content")
        }
    }

    private fun buildEmptyClassImplementing(
        name: String,
        interfaceName: String,
    ): ByteArray =
        ClassFile.of().build(ClassDesc.of(name)) { cb ->
            cb.withVersion(69, 0)
            cb.withFlags(ClassFile.ACC_PUBLIC)
            cb.withInterfaceSymbols(ClassDesc.of(interfaceName))
            cb.withMethodBody("<init>", MethodTypeDesc.ofDescriptor("()V"), ClassFile.ACC_PUBLIC) { code ->
                code.aload(0).invokespecial(ClassDesc.of("java.lang.Object"), "<init>", MethodTypeDesc.ofDescriptor("()V")).return_()
            }
        }

    private class InMemoryUniverse(
        private val appClasses: Map<String, ByteArray> = emptyMap(),
        private val libraryClasses: Map<String, ByteArray> = emptyMap(),
        private val loaderClasses: Map<String, ByteArray> = emptyMap(),
        private val resources: Map<String, List<ByteArray>> = emptyMap(),
        override val mainAttributes: Map<String, String> = emptyMap(),
    ) : ClasspathUniverse {
        private val allBytes = appClasses + libraryClasses + loaderClasses
        override val runtimeKind: RuntimeKind = RuntimeKind.HOTSPOT_AOT
        override val packagingLayout: PackagingLayout = PackagingLayout.CLASSPATH_DIR
        override val jarName: String = "in-memory-test"
        override val appClassNames: Set<String> = appClasses.keys.toSortedSet()
        override val libraryClassNames: Set<String> = libraryClasses.keys.toSortedSet()
        override val loaderClassNames: Set<String> = loaderClasses.keys.toSortedSet()
        override val allClassNames: Set<String> = allBytes.keys.toSortedSet()
        override val nativeLibraryEntries: List<ClasspathUniverse.NativeLibraryEntry> = emptyList()
        override val canonicalContentSha256: String = "0".repeat(64)
        override val unsealedArchiveSha256: String = "0".repeat(64)
        override val isSignedOuterJar: Boolean = false

        override fun findClassBytes(internalName: String): ByteArray? = allBytes[internalName]

        override fun readResource(path: String): ByteArray? = resources[path]?.firstOrNull()

        override fun readAllResources(path: String): List<ByteArray> = resources[path].orEmpty()

        override fun listResources(prefix: String): List<String> = resources.keys.filter { it.startsWith(prefix) }.sorted()

        override fun validateHygiene() {}
    }
}
