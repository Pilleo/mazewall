package io.mazewall.sbob.agent

import io.mazewall.enforcer.api.Policy
import io.mazewall.enforcer.api.PolicyScope
import io.mazewall.enforcer.api.Uncompiled
import io.mazewall.sbob.core.GeneratorOptions
import io.mazewall.sbob.core.JarSealer
import io.mazewall.sbob.runtime.BytecodeGuardEngine
import io.mazewall.sbob.runtime.KernelCapabilities
import io.mazewall.sbob.runtime.KernelEnforcementBackend
import io.mazewall.sbob.runtime.StartupFlagCheckInput
import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.SbobFailureException
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.junit.jupiter.api.io.TempDir
import java.io.File
import java.lang.classfile.ClassFile
import java.lang.classfile.attribute.NestHostAttribute
import java.lang.constant.ClassDesc
import java.lang.constant.ConstantDescs
import java.lang.constant.MethodTypeDesc
import java.lang.instrument.ClassDefinition
import java.lang.instrument.ClassFileTransformer
import java.lang.instrument.Instrumentation
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.util.jar.JarEntry
import java.util.jar.JarFile
import java.util.jar.JarOutputStream

class SbobAgentUnitTest {
    @AfterEach
    fun tearDown() {
        SbobAgent.resetForTesting()
    }

    @Test
    fun `parses agentArgs and system properties cleanly and rejects invalid options`() {
        val parsed =
            AgentOptions.parse(
                agentArgs = "kernelMode=dry-run,requireReadOnlyMount=false,haltOnFailure=false,writablePaths=/var/tmp${File.pathSeparator}/var/work",
                systemProperties = mapOf("sbob.agent.kernelMode" to "enforce"),
            )
        assertEquals(KernelMode.DRY_RUN, parsed.kernelMode)
        assertEquals(false, parsed.requireReadOnlyMountOverride)
        assertEquals(false, parsed.haltOnFailure)
        assertEquals(setOf(Path.of("/var/tmp").toAbsolutePath(), Path.of("/var/work").toAbsolutePath()), parsed.writableOverridePaths)

        val propDefaults = AgentOptions.parse(null, mapOf("sbob.agent.kernelMode" to "dry-run"))
        assertEquals(KernelMode.DRY_RUN, propDefaults.kernelMode)

        for (bad in listOf("malformed", "unknownKey=1", "kernelMode=invalid", "haltOnFailure=maybe", "classpath= ")) {
            val ex = assertThrows<SbobFailureException> { AgentOptions.parse(bad, emptyMap()) }
            assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, ex.exitCode)
        }
    }

    @Test
    fun `blocks Leyden cache flags prior to bootstrap injection and enforces transformer checks`(
        @TempDir tmp: Path,
    ) {
        val rawJar = buildMinimalAotJar(tmp.resolve("unit-raw.jar"))
        val sealedJar = tmp.resolve("unit-sealed.jar")
        JarSealer.sealFatJar(rawJar, sealedJar)

        val inst = FakeInstrumentation()
        val backend = FakeBackend()

        val cacheFail =
            assertThrows<SbobFailureException> {
                SbobAgent.initializeInProcess(
                    options = AgentOptions(classpathOverride = sealedJar.toString(), haltOnFailure = false),
                    instrumentation = inst,
                    flagInput = StartupFlagCheckInput(listOf("-XX:AOTMode=create")),
                    backend = backend,
                )
            }
        assertEquals(ExitCode.ERR_FORBIDDEN_JVM_CACHE_FLAG, cacheFail.exitCode)
        assertEquals(0, inst.transformers.size)
        assertTrue(backend.events.isEmpty())

        val state =
            SbobAgent.initializeInProcess(
                options = AgentOptions(classpathOverride = sealedJar.toString(), haltOnFailure = false),
                instrumentation = inst,
                flagInput = StartupFlagCheckInput(emptyList(), systemProperties = emptyMap()),
                backend = backend,
            )
        assertEquals(state, SbobAgent.activeState())
        assertEquals(listOf("LANDLOCK:tsync=false", "SECCOMP"), backend.events)
        assertEquals(1, inst.transformers.size)

        val transformer = inst.transformers.single()
        val launchedLoader = object : ClassLoader(ClassLoader.getPlatformClassLoader()) {}

        assertNull(
            transformer.transform(
                null,
                launchedLoader,
                "com/acme/orders/OrderApplication",
                null,
                null,
                emptyClass(ClassFile.of(), "com/acme/orders/OrderApplication"),
            ),
        )

        val poison =
            transformer.transform(
                null,
                launchedLoader,
                "com/evil/UnauthorizedGadget",
                null,
                null,
                emptyClass(ClassFile.of(), "com/evil/UnauthorizedGadget"),
            )
        assertNotNull(poison)
        assertEquals(
            "com/evil/UnauthorizedGadget",
            ClassFile
            .of()
            .parse(checkNotNull(poison))
            .thisClass()
            .asInternalName(),
        )

        val redefPoison =
            transformer.transform(
                launchedLoader,
                "com/acme/orders/OrderApplication",
                String::class.java,
                null,
                ByteArray(8),
            )
        assertNotNull(redefPoison)

        verifyProxyAndHiddenTransform(tmp, state)
    }

    private fun verifyProxyAndHiddenTransform(
        tmp: Path,
        state: AgentRuntimeState,
    ) {
        val cf = ClassFile.of()
        val proxyBytes =
            cf.build(ClassDesc.ofInternalName("jdk/proxy9/\$Proxy1")) { cb ->
                cb.withVersion(65, 0)
                cb.withFlags(ClassFile.ACC_PUBLIC)
                cb.withSuperclass(ConstantDescs.CD_Object)
                cb.withInterfaceSymbols(ClassDesc.ofInternalName("com/acme/orders/OrderPort"))
            }
        val customBundle =
            state.bundle.copy(
                allowedProxyTuples = setOf(listOf("com/acme/orders/OrderPort")),
                jvmProfile =
                    state.bundle.jvmProfile.copy(
                        classUniverse =
                            state.bundle.jvmProfile.classUniverse.copy(
                                hiddenClassLambdaHosts = listOf("com/acme/orders/OrderApplication"),
                            ),
                    ),
            )
        val launchedLoader = object : ClassLoader(ClassLoader.getPlatformClassLoader()) {}
        val tx =
            SbobClassFileTransformer(
                guardEngine = BytecodeGuardEngine(customBundle),
                agentClassLoader = SbobAgent::class.java.classLoader,
                systemClassLoader = ClassLoader.getSystemClassLoader(),
                hiddenCallerResolver = { "java/lang/invoke/InnerClassLambdaMetafactory" },
            )
        assertNull(tx.transform(null, launchedLoader, "jdk/proxy9/\$Proxy1", null, null, proxyBytes))

        val badProxyBytes =
            cf.build(ClassDesc.ofInternalName("jdk/proxy9/\$Proxy2")) { cb ->
                cb.withVersion(65, 0)
                cb.withFlags(ClassFile.ACC_PUBLIC)
                cb.withSuperclass(ConstantDescs.CD_Object)
                cb.withInterfaceSymbols(ClassDesc.ofInternalName("java/io/Serializable"))
            }
        assertNotNull(tx.transform(null, launchedLoader, "jdk/proxy9/\$Proxy2", null, null, badProxyBytes))

        val hiddenBytes =
            cf.build(ClassDesc.ofInternalName("com/acme/orders/OrderApplication\$\$Lambda")) { cb ->
                cb.withVersion(65, 0)
                cb.withFlags(ClassFile.ACC_FINAL)
                cb.withSuperclass(ConstantDescs.CD_Object)
                cb.with(NestHostAttribute.of(ClassDesc.ofInternalName("com/acme/orders/OrderApplication")))
            }
        assertNull(tx.transform(null, launchedLoader, null, null, null, hiddenBytes))

        val badCallerTx =
            SbobClassFileTransformer(
                guardEngine = BytecodeGuardEngine(customBundle),
                hiddenCallerResolver = { "com/evil/LambdaForger" },
            )
        assertNotNull(badCallerTx.transform(null, launchedLoader, null, null, null, hiddenBytes))
        assertFalse(Files.exists(tmp.resolve("nonexistent-check")))
    }

    @Test
    fun `premain shim rejects cache flags prior to bootstrap injection and delegates cleanly`(
        @TempDir tmp: Path,
    ) {
        assertEquals("-XX:ArchiveClassesAtExit=app.jsa", SbobPremain.firstForbiddenCacheFlag(listOf("-Xmx128m", "-XX:ArchiveClassesAtExit=app.jsa")))
        assertNull(SbobPremain.firstForbiddenCacheFlag(listOf("-XX:AOTMode=off", "-Xshare:off")))
        assertTrue(SbobPremain.shouldHaltOnFailure(null))
        assertFalse(SbobPremain.shouldHaltOnFailure("kernelMode=dry-run,haltOnFailure=false"))

        val rawJar = buildMinimalAotJar(tmp.resolve("shim-raw.jar"))
        val sealedJar = tmp.resolve("shim-sealed.jar")
        JarSealer.sealFatJar(rawJar, sealedJar)

        val inst = FakeInstrumentation()
        assertThrows<IllegalStateException> {
            SbobPremain.bootstrap(
                listOf("-XX:AOTMode=create"),
                "kernelMode=dry-run,haltOnFailure=false",
                inst,
                SbobAgent::class.java.classLoader,
            )
        }
        assertEquals(0, inst.transformers.size)

        SbobPremain.bootstrap(
            emptyList(),
            "kernelMode=dry-run,haltOnFailure=false,classpath=$sealedJar",
            inst,
            SbobAgent::class.java.classLoader,
        )
        assertNotNull(SbobAgent.activeState())
        assertEquals(1, inst.transformers.size)
    }

    private fun buildMinimalAotJar(dest: Path): Path {
        val cf = ClassFile.of()
        val manifest =
            listOf(
                "Manifest-Version: 1.0",
                "Main-Class: org.springframework.boot.loader.launch.JarLauncher",
                "Spring-Boot-Version: 4.2.0",
                "Start-Class: com.acme.orders.OrderApplication",
            ).joinToString("\r\n", postfix = "\r\n\r\n").toByteArray(StandardCharsets.UTF_8)
        JarOutputStream(Files.newOutputStream(dest)).use { jos ->
            putEntry(jos, "META-INF/MANIFEST.MF", manifest)
            putEntry(jos, "org/springframework/boot/loader/launch/JarLauncher.class", emptyClass(cf, "org/springframework/boot/loader/launch/JarLauncher"))
            putEntry(jos, "BOOT-INF/classes/com/acme/orders/OrderApplication.class", emptyClass(cf, "com/acme/orders/OrderApplication"))
            putEntry(
                jos,
                "BOOT-INF/classes/com/acme/orders/OrderApplication__ApplicationContextInitializer.class",
                emptyClass(cf, "com/acme/orders/OrderApplication__ApplicationContextInitializer"),
            )
        }
        return dest
    }

    private fun emptyClass(
        cf: ClassFile,
        internalName: String,
    ): ByteArray =
        cf.build(ClassDesc.ofInternalName(internalName)) { cb ->
            cb.withVersion(69, 0)
            cb.withFlags(ClassFile.ACC_PUBLIC)
            cb.withSuperclass(ConstantDescs.CD_Object)
            cb.withMethodBody("<init>", ConstantDescs.MTD_void, ClassFile.ACC_PUBLIC) { code ->
                code.aload(0)
                code.invokespecial(ConstantDescs.CD_Object, "<init>", ConstantDescs.MTD_void)
                code.return_()
            }
            if (internalName.endsWith("OrderApplication")) {
                cb.withMethodBody("main", MethodTypeDesc.ofDescriptor("([Ljava/lang/String;)V"), ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC) {
                    it.return_()
                }
            }
        }

    private fun putEntry(
        jos: JarOutputStream,
        path: String,
        bytes: ByteArray,
    ) {
        jos.putNextEntry(JarEntry(path))
        jos.write(bytes)
        jos.closeEntry()
    }

    private class FakeBackend : KernelEnforcementBackend {
        val events = mutableListOf<String>()

        override fun probeCapabilities(): KernelCapabilities =
            KernelCapabilities(
                isLinux = true,
                seccompSupported = true,
                seccompTsyncSupported = true,
                landlockSupported = true,
                landlockAbiVersion = 8,
                landlockTsyncSupported = true,
            )

        override fun installProcessSeccomp(policy: Policy<PolicyScope.ProcessWideSafe, Uncompiled>) {
            events.add("SECCOMP")
        }

        override fun applyProcessLandlockWriteAllowlist(
            writablePaths: Set<Path>,
            tsync: Boolean,
        ) {
            events.add("LANDLOCK:tsync=$tsync")
        }

        override fun applyPerTaskIoUringRestriction(allowConnect: Boolean) {
            events.add("IO_URING:$allowConnect")
        }

        override fun hasActiveIoUringSqPollThread(): Boolean = false
    }

    private class FakeInstrumentation : Instrumentation {
        val transformers = mutableListOf<ClassFileTransformer>()

        override fun addTransformer(
            transformer: ClassFileTransformer,
            canRetransform: Boolean,
        ) {
            transformers.add(transformer)
        }

        override fun addTransformer(transformer: ClassFileTransformer) {
            transformers.add(transformer)
        }

        override fun removeTransformer(transformer: ClassFileTransformer): Boolean = transformers.remove(transformer)

        override fun isRetransformClassesSupported(): Boolean = true

        override fun retransformClasses(vararg classes: Class<*>) {}

        override fun isRedefineClassesSupported(): Boolean = false

        override fun redefineClasses(vararg definitions: ClassDefinition) {}

        override fun isModifiableClass(theClass: Class<*>): Boolean = false

        override fun getAllLoadedClasses(): Array<Class<*>> = emptyArray()

        override fun getInitiatedClasses(loader: ClassLoader?): Array<Class<*>> = emptyArray()

        override fun getObjectSize(objectToSize: Any): Long = 0L

        override fun appendToBootstrapClassLoaderSearch(jarfile: JarFile) {}

        override fun appendToSystemClassLoaderSearch(jarfile: JarFile) {}

        override fun isNativeMethodPrefixSupported(): Boolean = false

        override fun setNativeMethodPrefix(
            transformer: ClassFileTransformer,
            prefix: String,
        ) {}

        override fun redefineModule(
            module: Module,
            extraReads: MutableSet<Module>,
            extraExports: MutableMap<String, MutableSet<Module>>,
            extraOpens: MutableMap<String, MutableSet<Module>>,
            extraUses: MutableSet<Class<*>>,
            extraProvides: MutableMap<Class<*>, MutableList<Class<*>>>,
        ) {}

        override fun isModifiableModule(module: Module): Boolean = false
    }
}
