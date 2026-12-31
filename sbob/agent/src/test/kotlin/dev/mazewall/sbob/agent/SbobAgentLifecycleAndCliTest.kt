package dev.mazewall.sbob.agent

import dev.mazewall.enforcer.api.KernelFeatureMatrix
import dev.mazewall.enforcer.api.Policy
import dev.mazewall.enforcer.api.PolicyScope
import dev.mazewall.enforcer.api.Uncompiled
import dev.mazewall.sbob.core.JarSealer
import dev.mazewall.sbob.runtime.BytecodeGuardEngine
import dev.mazewall.sbob.runtime.KernelEnforcementBackend
import dev.mazewall.sbob.runtime.StartupFlagCheckInput
import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.SbobFailureException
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
import java.lang.classfile.Annotation
import java.lang.classfile.AnnotationElement
import java.lang.classfile.ClassFile
import java.lang.classfile.attribute.RuntimeInvisibleAnnotationsAttribute
import java.lang.constant.ClassDesc
import java.lang.constant.ConstantDescs
import java.lang.constant.MethodTypeDesc
import java.lang.instrument.ClassDefinition
import java.lang.instrument.ClassFileTransformer
import java.lang.instrument.Instrumentation
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.jar.JarEntry
import java.util.jar.JarFile
import java.util.jar.JarOutputStream

class SbobAgentLifecycleAndCliTest {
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

        assertEquals(KernelMode.ENFORCE, AgentOptions.parse(null, mapOf("sbob.agent.kernelMode" to "enforce")).kernelMode)
        assertEquals(true, AgentOptions.parse(null, mapOf("sbob.agent.requireReadOnlyMount" to "true")).requireReadOnlyMountOverride)

        for (badProps in listOf(
            mapOf("sbob.agent.kernelMode" to "dry-run"),
            mapOf("sbob.agent.kernelMode" to "observe"),
            mapOf("sbob.agent.requireReadOnlyMount" to "false"),
            mapOf("sbob.agent.writablePaths" to "/tmp"),
            mapOf("sbob.agent.observeReport" to "/tmp/sbob-observe.json"),
        )) {
            assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, assertThrows<SbobFailureException> { AgentOptions.parse(null, badProps) }.exitCode)
        }

        val observeParsed = AgentOptions.parse("kernelMode=observe,observeReport=/tmp/sbob-observe.json", emptyMap())
        assertEquals(KernelMode.OBSERVE, observeParsed.kernelMode)
        assertEquals(Path.of("/tmp/sbob-observe.json").toAbsolutePath().normalize(), observeParsed.observeReportPath)

        for (bad in listOf(
            "malformed",
            "unknownKey=1",
            "kernelMode=invalid",
            "haltOnFailure=maybe",
            "classpath= ",
            "kernelMode=enforce,observeReport=/tmp/x.json",
            "kernelMode=dry-run,observeReport=/tmp/x.json",
            "kernelMode=observe,observeReport= ",
            "writablePaths= ",
        )) {
            assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, assertThrows<SbobFailureException> { AgentOptions.parse(bad, emptyMap()) }.exitCode)
        }

        val candidate = parsed.writableOverridePaths as? MutableCollection<*>
        if (candidate != null) {
            val first = parsed.writableOverridePaths.first()
            assertThrows<UnsupportedOperationException> { candidate.remove(first) }
        }
    }

    @Test
    fun `records missing classes proxies hidden classes and violations without poisoning in observe mode`(
        @TempDir tmp: Path,
    ) {
        val rawJar = SbobAgentTestFixtures.buildMinimalAotJar(tmp.resolve("obs-raw.jar"))
        val sealedJar = tmp.resolve("obs-sealed.jar")
        JarSealer.sealFatJar(rawJar, sealedJar)

        val inst = SbobAgentTestFixtures.FakeInstrumentation()
        val state =
            SbobAgent.initializeInProcess(
                options =
                    AgentOptions(
                        kernelMode = KernelMode.OBSERVE,
                        classpathOverride = sealedJar.toString(),
                        haltOnFailure = false,
                        observeReportPath = tmp.resolve("observe-unit.json"),
                    ),
                instrumentation = inst,
                flagInput = StartupFlagCheckInput(emptyList(), systemProperties = emptyMap()),
                backend = SbobAgentTestFixtures.FakeBackend(),
            )
        val recorder = checkNotNull(state.observationRecorder)
        val launchedLoader = object : ClassLoader(ClassLoader.getPlatformClassLoader()) {}
        val transformer =
            SbobClassFileTransformer(
                guardEngine = BytecodeGuardEngine(state.bundle),
                agentClassLoader = SbobAgent::class.java.classLoader,
                observeRecorder = recorder,
                proxyCallerValidator = { true },
                trustedLaunchedLoaderPredicate = { it === launchedLoader },
            )
        val cf = ClassFile.of()
        assertNull(transformer.transform(null, launchedLoader, "com/evil/MissingClass", null, null, SbobAgentTestFixtures.emptyClass(cf, "com/evil/MissingClass")))
        assertNull(transformer.transform(launchedLoader, "com/acme/orders/OrderApplication", String::class.java, null, ByteArray(8)))
        val proxyBytes =
            cf.build(ClassDesc.ofInternalName("jdk/proxy1/\$Proxy99")) { cb ->
                cb.withVersion(69, 0)
                cb.withFlags(ClassFile.ACC_PUBLIC or ClassFile.ACC_FINAL)
                cb.withSuperclass(ClassDesc.ofInternalName("java/lang/reflect/Proxy"))
                cb.withInterfaceSymbols(ClassDesc.ofInternalName("java/lang/Runnable"))
            }
        assertNull(transformer.transform(null, launchedLoader, "jdk/proxy1/\$Proxy99", null, null, proxyBytes))
        assertNull(transformer.transform(null, launchedLoader, null, null, null, SbobAgentTestFixtures.emptyClass(cf, "com/evil/Hidden")))
        assertEquals(listOf("com/evil/MissingClass"), recorder.missingClasses())
        assertEquals(listOf(listOf("java/lang/Runnable")), recorder.missingProxyTuples())
        assertEquals(1, recorder.unauthorizedHiddenClasses().size)
        assertEquals(1, recorder.otherBytecodeViolations().size)
    }

    @Test
    fun `premain shim rejects cache flags prior to bootstrap injection and delegates cleanly`(
        @TempDir tmp: Path,
    ) {
        assertEquals("-XX:ArchiveClassesAtExit=app.jsa", SbobPremain.firstForbiddenCacheFlag(listOf("-Xmx128m", "-XX:ArchiveClassesAtExit=app.jsa")))
        assertNull(SbobPremain.firstForbiddenCacheFlag(listOf("-XX:AOTMode=off", "-Xshare:off")))
        assertTrue(SbobPremain.shouldHaltOnFailure(null))
        assertFalse(SbobPremain.shouldHaltOnFailure("kernelMode=dry-run,haltOnFailure=false"))

        val rawJar = SbobAgentTestFixtures.buildMinimalAotJar(tmp.resolve("shim-raw.jar"))
        val sealedJar = tmp.resolve("shim-sealed.jar")
        JarSealer.sealFatJar(rawJar, sealedJar)

        val inst = SbobAgentTestFixtures.FakeInstrumentation()
        assertThrows<IllegalStateException> {
            SbobPremain.bootstrap(listOf("-XX:AOTMode=create"), "kernelMode=dry-run,haltOnFailure=false", inst, SbobAgent::class.java.classLoader)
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

    @Test
    fun `refuses overwriting active SbobAgent state and scopes withInProcessState cleanly`(
        @TempDir tmp: Path,
    ) {
        val rawJar = SbobAgentTestFixtures.buildMinimalAotJar(tmp.resolve("locked-raw.jar"))
        val sealedJar = tmp.resolve("locked-sealed.jar")
        JarSealer.sealFatJar(rawJar, sealedJar)

        val options = AgentOptions(kernelMode = KernelMode.DRY_RUN, classpathOverride = sealedJar.toString(), haltOnFailure = false)
        val flagInput = StartupFlagCheckInput(emptyList(), systemProperties = emptyMap())
        val scopedInst = SbobAgentTestFixtures.FakeInstrumentation()
        val firstState =
            SbobAgent.withInProcessState(
                options = options,
                instrumentation = scopedInst,
                flagInput = flagInput,
                backend = SbobAgentTestFixtures.FakeBackend(),
            ) { state ->
                assertEquals(state, SbobAgent.activeState())
                assertEquals(1, scopedInst.transformers.size)
                val overwriteAttempt =
                    assertThrows<SbobFailureException> {
                        SbobAgent.initializeInProcess(
                            options.copy(kernelMode = KernelMode.OBSERVE),
                            SbobAgentTestFixtures.FakeInstrumentation(),
                            flagInput,
                            SbobAgentTestFixtures.FakeBackend(),
                        )
                    }
                assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, overwriteAttempt.exitCode)
                assertEquals(state, SbobAgent.activeState())
                val scopedAttempt =
                    assertThrows<SbobFailureException> {
                        SbobAgent.withInProcessState(
                            options.copy(kernelMode = KernelMode.OBSERVE),
                            SbobAgentTestFixtures.FakeInstrumentation(),
                            flagInput,
                            SbobAgentTestFixtures.FakeBackend(),
                        ) {}
                    }
                assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, scopedAttempt.exitCode)
                state
            }
        assertNotNull(firstState)
        assertNull(SbobAgent.activeState())
        assertTrue(scopedInst.transformers.isEmpty(), "withInProcessState must detach its transformer on exit")

        SbobAgent.initializeInProcess(options, SbobAgentTestFixtures.FakeInstrumentation(), flagInput, SbobAgentTestFixtures.FakeBackend())
        val secondInit =
            assertThrows<SbobFailureException> {
                SbobAgent.initializeInProcess(options, SbobAgentTestFixtures.FakeInstrumentation(), flagInput, SbobAgentTestFixtures.FakeBackend())
            }
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, secondInit.exitCode)
    }

    @Test
    fun `exposes idempotent Stage K1 ratchet and gates executeEnclave on Stage K1 completion`(
        @TempDir tmp: Path,
    ) {
        assertFalse(SbobAgent.enterSteadyState())
        assertNull(SbobAgent.stageK1Receipt())
        val inactiveErr = assertThrows<SbobFailureException> { SbobAgent.executeEnclave<Unit>("unit-enclave") { error("should not execute") } }
        assertEquals(ExitCode.ERR_KERNEL_CONFINEMENT_UNAVAILABLE, inactiveErr.exitCode)

        val rawJar = SbobAgentTestFixtures.buildMinimalAotJar(tmp.resolve("k1-raw.jar"), includeScopedMethod = true)
        val sealedJar = tmp.resolve("k1-sealed.jar")
        JarSealer.sealFatJar(rawJar, sealedJar)
        val backend = SbobAgentTestFixtures.FakeBackend()
        val options = AgentOptions(kernelMode = KernelMode.DRY_RUN, classpathOverride = sealedJar.toString(), haltOnFailure = false)

        SbobAgent.withInProcessState(
            options = options,
            instrumentation = SbobAgentTestFixtures.FakeInstrumentation(),
            flagInput = StartupFlagCheckInput(emptyList(), systemProperties = emptyMap()),
            backend = backend,
        ) { state ->
            assertNull(SbobAgent.stageK1Receipt())
            val preK1Err = assertThrows<SbobFailureException> { SbobAgent.executeEnclave<Unit>("unit-enclave") { error("should not execute") } }
            assertEquals(ExitCode.ERR_KERNEL_CONFINEMENT_UNAVAILABLE, preK1Err.exitCode)

            val eventsBeforeK1 = backend.events.size
            assertTrue(SbobAgent.enterSteadyState())
            val firstReceipt = checkNotNull(SbobAgent.stageK1Receipt())
            assertEquals(firstReceipt, SbobAgent.engageSteadyState())
            assertEquals(firstReceipt, state.stageK1Receipt())
            assertTrue(backend.events.size > eventsBeforeK1)
            assertEquals("enclave-ok", SbobAgent.executeEnclave("unit-enclave") { "enclave-ok" })
            val unknownErr = assertThrows<SbobFailureException> { SbobAgent.executeEnclave<Unit>("missing-enclave") { error("should not execute") } }
            assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, unknownErr.exitCode)
        }

        val errBackend =
            object : KernelEnforcementBackend by SbobAgentTestFixtures.FakeBackend() {
                private val delegate = SbobAgentTestFixtures.FakeBackend()
                private var calls = 0

                override fun probeCapabilities(): KernelFeatureMatrix {
                    calls++
                    if (calls >= 2) {
                        throw AssertionError("agent-k1-fatal")
                    }
                    return delegate.probeCapabilities()
                }
            }
        SbobAgent.withInProcessState(
            options = options.copy(haltOnFailure = false),
            instrumentation = SbobAgentTestFixtures.FakeInstrumentation(),
            flagInput = StartupFlagCheckInput(emptyList(), systemProperties = emptyMap()),
            backend = errBackend,
        ) {
            val propagated = assertThrows<AssertionError> { SbobAgent.engageSteadyState() }
            assertEquals("agent-k1-fatal", propagated.message)
        }

        val noTsyncBackend =
            object : KernelEnforcementBackend by SbobAgentTestFixtures.FakeBackend() {
                private val delegate = SbobAgentTestFixtures.FakeBackend()
                private var calls = 0

                override fun probeCapabilities(): KernelFeatureMatrix {
                    calls++
                    return if (calls >= 2) {
                        KernelFeatureMatrix(seccompSupported = true, seccompTsyncSupported = false, seccompUserNotifSupported = false, landlockAbiVersion = 8)
                    } else {
                        delegate.probeCapabilities()
                    }
                }
            }
        SbobAgent.withInProcessState(
            options = options.copy(haltOnFailure = false),
            instrumentation = SbobAgentTestFixtures.FakeInstrumentation(),
            flagInput = StartupFlagCheckInput(emptyList(), systemProperties = emptyMap()),
            backend = noTsyncBackend,
        ) {
            val k1Ex = assertThrows<SbobFailureException> { SbobAgent.engageSteadyState() }
            assertEquals(ExitCode.ERR_KERNEL_CONFINEMENT_UNAVAILABLE, k1Ex.exitCode)
        }
    }

    @Test
    fun `serializes concurrent initializeInProcess calls with one winner and zero leaked hooks or transformers`(
        @TempDir tmp: Path,
    ) {
        val rawJar = SbobAgentTestFixtures.buildMinimalAotJar(tmp.resolve("race-raw.jar"))
        val sealedJar = tmp.resolve("race-sealed.jar")
        JarSealer.sealFatJar(rawJar, sealedJar)

        val reportPath = tmp.resolve("nested/race-observe.json")
        val options =
            AgentOptions(
                kernelMode = KernelMode.OBSERVE,
                classpathOverride = sealedJar.toString(),
                haltOnFailure = false,
                observeReportPath = reportPath,
            )
        val flagInput = StartupFlagCheckInput(emptyList(), systemProperties = emptyMap())
        val inst = SbobAgentTestFixtures.FakeInstrumentation()
        val backend = SbobAgentTestFixtures.FakeBackend()

        // Failed initialization must release initializing claim so a subsequent attempt succeeds.
        assertThrows<SbobFailureException> {
            SbobAgent.initializeInProcess(options, inst, StartupFlagCheckInput(listOf("-XX:AOTMode=create")), backend)
        }

        val threadCount = 8
        val ready = CountDownLatch(threadCount)
        val start = CountDownLatch(1)
        val winners = CopyOnWriteArrayList<AgentRuntimeState>()
        val failures = CopyOnWriteArrayList<Throwable>()
        val threads =
            List(threadCount) { idx ->
                Thread.ofPlatform().name("sbob-init-race-$idx").start {
                    ready.countDown()
                    start.await()
                    try {
                        winners.add(SbobAgent.initializeInProcess(options, inst, flagInput, backend))
                    } catch (ex: Throwable) {
                        failures.add(ex)
                    }
                }
            }

        assertTrue(ready.await(5, TimeUnit.SECONDS))
        start.countDown()
        threads.forEach { it.join(10_000L) }

        assertEquals(1, winners.size)
        assertEquals(threadCount - 1, failures.size)
        for (failure in failures) {
            val sbobEx = failure as SbobFailureException
            assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, sbobEx.exitCode)
        }
        assertEquals(winners.single(), SbobAgent.activeState())
        assertEquals(listOf("LANDLOCK:tsync=true", "SECCOMP"), backend.events)
        assertEquals(1, inst.transformers.size)
        val observeHook = checkNotNull(SbobAgent.currentObserveShutdownHookForTesting())
        observeHook.run()
        assertTrue(Files.isRegularFile(reportPath))

        SbobAgent.resetForTesting()
        assertNull(SbobAgent.activeState())
        assertTrue(inst.transformers.isEmpty())
        assertNull(SbobAgent.currentObserveShutdownHookForTesting())
        assertFalse(
            Runtime.getRuntime().removeShutdownHook(observeHook),
            "resetForTesting must unregister the observe shutdown hook from Runtime",
        )
    }
}

internal object SbobAgentTestFixtures {
    fun buildMinimalAotJar(
        dest: Path,
        includeScopedMethod: Boolean = false,
    ): Path {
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
            putEntry(jos, "BOOT-INF/classes/com/acme/orders/OrderApplication.class", emptyClass(cf, "com/acme/orders/OrderApplication", includeScopedMethod))
            putEntry(
                jos,
                "BOOT-INF/classes/com/acme/orders/OrderApplication__ApplicationContextInitializer.class",
                emptyClass(cf, "com/acme/orders/OrderApplication__ApplicationContextInitializer"),
            )
        }
        return dest
    }

    fun emptyClass(
        cf: ClassFile,
        internalName: String,
        includeScopedMethod: Boolean = false,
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
                if (includeScopedMethod) {
                    val scopeAnn =
                        RuntimeInvisibleAnnotationsAttribute.of(
                            Annotation.of(
                                ClassDesc.ofInternalName("dev/mazewall/sbob/annotations/SbobScope"),
                                AnnotationElement.ofString("id", "unit-enclave"),
                            ),
                        )
                    cb.withMethod("runScoped", ConstantDescs.MTD_void, ClassFile.ACC_PUBLIC) { mb ->
                        mb.with(scopeAnn)
                        mb.withCode { code -> code.return_() }
                    }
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

    class FakeBackend : KernelEnforcementBackend {
        val events = CopyOnWriteArrayList<String>()

        override fun probeCapabilities(): KernelFeatureMatrix =
            KernelFeatureMatrix(
                seccompSupported = true,
                seccompTsyncSupported = true,
                seccompUserNotifSupported = false,
                landlockAbiVersion = 8,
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

        override fun applyProcessLandlockWriteAllowlist(
            writablePaths: Set<Path>,
            tsync: Boolean,
            denyExecute: Boolean,
            denyTcpBind: Boolean,
        ) = applyProcessLandlockWriteAllowlist(writablePaths, tsync)

        override fun applyPerTaskIoUringRestriction(allowConnect: Boolean) {
            events.add("IO_URING:$allowConnect")
        }

        override fun hasActiveIoUringSqPollThread(): Boolean = false
    }

    class FakeInstrumentation : Instrumentation {
        val transformers = CopyOnWriteArrayList<ClassFileTransformer>()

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
