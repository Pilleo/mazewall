package io.mazewall.sbob.spring

import io.mazewall.enforcer.api.Policy
import io.mazewall.enforcer.api.PolicyScope
import io.mazewall.enforcer.api.Uncompiled
import io.mazewall.sbob.agent.AgentOptions
import io.mazewall.sbob.agent.KernelMode
import io.mazewall.sbob.agent.SbobAgent
import io.mazewall.sbob.core.JarSealer
import io.mazewall.sbob.runtime.KernelCapabilities
import io.mazewall.sbob.runtime.KernelEnforcementBackend
import io.mazewall.sbob.runtime.StartupFlagCheckInput
import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.JvmEffect
import io.mazewall.sbob.schema.ProfilePolicy
import io.mazewall.sbob.schema.RuntimeKind
import io.mazewall.sbob.schema.SbobFailureException
import io.mazewall.sbob.schema.SbobJvmProfile
import io.mazewall.sbob.schema.Sha256
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.junit.jupiter.api.io.TempDir
import org.springframework.boot.autoconfigure.AutoConfigurations
import org.springframework.boot.test.context.runner.ApplicationContextRunner
import org.springframework.context.annotation.AnnotationConfigApplicationContext
import org.springframework.context.annotation.Bean
import org.springframework.context.annotation.Configuration
import org.springframework.mock.env.MockEnvironment
import java.lang.classfile.ClassFile
import java.lang.constant.ClassDesc
import java.lang.constant.ConstantDescs
import java.lang.instrument.ClassDefinition
import java.lang.instrument.ClassFileTransformer
import java.lang.instrument.Instrumentation
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.jar.JarEntry
import java.util.jar.JarFile
import java.util.jar.JarOutputStream

class SbobSpringBootRatchetTest {
    @Test
    fun `defers Servlet, Reactive, Child Management, and MQ traffic until root ContextRefreshedEvent completes Stage K1`(
        @TempDir tmp: Path,
    ) {
        val backend = RecordingBackend()
        val profile = sampleHotspotProfile(phase0Classes = listOf("io/mazewall/sbob/spring/SbobSpringBootRatchetTest\$Phase0Stub"))
        val runtimeContext =
            SbobRuntimeContext(
                profile = profile,
                haltOnFailure = false,
                backend = backend,
            )

        val rootContext = AnnotationConfigApplicationContext()
        rootContext.environment = MockEnvironment().withProperty("server.port", "8080")
        rootContext.registerBean(
            SbobRuntimeContext::class.java,
            java.util.function.Supplier { runtimeContext },
        )
        rootContext.register(SampleRatchetBeansConfig::class.java)

        val deferredMqStarted = AtomicBoolean(false)
        val servletGate = PreRatchetServletFilter(runtimeContext.gateController)
        val webGate = PreRatchetWebFilter(runtimeContext.gateController)
        val managementGate = ManagementChildTrafficGate(runtimeContext.gateController)

        // Simulate child Actuator management.server.port context refreshing before root Stage K1:
        // child ContextRefreshedEvent must NOT prematurely engage Stage K1.
        val childManagementContext = AnnotationConfigApplicationContext()
        childManagementContext.parent = rootContext
        childManagementContext.registerBean(
            "childRatchetObserver",
            SbobStageK1RatchetListener::class.java,
            java.util.function.Supplier { SbobStageK1RatchetListener(runtimeContext) },
        )
        childManagementContext.refresh()
        assertNull(runtimeContext.stageK1Receipt(), "Child management refresh must not trigger root Stage K1")
        assertFalse(runtimeContext.gateController.isReleased())
        assertTrue(backend.events.isEmpty())

        // Start a blocking Servlet request + child-port request and a non-blocking reactive request
        // prior to root refresh completing.
        val servletEntered = CountDownLatch(1)
        val servletCompleted = CountDownLatch(1)
        val servletReleasedAfterStageK1 = AtomicBoolean(false)
        val servletThread =
            Thread(
                {
                    servletEntered.countDown()
                    servletGate.filterRequest {
                        servletReleasedAfterStageK1.set(runtimeContext.stageK1Receipt() != null && backend.events.lastOrNull() == "SECCOMP")
                        servletCompleted.countDown()
                    }
                },
                "sbob-test-servlet",
            )
        servletThread.start()
        assertTrue(servletEntered.await(5, TimeUnit.SECONDS))

        val reactiveDone = AtomicBoolean(false)
        val startNanos = System.nanoTime()
        val reactiveFuture =
            webGate.filterReactive {
                reactiveDone.set(true)
                CompletableFuture.completedFuture("REACTIVE_OK:${runtimeContext.stageK1Receipt() != null}")
            }
        val elapsedMillis = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - startNanos)
        assertTrue(elapsedMillis < 250, "Reactive gate must return immediately without blocking event loop, took ${elapsedMillis}ms")
        assertFalse(reactiveFuture.isDone, "Reactive chain must remain suspended until Stage K1 release")
        assertFalse(reactiveDone.get())

        val childBlocked = AtomicBoolean(true)
        val childThread =
            Thread(
                {
                    managementGate.servletFilter.filterRequest { childBlocked.set(false) }
                },
                "sbob-test-mgmt-child",
            )
        childThread.start()
        Thread.sleep(40)
        assertTrue(childBlocked.get(), "Child management gate must remain closed until Stage K1")

        Phase0Probe.initialized.set(false)
        rootContext.refresh()

        assertTrue(servletCompleted.await(5, TimeUnit.SECONDS), "Servlet worker should proceed after Stage K1")
        assertTrue(servletReleasedAfterStageK1.get())
        assertEquals("REACTIVE_OK:true", reactiveFuture.get(5, TimeUnit.SECONDS))
        assertTrue(reactiveDone.get())
        childThread.join(5_000)
        assertFalse(childBlocked.get())

        assertTrue(Phase0Probe.initialized.get(), "phase0PreInitClasses must be initialized prior to Stage K1 TSYNC")
        assertEquals(listOf("LANDLOCK:tsync=true", "SECCOMP"), backend.events)
        assertNotNull(runtimeContext.stageK1Receipt())

        val bpp = rootContext.getBean(MessageListenerDeferralBeanPostProcessor::class.java)
        assertEquals(listOf("conventionalMessageListenerContainer", "deferrableContainer"), bpp.deferredBeanNames().sorted())
        val mqA = rootContext.getBean("deferrableContainer", SampleDeferrableContainer::class.java)
        val mqB = rootContext.getBean("conventionalMessageListenerContainer", SampleConventionalMessageListenerContainer::class.java)
        assertTrue(mqA.started.get() && !mqA.autoStartupFlag.get())
        assertTrue(mqB.started.get() && !mqB.isAutoStartup())
        assertEquals(listOf("deferrableContainer", "conventionalMessageListenerContainer"), SampleOrderTracker.startedOrder)

        runtimeContext.gateController.deferUntilReleased { deferredMqStarted.set(true) }
        assertTrue(deferredMqStarted.get(), "Post-release deferrals run immediately")

        // Second invocation is idempotent and does not re-install kernel filters.
        val listener = rootContext.getBean(SbobStageK1RatchetListener::class.java)
        listener.ratchetRootContext(rootContext)
        assertEquals(2, backend.events.size)

        childManagementContext.close()
        rootContext.close()
        assertFalse(Files.exists(tmp.resolve("unused-placeholder")))
    }

    @Test
    fun `fails closed on STRICT profile mismatch, file logging override, and SqThread in procFdInfo`(
        @TempDir tmp: Path,
    ) {
        val strictProfile =
            sampleHotspotProfile(phase0Classes = emptyList()).let { base ->
                base.copy(
                    runtimeInvariants =
                        base.runtimeInvariants.copy(
                            profilePolicy = ProfilePolicy.STRICT,
                            compiledActiveProfiles = listOf("prod"),
                        ),
                )
            }
        val badProfileCtx = SbobRuntimeContext(profile = strictProfile, haltOnFailure = false, backend = RecordingBackend())
        val listener1 = SbobStageK1RatchetListener(badProfileCtx)
        val devContext = AnnotationConfigApplicationContext().apply {
            environment = MockEnvironment().apply { setActiveProfiles("dev") }
        }
        val ex1 = assertThrows<SbobFailureException> { listener1.ratchetRootContext(devContext) }
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, ex1.exitCode)
        assertNotNull(badProfileCtx.gateController.failure())

        val loggingProfileCtx = SbobRuntimeContext(profile = sampleHotspotProfile(emptyList()), haltOnFailure = false, backend = RecordingBackend())
        val listener2 = SbobStageK1RatchetListener(loggingProfileCtx, envVarsProvider = { mapOf("LOGGING_FILE_NAME" to "/tmp/app.log") })
        val cleanContext = AnnotationConfigApplicationContext().apply { environment = MockEnvironment() }
        val ex2 = assertThrows<SbobFailureException> { listener2.ratchetRootContext(cleanContext) }
        assertEquals(ExitCode.ERR_UNSUPPORTED_JVM_FILE_WRITER_FLAG, ex2.exitCode)

        val fdInfoDir = Files.createDirectories(tmp.resolve("fdinfo"))
        Files.writeString(fdInfoDir.resolve("7"), "pos:\t0\nflags:\t02\nSqThread:\t12345\n")
        val ioUringProfile =
            sampleHotspotProfile(emptyList()).let { base ->
                base.copy(
                    processEffects =
                        base.processEffects.copy(
                            required = base.processEffects.required + JvmEffect.JVM_EFFECT_IO_URING,
                            absentAndDenied = base.processEffects.absentAndDenied - JvmEffect.JVM_EFFECT_IO_URING,
                        ),
                )
            }
        val sqCtx = SbobRuntimeContext(profile = ioUringProfile, procFdInfoDir = fdInfoDir, haltOnFailure = false, backend = RecordingBackend())
        val ex3 = assertThrows<SbobFailureException> { SbobStageK1RatchetListener(sqCtx).ratchetRootContext(cleanContext) }
        assertEquals(ExitCode.ERR_KERNEL_CONFINEMENT_UNAVAILABLE, ex3.exitCode)

        // Timed-out Servlet gate throws IllegalStateException when Stage K1 never completes.
        val timeoutGate = PreRatchetServletFilter(
            io.mazewall.sbob.runtime
            .PreRatchetGateController(),
            timeoutMillis = 15L,
        )
        assertThrows<IllegalStateException> { timeoutGate.filterRequest { } }
    }

    @Test
    fun `auto-configuration activates only when explicit context or active agent is present`(
        @TempDir tmp: Path,
    ) {
        val runner =
            ApplicationContextRunner()
                .withConfiguration(AutoConfigurations.of(SbobStageK1AutoConfiguration::class.java))

        // Without SbobRuntimeContext or active agent, nothing is registered.
        runner.run { ctx ->
            assertFalse(ctx.containsBean("preRatchetServletFilter"))
            assertFalse(ctx.containsBean("preRatchetWebFilter"))
            assertFalse(ctx.containsBean("sbobStageK1RatchetListener"))
        }

        // With explicit SbobRuntimeContext bean, Stage K1 auto-configuration registers all beans and ratchets.
        val explicitBackend = RecordingBackend()
        val explicitContext = SbobRuntimeContext(profile = sampleHotspotProfile(emptyList()), haltOnFailure = false, backend = explicitBackend)
        runner.withBean(SbobRuntimeContext::class.java, { explicitContext }).run { ctx ->
            assertTrue(ctx.containsBean("preRatchetServletFilter"))
            assertTrue(ctx.containsBean("preRatchetWebFilter"))
            assertTrue(ctx.containsBean("managementChildTrafficGate"))
            assertTrue(ctx.containsBean("messageListenerDeferralBeanPostProcessor"))
            assertTrue(ctx.containsBean("sbobStageK1RatchetListener"))
            assertTrue(explicitContext.gateController.isReleased())
        }

        // With live SbobAgent state (DRY_RUN mode), SbobRuntimeContext auto-wires from active agent.
        val rawJar = buildMinimalAotJar(tmp.resolve("autoconfig-raw.jar"))
        val sealedJar = tmp.resolve("autoconfig-sealed.jar")
        JarSealer.sealFatJar(rawJar, sealedJar)
        try {
            SbobAgent.initializeInProcess(
                options = AgentOptions(kernelMode = KernelMode.DRY_RUN, classpathOverride = sealedJar.toString(), haltOnFailure = false),
                instrumentation = NoopInstrumentation(),
                flagInput = StartupFlagCheckInput(emptyList()),
                backend = RecordingBackend(),
            )
            runner.run { ctx ->
                val resolved = ctx.getBean(SbobRuntimeContext::class.java)
                assertTrue(resolved.gateController.isReleased())
                assertNotNull(resolved.stageK1Receipt())
            }
        } finally {
            resetAgentStateForTest()
        }
    }

    @Test
    fun `engages GraalVM native Stage K0 bootstrap with PROT_EXEC W^X denial and file-writer guard`() {
        val nativeYaml =
            sampleHotspotProfile(emptyList())
                .copy(runtimeKind = RuntimeKind.GRAALVM_NATIVE)
                .toYaml()
        val backend = RecordingBackend()
        val nativeCtx =
            SbobNativeBootstrap.engageNativeStageK0(
                profileYaml = nativeYaml,
                flagInput = StartupFlagCheckInput(emptyList()),
                haltOnFailure = false,
                backend = backend,
            )
        assertNotNull(nativeCtx.stageK0Receipt)
        assertEquals(listOf("LANDLOCK:tsync=false", "SECCOMP"), backend.events)

        val heapDumpReject =
            assertThrows<SbobFailureException> {
                SbobNativeBootstrap.engageNativeStageK0(
                    profileYaml = nativeYaml,
                    flagInput = StartupFlagCheckInput(listOf("-XX:+HeapDumpOnOutOfMemoryError")),
                    haltOnFailure = false,
                    backend = backend,
                )
            }
        assertEquals(ExitCode.ERR_UNSUPPORTED_JVM_FILE_WRITER_FLAG, heapDumpReject.exitCode)

        val wrongRuntimeReject =
            assertThrows<SbobFailureException> {
                SbobNativeBootstrap.engageNativeStageK0(
                    profileYaml = sampleHotspotProfile(emptyList()).toYaml(),
                    flagInput = StartupFlagCheckInput(emptyList()),
                    haltOnFailure = false,
                    backend = backend,
                )
            }
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, wrongRuntimeReject.exitCode)
    }

    private fun resetAgentStateForTest() {
        val lookup = java.lang.invoke.MethodHandles
            .privateLookupIn(
                SbobAgent::class.java,
                java.lang.invoke.MethodHandles
                .lookup(),
            )
        lookup
            .findStaticVarHandle(SbobAgent::class.java, "activeStateRef", io.mazewall.sbob.agent.AgentRuntimeState::class.java)
            .set(null)
    }

    private fun sampleHotspotProfile(phase0Classes: List<String>): SbobJvmProfile {
        val digest = Sha256.hex(ByteArray(0))
        return SbobJvmProfile(
            runtimeKind = RuntimeKind.HOTSPOT_AOT,
            subject =
                SbobJvmProfile.Subject(
                    jarName = "orders.jar",
                    unsealedArchiveSha256 = digest,
                    canonicalContentSha256 = digest,
                    springBootVersion = "4.2.0",
                    startClass = "com/acme/OrderApplication",
                    aotInitializer = "com/acme/OrderApplication__ApplicationContextInitializer",
                    analysisJdk = SbobJvmProfile.AnalysisJdk("25", "linux", "amd64"),
                ),
            classUniverse =
                SbobJvmProfile.ClassUniverse(
                    loaderDigestSha256 = digest,
                    allowlistSha256 = digest,
                    proxyAllowlistSha256 = digest,
                    phase0PreInitClasses = phase0Classes,
                ),
            jdkModules = SbobJvmProfile.JdkModules(listOf("java.base"), listOf("java.base")),
            processEffects =
                SbobJvmProfile.ProcessEffects(
                    required = listOf(JvmEffect.JVM_EFFECT_NET_BIND_LISTEN, JvmEffect.JVM_EFFECT_NET_ACCEPT, JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE),
                    absentAndDenied = listOf(JvmEffect.JVM_EFFECT_PROCESS_EXEC, JvmEffect.JVM_EFFECT_IO_URING),
                    steadyStatePostStartupDrop = listOf(JvmEffect.JVM_EFFECT_NET_BIND_LISTEN, JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE),
                ),
        )
    }

    private fun buildMinimalAotJar(dest: Path): Path {
        val cf = ClassFile.of()
        val manifest =
            listOf(
                "Manifest-Version: 1.0",
                "Main-Class: org.springframework.boot.loader.launch.JarLauncher",
                "Spring-Boot-Version: 4.2.0",
                "Start-Class: com.acme.OrderApplication",
            ).joinToString("\r\n", postfix = "\r\n\r\n").toByteArray(StandardCharsets.UTF_8)
        JarOutputStream(Files.newOutputStream(dest)).use { jos ->
            putEntry(jos, "META-INF/MANIFEST.MF", manifest)
            putEntry(jos, "org/springframework/boot/loader/launch/JarLauncher.class", emptyClass(cf, "org/springframework/boot/loader/launch/JarLauncher"))
            putEntry(jos, "BOOT-INF/classes/com/acme/OrderApplication.class", emptyClass(cf, "com/acme/OrderApplication"))
            putEntry(jos, "BOOT-INF/classes/com/acme/OrderApplication__ApplicationContextInitializer.class", emptyClass(cf, "com/acme/OrderApplication__ApplicationContextInitializer"))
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
        }

    private fun putEntry(
        jos: JarOutputStream,
        name: String,
        bytes: ByteArray,
    ) {
        jos.putNextEntry(JarEntry(name))
        jos.write(bytes)
        jos.closeEntry()
    }

    @Configuration(proxyBeanMethods = false)
    class SampleRatchetBeansConfig {
        @Bean
        fun messageListenerDeferralBeanPostProcessor(ctx: SbobRuntimeContext): MessageListenerDeferralBeanPostProcessor = MessageListenerDeferralBeanPostProcessor(ctx.gateController)

        @Bean
        fun sbobStageK1RatchetListener(ctx: SbobRuntimeContext): SbobStageK1RatchetListener = SbobStageK1RatchetListener(ctx)

        @Bean
        fun deferrableContainer(): SampleDeferrableContainer {
            SampleOrderTracker.startedOrder.clear()
            return SampleDeferrableContainer("deferrableContainer")
        }

        @Bean
        fun conventionalMessageListenerContainer(): SampleConventionalMessageListenerContainer = SampleConventionalMessageListenerContainer("conventionalMessageListenerContainer")
    }

    object SampleOrderTracker {
        val startedOrder: MutableList<String> = mutableListOf()
    }

    class SampleDeferrableContainer(
        private val beanId: String,
    ) : DeferrableMessageListenerContainer {
        val autoStartupFlag = AtomicBoolean(true)
        val started = AtomicBoolean(false)

        override fun isAutoStartupEnabled(): Boolean = autoStartupFlag.get()

        override fun disableAutoStartup() {
            autoStartupFlag.set(false)
        }

        override fun startContainer() {
            started.set(true)
            SampleOrderTracker.startedOrder.add(beanId)
        }
    }

    class SampleConventionalMessageListenerContainer(
        private val beanId: String,
    ) {
        private var autoStartup: Boolean = true
        val started = AtomicBoolean(false)

        fun isAutoStartup(): Boolean = autoStartup

        fun setAutoStartup(autoStartup: Boolean) {
            this.autoStartup = autoStartup
        }

        fun start() {
            started.set(true)
            SampleOrderTracker.startedOrder.add(beanId)
        }
    }

    object Phase0Probe {
        val initialized: AtomicBoolean = AtomicBoolean(false)
    }

    class Phase0Stub {
        companion object {
            @JvmField
            val clinitMarker: Boolean = Phase0Probe.initialized.getAndSet(true)
        }
    }

    private class RecordingBackend : KernelEnforcementBackend {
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

    private class NoopInstrumentation : Instrumentation {
        override fun addTransformer(
            transformer: ClassFileTransformer,
            canRetransform: Boolean,
        ) {}

        override fun addTransformer(transformer: ClassFileTransformer) {}

        override fun removeTransformer(transformer: ClassFileTransformer): Boolean = false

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
