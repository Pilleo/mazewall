package io.mazewall.sbob.spring

import io.mazewall.enforcer.api.Policy
import io.mazewall.enforcer.api.PolicyScope
import io.mazewall.enforcer.api.Uncompiled
import io.mazewall.sbob.agent.AgentOptions
import io.mazewall.sbob.agent.KernelMode
import io.mazewall.sbob.agent.SbobAgent
import io.mazewall.sbob.core.ExplodedAotUniverse
import io.mazewall.sbob.core.GeneratorOptions
import io.mazewall.sbob.core.JarSealer
import io.mazewall.sbob.core.NativeBinarySealer
import io.mazewall.sbob.core.NativeSealMode
import io.mazewall.sbob.core.SbobGenerator
import io.mazewall.sbob.runtime.DryRunEnclaveExecutor
import io.mazewall.sbob.runtime.KernelCapabilities
import io.mazewall.sbob.runtime.KernelEnforcementBackend
import io.mazewall.sbob.runtime.StartupFlagCheckInput
import io.mazewall.sbob.schema.ExecutionModel
import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.JvmEffect
import io.mazewall.sbob.schema.PackagingLayout
import io.mazewall.sbob.schema.ProfilePolicy
import io.mazewall.sbob.schema.RuntimeKind
import io.mazewall.sbob.schema.SbobFailureException
import io.mazewall.sbob.schema.SbobJvmProfile
import io.mazewall.sbob.schema.Sha256
import io.mazewall.sbob.schema.TriggerType
import io.mazewall.sbob.spring.internal.DryRunSpringKernelBackend
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNotSame
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.junit.jupiter.api.io.TempDir
import org.springframework.boot.SpringApplication
import org.springframework.boot.autoconfigure.AutoConfigurations
import org.springframework.boot.context.event.ApplicationReadyEvent
import org.springframework.boot.test.context.runner.ApplicationContextRunner
import org.springframework.context.annotation.AnnotationConfigApplicationContext
import org.springframework.context.annotation.Bean
import org.springframework.context.annotation.Configuration
import org.springframework.core.Ordered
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
import java.nio.file.StandardCopyOption
import java.time.Duration
import java.util.concurrent.Callable
import java.util.concurrent.atomic.AtomicBoolean
import java.util.jar.JarEntry
import java.util.jar.JarFile
import java.util.jar.JarOutputStream

class SbobSpringBootRatchetTest {
    @Test
    fun `ignores child ApplicationReadyEvent and executes Ordered HIGHEST_PRECEDENCE Stage K1 ratchet on root ApplicationReadyEvent`(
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

        // Simulate child Actuator management.server.port context publishing ApplicationReadyEvent:
        // child context must NOT prematurely engage Stage K1.
        val childManagementContext = AnnotationConfigApplicationContext()
        childManagementContext.parent = rootContext
        childManagementContext.registerBean(
            "childRatchetObserver",
            SbobStageK1RatchetListener::class.java,
            java.util.function.Supplier { SbobStageK1RatchetListener(runtimeContext) },
        )
        childManagementContext.refresh()
        childManagementContext.publishEvent(
            ApplicationReadyEvent(SpringApplication(), emptyArray(), childManagementContext, Duration.ZERO),
        )
        assertNull(runtimeContext.stageK1Receipt(), "Child management ApplicationReadyEvent must not trigger root Stage K1")
        assertTrue(backend.events.isEmpty())

        Phase0Probe.initialized.set(false)
        rootContext.refresh()
        // Bean/WebServer startup and CommandLineRunner/ApplicationRunner run BEFORE ApplicationReadyEvent;
        // Stage K1 must remain deferred until ApplicationReadyEvent fires.
        assertNull(runtimeContext.stageK1Receipt(), "Stage K1 must remain deferred during refresh prior to ApplicationReadyEvent")
        assertFalse(Phase0Probe.initialized.get())
        assertTrue(backend.events.isEmpty())

        val listener = rootContext.getBean(SbobStageK1RatchetListener::class.java)
        assertEquals(Ordered.HIGHEST_PRECEDENCE, listener.order)

        rootContext.publishEvent(
            ApplicationReadyEvent(SpringApplication(), emptyArray(), rootContext, Duration.ZERO),
        )

        assertTrue(Phase0Probe.initialized.get(), "phase0PreInitClasses must be initialized prior to Stage K1 TSYNC")
        assertEquals(listOf("LANDLOCK:tsync=true", "SECCOMP"), backend.events)
        assertNotNull(runtimeContext.stageK1Receipt())

        // Second invocation is idempotent and does not re-install kernel filters.
        rootContext.publishEvent(
            ApplicationReadyEvent(SpringApplication(), emptyArray(), rootContext, Duration.ZERO),
        )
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
    }

    @Test
    fun `ignores unrelated unresolvable placeholders, checks non-enumerable sources, single-flights K1, and skips child native init`() {
        val unrelatedPlaceholderEnv =
            MockEnvironment()
                .withProperty("app.unrelated", "\${DOES_NOT_EXIST_ANYWHERE}")
        val okContext = AnnotationConfigApplicationContext().apply { environment = unrelatedPlaceholderEnv }
        val countingBackend = RecordingBackend()
        val okRuntimeCtx =
            SbobRuntimeContext(
                profile = sampleHotspotProfile(emptyList()),
                haltOnFailure = false,
                backend = countingBackend,
            )
        val listener = SbobStageK1RatchetListener(okRuntimeCtx)

        val barrier = java.util.concurrent.CyclicBarrier(4)
        val pool = java.util.concurrent.Executors
            .newFixedThreadPool(4)
        val receipts =
            try {
                (1..4)
                    .map {
                        pool.submit(
                            Callable {
                                barrier.await()
                                listener.ratchetRootContext(okContext)
                            },
                        )
                    }.map { it.get() }
            } finally {
                pool.shutdownNow()
            }
        assertEquals(1, receipts.distinctBy { System.identityHashCode(it) }.size)
        assertEquals(listOf("LANDLOCK:tsync=true", "SECCOMP"), countingBackend.events)
        okContext.close()

        val nonEnumerableEnv =
            org.springframework.core.env.StandardEnvironment().apply {
                propertySources.addFirst(
                    object : org.springframework.core.env.PropertySource<Any>("custom-non-enumerable") {
                        override fun getProperty(name: String): Any? = if (name == "logging.file.name") "/tmp/evil.log" else null
                    },
                )
            }
        val nonEnumCtx = AnnotationConfigApplicationContext().apply { environment = nonEnumerableEnv }
        val blockedRuntimeCtx = SbobRuntimeContext(profile = sampleHotspotProfile(emptyList()), haltOnFailure = false, backend = RecordingBackend())
        val ex = assertThrows<SbobFailureException> { SbobStageK1RatchetListener(blockedRuntimeCtx).ratchetRootContext(nonEnumCtx) }
        assertEquals(ExitCode.ERR_UNSUPPORTED_JVM_FILE_WRITER_FLAG, ex.exitCode)
        nonEnumCtx.close()

        var supplierInvoked = false
        val rootCtx = AnnotationConfigApplicationContext().apply { environment = MockEnvironment() }
        val childCtx =
            AnnotationConfigApplicationContext().apply {
                parent = rootCtx
                environment = MockEnvironment()
            }
        SbobNativeApplicationContextInitializer {
            supplierInvoked = true
            blockedRuntimeCtx
        }.initialize(childCtx)
        assertFalse(supplierInvoked, "SbobNativeApplicationContextInitializer must ignore child contexts")
        childCtx.close()
        rootCtx.close()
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
            assertFalse(ctx.containsBean("sbobRuntimeContext"))
            assertFalse(ctx.containsBean("sbobStageK1RatchetListener"))
            assertFalse(ctx.containsBean("sbobEnclaveDispatcher"))
        }

        // With explicit SbobRuntimeContext bean, Stage K1 auto-configuration registers only listener and dispatcher.
        val explicitBackend = RecordingBackend()
        val explicitContext = SbobRuntimeContext(profile = sampleHotspotProfile(emptyList()), haltOnFailure = false, backend = explicitBackend)
        runner.withBean(SbobRuntimeContext::class.java, { explicitContext }).run { ctx ->
            assertFalse(ctx.containsBean("preRatchetServletFilter"))
            assertFalse(ctx.containsBean("preRatchetWebFilter"))
            assertFalse(ctx.containsBean("managementChildTrafficGate"))
            assertFalse(ctx.containsBean("messageListenerDeferralBeanPostProcessor"))
            assertTrue(ctx.containsBean("sbobStageK1RatchetListener"))
            assertTrue(ctx.containsBean("sbobEnclaveDispatcher"))
            assertNull(explicitContext.stageK1Receipt())
            ctx.publishEvent(
                ApplicationReadyEvent(SpringApplication(), emptyArray(), ctx.sourceApplicationContext, Duration.ZERO),
            )
            assertNotNull(explicitContext.stageK1Receipt())
        }

        // With live SbobAgent state (DRY_RUN mode), SbobRuntimeContext auto-wires from active agent.
        val rawJar = buildMinimalAotJar(tmp.resolve("autoconfig-raw.jar"))
        val sealedJar = tmp.resolve("autoconfig-sealed.jar")
        JarSealer.sealFatJar(rawJar, sealedJar)
        try {
            SbobAgent.withInProcessState(
                options = AgentOptions(kernelMode = KernelMode.DRY_RUN, classpathOverride = sealedJar.toString(), haltOnFailure = false),
                instrumentation = NoopInstrumentation(),
                flagInput = StartupFlagCheckInput(emptyList()),
                backend = RecordingBackend(),
            ) {
                runner.run { ctx ->
                    val resolved = ctx.getBean(SbobRuntimeContext::class.java)
                    assertNull(resolved.stageK1Receipt())
                    ctx.publishEvent(
                        ApplicationReadyEvent(SpringApplication(), emptyArray(), ctx.sourceApplicationContext, Duration.ZERO),
                    )
                    assertNotNull(resolved.stageK1Receipt())
                    val dispatcher = ctx.getBean(SbobEnclaveDispatcher::class.java)
                    assertTrue(dispatcher.executor() is DryRunEnclaveExecutor)
                }
            }
            SbobAgent.withInProcessState(
                options = AgentOptions(kernelMode = KernelMode.OBSERVE, classpathOverride = sealedJar.toString(), haltOnFailure = false),
                instrumentation = NoopInstrumentation(),
                flagInput = StartupFlagCheckInput(emptyList()),
                backend = RecordingBackend(),
            ) {
                val observeCtx = checkNotNull(SbobRuntimeContext.fromActiveAgentOrNull())
                assertTrue(observeCtx.backend is DryRunSpringKernelBackend)
                assertTrue(SbobEnclaveDispatcher(observeCtx).executor() is DryRunEnclaveExecutor)
            }
        } finally {
            assertNull(SbobAgent.activeState())
        }
    }

    @Test
    fun `agent ApplicationContextInitializer wires root AOT contexts when active and skips child or uninstrumented contexts`(
        @TempDir tmp: Path,
    ) {
        val initializer = SbobAgentApplicationContextInitializer()

        val uninstrumented = AnnotationConfigApplicationContext().apply { environment = MockEnvironment() }
        initializer.initialize(uninstrumented)
        uninstrumented.refresh()
        assertFalse(uninstrumented.containsBean("sbobRuntimeContext"))
        assertFalse(uninstrumented.containsBean("sbobStageK1RatchetListener"))
        assertFalse(uninstrumented.containsBean("sbobEnclaveDispatcher"))
        uninstrumented.close()

        val rawJar = buildMinimalAotJar(tmp.resolve("init-raw.jar"))
        val sealedJar = tmp.resolve("init-sealed.jar")
        JarSealer.sealFatJar(rawJar, sealedJar)
        SbobAgent.withInProcessState(
            options = AgentOptions(kernelMode = KernelMode.DRY_RUN, classpathOverride = sealedJar.toString(), haltOnFailure = false),
            instrumentation = NoopInstrumentation(),
            flagInput = StartupFlagCheckInput(emptyList()),
            backend = RecordingBackend(),
        ) {
            val rootCtx = AnnotationConfigApplicationContext().apply { environment = MockEnvironment() }
            initializer.initialize(rootCtx)
            rootCtx.refresh()

            val childCtx = AnnotationConfigApplicationContext().apply {
                parent = rootCtx
                environment = MockEnvironment()
            }
            initializer.initialize(childCtx)
            childCtx.refresh()
            assertFalse(childCtx.containsBeanDefinition("sbobRuntimeContext"))
            assertFalse(childCtx.beanFactory.containsSingleton("sbobRuntimeContext"))

            val resolved = rootCtx.getBean(SbobRuntimeContext::class.java)
            assertNotNull(rootCtx.getBean(SbobStageK1RatchetListener::class.java))
            assertTrue(rootCtx.getBean(SbobEnclaveDispatcher::class.java).executor() is DryRunEnclaveExecutor)
            assertNull(resolved.stageK1Receipt())

            rootCtx.publishEvent(
                ApplicationReadyEvent(SpringApplication(), emptyArray(), rootCtx, Duration.ZERO),
            )
            assertNotNull(resolved.stageK1Receipt())

            childCtx.close()
            rootCtx.close()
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

    @Test
    fun `engageFromSelfExecutable verifies embedded note, symlink detached sidecar, rejects tampering, and wires Spring initializer`(
        @TempDir tmp: Path,
    ) {
        val rawBin = copySystemElf(tmp.resolve("order-native"))
        val genResult = analyzeNativeFixture(tmp.resolve("native-classes"))
        val embeddedBin = tmp.resolve("order-native-embedded")
        NativeBinarySealer.sealFromGeneratorResult(rawBin, genResult, embeddedBin)

        val embeddedBackend = RecordingBackend()
        val embeddedCtx =
            SbobNativeBootstrap.engageFromSelfExecutable(
                binaryPath = embeddedBin,
                flagInput = StartupFlagCheckInput(emptyList()),
                haltOnFailure = false,
                backend = embeddedBackend,
            )
        assertNotNull(embeddedCtx.bundle)
        assertNotNull(embeddedCtx.stageK0Receipt)
        assertEquals(RuntimeKind.GRAALVM_NATIVE, embeddedCtx.profile.runtimeKind)
        assertEquals(listOf("LANDLOCK:tsync=false", "SECCOMP"), embeddedBackend.events)

        val detachedSidecar = NativeBinarySealer.defaultDetachedSealPath(rawBin)
        NativeBinarySealer.sealFromGeneratorResult(rawBin, genResult, detachedSidecar, mode = NativeSealMode.DETACHED_SIDECAR)
        val selfExeSymlink = tmp.resolve("proc-self-exe")
        Files.createSymbolicLink(selfExeSymlink, rawBin)

        val springCtx = AnnotationConfigApplicationContext()
        springCtx.environment = MockEnvironment().withProperty("server.port", "8080")
        val detachedBackend = RecordingBackend()
        val initializer =
            SbobNativeApplicationContextInitializer(
                binaryPath = selfExeSymlink,
                flagInput = StartupFlagCheckInput(emptyList()),
                haltOnFailure = false,
                backend = detachedBackend,
            )
        initializer.initialize(springCtx)
        springCtx.register(SampleRatchetBeansConfig::class.java)
        springCtx.refresh()
        springCtx.publishEvent(
            ApplicationReadyEvent(SpringApplication(), emptyArray(), springCtx, Duration.ZERO),
        )

        val initializedRuntime = springCtx.getBean(SbobRuntimeContext::class.java)
        assertNotNull(initializedRuntime.bundle)
        assertNotNull(initializedRuntime.stageK1Receipt())
        assertEquals(listOf("LANDLOCK:tsync=false", "SECCOMP", "SECCOMP"), detachedBackend.events)
        springCtx.close()

        val tamperedBin = tmp.resolve("order-native-tampered")
        val binBytes = Files.readAllBytes(embeddedBin)
        binBytes[24] = (binBytes[24].toInt() xor 0x01).toByte()
        Files.write(tamperedBin, binBytes)
        val tamperEx =
            assertThrows<SbobFailureException> {
                SbobNativeBootstrap.engageFromSelfExecutable(
                    binaryPath = tamperedBin,
                    flagInput = StartupFlagCheckInput(emptyList()),
                    haltOnFailure = false,
                    backend = RecordingBackend(),
                )
            }
        assertEquals(ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED, tamperEx.exitCode)
    }

    @Test
    fun `SbobEnclaveDispatcher gates pre-K1 calls, rejects undeclared IDs, and dispatches declared Tool entrypoints post-K1`() {
        val base = sampleHotspotProfile(emptyList())
        val toolProfile =
            base.copy(
                scopedEntrypoints =
                    listOf(
                        SbobJvmProfile.ScopedEntrypoint(
                            id = "com/acme/orders/MarkdownTool#sanitize",
                            triggerType = TriggerType.SPRING_AI_TOOL,
                            executionModel = ExecutionModel.DEDICATED_EPHEMERAL_THREAD_OR_SUBPROCESS,
                            handlerEffects = emptyList(),
                            envelopeEffects = emptyList(),
                            deniedEffects = listOf(JvmEffect.JVM_EFFECT_FS_READ, JvmEffect.JVM_EFFECT_PROCESS_EXEC),
                        ),
                    ),
            )

        val dryContext =
            SbobRuntimeContext(
                profile = toolProfile,
                haltOnFailure = false,
                backend = DryRunSpringKernelBackend(),
            )
        val dispatcher = SbobEnclaveDispatcher(dryContext)
        assertTrue(dispatcher.executor() is DryRunEnclaveExecutor)
        assertEquals(setOf("com/acme/orders/MarkdownTool#sanitize"), dispatcher.declaredEntrypointIds())

        val preK1Ex =
            assertThrows<SbobFailureException> {
                dispatcher.execute("com/acme/orders/MarkdownTool#sanitize", Callable { "blocked" })
            }
        assertEquals(ExitCode.ERR_KERNEL_CONFINEMENT_UNAVAILABLE, preK1Ex.exitCode)

        val appCtx = AnnotationConfigApplicationContext()
        appCtx.environment = MockEnvironment()
        appCtx.registerBean(SbobRuntimeContext::class.java, java.util.function.Supplier { dryContext })
        appCtx.registerBean(SbobStageK1RatchetListener::class.java, java.util.function.Supplier { SbobStageK1RatchetListener(dryContext) })
        appCtx.refresh()
        appCtx.publishEvent(
            ApplicationReadyEvent(SpringApplication(), emptyArray(), appCtx, Duration.ZERO),
        )
        assertNotNull(dryContext.stageK1Receipt())

        val callerThread = Thread.currentThread()
        val dryResult = dispatcher.execute("com/acme/orders/MarkdownTool#sanitize", Callable { "DRY_OK" })
        assertEquals("DRY_OK", dryResult)
        val dryExec = dispatcher.executor() as DryRunEnclaveExecutor
        assertEquals(1, dryExec.recordedExecutions().size)

        val undeclaredEx =
            assertThrows<SbobFailureException> {
                dispatcher.execute("com/acme/orders/EvilTool#escape", Callable { "never" })
            }
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, undeclaredEx.exitCode)

        val platformDispatcher =
            SbobEnclaveDispatcher(
                dryContext,
                executor =
                    io.mazewall.sbob.runtime.ContainedThreadEnclaveExecutor(
                        threadInstaller = { _ -> },
                        threadNamePrefix = "sbob-spring-enclave-",
                    ),
            )
        val workerName =
            platformDispatcher.execute(
                "com/acme/orders/MarkdownTool#sanitize",
                Callable {
                    val t = Thread.currentThread()
                    assertFalse(t.isVirtual)
                    assertNotSame(callerThread, t)
                    t.name
                },
            )
        assertTrue(workerName.startsWith("sbob-spring-enclave-"))
        appCtx.close()
    }

    private fun analyzeNativeFixture(classesDir: Path): io.mazewall.sbob.core.GeneratorResult {
        val cf = ClassFile.of()
        Files.createDirectories(classesDir)
        writeClassFile(cf, classesDir, "com/acme/orders/NativeApp", withMain = true)
        writeClassFile(cf, classesDir, "com/acme/orders/NativeApp__ApplicationContextInitializer", withMain = false)
        val universe =
            ExplodedAotUniverse.openPreNativeClasspath(
                classesDirs = listOf(classesDir),
                dependencyJars = emptyList(),
                startClass = "com.acme.orders.NativeApp",
            )
        return SbobGenerator.analyze(universe, GeneratorOptions(packagingLayout = PackagingLayout.NATIVE_BINARY))
    }

    private fun writeClassFile(
        cf: ClassFile,
        classesDir: Path,
        internalName: String,
        withMain: Boolean,
    ) {
        val bytes =
            cf.build(ClassDesc.ofInternalName(internalName)) { cb ->
                cb.withVersion(69, 0)
                cb.withFlags(ClassFile.ACC_PUBLIC)
                cb.withSuperclass(ConstantDescs.CD_Object)
                cb.withMethodBody("<init>", ConstantDescs.MTD_void, ClassFile.ACC_PUBLIC) { code ->
                    code.aload(0)
                    code.invokespecial(ConstantDescs.CD_Object, "<init>", ConstantDescs.MTD_void)
                    code.return_()
                }
                if (withMain) {
                    cb.withMethodBody(
                        "main",
                        java.lang.constant.MethodTypeDesc
                            .ofDescriptor("([Ljava/lang/String;)V"),
                        ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC,
                    ) { code ->
                        code.return_()
                    }
                }
            }
        val target = classesDir.resolve("$internalName.class")
        Files.createDirectories(target.parent)
        Files.write(target, bytes)
    }

    private fun copySystemElf(dest: Path): Path {
        val candidates = listOf(Path.of("/usr/bin/gnutrue"), Path.of("/usr/bin/true"), Path.of("/bin/true"))
        for (candidate in candidates) {
            if (!Files.isRegularFile(candidate)) continue
            Files.copy(candidate, dest, StandardCopyOption.REPLACE_EXISTING)
            dest.toFile().setExecutable(true)
            return dest
        }
        val process = ProcessBuilder("cc", "-x", "c", "-", "-o", dest.toString()).redirectErrorStream(true).start()
        process.outputStream.use { it.write("int main(void) { return 0; }\n".toByteArray(StandardCharsets.US_ASCII)) }
        process.inputStream.use { it.readAllBytes() }
        check(process.waitFor() == 0 && Files.isRegularFile(dest)) { "Unable to produce ELF64 test binary at $dest" }
        return dest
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
        fun sbobStageK1RatchetListener(ctx: SbobRuntimeContext): SbobStageK1RatchetListener = SbobStageK1RatchetListener(ctx)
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

        override fun applyProcessLandlockWriteAllowlist(
            writablePaths: Set<Path>,
            tsync: Boolean,
            denyExecute: Boolean,
            denyTcpBind: Boolean,
        ) {
            applyProcessLandlockWriteAllowlist(writablePaths, tsync)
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
