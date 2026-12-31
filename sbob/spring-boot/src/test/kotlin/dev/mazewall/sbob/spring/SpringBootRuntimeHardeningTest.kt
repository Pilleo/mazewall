package dev.mazewall.sbob.spring

import dev.mazewall.enforcer.api.KernelFeatureMatrix
import dev.mazewall.enforcer.api.Policy
import dev.mazewall.enforcer.api.PolicyScope
import dev.mazewall.enforcer.api.Uncompiled
import dev.mazewall.sbob.agent.AgentOptions
import dev.mazewall.sbob.agent.KernelMode
import dev.mazewall.sbob.agent.SbobAgent
import dev.mazewall.sbob.core.JarSealer
import dev.mazewall.sbob.runtime.KernelEnforcementBackend
import dev.mazewall.sbob.runtime.StartupFlagCheckInput
import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.JvmEffect
import dev.mazewall.sbob.schema.RuntimeKind
import dev.mazewall.sbob.schema.SbobFailureException
import dev.mazewall.sbob.schema.SbobJvmProfile
import dev.mazewall.sbob.schema.Sha256
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertSame
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.junit.jupiter.api.io.TempDir
import org.springframework.context.annotation.AnnotationConfigApplicationContext
import org.springframework.context.support.GenericApplicationContext
import org.springframework.core.env.StandardEnvironment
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
import java.util.jar.JarEntry
import java.util.jar.JarFile
import java.util.jar.JarOutputStream

class SpringBootRuntimeHardeningTest {
    @Test
    fun `defensively copies writableOverridePaths so external mutation cannot widen Stage K1 paths`() {
        val callerSet = linkedSetOf(Path.of("/tmp/allowed"))
        val ctx = SbobRuntimeContext(profile = sampleProfile(), writableOverridePaths = callerSet, haltOnFailure = false, backend = RecordingBackend())
        callerSet.add(Path.of("/"))

        assertEquals(setOf(Path.of("/tmp/allowed")), ctx.writableOverridePaths)
        assertThrows<UnsupportedOperationException> {
            @Suppress("UNCHECKED_CAST")
            (ctx.writableOverridePaths as MutableSet<Path>).add(Path.of("/etc"))
        }
    }

    @Test
    fun `shares Stage K1 receipt and backend with active SbobAgent without re-entering lockdown`(
        @TempDir tmp: Path,
    ) {
        val rawJar = buildMinimalAotJar(tmp.resolve("shared-raw.jar"))
        val sealedJar = tmp.resolve("shared-sealed.jar")
        JarSealer.sealFatJar(rawJar, sealedJar)

        val backend = RecordingBackend()
        SbobAgent.withInProcessState(
            options = AgentOptions(kernelMode = KernelMode.DRY_RUN, classpathOverride = sealedJar.toString(), haltOnFailure = false),
            instrumentation = NoopInstrumentation(),
            flagInput = StartupFlagCheckInput(emptyList()),
            backend = backend,
        ) {
            backend.events.clear()
            val ctx1 = checkNotNull(SbobRuntimeContext.fromActiveAgentOrNull())
            val ctx2 = checkNotNull(SbobRuntimeContext.fromActiveAgentOrNull())
            val appCtx = AnnotationConfigApplicationContext().apply { environment = MockEnvironment() }

            val envReject =
                assertThrows<SbobFailureException> {
                    SbobStageK1RatchetListener(ctx1, envVarsProvider = { mapOf("LOGGING_FILE_NAME" to "/tmp/evil.log") })
                        .ratchetRootContext(appCtx)
                }
            assertEquals(ExitCode.ERR_UNSUPPORTED_JVM_FILE_WRITER_FLAG, envReject.exitCode)
            assertNull(SbobAgent.stageK1Receipt())

            val receipt1 = SbobStageK1RatchetListener(ctx1).ratchetRootContext(appCtx)
            assertSame(receipt1, SbobAgent.stageK1Receipt())
            assertSame(receipt1, ctx1.stageK1Receipt())
            assertSame(receipt1, ctx2.stageK1Receipt())
            assertSame(receipt1, SbobStageK1RatchetListener(ctx2).ratchetRootContext(appCtx))
            assertSame(receipt1, SbobAgent.engageSteadyState())
            assertEquals(listOf("SECCOMP"), backend.events)
            appCtx.close()
        }
    }

    @Test
    fun `rejects logger config, logging config, relaxed logging override keys, and unresolvable logging placeholders`() {
        val keys =
            listOf(
                "logger.config" to "/tmp/logback.xml",
                "logging.config" to "file:///tmp/logback.xml",
                "LOGGING_CONFIG" to "/tmp/logback.xml",
                "logback.configurationFile" to "/tmp/logback.xml",
                "log4j2.configurationFile" to "/tmp/log4j2.xml",
                "log4j.configurationFile" to "/tmp/log4j.xml",
                "java.util.logging.config.file" to "/tmp/jul.properties",
                "logging.file-name" to "/tmp/relaxed.log",
                "Logging.Config" to "/tmp/mixed.xml",
                "LOGBACK_CONFIGURATION_FILE" to "/tmp/relaxed-logback.xml",
                "logging.config" to "\${MISSING_LOGGING_CONFIG}",
            )
        for ((key, value) in keys) {
            val env = MockEnvironment().withProperty(key, value)
            val appCtx = AnnotationConfigApplicationContext().apply { environment = env }
            val runtimeCtx = SbobRuntimeContext(profile = sampleProfile(), haltOnFailure = false, backend = RecordingBackend())
            val ex = assertThrows<SbobFailureException> { SbobStageK1RatchetListener(runtimeCtx).ratchetRootContext(appCtx) }
            assertEquals(ExitCode.ERR_UNSUPPORTED_JVM_FILE_WRITER_FLAG, ex.exitCode, "Expected rejection for key '$key'")
            appCtx.close()
        }
    }

    @Test
    fun `auto-configuration skips child contexts under active agent and explicit parent context`(
        @TempDir tmp: Path,
    ) {
        val rawJar = buildMinimalAotJar(tmp.resolve("child-raw.jar"))
        val sealedJar = tmp.resolve("child-sealed.jar")
        JarSealer.sealFatJar(rawJar, sealedJar)

        SbobAgent.withInProcessState(
            options = AgentOptions(kernelMode = KernelMode.DRY_RUN, classpathOverride = sealedJar.toString(), haltOnFailure = false),
            instrumentation = NoopInstrumentation(),
            flagInput = StartupFlagCheckInput(emptyList()),
            backend = RecordingBackend(),
        ) {
            val root = AnnotationConfigApplicationContext()
            root.environment = StandardEnvironment()
            root.register(SbobStageK1AutoConfiguration::class.java)
            root.refresh()
            assertTrue(root.containsLocalBean("sbobRuntimeContext"))

            val child = AnnotationConfigApplicationContext()
            child.parent = root
            child.environment = StandardEnvironment()
            child.register(SbobStageK1AutoConfiguration::class.java)
            child.refresh()

            assertFalse(child.containsLocalBean("sbobRuntimeContext"))
            assertFalse(child.containsLocalBean("sbobStageK1RatchetListener"))
            assertFalse(child.containsLocalBean("sbobEnclaveDispatcher"))
            child.close()
            root.close()
        }

        val explicitRoot = AnnotationConfigApplicationContext()
        explicitRoot.environment = StandardEnvironment()
        explicitRoot.beanFactory.registerSingleton(
            "sbobRuntimeContext",
            SbobRuntimeContext(profile = sampleProfile(), haltOnFailure = false, backend = RecordingBackend()),
        )
        explicitRoot.register(SbobStageK1AutoConfiguration::class.java)
        explicitRoot.refresh()
        val explicitChild = AnnotationConfigApplicationContext()
        explicitChild.parent = explicitRoot
        explicitChild.environment = StandardEnvironment()
        explicitChild.register(SbobStageK1AutoConfiguration::class.java)
        explicitChild.refresh()
        assertFalse(explicitChild.containsLocalBean("sbobStageK1RatchetListener"))
        assertFalse(explicitChild.containsLocalBean("sbobEnclaveDispatcher"))
        explicitChild.close()
        explicitRoot.close()
    }

    @Test
    fun `propagates fatal Error when haltOnFailure is false, maps missing Phase 0 class, and guards containsSingleton`() {
        val boom = AssertionError("simulated fatal error")
        val errorBackend = RecordingBackend(throwOnSeccomp = boom)
        val errCtx = SbobRuntimeContext(profile = sampleProfile(), haltOnFailure = false, backend = errorBackend)
        val appCtx = AnnotationConfigApplicationContext().apply { environment = MockEnvironment() }
        val thrown = assertThrows<AssertionError> { SbobStageK1RatchetListener(errCtx).ratchetRootContext(appCtx) }
        assertSame(boom, thrown)

        val nativeYaml = sampleProfile().copy(runtimeKind = RuntimeKind.GRAALVM_NATIVE).toYaml()
        val nativeThrown =
            assertThrows<AssertionError> {
                SbobNativeBootstrap.engageNativeStageK0(
                    profileYaml = nativeYaml,
                    flagInput = StartupFlagCheckInput(emptyList()),
                    haltOnFailure = false,
                    backend = errorBackend,
                )
            }
        assertSame(boom, nativeThrown)

        val missingPhase0Ctx =
            SbobRuntimeContext(
                profile = sampleProfile(phase0Classes = listOf("com/acme/does/NotExistPhase0")),
                haltOnFailure = false,
                backend = RecordingBackend(),
            )
        val phase0Ex = assertThrows<SbobFailureException> { SbobStageK1RatchetListener(missingPhase0Ctx).ratchetRootContext(appCtx) }
        assertEquals(ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED, phase0Ex.exitCode)
        appCtx.close()

        val existing = SbobRuntimeContext(profile = sampleProfile(), haltOnFailure = false, backend = RecordingBackend())
        val replacement = SbobRuntimeContext(profile = sampleProfile(), haltOnFailure = false, backend = RecordingBackend())
        val genericCtx = GenericApplicationContext()
        genericCtx.beanFactory.registerSingleton("sbobRuntimeContext", existing)
        SbobNativeApplicationContextInitializer { replacement }.initialize(genericCtx)
        assertSame(existing, genericCtx.beanFactory.getSingleton("sbobRuntimeContext"))
        genericCtx.close()
    }

    private fun sampleProfile(phase0Classes: List<String> = emptyList()): SbobJvmProfile {
        val digest = Sha256.hex(ByteArray(0))
        return SbobJvmProfile(
            runtimeKind = RuntimeKind.HOTSPOT_AOT,
            subject =
                SbobJvmProfile.Subject(
                    jarName = "orders.jar",
                    unsealedArchiveSha256 = digest,
                    canonicalContentSha256 = digest,
                    entryClass = "com/acme/OrderApplication",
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
            putEntry(
                jos,
                "BOOT-INF/classes/com/acme/OrderApplication__ApplicationContextInitializer.class",
                emptyClass(cf, "com/acme/OrderApplication__ApplicationContextInitializer"),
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

    private class RecordingBackend(
        private val throwOnSeccomp: Throwable? = null,
    ) : KernelEnforcementBackend {
        val events = mutableListOf<String>()

        override fun probeCapabilities(): KernelFeatureMatrix =
            KernelFeatureMatrix(
                seccompSupported = true,
                seccompTsyncSupported = true,
                seccompUserNotifSupported = false,
                landlockAbiVersion = 8,
            )

        override fun installProcessSeccomp(policy: Policy<PolicyScope.ProcessWideSafe, Uncompiled>) {
            throwOnSeccomp?.let { throw it }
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
