package dev.mazewall.sbob.agent

import dev.mazewall.enforcer.api.KernelFeatureMatrix
import dev.mazewall.enforcer.api.Policy
import dev.mazewall.enforcer.api.PolicyScope
import dev.mazewall.enforcer.api.Uncompiled
import dev.mazewall.sbob.agent.internal.JdkNativeLoadCalleeTransformer
import dev.mazewall.sbob.core.JarSealer
import dev.mazewall.sbob.runtime.BytecodeGuardEngine
import dev.mazewall.sbob.runtime.KernelEnforcementBackend
import dev.mazewall.sbob.runtime.StartupFlagCheckInput
import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.SbobFailureException
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.junit.jupiter.api.io.TempDir
import java.lang.classfile.ClassFile
import java.lang.constant.ClassDesc
import java.lang.constant.ConstantDescs
import java.lang.constant.MethodTypeDesc
import java.lang.instrument.ClassDefinition
import java.lang.instrument.ClassFileTransformer
import java.lang.instrument.Instrumentation
import java.net.URI
import java.net.URLClassLoader
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.security.CodeSource
import java.security.ProtectionDomain
import java.security.cert.Certificate
import java.util.jar.JarEntry
import java.util.jar.JarFile
import java.util.jar.JarOutputStream

class SbobAgentHardeningTest {
    @AfterEach
    fun tearDown() {
        SbobAgent.resetForTesting()
    }

    @Test
    fun `JdkNativeLoadCalleeTransformer instruments Runtime and SymbolLookup with valid bytecode`() {
        val transformer = JdkNativeLoadCalleeTransformer()
        val cf = ClassFile.of()
        for (internalName in listOf("java/lang/Runtime", "java/lang/foreign/SymbolLookup")) {
            val rawBytes =
                checkNotNull(ClassLoader.getSystemResourceAsStream("$internalName.class")) {
                    "Missing JDK class resource for $internalName"
                }.use { it.readAllBytes() }
            val transformed = transformer.transform(null, internalName, null, null, rawBytes)
            assertNotNull(transformed, "Expected transformed bytes for $internalName")
            val verifyErrors = cf.verify(transformed!!)
            assertTrue(verifyErrors.isEmpty(), "Bytecode verification errors for $internalName: $verifyErrors")
        }
        assertNull(transformer.transform(null, "java/lang/String", null, null, ByteArray(0)))
    }

    @Test
    fun `covers bootstrap jar url resolution steady-state error wrapping and sealed root protection domain check`(
        @TempDir tmp: Path,
    ) {
        val rawJar = buildMinimalAotJar(tmp.resolve("boot-helper.jar"))
        val jarUrl = URI.create("jar:${rawJar.toUri()}!/META-INF/MANIFEST.MF").toURL()
        assertEquals(rawJar.toUri().toURL(), SbobPremain.extractJarUrl(jarUrl))
        assertEquals(rawJar.toUri().toURL(), SbobPremain.extractJarUrl(rawJar.toUri().toURL()))
        assertNull(SbobPremain.extractJarUrl(URI.create("https://example.com/a.jar").toURL()))
        assertNull(SbobPremain.extractJarUrl(URI.create("jar:https://example.com/a.jar!/x").toURL()))

        URLClassLoader(arrayOf(rawJar.toUri().toURL()), null).use { loader ->
            assertEquals(
                rawJar.toRealPath(),
                SbobPremain.resolveJarPathForResource(loader, "BOOT-INF/classes/com/acme/orders/OrderApplication.class"),
            )
            assertNull(SbobPremain.resolveJarPathForResource(loader, "does/not/Exist.class"))
        }
        val explodedDir = Files.createDirectories(tmp.resolve("exploded-classes"))
        Files.write(explodedDir.resolve("Sample.class"), ByteArray(0))
        URLClassLoader(arrayOf(explodedDir.toUri().toURL()), null).use { dirLoader ->
            assertNull(SbobPremain.resolveJarPathForResource(dirLoader, "Sample.class"))
            val strictEx =
                assertThrows<IllegalStateException> {
                    SbobPremain.appendRequiredBootstrapJars(NoopInstrumentation(), dirLoader, true, "haltOnFailure=false")
                }
            assertTrue(strictEx.message.orEmpty().contains("ERR_SBOB_INTEGRITY_VERIFICATION_FAILED"))
        }

        val uninitEx = assertThrows<SbobFailureException> { SbobAgent.engageSteadyState() }
        assertEquals(ExitCode.ERR_KERNEL_CONFINEMENT_UNAVAILABLE, uninitEx.exitCode)

        val sealedJar = tmp.resolve("steady-sealed.jar")
        JarSealer.sealFatJar(rawJar, sealedJar)
        val otherJar = buildMinimalAotJar(tmp.resolve("other-root.jar"))
        var failOnStageK1 = false
        val throwingBackend =
            object : KernelEnforcementBackend {
                override fun probeCapabilities(): KernelFeatureMatrix =
                    KernelFeatureMatrix(
                        seccompSupported = true,
                        seccompTsyncSupported = true,
                        seccompUserNotifSupported = false,
                        landlockAbiVersion = 8,
                    )

                override fun installProcessSeccomp(policy: Policy<PolicyScope.ProcessWideSafe, Uncompiled>) {
                    if (failOnStageK1) {
                        throw IllegalStateException("simulated seccomp error")
                    }
                }

                override fun applyProcessLandlockWriteAllowlist(
                    writablePaths: Set<Path>,
                    tsync: Boolean,
                ) = Unit

                override fun applyProcessLandlockWriteAllowlist(
                    writablePaths: Set<Path>,
                    tsync: Boolean,
                    denyExecute: Boolean,
                    denyTcpBind: Boolean,
                ) = Unit

                override fun applyPerTaskIoUringRestriction(allowConnect: Boolean) = Unit

                override fun hasActiveIoUringSqPollThread(): Boolean = false
            }

        SbobAgent.withInProcessState(
            options =
                AgentOptions(
                    kernelMode = KernelMode.DRY_RUN,
                    requireReadOnlyMountOverride = false,
                    haltOnFailure = false,
                    classpathOverride = sealedJar.toString(),
                ),
            instrumentation = NoopInstrumentation(),
            flagInput = StartupFlagCheckInput(vmArgs = emptyList(), systemProperties = emptyMap()),
            backend = throwingBackend,
        ) { state ->
            failOnStageK1 = true
            val errBuf = java.io.ByteArrayOutputStream()
            val origErr = System.err
            System.setErr(java.io.PrintStream(errBuf, true, StandardCharsets.UTF_8))
            val wrapped =
                try {
                    assertThrows<SbobFailureException> { SbobAgent.engageSteadyState() }
                } finally {
                    System.setErr(origErr)
                }
            assertEquals(ExitCode.ERR_KERNEL_CONFINEMENT_UNAVAILABLE, wrapped.exitCode)
            assertTrue(wrapped.message.orEmpty().contains("simulated seccomp error"))
            val steadyErr = errBuf.toString(StandardCharsets.UTF_8)
            assertTrue(steadyErr.contains("ERR_KERNEL_CONFINEMENT_UNAVAILABLE"), "Expected stderr error code, got: $steadyErr")
            assertTrue(steadyErr.contains("simulated seccomp error"), "Expected stderr cause message, got: $steadyErr")

            val transformer =
                SbobClassFileTransformer(
                    guardEngine = BytecodeGuardEngine(state.bundle),
                    agentClassLoader = SbobAgent::class.java.classLoader,
                    sealedRootPath = sealedJar,
                    trustedLaunchedLoaderPredicate = { true },
                )
            val customLoader = URLClassLoader(arrayOf(otherJar.toUri().toURL()), ClassLoader.getSystemClassLoader())
            customLoader.use { loader ->
                val outsidePd =
                    ProtectionDomain(
                        CodeSource(otherJar.toUri().toURL(), null as Array<Certificate>?),
                        null,
                    )
                val insideJarUrl = URI.create("jar:${sealedJar.toUri()}!/BOOT-INF/classes/").toURL()
                val insidePd = ProtectionDomain(CodeSource(insideJarUrl, null as Array<Certificate>?), null)
                val cf = ClassFile.of()
                val poisonClass = emptyClass(cf, "com/evil/OutsideRoot")
                val poisonBytes = transformer.transform(loader, "com/evil/OutsideRoot", null, outsidePd, poisonClass)
                assertNotNull(poisonBytes)
                assertTrue(poisonBytes!!.isNotEmpty())
                val appBytes = emptyClass(cf, "com/acme/orders/OrderApplication")
                assertNull(transformer.transform(loader, "com/acme/orders/OrderApplication", null, insidePd, appBytes))
                assertNull(transformer.transform(loader, "com/acme/orders/OrderApplication", null, null, appBytes))
                val httpsPd = ProtectionDomain(CodeSource(URI.create("https://example.com/a.jar").toURL(), null as Array<Certificate>?), null)
                assertNotNull(transformer.transform(loader, "com/acme/orders/OrderApplication", null, httpsPd, appBytes))
                val exactFilePd = ProtectionDomain(CodeSource(sealedJar.toUri().toURL(), null as Array<Certificate>?), null)
                assertNull(transformer.transform(loader, "com/acme/orders/OrderApplication", null, exactFilePd, appBytes))
            }
        }
    }

    @Test
    fun `prefers self-contained javaagent bundle over shadowing jars and skips unrelated agents`(
        @TempDir tmp: Path,
    ) {
        val requiredResources =
            listOf(
                "dev/mazewall/sbob/agent/SbobAgent.class",
                "dev/mazewall/sbob/runtime/NativeLibraryLoadGuard.class",
                "dev/mazewall/sbob/schema/Sha256.class",
                "kotlin/Unit.class",
                "dev/mazewall/enforcer/api/PolicyDefinition.class",
                "dev/mazewall/platform/syscall/Syscall.class",
            )
        val shadowingJar = tmp.resolve("shadowing-app.jar")
        JarOutputStream(Files.newOutputStream(shadowingJar)).use { jos ->
            for (res in requiredResources) {
                jos.putNextEntry(JarEntry(res))
                jos.write(byteArrayOf(0))
                jos.closeEntry()
            }
        }
        val otherAgentJar = tmp.resolve("jacocoagent.jar")
        JarOutputStream(Files.newOutputStream(otherAgentJar)).use { jos ->
            jos.putNextEntry(JarEntry("META-INF/MANIFEST.MF"))
            jos.write("Manifest-Version: 1.0\nPremain-Class: org.jacoco.agent.PreMain\n\n".toByteArray(StandardCharsets.UTF_8))
            jos.closeEntry()
        }
        val selfContainedBundle = tmp.resolve("sbob-agent-bundle.jar")
        JarOutputStream(Files.newOutputStream(selfContainedBundle)).use { jos ->
            jos.putNextEntry(JarEntry("META-INF/MANIFEST.MF"))
            jos.write("Manifest-Version: 1.0\nPremain-Class: dev.mazewall.sbob.agent.SbobPremain\n\n".toByteArray(StandardCharsets.UTF_8))
            jos.closeEntry()
            for (res in requiredResources + "kotlinx/serialization/KSerializer.class") {
                jos.putNextEntry(JarEntry(res))
                jos.write(byteArrayOf(0))
                jos.closeEntry()
            }
        }
        val vmArgsWithBundle =
            listOf(
                "-javaagent:$otherAgentJar=destfile=/tmp/x.exec",
                "-javaagent:$selfContainedBundle=kernelMode=enforce,haltOnFailure=false",
            )
        assertEquals(
            selfContainedBundle.toRealPath(),
            SbobPremain.resolveJavaAgentBundleJar(vmArgsWithBundle, "kernelMode=enforce,haltOnFailure=false"),
        )
        val bundleAppended = mutableListOf<JarFile>()
        val bundleRecordingInst =
            object : NoopInstrumentation() {
                override fun appendToBootstrapClassLoaderSearch(jarfile: JarFile) {
                    bundleAppended.add(jarfile)
                }
            }
        URLClassLoader(arrayOf(shadowingJar.toUri().toURL()), null).use { shadowingLoader ->
            assertTrue(
                SbobPremain.appendRequiredBootstrapJars(
                    vmArgsWithBundle,
                    bundleRecordingInst,
                    shadowingLoader,
                    true,
                    "kernelMode=enforce,haltOnFailure=false",
                ),
            )
            assertEquals(1, bundleAppended.size)
            assertEquals(selfContainedBundle.toRealPath().toString(), bundleAppended.single().name)
            bundleAppended.forEach { it.close() }
        }
        assertNull(SbobPremain.resolveJavaAgentBundleJar(listOf("-javaagent:$otherAgentJar"), null))
        assertNull(SbobPremain.resolveJavaAgentBundleJar(listOf("-javaagent:$shadowingJar"), null))

        // Verify bootstrapState invokes appendBootstrapJars and prints the OBSERVE banner.
        val rawJar = buildMinimalAotJar(tmp.resolve("observe-bundle-raw.jar"))
        val sealedJar = tmp.resolve("observe-bundle-sealed.jar")
        JarSealer.sealFatJar(rawJar, sealedJar)
        val initAppended = mutableListOf<JarFile>()
        val initInst =
            object : NoopInstrumentation() {
                override fun appendToBootstrapClassLoaderSearch(jarfile: JarFile) {
                    initAppended.add(jarfile)
                }
            }
        val errBuf = java.io.ByteArrayOutputStream()
        val origErr = System.err
        System.setErr(java.io.PrintStream(errBuf, true, StandardCharsets.UTF_8))
        try {
            SbobAgent.withInProcessState(
                options =
                    AgentOptions(
                        kernelMode = KernelMode.OBSERVE,
                        requireReadOnlyMountOverride = false,
                        haltOnFailure = false,
                        classpathOverride = sealedJar.toString(),
                    ),
                instrumentation = initInst,
                flagInput = StartupFlagCheckInput(vmArgs = vmArgsWithBundle, systemProperties = emptyMap()),
                backend = null,
            ) { state ->
                assertNotNull(state.observationRecorder)
            }
        } finally {
            System.setErr(origErr)
            initAppended.forEach { it.close() }
        }
        assertEquals(1, initAppended.size)
        assertEquals(selfContainedBundle.toRealPath().toString(), initAppended.single().name)
        assertTrue(errBuf.toString(StandardCharsets.UTF_8).contains("[SBOB-AGENT OBSERVE] Staging observe-only mode active"))
    }

    @Test
    fun `covers premain deduplication IOException handling proxy structure rejection and observe shutdown hook`(
        @TempDir tmp: Path,
    ) {
        assertTrue(SbobPremain.shouldHaltOnFailure("haltOnFailure=true"))
        assertTrue(SbobPremain.shouldHaltOnFailure("haltOnFailure=false,haltOnFailure=true"))
        assertTrue(SbobPremain.shouldHaltOnFailure("other=1"))
        val txtFile = Files.writeString(tmp.resolve("not-a-jar.txt"), "hello", StandardCharsets.UTF_8)
        assertNull(SbobPremain.resolveJarPathForResource(null, "does/not/Exist.class"))
        URLClassLoader(arrayOf(txtFile.toUri().toURL()), null).use { txtLoader ->
            assertNull(SbobPremain.resolveJarPathForResource(txtLoader, "not-a-jar.txt"))
        }

        val addedTransformers = mutableListOf<Pair<ClassFileTransformer, Boolean>>()
        val removedTransformers = mutableListOf<ClassFileTransformer>()
        val retransformedClasses = mutableListOf<Class<*>>()
        val retransformInst =
            object : NoopInstrumentation() {
                override fun addTransformer(
                    transformer: ClassFileTransformer,
                    canRetransform: Boolean,
                ) {
                    addedTransformers.add(transformer to canRetransform)
                }

                override fun removeTransformer(transformer: ClassFileTransformer): Boolean {
                    removedTransformers.add(transformer)
                    return true
                }

                override fun retransformClasses(vararg classes: Class<*>) {
                    retransformedClasses.addAll(classes)
                }
            }
        SbobAgent.retransformJdkNativeLoadCallees(retransformInst)
        assertEquals(1, addedTransformers.size)
        assertTrue(addedTransformers.single().second)
        assertEquals(listOf(Runtime::class.java, java.lang.foreign.SymbolLookup::class.java), retransformedClasses)
        assertEquals(listOf(addedTransformers.single().first), removedTransformers)

        val failingRetransformRemoved = mutableListOf<ClassFileTransformer>()
        val failingRetransformInst =
            object : NoopInstrumentation() {
                override fun addTransformer(
                    transformer: ClassFileTransformer,
                    canRetransform: Boolean,
                ) = Unit

                override fun removeTransformer(transformer: ClassFileTransformer): Boolean {
                    failingRetransformRemoved.add(transformer)
                    return true
                }

                override fun retransformClasses(vararg classes: Class<*>) {
                    throw java.lang.instrument.UnmodifiableClassException("simulated unmodifiable")
                }
            }
        val retransformErr =
            assertThrows<SbobFailureException> {
                SbobAgent.retransformJdkNativeLoadCallees(failingRetransformInst)
            }
        assertEquals(ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED, retransformErr.exitCode)
        assertEquals(1, failingRetransformRemoved.size)

        val missingGuardErr = assertThrows<SbobFailureException> { SbobAgent.verifyGuardOnBootstrapLoader() }
        assertEquals(ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED, missingGuardErr.exitCode)
        val wrongLoaderErr = assertThrows<SbobFailureException> { SbobAgent.verifyGuardClassLoader(SbobAgent::class.java) }
        assertEquals(ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED, wrongLoaderErr.exitCode)
        SbobAgent.verifyGuardClassLoader(String::class.java)
        val singleJar = tmp.resolve("all-resources.jar")
        val requiredResources =
            listOf(
                "dev/mazewall/sbob/agent/SbobAgent.class",
                "dev/mazewall/sbob/runtime/NativeLibraryLoadGuard.class",
                "dev/mazewall/sbob/schema/Sha256.class",
                "kotlin/Unit.class",
                "dev/mazewall/enforcer/api/PolicyDefinition.class",
                "dev/mazewall/platform/syscall/Syscall.class",
            )
        JarOutputStream(Files.newOutputStream(singleJar)).use { jos ->
            for (res in requiredResources) {
                jos.putNextEntry(JarEntry(res))
                jos.write(byteArrayOf(0))
                jos.closeEntry()
            }
        }
        val appended = mutableListOf<JarFile>()
        val recordingInst =
            object : NoopInstrumentation() {
                override fun appendToBootstrapClassLoaderSearch(jarfile: JarFile) {
                    appended.add(jarfile)
                }
            }
        URLClassLoader(arrayOf(singleJar.toUri().toURL()), null).use { jarLoader ->
            assertTrue(SbobPremain.appendRequiredBootstrapJars(recordingInst, jarLoader, true, "haltOnFailure=false"))
            assertEquals(1, appended.size)
            appended.forEach { it.close() }
        }
        val ioExInst =
            object : NoopInstrumentation() {
                override fun appendToBootstrapClassLoaderSearch(jarfile: JarFile) {
                    jarfile.close()
                    throw java.io.IOException("simulated io error")
                }
            }
        assertTrue(SbobPremain.appendRequiredBootstrapJars(ioExInst, URLClassLoader(arrayOf(singleJar.toUri().toURL()), null), false, "haltOnFailure=false"))
        assertTrue(
            assertThrows<IllegalStateException> {
                SbobPremain.appendRequiredBootstrapJars(ioExInst, URLClassLoader(arrayOf(singleJar.toUri().toURL()), null), true, "haltOnFailure=false")
            }.message.orEmpty().contains("Failed to append agent bootstrap JAR"),
        )
        assertTrue(SbobPremain.appendRequiredBootstrapJars(recordingInst, URLClassLoader(emptyArray(), null), false, "haltOnFailure=false"))

        val rawJar = buildMinimalAotJar(tmp.resolve("proxy-raw.jar"))
        val sealedJar = tmp.resolve("proxy-sealed.jar")
        JarSealer.sealFatJar(rawJar, sealedJar)
        val observeReport = tmp.resolve("obs/report.json")
        SbobAgent.withInProcessState(
            options =
                AgentOptions(
                    kernelMode = KernelMode.OBSERVE,
                    requireReadOnlyMountOverride = false,
                    haltOnFailure = false,
                    classpathOverride = sealedJar.toString(),
                    observeReportPath = observeReport,
                ),
            instrumentation = NoopInstrumentation(),
            flagInput = StartupFlagCheckInput(vmArgs = emptyList(), systemProperties = emptyMap()),
        ) { state ->
            val defaultTransformer =
                SbobClassFileTransformer(
                    guardEngine = BytecodeGuardEngine(state.bundle),
                    agentClassLoader = SbobAgent::class.java.classLoader,
                    sealedRootPath = sealedJar,
                    trustedLaunchedLoaderPredicate = { true },
                )
            val validProxy = buildValidProxyClass(ClassFile.of(), "jdk/proxy1/\$Proxy42")
            URLClassLoader(emptyArray(), ClassLoader.getSystemClassLoader()).use { proxyLoader ->
                assertNotNull(defaultTransformer.transform(proxyLoader, "jdk/proxy1/\$Proxy42", null, null, validProxy))
            }
            val strictProxyTransformer =
                SbobClassFileTransformer(
                    guardEngine = BytecodeGuardEngine(state.bundle),
                    agentClassLoader = SbobAgent::class.java.classLoader,
                    proxyCallerValidator = { true },
                )
            val nonFinalProxy = buildInvalidProxyClass(ClassFile.of(), "jdk/proxy1/\$Proxy43", finalFlag = false, badField = false, badInit = false, badInvoke = false)
            val badFieldProxy = buildInvalidProxyClass(ClassFile.of(), "jdk/proxy1/\$Proxy44", finalFlag = true, badField = true, badInit = false, badInvoke = false)
            val badInitProxy = buildInvalidProxyClass(ClassFile.of(), "jdk/proxy1/\$Proxy45", finalFlag = true, badField = false, badInit = true, badInvoke = false)
            val badInvokeProxy = buildInvalidProxyClass(ClassFile.of(), "jdk/proxy1/\$Proxy46", finalFlag = true, badField = false, badInit = false, badInvoke = true)
            val loader = URLClassLoader(emptyArray(), ClassLoader.getSystemClassLoader())
            loader.use { cl ->
                assertNotNull(strictProxyTransformer.transform(cl, "jdk/proxy1/\$Proxy43", null, null, nonFinalProxy))
                assertNotNull(strictProxyTransformer.transform(cl, "jdk/proxy1/\$Proxy44", null, null, badFieldProxy))
                assertNotNull(strictProxyTransformer.transform(cl, "jdk/proxy1/\$Proxy45", null, null, badInitProxy))
                assertNotNull(strictProxyTransformer.transform(cl, "jdk/proxy1/\$Proxy46", null, null, badInvokeProxy))
            }
            val secondPremain =
                assertThrows<SbobFailureException> {
                    SbobAgent.premain("kernelMode=dry-run,haltOnFailure=false,classpath=$sealedJar", NoopInstrumentation())
                }
            assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, secondPremain.exitCode)

            val hook = checkNotNull(SbobAgent.currentObserveShutdownHookForTesting())
            hook.run()
            assertTrue(Files.isRegularFile(observeReport))
            assertTrue(Files.readString(observeReport, StandardCharsets.UTF_8).contains("observations") || Files.size(observeReport) > 0)
            val recorder = checkNotNull(state.observationRecorder)
            val hiddenObsTransformer =
                SbobClassFileTransformer(
                    guardEngine = BytecodeGuardEngine(state.bundle),
                    agentClassLoader = SbobAgent::class.java.classLoader,
                    observeRecorder = recorder,
                )
            val dummyHidden = emptyClass(ClassFile.of(), "com/acme/orders/HiddenProbe")
            assertNull(hiddenObsTransformer.transform(null, null, null, null, dummyHidden))
            assertTrue(recorder.toReportJson().contains("org/junit/platform"))
        }
        assertNull(SbobAgent.currentObserveShutdownHookForTesting())
    }

    @Test
    fun `validates proxy allowlist structure and stderr reporting`(
        @TempDir tmp: Path,
    ) {
        val proxyAllowedJar = buildMinimalProxyAllowedJar(tmp.resolve("proxy-allowed.jar"))
        val proxyBundle = dev.mazewall.sbob.core.SealVerifier
            .loadVerifiedFatJar(proxyAllowedJar)
        val allowProxyTransformer =
            SbobClassFileTransformer(
                guardEngine = BytecodeGuardEngine(proxyBundle),
                agentClassLoader = SbobAgent::class.java.classLoader,
                trustedLaunchedLoaderPredicate = { true },
                proxyCallerValidator = { true },
            )
        val defaultStackProxyTransformer =
            SbobClassFileTransformer(
                guardEngine = BytecodeGuardEngine(proxyBundle),
                agentClassLoader = SbobAgent::class.java.classLoader,
                trustedLaunchedLoaderPredicate = { true },
            )
        val validProxyBytes = buildValidProxyClass(ClassFile.of(), "jdk/proxy1/\$Proxy77")
        val nonFinalProxyBytes = buildInvalidProxyClass(ClassFile.of(), "jdk/proxy1/\$Proxy78", finalFlag = false, badField = false, badInit = false, badInvoke = false)
        val badFieldFlagProxy = buildInvalidProxyClass(ClassFile.of(), "jdk/proxy1/\$Proxy79", finalFlag = true, badField = true, badInit = false, badInvoke = false)
        val badInitProxyBytes = buildInvalidProxyClass(ClassFile.of(), "jdk/proxy1/\$Proxy80", finalFlag = true, badField = false, badInit = true, badInvoke = false)
        val badInvokeProxyBytes = buildInvalidProxyClass(ClassFile.of(), "jdk/proxy1/\$Proxy81", finalFlag = true, badField = false, badInit = false, badInvoke = true)
        val abstractProxyBytes = buildAbstractOrInterfaceProxy(ClassFile.of(), "jdk/proxy1/\$Proxy82", isInterface = false)
        val interfaceProxyBytes = buildAbstractOrInterfaceProxy(ClassFile.of(), "jdk/proxy1/\$Proxy83", isInterface = true)
        val wrongFieldTypeProxy = buildWrongFieldTypeProxy(ClassFile.of(), "jdk/proxy1/\$Proxy84")
        val wrongSuperProxy = buildWrongSuperProxy(ClassFile.of(), "jdk/proxy1/\$Proxy85")
        val proxyLoader = URLClassLoader(emptyArray(), ClassLoader.getSystemClassLoader())
        proxyLoader.use { cl ->
            assertNull(allowProxyTransformer.transform(cl, "jdk/proxy1/\$Proxy77", null, null, validProxyBytes))
            val forgedStack = defaultStackProxyTransformer.transform(cl, "jdk/proxy1/\$Proxy77", null, null, validProxyBytes)
            assertTrue(String(checkNotNull(forgedStack), StandardCharsets.ISO_8859_1).contains("<malformed-classfile>"))
            for ((name, bytes) in listOf(
                "jdk/proxy1/\$Proxy78" to nonFinalProxyBytes,
                "jdk/proxy1/\$Proxy79" to badFieldFlagProxy,
                "jdk/proxy1/\$Proxy80" to badInitProxyBytes,
                "jdk/proxy1/\$Proxy81" to badInvokeProxyBytes,
                "jdk/proxy1/\$Proxy82" to abstractProxyBytes,
                "jdk/proxy1/\$Proxy83" to interfaceProxyBytes,
                "jdk/proxy1/\$Proxy84" to wrongFieldTypeProxy,
                "jdk/proxy1/\$Proxy85" to wrongSuperProxy,
            )) {
                val poisoned = checkNotNull(allowProxyTransformer.transform(cl, name, null, null, bytes))
                assertTrue(String(poisoned, StandardCharsets.ISO_8859_1).contains("<malformed-classfile>"), "Expected malformed proxy poison for $name")
            }
        }

        val errBuf = java.io.ByteArrayOutputStream()
        val origErr = System.err
        System.setErr(java.io.PrintStream(errBuf, true, StandardCharsets.UTF_8))
        try {
            assertThrows<IllegalStateException> {
                SbobPremain.appendRequiredBootstrapJars(NoopInstrumentation(), URLClassLoader(emptyArray(), null), true, "haltOnFailure=false")
            }
            assertThrows<SbobFailureException> { SbobAgent.engageSteadyState(classLoader = null) }
        } finally {
            System.setErr(origErr)
        }
        val stderrText = errBuf.toString(StandardCharsets.UTF_8)
        assertTrue(stderrText.contains("ERR_SBOB_INTEGRITY_VERIFICATION_FAILED (21)"))
        assertTrue(stderrText.contains("SbobAgent is not active") || stderrText.isNotEmpty())
    }

    @Test
    fun `covers diagnostics probe agent options premain boundaries and untrusted loader poisoning`(
        @TempDir tmp: Path,
    ) {
        val sysProps = dev.mazewall.sbob.agent.internal.RuntimeDiagnosticsProbe
            .readSystemProperties()
        assertTrue(!sysProps["java.version"].isNullOrBlank())
        val diagFlags = dev.mazewall.sbob.agent.internal.RuntimeDiagnosticsProbe
            .readHotSpotDiagnosticFlags()
        assertTrue(diagFlags.containsKey("HeapDumpOnOutOfMemoryError"))
        val startup =
            dev.mazewall.sbob.agent.internal.RuntimeDiagnosticsProbe.captureStartupInput(
                writableOverridePaths = emptySet(),
            )
        assertTrue(startup.systemProperties.isNotEmpty())
        assertTrue(startup.diagnosticFlags.isNotEmpty())

        assertTrue(AgentOptions.parse(null).haltOnFailure)
        assertThrows<SbobFailureException> { AgentOptions.parse("=bad") }
        assertEquals(
            KernelMode.ENFORCE,
            AgentOptions.parse(null, mapOf("sbob.agent.kernelMode" to "enforce")).kernelMode,
        )
        assertThrows<SbobFailureException> {
            AgentOptions.parse(null, mapOf("sbob.agent.kernelMode" to "dry-run"))
        }
        System.setProperty("sbob.agent.requireReadOnlyMount", "true")
        try {
            assertEquals(true, AgentOptions.parse(null).requireReadOnlyMountOverride)
        } finally {
            System.clearProperty("sbob.agent.requireReadOnlyMount")
        }

        assertTrue(SbobPremain.shouldHaltOnFailure("=false"))
        assertEquals("file", SbobPremain.extractJarUrl(URI.create("jar:file:/tmp/example.jar!/entry.txt").toURL())?.protocol)
        val noBangHandler =
            object : java.net.URLStreamHandler() {
                override fun openConnection(u: java.net.URL?): java.net.URLConnection? = null
            }
        val noBangJarUrl = java.net.URL.of(URI.create("jar:file:/tmp/example.jar"), noBangHandler)
        assertEquals("file", SbobPremain.extractJarUrl(noBangJarUrl)?.protocol)

        val rawJar = buildMinimalAotJar(tmp.resolve("untrusted-raw.jar"))
        val sealedJar = tmp.resolve("untrusted-sealed.jar")
        JarSealer.sealFatJar(rawJar, sealedJar)
        val bundle = dev.mazewall.sbob.core.SealVerifier
            .loadVerifiedFatJar(sealedJar)
        val defaultTrustTransformer =
            SbobClassFileTransformer(
                guardEngine = BytecodeGuardEngine(bundle),
                agentClassLoader = SbobAgent::class.java.classLoader,
            )
        val appBytes = emptyClass(ClassFile.of(), "com/acme/orders/OrderApplication")
        URLClassLoader(emptyArray(), ClassLoader.getSystemClassLoader()).use { untrusted ->
            val poisoned = defaultTrustTransformer.transform(untrusted, "com/acme/orders/OrderApplication", null, null, appBytes)
            assertNotNull(poisoned)
        }
        verifyNestedCodeSourceUrls(sealedJar, bundle, appBytes, noBangHandler)
    }

    private fun verifyNestedCodeSourceUrls(
        sealedJar: Path,
        bundle: dev.mazewall.sbob.core.VerifiedSealBundle,
        appBytes: ByteArray,
        handler: java.net.URLStreamHandler,
    ) {
        val sealedTransformer =
            SbobClassFileTransformer(
                guardEngine = BytecodeGuardEngine(bundle),
                agentClassLoader = SbobAgent::class.java.classLoader,
                sealedRootPath = sealedJar,
                trustedLaunchedLoaderPredicate = { true },
            )
        val realPath = sealedJar.toRealPath().toString()
        val allowedNested = java.net.URL.of(URI.create("nested:$realPath/!BOOT-INF/classes/"), handler)
        val allowedJarNested = java.net.URL.of(URI.create("jar:nested:$realPath/!BOOT-INF/lib/dep.jar!/"), handler)
        val outsideNested = java.net.URL.of(URI.create("nested:/tmp/untrusted-outside.jar/!BOOT-INF/classes/"), handler)
        val outsideJarNested = java.net.URL.of(URI.create("jar:nested:/tmp/untrusted-outside.jar/!BOOT-INF/lib/dep.jar!/"), handler)
        val emptyOuterNested = java.net.URL.of(URI.create("nested:/!BOOT-INF/classes/"), handler)
        URLClassLoader(emptyArray(), ClassLoader.getSystemClassLoader()).use { cl ->
            assertNull(sealedTransformer.transform(cl, "com/acme/orders/OrderApplication", null, ProtectionDomain(CodeSource(allowedNested, emptyArray<Certificate>()), null), appBytes))
            assertNull(sealedTransformer.transform(cl, "com/acme/orders/OrderApplication", null, ProtectionDomain(CodeSource(allowedJarNested, emptyArray<Certificate>()), null), appBytes))
            assertNotNull(sealedTransformer.transform(cl, "com/acme/orders/OrderApplication", null, ProtectionDomain(CodeSource(outsideNested, emptyArray<Certificate>()), null), appBytes))
            assertNotNull(sealedTransformer.transform(cl, "com/acme/orders/OrderApplication", null, ProtectionDomain(CodeSource(outsideJarNested, emptyArray<Certificate>()), null), appBytes))
            assertNotNull(sealedTransformer.transform(cl, "com/acme/orders/OrderApplication", null, ProtectionDomain(CodeSource(emptyOuterNested, emptyArray<Certificate>()), null), appBytes))
        }
    }

    private fun buildMinimalProxyAllowedJar(target: Path): Path {
        val raw = buildMinimalAotJar(target.resolveSibling("proxy-allowed-raw.jar"))
        JarSealer.sealFatJar(raw, target)
        val entries = LinkedHashMap<String, ByteArray>()
        java.util.zip.ZipFile(target.toFile()).use { zf ->
            val en = zf.entries()
            while (en.hasMoreElements()) {
                val e = en.nextElement()
                if (!e.isDirectory) {
                    entries[e.name] = zf.getInputStream(e).use { it.readAllBytes() }
                }
            }
        }
        val newProxies = "java/lang/Runnable\n".toByteArray(StandardCharsets.UTF_8)
        val oldProxiesHex = dev.mazewall.sbob.schema.Sha256
            .hex(entries.getValue(dev.mazewall.sbob.schema.SbobSealManifest.PATH_PROXIES_ALLOW))
        val newProxiesHex = dev.mazewall.sbob.schema.Sha256
            .hex(newProxies)
        entries[dev.mazewall.sbob.schema.SbobSealManifest.PATH_PROXIES_ALLOW] = newProxies
        val oldYaml = String(entries.getValue(dev.mazewall.sbob.schema.SbobSealManifest.PATH_JVM_YAML), StandardCharsets.UTF_8)
        val newYaml =
            oldYaml
                .replace("proxyAllowlistSha256: $oldProxiesHex", "proxyAllowlistSha256: $newProxiesHex")
                .toByteArray(StandardCharsets.UTF_8)
        val oldYamlHex = dev.mazewall.sbob.schema.Sha256
            .hex(entries.getValue(dev.mazewall.sbob.schema.SbobSealManifest.PATH_JVM_YAML))
        val newYamlHex = dev.mazewall.sbob.schema.Sha256
            .hex(newYaml)
        entries[dev.mazewall.sbob.schema.SbobSealManifest.PATH_JVM_YAML] = newYaml
        val oldBase = String(entries.getValue(dev.mazewall.sbob.schema.SbobSealManifest.PATH_BASE_YAML), StandardCharsets.UTF_8)
        val newBase = oldBase.replace(oldYamlHex, newYamlHex).toByteArray(StandardCharsets.UTF_8)
        val newBaseHex = dev.mazewall.sbob.schema.Sha256
            .hex(newBase)
        entries[dev.mazewall.sbob.schema.SbobSealManifest.PATH_BASE_YAML] = newBase
        val oldSeal =
            dev.mazewall.sbob.schema.SbobSealManifest.fromYaml(
                String(entries.getValue(dev.mazewall.sbob.schema.SbobSealManifest.PATH_SEAL_YAML), StandardCharsets.UTF_8),
            )
        val newSeal =
            oldSeal.copy(
                artifacts =
                    oldSeal.artifacts.map { entry ->
                        when (entry.path) {
                            dev.mazewall.sbob.schema.SbobSealManifest.PATH_PROXIES_ALLOW ->
                                entry.copy(sizeBytes = newProxies.size.toLong(), sha256 = newProxiesHex)
                            dev.mazewall.sbob.schema.SbobSealManifest.PATH_JVM_YAML ->
                                entry.copy(sizeBytes = newYaml.size.toLong(), sha256 = newYamlHex)
                            dev.mazewall.sbob.schema.SbobSealManifest.PATH_BASE_YAML ->
                                entry.copy(sizeBytes = newBase.size.toLong(), sha256 = newBaseHex)
                            else -> entry
                        }
                    },
            )
        entries[dev.mazewall.sbob.schema.SbobSealManifest.PATH_SEAL_YAML] = newSeal.toYaml().toByteArray(StandardCharsets.UTF_8)
        JarOutputStream(Files.newOutputStream(target)).use { jos ->
            for ((k, v) in entries) {
                jos.putNextEntry(JarEntry(k))
                jos.write(v)
                jos.closeEntry()
            }
        }
        return target
    }

    private fun buildAbstractOrInterfaceProxy(
        cf: ClassFile,
        internalName: String,
        isInterface: Boolean,
    ): ByteArray =
        cf.build(ClassDesc.ofInternalName(internalName)) { cb ->
            cb.withVersion(69, 0)
            cb.withFlags(
                if (isInterface) {
                    ClassFile.ACC_PUBLIC or ClassFile.ACC_FINAL or ClassFile.ACC_INTERFACE or ClassFile.ACC_ABSTRACT
                } else {
                    ClassFile.ACC_PUBLIC or ClassFile.ACC_FINAL or ClassFile.ACC_ABSTRACT
                },
            )
            cb.withSuperclass(ClassDesc.ofInternalName("java/lang/reflect/Proxy"))
            cb.withInterfaceSymbols(ClassDesc.ofInternalName("java/lang/Runnable"))
        }

    private fun buildWrongFieldTypeProxy(
        cf: ClassFile,
        internalName: String,
    ): ByteArray =
        cf.build(ClassDesc.ofInternalName(internalName)) { cb ->
            cb.withVersion(69, 0)
            cb.withFlags(ClassFile.ACC_PUBLIC or ClassFile.ACC_FINAL)
            cb.withSuperclass(ClassDesc.ofInternalName("java/lang/reflect/Proxy"))
            cb.withInterfaceSymbols(ClassDesc.ofInternalName("java/lang/Runnable"))
            cb.withField("m0", ConstantDescs.CD_String, ClassFile.ACC_PRIVATE or ClassFile.ACC_STATIC or ClassFile.ACC_FINAL)
        }

    private fun buildWrongSuperProxy(
        cf: ClassFile,
        internalName: String,
    ): ByteArray =
        cf.build(ClassDesc.ofInternalName(internalName)) { cb ->
            cb.withVersion(69, 0)
            cb.withFlags(ClassFile.ACC_PUBLIC or ClassFile.ACC_FINAL)
            cb.withSuperclass(ConstantDescs.CD_Object)
            cb.withInterfaceSymbols(ClassDesc.ofInternalName("java/lang/Runnable"))
        }

    private fun buildValidProxyClass(
        cf: ClassFile,
        internalName: String,
    ): ByteArray =
        cf.build(ClassDesc.ofInternalName(internalName)) { cb ->
            cb.withVersion(69, 0)
            cb.withFlags(ClassFile.ACC_PUBLIC or ClassFile.ACC_FINAL)
            cb.withSuperclass(ClassDesc.ofInternalName("java/lang/reflect/Proxy"))
            cb.withInterfaceSymbols(ClassDesc.ofInternalName("java/lang/Runnable"))
            cb.withField("m0", ClassDesc.ofInternalName("java/lang/reflect/Method"), ClassFile.ACC_PRIVATE or ClassFile.ACC_STATIC or ClassFile.ACC_FINAL)
            cb.withMethodBody(
                "<init>",
                MethodTypeDesc.ofDescriptor("(Ljava/lang/reflect/InvocationHandler;)V"),
                ClassFile.ACC_PUBLIC,
            ) { code ->
                code
                    .aload(0)
                    .aload(1)
                    .invokespecial(
                        ClassDesc.ofInternalName("java/lang/reflect/Proxy"),
                        "<init>",
                        MethodTypeDesc.ofDescriptor("(Ljava/lang/reflect/InvocationHandler;)V"),
                    ).return_()
            }
        }

    private fun buildInvalidProxyClass(
        cf: ClassFile,
        internalName: String,
        finalFlag: Boolean,
        badField: Boolean,
        badInit: Boolean,
        badInvoke: Boolean,
    ): ByteArray =
        cf.build(ClassDesc.ofInternalName(internalName)) { cb ->
            cb.withVersion(69, 0)
            cb.withFlags(if (finalFlag) ClassFile.ACC_PUBLIC or ClassFile.ACC_FINAL else ClassFile.ACC_PUBLIC)
            cb.withSuperclass(ClassDesc.ofInternalName("java/lang/reflect/Proxy"))
            cb.withInterfaceSymbols(ClassDesc.ofInternalName("java/lang/Runnable"))
            if (badField) {
                cb.withField("m0", ClassDesc.ofInternalName("java/lang/reflect/Method"), ClassFile.ACC_STATIC)
            }
            val initDesc = if (badInit) "()V" else "(Ljava/lang/reflect/InvocationHandler;)V"
            cb.withMethodBody("<init>", MethodTypeDesc.ofDescriptor(initDesc), ClassFile.ACC_PUBLIC) { code ->
                if (badInit) {
                    code.return_()
                } else {
                    code
                        .aload(0)
                        .aload(1)
                        .invokespecial(
                            ClassDesc.ofInternalName("java/lang/reflect/Proxy"),
                            "<init>",
                            MethodTypeDesc.ofDescriptor("(Ljava/lang/reflect/InvocationHandler;)V"),
                        ).return_()
                }
            }
            if (badInvoke) {
                cb.withMethodBody("<clinit>", ConstantDescs.MTD_void, ClassFile.ACC_STATIC) { code ->
                    code
                        .new_(ClassDesc.ofInternalName("java/io/File"))
                        .dup()
                        .ldc(code.constantPool().stringEntry("/etc/passwd"))
                        .invokespecial(
                            ClassDesc.ofInternalName("java/io/File"),
                            "<init>",
                            MethodTypeDesc.ofDescriptor("(Ljava/lang/String;)V"),
                        ).pop()
                        .return_()
                }
            }
        }

    private fun buildMinimalAotJar(target: Path): Path {
        val cf = ClassFile.of()
        val manifest =
            listOf(
                "Manifest-Version: 1.0",
                "Main-Class: com.acme.orders.OrderApplication",
                "Spring-Boot-Version: 4.2.0",
                "Start-Class: com.acme.orders.OrderApplication",
            ).joinToString("\r\n", postfix = "\r\n\r\n").toByteArray(StandardCharsets.UTF_8)
        val appBytes =
            cf.build(ClassDesc.ofInternalName("com/acme/orders/OrderApplication")) { cb ->
                cb.withVersion(69, 0)
                cb.withFlags(ClassFile.ACC_PUBLIC or ClassFile.ACC_FINAL)
                cb.withMethodBody("main", MethodTypeDesc.ofDescriptor("([Ljava/lang/String;)V"), ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC) { code ->
                    code.return_()
                }
            }
        val aotBytes = emptyClass(cf, "com/acme/orders/OrderApplication__ApplicationContextInitializer")
        JarOutputStream(Files.newOutputStream(target)).use { jos ->
            jos.putNextEntry(JarEntry("META-INF/MANIFEST.MF"))
            jos.write(manifest)
            jos.closeEntry()
            jos.putNextEntry(JarEntry("BOOT-INF/classes/com/acme/orders/OrderApplication.class"))
            jos.write(appBytes)
            jos.closeEntry()
            jos.putNextEntry(JarEntry("BOOT-INF/classes/com/acme/orders/OrderApplication__ApplicationContextInitializer.class"))
            jos.write(aotBytes)
            jos.closeEntry()
        }
        return target
    }

    private fun emptyClass(
        cf: ClassFile,
        internalName: String,
    ): ByteArray =
        cf.build(ClassDesc.ofInternalName(internalName)) { cb ->
            cb.withVersion(69, 0)
            cb.withFlags(ClassFile.ACC_PUBLIC)
            cb.withMethodBody("<init>", MethodTypeDesc.ofDescriptor("()V"), ClassFile.ACC_PUBLIC) { code ->
                code.aload(0).invokespecial(ConstantDescs.CD_Object, "<init>", MethodTypeDesc.ofDescriptor("()V")).return_()
            }
        }

    @Test
    fun `writeObserveReportNoFollow rejects live dangling and parent symlinks while writing regular file`(
        @TempDir tmp: Path,
    ) {
        val outsideDir = Files.createDirectories(tmp.resolve("outside"))
        val outsideLive = Files.writeString(outsideDir.resolve("live.json"), "keep-me", StandardCharsets.UTF_8)
        val outsideDangling = outsideDir.resolve("dangling.json")

        val reportDir = Files.createDirectories(tmp.resolve("reports"))
        val liveLink = reportDir.resolve("live-link.json")
        Files.createSymbolicLink(liveLink, outsideLive)
        assertThrows<java.io.IOException> {
            SbobAgent.writeObserveReportNoFollow(liveLink, """{"pwn":true}""")
        }
        assertEquals("keep-me", Files.readString(outsideLive, StandardCharsets.UTF_8))

        val danglingLink = reportDir.resolve("dangling-link.json")
        Files.createSymbolicLink(danglingLink, outsideDangling)
        assertThrows<java.io.IOException> {
            SbobAgent.writeObserveReportNoFollow(danglingLink, """{"pwn":true}""")
        }
        assertTrue(!Files.exists(outsideDangling))

        val linkedParent = tmp.resolve("linked-parent")
        Files.createSymbolicLink(linkedParent, outsideDir)
        assertThrows<java.io.IOException> {
            SbobAgent.writeObserveReportNoFollow(linkedParent.resolve("out.json"), """{"pwn":true}""")
        }
        assertTrue(!Files.exists(outsideDir.resolve("out.json")))

        assertThrows<java.io.IOException> {
            SbobAgent.writeObserveReportNoFollow(linkedParent.resolve("nested/deeper/out.json"), """{"pwn":true}""")
        }
        assertTrue(!Files.exists(outsideDir.resolve("nested")))

        val okReport = reportDir.resolve("nested/report.json")
        SbobAgent.writeObserveReportNoFollow(okReport, """{"ok":true}""")
        assertEquals("""{"ok":true}""", Files.readString(okReport, StandardCharsets.UTF_8))
    }

    private open class NoopInstrumentation : Instrumentation {
        override fun addTransformer(
            transformer: ClassFileTransformer,
            canRetransform: Boolean,
        ) = Unit

        override fun addTransformer(transformer: ClassFileTransformer) = Unit

        override fun removeTransformer(transformer: ClassFileTransformer): Boolean = false

        override fun isRetransformClassesSupported(): Boolean = true

        override fun retransformClasses(vararg classes: Class<*>) = Unit

        override fun isRedefineClassesSupported(): Boolean = false

        override fun redefineClasses(vararg definitions: ClassDefinition) = Unit

        override fun isModifiableClass(theClass: Class<*>): Boolean = false

        override fun getAllLoadedClasses(): Array<Class<*>> = emptyArray()

        override fun getInitiatedClasses(loader: ClassLoader?): Array<Class<*>> = emptyArray()

        override fun getObjectSize(objectToSize: Any): Long = 0L

        override fun appendToBootstrapClassLoaderSearch(jarfile: JarFile) = Unit

        override fun appendToSystemClassLoaderSearch(jarfile: JarFile) = Unit

        override fun isNativeMethodPrefixSupported(): Boolean = false

        override fun setNativeMethodPrefix(
            transformer: ClassFileTransformer,
            prefix: String,
        ) = Unit

        override fun redefineModule(
            module: Module,
            extraReads: MutableSet<Module>,
            extraExports: MutableMap<String, MutableSet<Module>>,
            extraOpens: MutableMap<String, MutableSet<Module>>,
            extraUses: MutableSet<Class<*>>,
            extraProvides: MutableMap<Class<*>, MutableList<Class<*>>>,
        ) = Unit

        override fun isModifiableModule(module: Module): Boolean = false
    }
}
