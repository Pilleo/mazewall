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

        val propDefaults = AgentOptions.parse(null, mapOf("sbob.agent.kernelMode" to "enforce"))
        assertEquals(KernelMode.ENFORCE, propDefaults.kernelMode)

        val propRoTrue = AgentOptions.parse(null, mapOf("sbob.agent.requireReadOnlyMount" to "true"))
        assertEquals(true, propRoTrue.requireReadOnlyMountOverride)

        for (badProps in listOf(
            mapOf("sbob.agent.kernelMode" to "dry-run"),
            mapOf("sbob.agent.kernelMode" to "observe"),
            mapOf("sbob.agent.requireReadOnlyMount" to "false"),
            mapOf("sbob.agent.writablePaths" to "/tmp"),
            mapOf("sbob.agent.observeReport" to "/tmp/sbob-observe.json"),
        )) {
            val ex = assertThrows<SbobFailureException> { AgentOptions.parse(null, badProps) }
            assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, ex.exitCode)
        }

        val observeParsed =
            AgentOptions.parse(
                agentArgs = "kernelMode=observe,observeReport=/tmp/sbob-observe.json",
                systemProperties = emptyMap(),
            )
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
            val ex = assertThrows<SbobFailureException> { AgentOptions.parse(bad, emptyMap()) }
            assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, ex.exitCode)
        }
    }

    @Test
    fun `records missing classes proxies hidden classes and violations without poisoning in observe mode`(
        @TempDir tmp: Path,
    ) {
        val rawJar = buildMinimalAotJar(tmp.resolve("obs-raw.jar"))
        val sealedJar = tmp.resolve("obs-sealed.jar")
        JarSealer.sealFatJar(rawJar, sealedJar)

        val inst = FakeInstrumentation()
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
                backend = FakeBackend(),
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

        assertNull(
            transformer.transform(
                null,
                launchedLoader,
                "com/evil/MissingClass",
                null,
                null,
                emptyClass(ClassFile.of(), "com/evil/MissingClass"),
            ),
        )
        assertNull(
            transformer.transform(
                launchedLoader,
                "com/acme/orders/OrderApplication",
                String::class.java,
                null,
                ByteArray(8),
            ),
        )
        val proxyBytes =
            ClassFile.of().build(ClassDesc.ofInternalName("jdk/proxy1/\$Proxy99")) { cb ->
                cb.withVersion(69, 0)
                cb.withFlags(ClassFile.ACC_PUBLIC or ClassFile.ACC_FINAL)
                cb.withSuperclass(ClassDesc.ofInternalName("java/lang/reflect/Proxy"))
                cb.withInterfaceSymbols(ClassDesc.ofInternalName("java/lang/Runnable"))
            }
        assertNull(transformer.transform(null, launchedLoader, "jdk/proxy1/\$Proxy99", null, null, proxyBytes))
        assertNull(transformer.transform(null, launchedLoader, null, null, null, emptyClass(ClassFile.of(), "com/evil/Hidden")))

        assertEquals(listOf("com/evil/MissingClass"), recorder.missingClasses())
        assertEquals(listOf(listOf("java/lang/Runnable")), recorder.missingProxyTuples())
        assertEquals(1, recorder.unauthorizedHiddenClasses().size)
        assertEquals(1, recorder.otherBytecodeViolations().size)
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
        assertEquals(listOf("LANDLOCK:tsync=true", "SECCOMP"), backend.events)
        assertEquals(1, inst.transformers.size)

        val transformer = inst.transformers.single()
        val launchedLoader = object : ClassLoader(ClassLoader.getPlatformClassLoader()) {}

        // Untrusted custom ClassLoader spoofing must be poisoned even for allowlisted class names.
        val spoofedLoaderPoison =
            transformer.transform(
                null,
                launchedLoader,
                "com/acme/orders/OrderApplication",
                null,
                null,
                emptyClass(ClassFile.of(), "com/acme/orders/OrderApplication"),
            )
        assertNotNull(spoofedLoaderPoison)

        val trustedTransformer =
            SbobClassFileTransformer(
                guardEngine = BytecodeGuardEngine(state.bundle),
                agentClassLoader = SbobAgent::class.java.classLoader,
                sealedRootPath = sealedJar,
                proxyCallerValidator = { true },
                trustedLaunchedLoaderPredicate = { it === launchedLoader },
            )
        assertNull(
            trustedTransformer.transform(
                null,
                launchedLoader,
                "com/acme/orders/OrderApplication",
                null,
                null,
                emptyClass(ClassFile.of(), "com/acme/orders/OrderApplication"),
            ),
        )

        val poison =
            trustedTransformer.transform(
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
            trustedTransformer.transform(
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
                cb.withFlags(ClassFile.ACC_PUBLIC or ClassFile.ACC_FINAL)
                cb.withSuperclass(ClassDesc.ofInternalName("java/lang/reflect/Proxy"))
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
                proxyCallerValidator = { true },
                trustedLaunchedLoaderPredicate = { it === launchedLoader },
            )
        assertNull(tx.transform(null, launchedLoader, "jdk/proxy9/\$Proxy1", null, null, proxyBytes))

        val noCallerProxyTx =
            SbobClassFileTransformer(
                guardEngine = BytecodeGuardEngine(customBundle),
                agentClassLoader = SbobAgent::class.java.classLoader,
                systemClassLoader = ClassLoader.getSystemClassLoader(),
                proxyCallerValidator = { false },
                trustedLaunchedLoaderPredicate = { it === launchedLoader },
            )
        assertNotNull(noCallerProxyTx.transform(null, launchedLoader, "jdk/proxy9/\$Proxy1", null, null, proxyBytes))

        val badInvokeProxyBytes =
            cf.build(ClassDesc.ofInternalName("jdk/proxy9/\$ProxyEvilInvoke")) { cb ->
                cb.withVersion(65, 0)
                cb.withFlags(ClassFile.ACC_PUBLIC or ClassFile.ACC_FINAL)
                cb.withSuperclass(ClassDesc.ofInternalName("java/lang/reflect/Proxy"))
                cb.withInterfaceSymbols(ClassDesc.ofInternalName("com/acme/orders/OrderPort"))
                cb.withMethodBody("<clinit>", MethodTypeDesc.of(ConstantDescs.CD_void), ClassFile.ACC_STATIC) { code ->
                    code.invokestatic(
                        ClassDesc.of("java.io.File"),
                        "listRoots",
                        MethodTypeDesc.of(ClassDesc.of("java.io.File").arrayType()),
                    )
                    code.pop()
                    code.return_()
                }
            }
        assertNotNull(tx.transform(null, launchedLoader, "jdk/proxy9/\$ProxyEvilInvoke", null, null, badInvokeProxyBytes))

        val badProxyBytes =
            cf.build(ClassDesc.ofInternalName("jdk/proxy9/\$Proxy2")) { cb ->
                cb.withVersion(65, 0)
                cb.withFlags(ClassFile.ACC_PUBLIC or ClassFile.ACC_FINAL)
                cb.withSuperclass(ClassDesc.ofInternalName("java/lang/reflect/Proxy"))
                cb.withInterfaceSymbols(ClassDesc.ofInternalName("java/io/Serializable"))
            }
        assertNotNull(tx.transform(null, launchedLoader, "jdk/proxy9/\$Proxy2", null, null, badProxyBytes))

        val nonFinalProxyBytes =
            cf.build(ClassDesc.ofInternalName("jdk/proxy9/\$ProxyNonFinal")) { cb ->
                cb.withVersion(65, 0)
                cb.withFlags(ClassFile.ACC_PUBLIC)
                cb.withSuperclass(ClassDesc.ofInternalName("java/lang/reflect/Proxy"))
                cb.withInterfaceSymbols(ClassDesc.ofInternalName("com/acme/orders/OrderPort"))
            }
        assertNotNull(tx.transform(null, launchedLoader, "jdk/proxy9/\$ProxyNonFinal", null, null, nonFinalProxyBytes))

        val hiddenBytes =
            cf.build(ClassDesc.ofInternalName("com/acme/orders/OrderApplication\$\$Lambda")) { cb ->
                cb.withVersion(65, 0)
                cb.withFlags(ClassFile.ACC_FINAL)
                cb.withSuperclass(ConstantDescs.CD_Object)
                cb.with(NestHostAttribute.of(ClassDesc.ofInternalName("com/acme/orders/OrderApplication")))
            }
        assertNull(tx.transform(null, launchedLoader, null, null, null, hiddenBytes))

        val forgedProxyBytes =
            cf.build(ClassDesc.ofInternalName("jdk/proxy9/\$ProxyBad")) { cb ->
                cb.withVersion(65, 0)
                cb.withFlags(ClassFile.ACC_PUBLIC)
                cb.withSuperclass(ConstantDescs.CD_Object)
                cb.withInterfaceSymbols(ClassDesc.ofInternalName("com/acme/orders/OrderPort"))
            }
        assertNotNull(tx.transform(null, launchedLoader, "jdk/proxy9/\$ProxyBad", null, null, forgedProxyBytes))

        val sameLoaderTx =
            SbobClassFileTransformer(
                guardEngine = BytecodeGuardEngine(customBundle),
                agentClassLoader = ClassLoader.getSystemClassLoader(),
                systemClassLoader = ClassLoader.getSystemClassLoader(),
            )
        val otherCodeSource =
            java.security.ProtectionDomain(
                java.security.CodeSource(tmp.resolve("untrusted-cp.jar").toUri().toURL(), emptyArray<java.security.cert.Certificate>()),
                null,
            )
        assertNotNull(
            sameLoaderTx.transform(
                null,
                ClassLoader.getSystemClassLoader(),
                "com/evil/ClasspathBypass",
                null,
                otherCodeSource,
                emptyClass(cf, "com/evil/ClasspathBypass"),
            ),
        )
        assertNotNull(
            sameLoaderTx.transform(
                null,
                ClassLoader.getSystemClassLoader(),
                "com/evil/NullPdBypass",
                null,
                null,
                emptyClass(cf, "com/evil/NullPdBypass"),
            ),
        )

        val badCallerTx =
            SbobClassFileTransformer(
                guardEngine = BytecodeGuardEngine(customBundle),
                hiddenCallerResolver = { "com/evil/LambdaForger" },
            )
        assertNotNull(badCallerTx.transform(null, launchedLoader, null, null, null, hiddenBytes))
        assertFalse(Files.exists(tmp.resolve("nonexistent-check")))
    }

    @Test
    fun `allows JDK PlatformClassLoader classes while poisoning custom subclasses of PlatformClassLoader`(
        @TempDir tmp: Path,
    ) {
        val rawJar = buildMinimalAotJar(tmp.resolve("platform-raw.jar"))
        val sealedJar = tmp.resolve("platform-sealed.jar")
        JarSealer.sealFatJar(rawJar, sealedJar)
        val bundle =
            io.mazewall.sbob.runtime.ArchiveLayoutDetector
                .loadAndVerifyFromClasspath(sealedJar.toString())
        val tx = SbobClassFileTransformer(BytecodeGuardEngine(bundle))
        val cf = ClassFile.of()
        val cldrBytes = emptyClass(cf, "sun/util/resources/cldr/provider/CLDRLocaleDataMetaInfo")

        assertNull(
            tx.transform(
                null,
                ClassLoader.getPlatformClassLoader(),
                "sun/util/resources/cldr/provider/CLDRLocaleDataMetaInfo",
                null,
                null,
                cldrBytes,
            ),
        )
        val customChildOfPlatform = object : ClassLoader(ClassLoader.getPlatformClassLoader()) {}
        assertNotNull(
            tx.transform(
                null,
                customChildOfPlatform,
                "sun/util/resources/cldr/provider/CLDRLocaleDataMetaInfo",
                null,
                null,
                cldrBytes,
            ),
        )

        val bootAppModule = ModuleLayer.boot().findModule("jdk.compiler").orElse(null)
        if (bootAppModule != null) {
            assertNull(
                tx.transform(
                    bootAppModule,
                    ClassLoader.getSystemClassLoader(),
                    "com/sun/tools/javac/Main",
                    null,
                    null,
                    emptyClass(cf, "com/sun/tools/javac/Main"),
                ),
            )
        }

        val strictSysTx =
            SbobClassFileTransformer(
                guardEngine = BytecodeGuardEngine(bundle),
                agentClassLoader = customChildOfPlatform,
                systemClassLoader = ClassLoader.getSystemClassLoader(),
            )
        assertNotNull(
            strictSysTx.transform(
                null,
                ClassLoader.getSystemClassLoader(),
                "com/evil/UnnamedAppClass",
                null,
                null,
                emptyClass(cf, "com/evil/UnnamedAppClass"),
            ),
        )

        val corruptBytes = byteArrayOf(0x00, 0x01, 0x02, 0x03)
        assertNotNull(tx.transform(null, null, null, null, null, corruptBytes))
        assertNotNull(tx.transform(null, customChildOfPlatform, "jdk/proxy1/\$Proxy99", null, null, corruptBytes))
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

    @Test
    fun `rewriter instruments all six native load call sites with StackMap verification and skips clean classes`(
        @TempDir tmp: Path,
    ) {
        val cf = ClassFile.of()
        val cleanBytes = emptyClass(cf, "com/acme/orders/CleanHelper")
        assertNull(
            io.mazewall.sbob.agent.internal.NativeLibraryCallSiteRewriter
                .rewriteIfNeeded(cleanBytes, SbobAgent::class.java.classLoader),
        )

        val ffmPkg = "java/lang/" + "foreign"
        val symbolLookupDesc = ClassDesc.ofInternalName("$ffmPkg/SymbolLookup")
        val pathDesc = ClassDesc.of("java.nio.file.Path")
        val runtimeDesc = ClassDesc.of("java.lang.Runtime")
        val systemDesc = ClassDesc.of("java.lang.System")
        val throwableDesc = ClassDesc.of("java.lang.Throwable")
        val voidString = MethodTypeDesc.ofDescriptor("(Ljava/lang/String;)V")
        val getRuntimeType = MethodTypeDesc.ofDescriptor("()Ljava/lang/Runtime;")
        val lookupStringType = MethodTypeDesc.ofDescriptor("(Ljava/lang/String;L$ffmPkg/Arena;)L$ffmPkg/SymbolLookup;")
        val lookupPathType = MethodTypeDesc.ofDescriptor("(Ljava/nio/file/Path;L$ffmPkg/Arena;)L$ffmPkg/SymbolLookup;")
        val loadAllType = MethodTypeDesc.ofDescriptor("(ZLjava/lang/String;Ljava/nio/file/Path;L$ffmPkg/Arena;)V")

        val callerBytes =
            cf.build(ClassDesc.ofInternalName("com/acme/orders/OrderApplication")) { cb ->
                cb.withVersion(69, 0)
                cb.withFlags(ClassFile.ACC_PUBLIC)
                cb.withSuperclass(ConstantDescs.CD_Object)
                cb.withMethodBody("main", MethodTypeDesc.ofDescriptor("([Ljava/lang/String;)V"), ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC) {
                    it.return_()
                }
                cb.withMethodBody("loadAll", loadAllType, ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC) { code ->
                    val tryStart = code.newLabel()
                    val tryEnd = code.newLabel()
                    val catchBlock = code.newLabel()
                    val afterTry = code.newLabel()
                    val elseBranch = code.newLabel()
                    code.exceptionCatch(tryStart, tryEnd, catchBlock, throwableDesc)
                    code.labelBinding(tryStart)
                    code.iload(0)
                    code.ifeq(elseBranch)
                    code.aload(1)
                    code.invokestatic(systemDesc, "load", voidString)
                    code.invokestatic(runtimeDesc, "getRuntime", getRuntimeType)
                    code.aload(1)
                    code.invokevirtual(runtimeDesc, "load", voidString)
                    code.aload(1)
                    code.invokestatic(systemDesc, "loadLibrary", voidString)
                    code.goto_(tryEnd)
                    code.labelBinding(elseBranch)
                    code.invokestatic(runtimeDesc, "getRuntime", getRuntimeType)
                    code.aload(1)
                    code.invokevirtual(runtimeDesc, "loadLibrary", voidString)
                    code.aload(1)
                    code.aload(3)
                    code.invokestatic(symbolLookupDesc, "libraryLookup", lookupStringType)
                    code.pop()
                    code.aload(2)
                    code.aload(3)
                    code.invokestatic(symbolLookupDesc, "libraryLookup", lookupPathType)
                    code.pop()
                    code.labelBinding(tryEnd)
                    code.goto_(afterTry)
                    code.labelBinding(catchBlock)
                    code.pop()
                    code.labelBinding(afterTry)
                    code.return_()
                }
            }

        val rewritten =
            checkNotNull(
                io.mazewall.sbob.agent.internal.NativeLibraryCallSiteRewriter
                    .rewriteIfNeeded(callerBytes, null),
            )
        assertEquals(emptyList<VerifyError>(), cf.verify(rewritten))

        val parsed = cf.parse(rewritten)
        val loadAll = parsed.methods().first { it.methodName().stringValue() == "loadAll" }
        val elements = loadAll.code().orElseThrow().elementList()
        val invokeNames =
            elements
                .filterIsInstance<java.lang.classfile.instruction.InvokeInstruction>()
                .map { "${it.owner().asInternalName()}#${it.name().stringValue()}${it.typeSymbol().descriptorString()}" }
        assertEquals(
            listOf(
                "io/mazewall/sbob/runtime/NativeLibraryLoadGuard#guardPath(Ljava/lang/String;)Ljava/lang/String;",
                "java/lang/System#load(Ljava/lang/String;)V",
                "java/lang/Runtime#getRuntime()Ljava/lang/Runtime;",
                "io/mazewall/sbob/runtime/NativeLibraryLoadGuard#guardPath(Ljava/lang/String;)Ljava/lang/String;",
                "java/lang/Runtime#load(Ljava/lang/String;)V",
                "io/mazewall/sbob/runtime/NativeLibraryLoadGuard#guardLibraryName(Ljava/lang/String;)Ljava/lang/String;",
                "java/lang/String#indexOf(I)I",
                "java/lang/System#load(Ljava/lang/String;)V",
                "java/lang/System#loadLibrary(Ljava/lang/String;)V",
                "java/lang/Runtime#getRuntime()Ljava/lang/Runtime;",
                "io/mazewall/sbob/runtime/NativeLibraryLoadGuard#guardLibraryName(Ljava/lang/String;)Ljava/lang/String;",
                "java/lang/String#indexOf(I)I",
                "java/lang/Runtime#load(Ljava/lang/String;)V",
                "java/lang/Runtime#loadLibrary(Ljava/lang/String;)V",
                "io/mazewall/sbob/runtime/NativeLibraryLoadGuard#guardLibraryName(Ljava/lang/String;)Ljava/lang/String;",
                "$ffmPkg/SymbolLookup#libraryLookup(Ljava/lang/String;L$ffmPkg/Arena;)L$ffmPkg/SymbolLookup;",
                "io/mazewall/sbob/runtime/NativeLibraryLoadGuard#guardPath(Ljava/nio/file/Path;)Ljava/nio/file/Path;",
                "$ffmPkg/SymbolLookup#libraryLookup(Ljava/nio/file/Path;L$ffmPkg/Arena;)L$ffmPkg/SymbolLookup;",
            ),
            invokeNames,
        )

        val throwingLoader =
            object : ClassLoader(null) {
                override fun loadClass(name: String): Class<*> = throw AssertionError("Rewriter must not trigger classloading for '$name'")
            }
        val rewrittenWithThrowingLoader =
            io.mazewall.sbob.agent.internal.NativeLibraryCallSiteRewriter
                .rewriteIfNeeded(callerBytes, throwingLoader)
        assertNotNull(rewrittenWithThrowingLoader)
        assertEquals(emptyList<VerifyError>(), cf.verify(checkNotNull(rewrittenWithThrowingLoader)))

        val rawJar = buildMinimalAotJar(tmp.resolve("rewrite-raw.jar"))
        val sealedJar = tmp.resolve("rewrite-sealed.jar")
        JarSealer.sealFatJar(rawJar, sealedJar)
        val bundle =
            io.mazewall.sbob.runtime.ArchiveLayoutDetector
                .loadAndVerifyFromClasspath(sealedJar.toString())
        val launchedLoader = object : ClassLoader(ClassLoader.getPlatformClassLoader()) {}

        val rewritingTx =
            SbobClassFileTransformer(
                guardEngine = BytecodeGuardEngine(bundle),
                agentClassLoader = SbobAgent::class.java.classLoader,
                systemClassLoader = ClassLoader.getSystemClassLoader(),
                rewriteNativeLoadCalls = true,
                trustedLaunchedLoaderPredicate = { it === launchedLoader },
            )
        assertNull(rewritingTx.transform(null, launchedLoader, "com/acme/orders/OrderApplication", null, null, emptyClass(cf, "com/acme/orders/OrderApplication")))
        assertNotNull(rewritingTx.transform(null, launchedLoader, "com/acme/orders/OrderApplication", null, null, callerBytes))
        // AppClassLoader classes outside the pinned agent code source must be rejected instead of treated as AGENT.
        assertNotNull(rewritingTx.transform(null, ClassLoader.getSystemClassLoader(), "com/acme/orders/OrderApplication", null, null, callerBytes))
        // Classes matching the transformer's own ProtectionDomain on AppClassLoader are classified as AGENT and not rewritten.
        assertNull(
            rewritingTx.transform(
                null,
                ClassLoader.getSystemClassLoader(),
                "com/acme/orders/OrderApplication",
                null,
                SbobClassFileTransformer::class.java.protectionDomain,
                callerBytes,
            ),
        )

        val disabledTx =
            SbobClassFileTransformer(
                guardEngine = BytecodeGuardEngine(bundle),
                agentClassLoader = SbobAgent::class.java.classLoader,
                systemClassLoader = ClassLoader.getSystemClassLoader(),
                rewriteNativeLoadCalls = false,
                trustedLaunchedLoaderPredicate = { it === launchedLoader },
            )
        assertNull(disabledTx.transform(null, launchedLoader, "com/acme/orders/OrderApplication", null, null, callerBytes))
    }

    private fun buildMinimalAotJar(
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
            putEntry(
                jos,
                "BOOT-INF/classes/com/acme/orders/OrderApplication.class",
                emptyClass(cf, "com/acme/orders/OrderApplication", includeScopedMethod = includeScopedMethod),
            )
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
                        java.lang.classfile.attribute.RuntimeInvisibleAnnotationsAttribute.of(
                            java.lang.classfile.Annotation.of(
                                ClassDesc.ofInternalName("io/mazewall/sbob/annotations/SbobScope"),
                                java.lang.classfile.AnnotationElement
                                    .ofString("id", "unit-enclave"),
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

    @Test
    fun `refuses overwriting active SbobAgent state and scopes withInProcessState cleanly`(
        @TempDir tmp: Path,
    ) {
        val rawJar = buildMinimalAotJar(tmp.resolve("locked-raw.jar"))
        val sealedJar = tmp.resolve("locked-sealed.jar")
        JarSealer.sealFatJar(rawJar, sealedJar)

        val options = AgentOptions(kernelMode = KernelMode.DRY_RUN, classpathOverride = sealedJar.toString(), haltOnFailure = false)
        val flagInput = StartupFlagCheckInput(emptyList(), systemProperties = emptyMap())
        val firstState =
            SbobAgent.withInProcessState(
                options = options,
                instrumentation = FakeInstrumentation(),
                flagInput = flagInput,
                backend = FakeBackend(),
            ) { state ->
                assertEquals(state, SbobAgent.activeState())
                val overwriteAttempt =
                    assertThrows<SbobFailureException> {
                        SbobAgent.initializeInProcess(
                            options = options.copy(kernelMode = KernelMode.OBSERVE),
                            instrumentation = FakeInstrumentation(),
                            flagInput = flagInput,
                            backend = FakeBackend(),
                        )
                    }
                assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, overwriteAttempt.exitCode)
                assertEquals(state, SbobAgent.activeState())
                val scopedAttempt =
                    assertThrows<SbobFailureException> {
                        SbobAgent.withInProcessState(
                            options = options.copy(kernelMode = KernelMode.OBSERVE),
                            instrumentation = FakeInstrumentation(),
                            flagInput = flagInput,
                            backend = FakeBackend(),
                        ) {}
                    }
                assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, scopedAttempt.exitCode)
                state
            }
        assertNotNull(firstState)
        assertNull(SbobAgent.activeState())

        // After premain locks state, initializeInProcess and withInProcessState must fail closed.
        SbobAgent.initializeInProcess(
            options = options,
            instrumentation = FakeInstrumentation(),
            flagInput = flagInput,
            backend = FakeBackend(),
        )
        val secondInit =
            assertThrows<SbobFailureException> {
                SbobAgent.initializeInProcess(
                    options = options,
                    instrumentation = FakeInstrumentation(),
                    flagInput = flagInput,
                    backend = FakeBackend(),
                )
            }
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, secondInit.exitCode)
    }

    @Test
    fun `exposes idempotent Stage K1 ratchet and gates executeEnclave on Stage K1 completion`(
        @TempDir tmp: Path,
    ) {
        assertFalse(SbobAgent.enterSteadyState())
        assertNull(SbobAgent.stageK1Receipt())
        val inactiveErr =
            assertThrows<SbobFailureException> {
                SbobAgent.executeEnclave<Unit>("unit-enclave") { error("should not execute") }
            }
        assertEquals(ExitCode.ERR_KERNEL_CONFINEMENT_UNAVAILABLE, inactiveErr.exitCode)

        val rawJar = buildMinimalAotJar(tmp.resolve("k1-raw.jar"), includeScopedMethod = true)
        val sealedJar = tmp.resolve("k1-sealed.jar")
        JarSealer.sealFatJar(rawJar, sealedJar)
        val backend = FakeBackend()
        val options = AgentOptions(kernelMode = KernelMode.DRY_RUN, classpathOverride = sealedJar.toString(), haltOnFailure = false)

        SbobAgent.withInProcessState(
            options = options,
            instrumentation = FakeInstrumentation(),
            flagInput = StartupFlagCheckInput(emptyList(), systemProperties = emptyMap()),
            backend = backend,
        ) { state ->
            assertNull(SbobAgent.stageK1Receipt())
            val preK1Err =
                assertThrows<SbobFailureException> {
                    SbobAgent.executeEnclave<Unit>("unit-enclave") { error("should not execute") }
                }
            assertEquals(ExitCode.ERR_KERNEL_CONFINEMENT_UNAVAILABLE, preK1Err.exitCode)

            val eventsBeforeK1 = backend.events.size
            assertTrue(SbobAgent.enterSteadyState())
            val firstReceipt = checkNotNull(SbobAgent.stageK1Receipt())
            val secondReceipt = SbobAgent.engageSteadyState()
            assertEquals(firstReceipt, secondReceipt)
            assertEquals(firstReceipt, state.stageK1Receipt())
            assertTrue(backend.events.size > eventsBeforeK1)

            val value = SbobAgent.executeEnclave("unit-enclave") { "enclave-ok" }
            assertEquals("enclave-ok", value)

            val unknownErr =
                assertThrows<SbobFailureException> {
                    SbobAgent.executeEnclave<Unit>("missing-enclave") { error("should not execute") }
                }
            assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, unknownErr.exitCode)
        }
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
