package dev.mazewall.sbob.agent

import dev.mazewall.sbob.runtime.ArchiveLayoutDetector
import dev.mazewall.sbob.runtime.BytecodeGuardEngine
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
import java.lang.classfile.ClassFile
import java.lang.classfile.attribute.NestHostAttribute
import java.lang.classfile.instruction.InvokeInstruction
import java.lang.constant.ClassDesc
import java.lang.constant.ConstantDescs
import java.lang.constant.MethodTypeDesc
import java.nio.file.Files
import java.nio.file.Path
import java.security.CodeSource
import java.security.ProtectionDomain
import java.security.cert.Certificate

class SbobAgentUnitTest {
    @AfterEach
    fun tearDown() {
        SbobAgent.resetForTesting()
    }

    @Test
    fun `blocks Leyden cache flags prior to bootstrap injection and enforces transformer checks`(
        @TempDir tmp: Path,
    ) {
        val rawJar = SbobAgentTestFixtures.buildMinimalAotJar(tmp.resolve("unit-raw.jar"))
        val sealedJar = tmp.resolve("unit-sealed.jar")
        dev.mazewall.sbob.core.JarSealer
            .sealFatJar(rawJar, sealedJar)

        val inst = SbobAgentTestFixtures.FakeInstrumentation()
        val backend = SbobAgentTestFixtures.FakeBackend()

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
        assertEquals(true, backend.events.isEmpty())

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
        val cf = ClassFile.of()

        // Untrusted custom ClassLoader spoofing must be poisoned even for allowlisted class names.
        val spoofedLoaderPoison =
            transformer.transform(
                null,
                launchedLoader,
                "com/acme/orders/OrderApplication",
                null,
                null,
                SbobAgentTestFixtures.emptyClass(cf, "com/acme/orders/OrderApplication"),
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
                SbobAgentTestFixtures.emptyClass(cf, "com/acme/orders/OrderApplication"),
            ),
        )

        val poison =
            trustedTransformer.transform(
                null,
                launchedLoader,
                "com/evil/UnauthorizedGadget",
                null,
                null,
                SbobAgentTestFixtures.emptyClass(cf, "com/evil/UnauthorizedGadget"),
            )
        assertNotNull(poison)
        assertEquals(
            "com/evil/UnauthorizedGadget",
            cf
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
            ProtectionDomain(
                CodeSource(tmp.resolve("untrusted-cp.jar").toUri().toURL(), emptyArray<Certificate>()),
                null,
            )
        assertNotNull(
            sameLoaderTx.transform(
                null,
                ClassLoader.getSystemClassLoader(),
                "com/evil/ClasspathBypass",
                null,
                otherCodeSource,
                SbobAgentTestFixtures.emptyClass(cf, "com/evil/ClasspathBypass"),
            ),
        )
        assertNotNull(
            sameLoaderTx.transform(
                null,
                ClassLoader.getSystemClassLoader(),
                "com/evil/NullPdBypass",
                null,
                null,
                SbobAgentTestFixtures.emptyClass(cf, "com/evil/NullPdBypass"),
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
        val rawJar = SbobAgentTestFixtures.buildMinimalAotJar(tmp.resolve("platform-raw.jar"))
        val sealedJar = tmp.resolve("platform-sealed.jar")
        dev.mazewall.sbob.core.JarSealer
            .sealFatJar(rawJar, sealedJar)
        val bundle = ArchiveLayoutDetector.loadAndVerifyFromClasspath(sealedJar.toString())
        val tx = SbobClassFileTransformer(BytecodeGuardEngine(bundle))
        val cf = ClassFile.of()
        val cldrBytes = SbobAgentTestFixtures.emptyClass(cf, "sun/util/resources/cldr/provider/CLDRLocaleDataMetaInfo")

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
                    SbobAgentTestFixtures.emptyClass(cf, "com/sun/tools/javac/Main"),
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
                SbobAgentTestFixtures.emptyClass(cf, "com/evil/UnnamedAppClass"),
            ),
        )

        val corruptBytes = byteArrayOf(0x00, 0x01, 0x02, 0x03)
        assertNotNull(tx.transform(null, null, null, null, null, corruptBytes))
        assertNotNull(tx.transform(null, customChildOfPlatform, "jdk/proxy1/\$Proxy99", null, null, corruptBytes))
    }

    @Test
    fun `rewriter instruments all six native load call sites with StackMap verification and skips clean classes`(
        @TempDir tmp: Path,
    ) {
        val cf = ClassFile.of()
        val cleanBytes = SbobAgentTestFixtures.emptyClass(cf, "com/acme/orders/CleanHelper")
        assertNull(
            dev.mazewall.sbob.agent.internal.NativeLibraryCallSiteRewriter
                .rewriteIfNeeded(cleanBytes, SbobAgent::class.java.classLoader),
        )

        val ffmPkg = "java/lang/" + "foreign"
        val callerBytes = buildAllNativeLoadCallerClass(cf, ffmPkg)

        val rewritten =
            checkNotNull(
                dev.mazewall.sbob.agent.internal.NativeLibraryCallSiteRewriter
                    .rewriteIfNeeded(callerBytes, null),
            )
        assertEquals(emptyList<VerifyError>(), cf.verify(rewritten))

        val parsed = cf.parse(rewritten)
        val loadAll = parsed.methods().first { it.methodName().stringValue() == "loadAll" }
        val elements = loadAll.code().orElseThrow().elementList()
        val invokeNames =
            elements
                .filterIsInstance<InvokeInstruction>()
                .map { "${it.owner().asInternalName()}#${it.name().stringValue()}${it.typeSymbol().descriptorString()}" }
        assertEquals(
            listOf(
                "dev/mazewall/sbob/runtime/NativeLibraryLoadGuard#guardPath(Ljava/lang/String;)Ljava/lang/String;",
                "java/lang/System#load(Ljava/lang/String;)V",
                "java/lang/Runtime#getRuntime()Ljava/lang/Runtime;",
                "dev/mazewall/sbob/runtime/NativeLibraryLoadGuard#guardPath(Ljava/lang/String;)Ljava/lang/String;",
                "java/lang/Runtime#load(Ljava/lang/String;)V",
                "dev/mazewall/sbob/runtime/NativeLibraryLoadGuard#guardLibraryName(Ljava/lang/String;)Ljava/lang/String;",
                "java/lang/String#indexOf(I)I",
                "java/lang/System#load(Ljava/lang/String;)V",
                "java/lang/System#loadLibrary(Ljava/lang/String;)V",
                "java/lang/Runtime#getRuntime()Ljava/lang/Runtime;",
                "dev/mazewall/sbob/runtime/NativeLibraryLoadGuard#guardLibraryName(Ljava/lang/String;)Ljava/lang/String;",
                "java/lang/String#indexOf(I)I",
                "java/lang/Runtime#load(Ljava/lang/String;)V",
                "java/lang/Runtime#loadLibrary(Ljava/lang/String;)V",
                "dev/mazewall/sbob/runtime/NativeLibraryLoadGuard#guardLibraryName(Ljava/lang/String;)Ljava/lang/String;",
                "$ffmPkg/SymbolLookup#libraryLookup(Ljava/lang/String;L$ffmPkg/Arena;)L$ffmPkg/SymbolLookup;",
                "dev/mazewall/sbob/runtime/NativeLibraryLoadGuard#guardPath(Ljava/nio/file/Path;)Ljava/nio/file/Path;",
                "$ffmPkg/SymbolLookup#libraryLookup(Ljava/nio/file/Path;L$ffmPkg/Arena;)L$ffmPkg/SymbolLookup;",
            ),
            invokeNames,
        )

        val throwingLoader =
            object : ClassLoader(null) {
                override fun loadClass(name: String): Class<*> = throw AssertionError("Rewriter must not trigger classloading for '$name'")
            }
        val rewrittenWithThrowingLoader =
            dev.mazewall.sbob.agent.internal.NativeLibraryCallSiteRewriter
                .rewriteIfNeeded(callerBytes, throwingLoader)
        assertNotNull(rewrittenWithThrowingLoader)
        assertEquals(emptyList<VerifyError>(), cf.verify(checkNotNull(rewrittenWithThrowingLoader)))

        val rawJar = SbobAgentTestFixtures.buildMinimalAotJar(tmp.resolve("rewrite-raw.jar"))
        val sealedJar = tmp.resolve("rewrite-sealed.jar")
        dev.mazewall.sbob.core.JarSealer
            .sealFatJar(rawJar, sealedJar)
        val bundle = ArchiveLayoutDetector.loadAndVerifyFromClasspath(sealedJar.toString())
        val launchedLoader = object : ClassLoader(ClassLoader.getPlatformClassLoader()) {}

        val rewritingTx =
            SbobClassFileTransformer(
                guardEngine = BytecodeGuardEngine(bundle),
                agentClassLoader = SbobAgent::class.java.classLoader,
                systemClassLoader = ClassLoader.getSystemClassLoader(),
                rewriteNativeLoadCalls = true,
                trustedLaunchedLoaderPredicate = { it === launchedLoader },
            )
        val appEmpty = SbobAgentTestFixtures.emptyClass(cf, "com/acme/orders/OrderApplication")
        assertNull(rewritingTx.transform(null, launchedLoader, "com/acme/orders/OrderApplication", null, null, appEmpty))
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

    @Test
    fun `decodes percent-encoded nested URLs when verifying sealed root and poisons invalid escapes`(
        @TempDir tmp: Path,
    ) {
        val spaceDir = Files.createDirectories(tmp.resolve("dir with space"))
        val rawJar = SbobAgentTestFixtures.buildMinimalAotJar(spaceDir.resolve("nested-raw.jar"))
        val sealedJar = spaceDir.resolve("nested-sealed.jar")
        dev.mazewall.sbob.core.JarSealer
            .sealFatJar(rawJar, sealedJar)
        val bundle = ArchiveLayoutDetector.loadAndVerifyFromClasspath(sealedJar.toString())
        val launchedLoader = object : ClassLoader(ClassLoader.getPlatformClassLoader()) {}
        val tx =
            SbobClassFileTransformer(
                guardEngine = BytecodeGuardEngine(bundle),
                agentClassLoader = SbobAgent::class.java.classLoader,
                sealedRootPath = sealedJar,
                trustedLaunchedLoaderPredicate = { it === launchedLoader },
            )
        val cf = ClassFile.of()
        val allowedBytes = SbobAgentTestFixtures.emptyClass(cf, "com/acme/orders/OrderApplication")
        val noopHandler =
            object : java.net.URLStreamHandler() {
                override fun openConnection(u: java.net.URL?): java.net.URLConnection? = null
            }

        @Suppress("DEPRECATION")
        fun nestedPd(spec: String): ProtectionDomain =
            ProtectionDomain(
                CodeSource(java.net.URL("nested", "", -1, spec, noopHandler), emptyArray<Certificate>()),
                null,
            )

        val encodedPath = sealedJar.toRealPath().toUri().rawPath
        assertTrue(encodedPath.contains("%20"), "Expected %20 in encoded path: $encodedPath")
        assertNull(
            tx.transform(
                null,
                launchedLoader,
                "com/acme/orders/OrderApplication",
                null,
                nestedPd("$encodedPath/!BOOT-INF/classes/"),
                allowedBytes,
            ),
        )
        for (badSpec in listOf(
            "$encodedPath%ZZ/!BOOT-INF/classes/",
            "$encodedPath%2Z/!BOOT-INF/classes/",
            "$encodedPath%Z2/!BOOT-INF/classes/",
            "$encodedPath%2",
            "${encodedPath}X/!BOOT-INF/classes/",
        )) {
            assertNotNull(
                tx.transform(
                    null,
                    launchedLoader,
                    "com/acme/orders/OrderApplication",
                    null,
                    nestedPd(badSpec),
                    allowedBytes,
                ),
                "Expected poison for invalid/mismatched nested URL: $badSpec",
            )
        }
    }

    private fun buildAllNativeLoadCallerClass(
        cf: ClassFile,
        ffmPkg: String,
    ): ByteArray {
        val symbolLookupDesc = ClassDesc.ofInternalName("$ffmPkg/SymbolLookup")
        val runtimeDesc = ClassDesc.of("java.lang.Runtime")
        val systemDesc = ClassDesc.of("java.lang.System")
        val throwableDesc = ClassDesc.of("java.lang.Throwable")
        val voidString = MethodTypeDesc.ofDescriptor("(Ljava/lang/String;)V")
        val getRuntimeType = MethodTypeDesc.ofDescriptor("()Ljava/lang/Runtime;")
        val lookupStringType = MethodTypeDesc.ofDescriptor("(Ljava/lang/String;L$ffmPkg/Arena;)L$ffmPkg/SymbolLookup;")
        val lookupPathType = MethodTypeDesc.ofDescriptor("(Ljava/nio/file/Path;L$ffmPkg/Arena;)L$ffmPkg/SymbolLookup;")
        val loadAllType = MethodTypeDesc.ofDescriptor("(ZLjava/lang/String;Ljava/nio/file/Path;L$ffmPkg/Arena;)V")
        return cf.build(ClassDesc.ofInternalName("com/acme/orders/OrderApplication")) { cb ->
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
    }
}
