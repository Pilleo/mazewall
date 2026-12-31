package dev.mazewall.sbob.core

import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.JvmEffect
import dev.mazewall.sbob.schema.LandlockTsyncPolicy
import dev.mazewall.sbob.schema.PackagingLayout
import dev.mazewall.sbob.schema.SbobFailureException
import dev.mazewall.sbob.schema.TriggerType
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.lang.classfile.ClassFile
import java.lang.constant.ClassDesc
import java.lang.constant.DirectMethodHandleDesc
import java.lang.constant.DynamicCallSiteDesc
import java.lang.constant.MethodHandleDesc
import java.lang.constant.MethodTypeDesc
import java.nio.file.Path

class EdgeCasesAndCoverageTest {
    @Test
    fun `rejects unsupported framework contract with exit code 13 and invalid JDK home with exit code 11`(
        @TempDir tmp: Path,
    ) {
        val sampleJar = SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("framework-v3.jar")) {}
        val rejectingAdapter =
            SyntheticSpringJarBuilder.testAdapter(
                id = "reject-v3",
                extractFn = { _, _ ->
                    throw SbobFailureException(ExitCode.ERR_UNSUPPORTED_FRAMEWORK_CONTRACT, "Unsupported framework version")
                },
            )
        val exFramework = assertThrows(SbobFailureException::class.java) {
            SbobGenerator.analyze(
                FatJarUniverse.open(sampleJar),
                GeneratorOptions(frameworkAdapters = listOf(rejectingAdapter)),
            )
        }
        assertEquals(ExitCode.ERR_UNSUPPORTED_FRAMEWORK_CONTRACT, exFramework.exitCode)

        val validJar = SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("valid.jar")) {}
        val exJdk = assertThrows(SbobFailureException::class.java) {
            SbobGenerator.analyze(
                FatJarUniverse.open(validJar),
                GeneratorOptions(targetJdkHome = tmp.resolve("missing-jdk")),
            )
        }
        assertEquals(ExitCode.ERR_INVALID_JDK_IMAGE, exJdk.exitCode)
    }

    @Test
    fun `handles null or blank java home in JdkRuntimeIndex open without NPE`() {
        val nullHomeEx =
            assertThrows(SbobFailureException::class.java) {
                dev.mazewall.sbob.core.internal.JdkRuntimeIndex
                    .open(null, null)
            }
        assertEquals(ExitCode.ERR_INVALID_JDK_IMAGE, nullHomeEx.exitCode)

        val blankHomeEx =
            assertThrows(SbobFailureException::class.java) {
                dev.mazewall.sbob.core.internal.JdkRuntimeIndex
                    .open(null, "   ")
            }
        assertEquals(ExitCode.ERR_INVALID_JDK_IMAGE, blankHomeEx.exitCode)

        val explicitHome = Path.of(System.getProperty("java.home"))
        dev.mazewall.sbob.core.internal.JdkRuntimeIndex
            .open(explicitHome, null)
            .use { jdk ->
                assertTrue(jdk.classExists("java/lang/String"))
                assertTrue(jdk.methodExists("java/lang/String", "length", "()I"))
            }
    }

    @Test
    fun `handles message listeners TLS jlink module closure and write ByteChannel options`(
        @TempDir tmp: Path,
    ) {
        val jar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("listener-tls.jar")) {
                appClass("com/acme/orders/OrderListener") { cb ->
                    val listenerAnn = SyntheticSpringJarBuilder.annotation("com/acme/test/MessageHandler")
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "onOrder", "()V", visibleAnnotations = listOf(listenerAnn)) { code ->
                        code.aconst_null()
                        code.iconst_1()
                        code.anewarray(ClassDesc.ofInternalName("java/nio/file/OpenOption"))
                        code.dup()
                        code.iconst_0()
                        code.getstatic(
                            ClassDesc.ofInternalName("java/nio/file/StandardOpenOption"),
                            "WRITE",
                            ClassDesc.ofInternalName("java/nio/file/StandardOpenOption"),
                        )
                        code.aastore()
                        code.invokestatic(
                            ClassDesc.ofInternalName("java/nio/channels/FileChannel"),
                            "open",
                            MethodTypeDesc.ofDescriptor(
                                "(Ljava/nio/file/Path;[Ljava/nio/file/OpenOption;)Ljava/nio/channels/FileChannel;",
                            ),
                        )
                        code.pop()
                        code.invokestatic(
                            ClassDesc.ofInternalName("javax/net/ssl/SSLContext"),
                            "getDefault",
                            MethodTypeDesc.ofDescriptor("()Ljavax/net/ssl/SSLContext;"),
                        )
                        code.pop()
                        code.return_()
                    }
                }
            }
        val listenerSig = MethodSignature("com/acme/orders/OrderListener", "onOrder", "()V")
        val adapter =
            SyntheticSpringJarBuilder.testAdapter(
                id = "listener-adapter",
                extractFn = { _, _ ->
                    FrameworkContribution(
                        entryClassInternal = SyntheticSpringJarBuilder.DEFAULT_START_CLASS,
                        phaseARootClasses = setOf("com/acme/orders/OrderListener"),
                        steadyStateRootMethods = setOf(listenerSig),
                        scopedCandidates =
                            listOf(
                                ScopedEntrypointCandidate(listenerSig.toString(), listenerSig, TriggerType.MESSAGE_LISTENER, null),
                            ),
                    )
                },
            )

        val res =
            SbobGenerator.analyze(
                FatJarUniverse.open(jar, PackagingLayout.EXTRACTED_LAUNCHER),
                GeneratorOptions(
                    packagingLayout = PackagingLayout.EXTRACTED_LAUNCHER,
                    assertVendor = true,
                    landlockTsyncPolicy = LandlockTsyncPolicy.ALWAYS_REQUIRE_ABI_V8_TSYNC,
                    frameworkAdapters = listOf(adapter),
                ),
            )

        assertTrue(JvmEffect.JVM_EFFECT_FS_READ in res.processEffects)
        assertTrue(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE in res.processEffects)
        assertTrue("jdk.crypto.ec" in res.jvmProfile.jdkModules.jlinkModules)
        assertTrue("java.instrument" in res.jvmProfile.jdkModules.jlinkModules)
        assertEquals("User", res.baseProfile.metadata.annotations["sbob/managed-by"])
        val mq = res.jvmProfile.scopedEntrypoints.single { it.triggerType == TriggerType.MESSAGE_LISTENER }
        assertTrue(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE in mq.handlerEffects)
    }

    @Test
    fun `scans Long and Double 2-slot constant pool entries without ConstantPoolException`(
        @TempDir tmp: Path,
    ) {
        val jar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("cp-slots.jar")) {
                appClass(SyntheticSpringJarBuilder.DEFAULT_START_CLASS) { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "main", "([Ljava/lang/String;)V") { code ->
                        code.loadConstant(123_456_789_012_345L)
                        code.pop2()
                        code.loadConstant(3.141592653589793)
                        code.pop2()
                        code.invokestatic(
                            ClassDesc.ofInternalName("java/sql/DriverManager"),
                            "getDrivers",
                            MethodTypeDesc.ofDescriptor("()Ljava/util/Enumeration;"),
                        )
                        code.pop()
                        code.return_()
                    }
                }
            }

        val res = SbobGenerator.analyze(FatJarUniverse.open(jar))
        assertTrue("java.sql" in res.jvmProfile.jdkModules.appJdkModules)
    }

    @Test
    fun `closes JVMS define and link types plus multiline spring factories without executing unreached method bodies`(
        @TempDir tmp: Path,
    ) {
        val jar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("jvms-closure.jar")) {
                libClass("lib.jar", "com/acme/lib/BaseIface") { cb ->
                    cb.withFlags(ClassFile.ACC_PUBLIC or ClassFile.ACC_INTERFACE or ClassFile.ACC_ABSTRACT)
                }
                libClass("lib.jar", "com/acme/lib/BaseSuper") { cb ->
                    cb.withInterfaceSymbols(ClassDesc.ofInternalName("com/acme/lib/BaseIface"))
                }
                libClass("lib.jar", "com/acme/lib/ServiceHelper") { cb ->
                    cb.withSuperclass(ClassDesc.ofInternalName("com/acme/lib/BaseSuper"))
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "ping", "()V") { code -> code.return_() }
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "unreachedReplace", "()V") { code ->
                        code.invokestatic(
                            ClassDesc.ofInternalName("com/acme/lib/VerifierHelper"),
                            "trigger",
                            MethodTypeDesc.ofDescriptor("()V"),
                        )
                        code.return_()
                    }
                }
                libClass("lib.jar", "com/acme/lib/VerifierHelper") { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "trigger", "()V") { code ->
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
                libClass("lib.jar", "com/acme/lib/FieldVal")
                libClass("lib.jar", "com/acme/lib/CaughtEx") { cb ->
                    cb.withSuperclass(ClassDesc.ofInternalName("java/lang/Exception"))
                }
                libClass("lib.jar", "com/acme/lib/FactoryListener")
                appClass("com/acme/orders/DeadUnreferenced")
                appClass(SyntheticSpringJarBuilder.DEFAULT_START_CLASS) { cb ->
                    cb.withField("holder", ClassDesc.ofInternalName("com/acme/lib/FieldVal"), ClassFile.ACC_PRIVATE)
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "main", "([Ljava/lang/String;)V") { code ->
                        code.invokestatic(
                            ClassDesc.ofInternalName("com/acme/lib/ServiceHelper"),
                            "ping",
                            MethodTypeDesc.ofDescriptor("()V"),
                        )
                        code.aconst_null()
                        code.getfield(
                            ClassDesc.ofInternalName(SyntheticSpringJarBuilder.DEFAULT_START_CLASS),
                            "holder",
                            ClassDesc.ofInternalName("com/acme/lib/FieldVal"),
                        )
                        code.pop()
                        val tryStart = code.newLabel()
                        val tryEnd = code.newLabel()
                        val handler = code.newLabel()
                        val done = code.newLabel()
                        code.labelBinding(tryStart)
                        code.nop()
                        code.goto_(done)
                        code.labelBinding(tryEnd)
                        code.labelBinding(handler)
                        code.pop()
                        code.labelBinding(done)
                        code.exceptionCatch(tryStart, tryEnd, handler, ClassDesc.ofInternalName("com/acme/lib/CaughtEx"))
                        code.return_()
                    }
                }
                libEntry(
                    "lib.jar",
                    "META-INF/services/com.acme.spi.EventListener",
                    "com.acme.lib.FactoryListener\n".toByteArray(),
                )
            }

        val res = SbobGenerator.analyze(FatJarUniverse.open(jar))
        val allowed = res.callGraph.reachableClasses
        assertTrue("com/acme/lib/BaseSuper" in allowed)
        assertTrue("com/acme/lib/BaseIface" in allowed)
        assertTrue("com/acme/lib/VerifierHelper" in allowed)
        assertTrue("com/acme/lib/FieldVal" in allowed)
        assertTrue("com/acme/lib/CaughtEx" in allowed)
        assertTrue("com/acme/lib/FactoryListener" in allowed)
        assertFalse("com/acme/orders/DeadUnreferenced" in allowed)
        assertFalse(JvmEffect.JVM_EFFECT_PROCESS_EXEC in res.processEffects)
    }

    @Test
    fun `models built-in Tomcat 11 org_apache_tomcat_jni without custom waiver and drops NATIVE_LIB_LOAD in steady state`(
        @TempDir tmp: Path,
    ) {
        val jar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("tomcat-jni.jar")) {
                libClass("tomcat-embed-core.jar", "org/apache/tomcat/jni/Library") { cb ->
                    SyntheticSpringJarBuilder.addNativeMethod(cb, "versionString", "()Ljava/lang/String;")
                }
                appClass(SyntheticSpringJarBuilder.DEFAULT_START_CLASS) { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "main", "([Ljava/lang/String;)V") { code ->
                        code.invokestatic(
                            ClassDesc.ofInternalName("org/apache/tomcat/jni/Library"),
                            "versionString",
                            MethodTypeDesc.ofDescriptor("()Ljava/lang/String;"),
                        )
                        code.pop()
                        code.return_()
                    }
                }
            }

        val res = SbobGenerator.analyze(FatJarUniverse.open(jar))
        assertTrue(JvmEffect.JVM_EFFECT_FS_READ in res.processEffects)
        assertTrue(JvmEffect.JVM_EFFECT_NATIVE_LIB_LOAD in res.processEffects)
        assertTrue(JvmEffect.JVM_EFFECT_NATIVE_LIB_LOAD in res.jvmProfile.processEffects.steadyStatePostStartupDrop)
    }

    @Test
    fun `closes reachable annotation proxy tuples for single and synthesized annotations without admitting ordinary interfaces`(
        @TempDir tmp: Path,
    ) {
        val jar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("ann-proxies.jar")) {
                libClass("lib.jar", "com/acme/lib/MyAnn") { cb ->
                    cb.withFlags(ClassFile.ACC_PUBLIC or ClassFile.ACC_INTERFACE or ClassFile.ACC_ABSTRACT or ClassFile.ACC_ANNOTATION)
                }
                libClass("lib.jar", "com/acme/lib/PlainInterface") { cb ->
                    cb.withFlags(ClassFile.ACC_PUBLIC or ClassFile.ACC_INTERFACE or ClassFile.ACC_ABSTRACT)
                }
                libClass("lib.jar", "com/acme/framework/SynthesizedAnnotation") { cb ->
                    cb.withFlags(ClassFile.ACC_PUBLIC or ClassFile.ACC_INTERFACE or ClassFile.ACC_ABSTRACT)
                }
                appClass(SyntheticSpringJarBuilder.DEFAULT_START_CLASS) { cb ->
                    cb.withInterfaceSymbols(ClassDesc.ofInternalName("com/acme/lib/PlainInterface"))
                    cb.with(
                        java.lang.classfile.attribute.RuntimeVisibleAnnotationsAttribute.of(
                            SyntheticSpringJarBuilder.annotation("com/acme/lib/MyAnn"),
                        ),
                    )
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "main", "([Ljava/lang/String;)V") { code ->
                        code.aconst_null()
                        code.checkcast(ClassDesc.ofInternalName("com/acme/framework/SynthesizedAnnotation"))
                        code.pop()
                        code.return_()
                    }
                }
            }
        val synthAdapter =
            SyntheticSpringJarBuilder.testAdapter(
                id = "synth-ann-adapter",
                extractFn = { _, _ ->
                    FrameworkContribution(
                        entryClassInternal = SyntheticSpringJarBuilder.DEFAULT_START_CLASS,
                        synthesizedAnnotationInterfaces = setOf("com/acme/framework/SynthesizedAnnotation"),
                    )
                },
            )

        val res = SbobGenerator.analyze(FatJarUniverse.open(jar), GeneratorOptions(frameworkAdapters = listOf(synthAdapter)))
        assertTrue(listOf("com/acme/lib/MyAnn") in res.callGraph.dynamicProxyTuples)
        assertTrue("com/acme/lib/MyAnn\n" in res.proxiesAllow || res.proxiesAllow.lines().contains("com/acme/lib/MyAnn"))
        assertTrue(
            listOf("com/acme/framework/SynthesizedAnnotation", "com/acme/lib/MyAnn") in
                res.callGraph.dynamicProxyTuples,
        )
        assertFalse(listOf("com/acme/lib/PlainInterface") in res.callGraph.dynamicProxyTuples)
    }

    @Test
    fun `extracts static Proxy newProxyInstance inline and clinit array tuples while failing closed on dynamic params`(
        @TempDir tmp: Path,
    ) {
        val proxyOwner = ClassDesc.ofInternalName("java/lang/reflect/Proxy")
        val classDesc = ClassDesc.ofInternalName("java/lang/Class")
        val classArrayDesc = classDesc.arrayType()
        val proxySig =
            MethodTypeDesc.ofDescriptor(
                "(Ljava/lang/ClassLoader;[Ljava/lang/Class;Ljava/lang/reflect/InvocationHandler;)Ljava/lang/Object;",
            )
        val jar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("static-proxies.jar")) {
                libClass("lib.jar", "com/acme/lib/IfaceA") { cb ->
                    cb.withFlags(ClassFile.ACC_PUBLIC or ClassFile.ACC_INTERFACE or ClassFile.ACC_ABSTRACT)
                }
                libClass("lib.jar", "com/acme/lib/IfaceB") { cb ->
                    cb.withFlags(ClassFile.ACC_PUBLIC or ClassFile.ACC_INTERFACE or ClassFile.ACC_ABSTRACT)
                }
                libClass("lib.jar", "com/acme/lib/MarkerIface") { cb ->
                    cb.withFlags(ClassFile.ACC_PUBLIC or ClassFile.ACC_INTERFACE or ClassFile.ACC_ABSTRACT)
                }
                libClass("lib.jar", "com/acme/lib/ProxyFactoryHelper") { cb ->
                    cb.withField("SUPPORTED", classArrayDesc, ClassFile.ACC_STATIC or ClassFile.ACC_FINAL)
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "<clinit>", "()V") { code ->
                        code.iconst_2()
                        code.anewarray(classDesc)
                        code.dup()
                        code.iconst_0()
                        code.ldc(ClassDesc.ofInternalName("com/acme/lib/IfaceA"))
                        code.aastore()
                        code.dup()
                        code.iconst_1()
                        code.ldc(ClassDesc.ofInternalName("com/acme/lib/IfaceB"))
                        code.aastore()
                        code.putstatic(ClassDesc.ofInternalName("com/acme/lib/ProxyFactoryHelper"), "SUPPORTED", classArrayDesc)
                        code.return_()
                    }
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "createFromFieldLoop", "(Ljava/lang/ClassLoader;)V") { code ->
                        val loopCond = code.newLabel()
                        val loopBody = code.newLabel()
                        code.getstatic(ClassDesc.ofInternalName("com/acme/lib/ProxyFactoryHelper"), "SUPPORTED", classArrayDesc)
                        code.astore(1)
                        code.iconst_0()
                        code.istore(2)
                        code.goto_(loopCond)
                        code.labelBinding(loopBody)
                        code.aload(1)
                        code.iload(2)
                        code.aaload()
                        code.astore(3)
                        code.aload(0)
                        code.iconst_3()
                        code.anewarray(classDesc)
                        code.dup()
                        code.iconst_0()
                        code.aload(3)
                        code.aastore()
                        code.dup()
                        code.iconst_1()
                        code.ldc(ClassDesc.ofInternalName("com/acme/lib/MarkerIface"))
                        code.aastore()
                        code.dup()
                        code.iconst_2()
                        code.ldc(ClassDesc.ofInternalName("java/io/Serializable"))
                        code.aastore()
                        code.aconst_null()
                        code.invokestatic(proxyOwner, "newProxyInstance", proxySig)
                        code.pop()
                        code.iinc(2, 1)
                        code.labelBinding(loopCond)
                        code.iload(2)
                        code.iconst_2()
                        code.if_icmplt(loopBody)
                        code.return_()
                    }
                }
                appClass(SyntheticSpringJarBuilder.DEFAULT_START_CLASS) { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "main", "([Ljava/lang/String;)V") { code ->
                        code.aconst_null()
                        code.iconst_1()
                        code.anewarray(classDesc)
                        code.dup()
                        code.iconst_0()
                        code.ldc(ClassDesc.ofInternalName("com/acme/lib/IfaceA"))
                        code.aastore()
                        code.aconst_null()
                        code.invokestatic(proxyOwner, "newProxyInstance", proxySig)
                        code.pop()
                        code.aconst_null()
                        code.invokestatic(
                            ClassDesc.ofInternalName("com/acme/lib/ProxyFactoryHelper"),
                            "createFromFieldLoop",
                            MethodTypeDesc.ofDescriptor("(Ljava/lang/ClassLoader;)V"),
                        )
                        code.aconst_null()
                        code.aconst_null()
                        code.invokestatic(
                            ClassDesc.ofInternalName(SyntheticSpringJarBuilder.DEFAULT_START_CLASS),
                            "dynamicProxy",
                            MethodTypeDesc.ofDescriptor("(Ljava/lang/Class;)V"),
                        )
                        code.return_()
                    }
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "dynamicProxy", "(Ljava/lang/Class;)V") { code ->
                        code.aconst_null()
                        code.iconst_1()
                        code.anewarray(classDesc)
                        code.dup()
                        code.iconst_0()
                        code.aload(0)
                        code.aastore()
                        code.aconst_null()
                        code.invokestatic(proxyOwner, "newProxyInstance", proxySig)
                        code.pop()
                        code.return_()
                    }
                }
            }

        val res = SbobGenerator.analyze(FatJarUniverse.open(jar))
        val tuples = res.callGraph.dynamicProxyTuples
        assertEquals(
            setOf(
                listOf("com/acme/lib/IfaceA"),
                listOf("com/acme/lib/IfaceA", "com/acme/lib/MarkerIface", "java/io/Serializable"),
                listOf("com/acme/lib/IfaceB", "com/acme/lib/MarkerIface", "java/io/Serializable"),
            ),
            tuples,
        )
    }

    @Test
    fun `instantiates class referenced via invokedynamic constructor method handle and dispatches interface calls`(
        @TempDir tmp: Path,
    ) {
        val jar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("ctor-ref.jar")) {
                libClass("lib.jar", "com/acme/lib/Aware") { cb ->
                    cb.withFlags(ClassFile.ACC_PUBLIC or ClassFile.ACC_INTERFACE or ClassFile.ACC_ABSTRACT)
                    cb.withMethod("setContext", MethodTypeDesc.ofDescriptor("()V"), ClassFile.ACC_PUBLIC or ClassFile.ACC_ABSTRACT) { _ -> }
                }
                libClass("lib.jar", "com/acme/lib/DeducerHelper")
                libClass("lib.jar", "com/acme/lib/FactoryImpl") { cb ->
                    cb.withInterfaceSymbols(ClassDesc.ofInternalName("com/acme/lib/Aware"))
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "setContext", "()V", flags = ClassFile.ACC_PUBLIC) { code ->
                        code.new_(ClassDesc.ofInternalName("com/acme/lib/DeducerHelper"))
                        code.dup()
                        code.invokespecial(ClassDesc.ofInternalName("com/acme/lib/DeducerHelper"), "<init>", MethodTypeDesc.ofDescriptor("()V"))
                        code.pop()
                        code.return_()
                    }
                }
                appClass(SyntheticSpringJarBuilder.DEFAULT_START_CLASS) { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "main", "([Ljava/lang/String;)V") { code ->
                        val bsm =
                            MethodHandleDesc.ofMethod(
                                DirectMethodHandleDesc.Kind.STATIC,
                                ClassDesc.ofInternalName("java/lang/invoke/LambdaMetafactory"),
                                "metafactory",
                                MethodTypeDesc.ofDescriptor(
                                    "(Ljava/lang/invoke/MethodHandles\$Lookup;Ljava/lang/String;Ljava/lang/invoke/MethodType;" +
                                        "Ljava/lang/invoke/MethodType;Ljava/lang/invoke/MethodHandle;Ljava/lang/invoke/MethodType;)" +
                                        "Ljava/lang/invoke/CallSite;",
                                ),
                            )
                        val ctorHandle =
                            MethodHandleDesc.of(
                                DirectMethodHandleDesc.Kind.CONSTRUCTOR,
                                ClassDesc.ofInternalName("com/acme/lib/FactoryImpl"),
                                "<init>",
                                "()V",
                            )
                        code.invokedynamic(
                            DynamicCallSiteDesc.of(
                                bsm,
                                "get",
                                MethodTypeDesc.ofDescriptor("()Ljava/util/function/Supplier;"),
                                MethodTypeDesc.ofDescriptor("()Ljava/lang/Object;"),
                                ctorHandle,
                                MethodTypeDesc.ofDescriptor("()Lcom/acme/lib/FactoryImpl;"),
                            ),
                        )
                        code.pop()
                        code.aconst_null()
                        code.invokeinterface(ClassDesc.ofInternalName("com/acme/lib/Aware"), "setContext", MethodTypeDesc.ofDescriptor("()V"))
                        code.return_()
                    }
                }
            }

        val res = SbobGenerator.analyze(FatJarUniverse.open(jar))
        assertTrue("com/acme/lib/FactoryImpl" in res.callGraph.instantiatedTypes)
        assertTrue("com/acme/lib/DeducerHelper" in res.callGraph.reachableClasses)
    }

    @Test
    fun `closes annotation member return types and AnnotationDefault enum or class values in define-time closure`(
        @TempDir tmp: Path,
    ) {
        val jar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("ann-defaults.jar")) {
                libClass("lib.jar", "com/acme/lib/AnnMode", superClass = "java/lang/Enum") { cb ->
                    cb.withFlags(ClassFile.ACC_PUBLIC or ClassFile.ACC_FINAL or ClassFile.ACC_ENUM)
                }
                libClass("lib.jar", "com/acme/lib/DefaultMarker")
                libClass("lib.jar", "com/acme/lib/RichAnn") { cb ->
                    cb.withFlags(ClassFile.ACC_PUBLIC or ClassFile.ACC_INTERFACE or ClassFile.ACC_ABSTRACT or ClassFile.ACC_ANNOTATION)
                    cb.withMethod(
                        "mode",
                        MethodTypeDesc.ofDescriptor("()Lcom/acme/lib/AnnMode;"),
                        ClassFile.ACC_PUBLIC or ClassFile.ACC_ABSTRACT,
                    ) { mb ->
                        mb.with(
                            java.lang.classfile.attribute.AnnotationDefaultAttribute.of(
                                java.lang.classfile.AnnotationValue.ofEnum(
                                    ClassDesc.ofInternalName("com/acme/lib/AnnMode"),
                                    "DEFAULT",
                                ),
                            ),
                        )
                    }
                    cb.withMethod(
                        "marker",
                        MethodTypeDesc.ofDescriptor("()Ljava/lang/Class;"),
                        ClassFile.ACC_PUBLIC or ClassFile.ACC_ABSTRACT,
                    ) { mb ->
                        mb.with(
                            java.lang.classfile.attribute.AnnotationDefaultAttribute.of(
                                java.lang.classfile.AnnotationValue.ofClass(
                                    ClassDesc.ofInternalName("com/acme/lib/DefaultMarker"),
                                ),
                            ),
                        )
                    }
                }
                appClass(
                    SyntheticSpringJarBuilder.DEFAULT_START_CLASS,
                    classAnnotations = listOf(SyntheticSpringJarBuilder.annotation("com/acme/lib/RichAnn")),
                ) { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "main", "([Ljava/lang/String;)V") { code -> code.return_() }
                }
            }

        val res = SbobGenerator.analyze(FatJarUniverse.open(jar))
        assertTrue("com/acme/lib/RichAnn" in res.callGraph.reachableClasses)
        assertTrue("com/acme/lib/AnnMode" in res.callGraph.reachableClasses)
        assertTrue("com/acme/lib/DefaultMarker" in res.callGraph.reachableClasses)
    }

    @Test
    fun `initializes OfEnum annotation values so enum constant anonymous subclasses enter reachableClasses`(
        @TempDir tmp: Path,
    ) {
        val jar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("ann-enum-sub.jar")) {
                libClass("lib.jar", "com/acme/lib/ThreadMode\$1", superClass = "com/acme/lib/ThreadMode")
                libClass("lib.jar", "com/acme/lib/ThreadMode", superClass = "java/lang/Enum") { cb ->
                    cb.withFlags(ClassFile.ACC_PUBLIC or ClassFile.ACC_ABSTRACT or ClassFile.ACC_ENUM)
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "<clinit>", "()V") { code ->
                        code.new_(ClassDesc.ofInternalName("com/acme/lib/ThreadMode\$1"))
                        code.dup()
                        code.invokespecial(
                            ClassDesc.ofInternalName("com/acme/lib/ThreadMode\$1"),
                            "<init>",
                            MethodTypeDesc.ofDescriptor("()V"),
                        )
                        code.pop()
                        code.return_()
                    }
                }
                libClass("lib.jar", "com/acme/lib/ModeAnn") { cb ->
                    cb.withFlags(ClassFile.ACC_PUBLIC or ClassFile.ACC_INTERFACE or ClassFile.ACC_ABSTRACT or ClassFile.ACC_ANNOTATION)
                }
                appClass(SyntheticSpringJarBuilder.DEFAULT_START_CLASS) { cb ->
                    val modeAnn =
                        SyntheticSpringJarBuilder.annotation(
                            "com/acme/lib/ModeAnn",
                            java.lang.classfile.AnnotationElement.of(
                                "value",
                                java.lang.classfile.AnnotationValue.ofEnum(
                                    ClassDesc.ofInternalName("com/acme/lib/ThreadMode"),
                                    "PLATFORM",
                                ),
                            ),
                        )
                    SyntheticSpringJarBuilder.addVoidMethod(
                        cb,
                        "main",
                        "([Ljava/lang/String;)V",
                        visibleAnnotations = listOf(modeAnn),
                    ) { code ->
                        code.return_()
                    }
                }
            }

        val res = SbobGenerator.analyze(FatJarUniverse.open(jar))
        assertTrue("com/acme/lib/ThreadMode" in res.callGraph.reachableClasses)
        assertTrue("com/acme/lib/ThreadMode\$1" in res.callGraph.reachableClasses)
    }

    @Test
    fun `link-time constant pool descriptor types from unreached methods enter reachableClasses without execution`(
        @TempDir tmp: Path,
    ) {
        val jar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("cp-name-and-type.jar")) {
                libClass("lib.jar", "com/acme/lib/UnenteredDependency") { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "ping", "()V") { code ->
                        code.return_()
                    }
                }
                libClass("lib.jar", "com/acme/lib/MappingOnlyReturn") { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "<clinit>", "()V") { code ->
                        code.invokestatic(
                            ClassDesc.ofInternalName("com/acme/lib/UnenteredDependency"),
                            "ping",
                            MethodTypeDesc.ofDescriptor("()V"),
                        )
                        code.return_()
                    }
                }
                libClass("lib.jar", "com/acme/lib/Registry") { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "touch", "()V") { code ->
                        code.return_()
                    }
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "unreachedVerifierMethod", "()V") { code ->
                        code.aconst_null()
                        code.invokevirtual(
                            ClassDesc.ofInternalName("com/acme/lib/Registry"),
                            "buildMapping",
                            MethodTypeDesc.ofDescriptor("()Lcom/acme/lib/MappingOnlyReturn;"),
                        )
                        code.pop()
                        code.return_()
                    }
                }
                appClass(SyntheticSpringJarBuilder.DEFAULT_START_CLASS) { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "main", "([Ljava/lang/String;)V") { code ->
                        code.invokestatic(
                            ClassDesc.ofInternalName("com/acme/lib/Registry"),
                            "touch",
                            MethodTypeDesc.ofDescriptor("()V"),
                        )
                        code.return_()
                    }
                }
            }

        val res = SbobGenerator.analyze(FatJarUniverse.open(jar))
        assertTrue("com/acme/lib/MappingOnlyReturn" in res.callGraph.reachableClasses)
        assertFalse("com/acme/lib/UnenteredDependency" in res.callGraph.reachableClasses)
    }
}
