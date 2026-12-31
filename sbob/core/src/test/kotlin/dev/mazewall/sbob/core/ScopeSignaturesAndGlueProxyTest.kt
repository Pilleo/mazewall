package dev.mazewall.sbob.core

import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.SbobFailureException
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.lang.classfile.attribute.RecordComponentInfo
import java.lang.classfile.attribute.RuntimeInvisibleAnnotationsAttribute
import java.lang.constant.ClassDesc
import java.lang.constant.MethodTypeDesc
import java.nio.file.Path
import java.lang.classfile.MethodSignature as JvmGenericMethodSignature

class ScopeSignaturesAndGlueProxyTest {
    @Test
    fun `detects generic bounds wrapped records async generics suspend default JDK handles inherited targets bridges and dynamic escapes`(
        @TempDir tmp: Path,
    ) {
        val jar = buildSigTargetJar(tmp.resolve("sig-target-i36-i37.jar"))
        val report =
            SbobGenerator.explain(
                FatJarUniverse.open(jar),
                targets =
                    listOf(
                        "com.acme.orders.SigCases#boundedVar",
                        "com.acme.orders.SigCases#wrappedRecord",
                        "com.acme.orders.SigCases#asyncGeneric",
                        "com.acme.orders.SigCases#suspendDefault\$default",
                        "com.acme.orders.SigCases#takesHttpClient",
                        "com.acme.orders.SigCases#handle",
                        "com.acme.orders.SigCases#dynamicReflect",
                        "com.acme.orders.SigCases#loadsNativeLib",
                        "com.acme.orders.SubGeneric#takesOptStream(Ljava/util/Optional;)V",
                        "com.acme.orders.SubGeneric#overloaded",
                    ),
            )
        val bySig = report.scopeSuitability.associateBy { it.methodSignature }
        assertTrue(checkNotNull(bySig["com/acme/orders/BaseGeneric#takesOptStream(Ljava/util/Optional;)V"]).hasBlockingError)
        assertTrue(bySig.keys.any { it == "com/acme/orders/BaseGeneric#overloaded(I)V" })
        assertTrue(bySig.keys.any { it == "com/acme/orders/SubGeneric#overloaded(Ljava/lang/String;)V" })
        assertEquals(1, bySig.keys.count { it.contains("#handle(") })
        assertTrue(checkNotNull(bySig["com/acme/orders/SigCases#boundedVar(Ljava/util/List;)V"]).hasBlockingError)
        assertTrue(checkNotNull(bySig["com/acme/orders/SigCases#wrappedRecord(Ljava/util/Optional;)V"]).hasBlockingError)
        assertTrue(checkNotNull(bySig["com/acme/orders/SigCases#asyncGeneric()Ljava/util/Optional;"]).hasBlockingError)
        assertTrue(
            checkNotNull(
                bySig["com/acme/orders/SigCases#suspendDefault\$default(Lkotlin/coroutines/Continuation;ILjava/lang/Object;)V"],
            ).hasBlockingError,
        )
        assertTrue(checkNotNull(bySig["com/acme/orders/SigCases#takesHttpClient(Ljava/net/http/HttpClient;)V"]).hasBlockingError)
        assertEquals(
            ScopeSuitabilityVerdict.BETTER_AS_PORTAL_PROCESS,
            checkNotNull(bySig["com/acme/orders/SigCases#dynamicReflect(Ljava/lang/String;)V"]).verdict,
        )
        assertEquals(
            ScopeSuitabilityVerdict.BETTER_AS_PORTAL_PROCESS,
            checkNotNull(bySig["com/acme/orders/SigCases#loadsNativeLib()V"]).verdict,
        )
    }

    private fun buildSigTargetJar(dest: Path): Path =
        SyntheticSpringJarBuilder.buildFatJar(dest) {
            appClass("com/acme/orders/SocketBox") { cb ->
                cb.withFlags(java.lang.classfile.ClassFile.ACC_PUBLIC or java.lang.classfile.ClassFile.ACC_FINAL)
                cb.with(
                    java.lang.classfile.attribute.RecordAttribute.of(
                        RecordComponentInfo.of("sock", ClassDesc.ofInternalName("java/net/Socket")),
                    ),
                )
            }
            appClass("com/acme/orders/BaseGeneric") { cb ->
                cb.withMethod(
                    "takesOptStream",
                    MethodTypeDesc.ofDescriptor("(Ljava/util/Optional;)V"),
                    java.lang.classfile.ClassFile.ACC_PUBLIC,
                ) { mb ->
                    mb.with(
                        java.lang.classfile.attribute.SignatureAttribute.of(
                            JvmGenericMethodSignature.parseFrom("(Ljava/util/Optional<Ljava/io/InputStream;>;)V"),
                        ),
                    )
                    mb.withCode { it.return_() }
                }
                SyntheticSpringJarBuilder.addVoidMethod(cb, "overloaded", "(I)V", flags = java.lang.classfile.ClassFile.ACC_PUBLIC) {
                    it.return_()
                }
            }
            appClass("com/acme/orders/SubGeneric", superClass = "com/acme/orders/BaseGeneric") { cb ->
                SyntheticSpringJarBuilder.addVoidMethod(
                    cb,
                    "overloaded",
                    "(Ljava/lang/String;)V",
                    flags = java.lang.classfile.ClassFile.ACC_PUBLIC,
                ) { it.return_() }
            }
            appClass("com/acme/orders/SigCases") { cb ->
                cb.withMethod(
                    "boundedVar",
                    MethodTypeDesc.ofDescriptor("(Ljava/util/List;)V"),
                    java.lang.classfile.ClassFile.ACC_PUBLIC or java.lang.classfile.ClassFile.ACC_STATIC,
                ) { mb ->
                    mb.with(
                        java.lang.classfile.attribute.SignatureAttribute.of(
                            JvmGenericMethodSignature.parseFrom("<T:Ljava/io/InputStream;>(Ljava/util/List<TT;>;)V"),
                        ),
                    )
                    mb.withCode { it.return_() }
                }
                cb.withMethod(
                    "wrappedRecord",
                    MethodTypeDesc.ofDescriptor("(Ljava/util/Optional;)V"),
                    java.lang.classfile.ClassFile.ACC_PUBLIC or java.lang.classfile.ClassFile.ACC_STATIC,
                ) { mb ->
                    mb.with(
                        java.lang.classfile.attribute.SignatureAttribute.of(
                            JvmGenericMethodSignature.parseFrom("(Ljava/util/Optional<Lcom/acme/orders/SocketBox;>;)V"),
                        ),
                    )
                    mb.withCode { it.return_() }
                }
                cb.withMethod(
                    "asyncGeneric",
                    MethodTypeDesc.ofDescriptor("()Ljava/util/Optional;"),
                    java.lang.classfile.ClassFile.ACC_PUBLIC or java.lang.classfile.ClassFile.ACC_STATIC,
                ) { mb ->
                    mb.with(
                        java.lang.classfile.attribute.SignatureAttribute.of(
                            JvmGenericMethodSignature.parseFrom(
                                "()Ljava/util/Optional<Ljava/util/concurrent/CompletableFuture<Ljava/lang/String;>;>;",
                            ),
                        ),
                    )
                    mb.withCode { it.aconst_null().areturn() }
                }
                SyntheticSpringJarBuilder.addVoidMethod(
                    cb,
                    "suspendDefault\$default",
                    "(Lkotlin/coroutines/Continuation;ILjava/lang/Object;)V",
                ) { it.return_() }
                SyntheticSpringJarBuilder.addVoidMethod(cb, "takesHttpClient", "(Ljava/net/http/HttpClient;)V") { it.return_() }
                SyntheticSpringJarBuilder.addVoidMethod(cb, "handle", "(Ljava/io/InputStream;)V", flags = java.lang.classfile.ClassFile.ACC_PUBLIC) {
                    it.return_()
                }
                SyntheticSpringJarBuilder.addVoidMethod(
                    cb,
                    "handle",
                    "(Ljava/lang/Object;)V",
                    flags =
                        java.lang.classfile.ClassFile.ACC_PUBLIC or
                            java.lang.classfile.ClassFile.ACC_SYNTHETIC or
                            java.lang.classfile.ClassFile.ACC_BRIDGE,
                ) { it.return_() }
                SyntheticSpringJarBuilder.addVoidMethod(cb, "dynamicReflect", "(Ljava/lang/String;)V") { code ->
                    code
                        .aload(0)
                        .invokestatic(
                            ClassDesc.ofInternalName("java/lang/Class"),
                            "forName",
                            MethodTypeDesc.ofDescriptor("(Ljava/lang/String;)Ljava/lang/Class;"),
                        ).pop()
                        .return_()
                }
                SyntheticSpringJarBuilder.addVoidMethod(cb, "loadsNativeLib") { code ->
                    SyntheticSpringJarBuilder.ldcString(code, "demo")
                    code
                        .invokestatic(
                            ClassDesc.ofInternalName("java/lang/System"),
                            "loadLibrary",
                            MethodTypeDesc.ofDescriptor("(Ljava/lang/String;)V"),
                        ).return_()
                }
            }
        }

    @Test
    fun `avoids false cleanup tips from unreachable clinit and method-ref multiplicity and sanitizes formatter output`(
        @TempDir tmp: Path,
    ) {
        val jar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("cut-and-fmt.jar")) {
                appClass("com/acme/orders/ClinitEmitter") { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "<clinit>", "()V", flags = java.lang.classfile.ClassFile.ACC_STATIC) { code ->
                        code
                            .aconst_null()
                            .invokestatic(
                                ClassDesc.ofInternalName("java/nio/file/Files"),
                                "readString",
                                MethodTypeDesc.ofDescriptor("(Ljava/nio/file/Path;)Ljava/lang/String;"),
                            ).pop()
                            .return_()
                    }
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "pureHelper") { it.return_() }
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "entry") { code ->
                        code
                            .invokestatic(
                                ClassDesc.ofInternalName("com/acme/orders/ClinitEmitter"),
                                "pureHelper",
                                java.lang.constant.ConstantDescs.MTD_void,
                            ).return_()
                    }
                }
                appClass("com/acme/orders/DualRef") { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "sink") { code ->
                        repeat(2) {
                            code
                                .aconst_null()
                                .aconst_null()
                                .iconst_0()
                                .anewarray(ClassDesc.ofInternalName("java/nio/file/OpenOption"))
                                .invokestatic(
                                    ClassDesc.ofInternalName("java/nio/file/Files"),
                                    "write",
                                    MethodTypeDesc.ofDescriptor("(Ljava/nio/file/Path;[B[Ljava/nio/file/OpenOption;)Ljava/nio/file/Path;"),
                                ).pop()
                        }
                        code.return_()
                    }
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "entry") { code ->
                        code.invokestatic(
                            ClassDesc.ofInternalName("com/acme/orders/DualRef"),
                            "sink",
                            java.lang.constant.ConstantDescs.MTD_void,
                        )
                        SyntheticSpringJarBuilder.emitLambdaInvoke(code, "com/acme/orders/DualRef", "sink")
                        code.return_()
                    }
                }
                appClass("com/acme/orders/AnsiScope") { cb ->
                    val scopeAnn =
                        RuntimeInvisibleAnnotationsAttribute.of(
                            SyntheticSpringJarBuilder.annotation("dev/mazewall/sbob/annotations/SbobScope"),
                        )
                    cb.withMethod(
                        "blocked",
                        MethodTypeDesc.ofDescriptor("(Ljava/io/InputStream;)V"),
                        java.lang.classfile.ClassFile.ACC_PUBLIC or java.lang.classfile.ClassFile.ACC_STATIC,
                    ) { mb ->
                        mb.with(scopeAnn)
                        mb.withCode { it.return_() }
                    }
                }
                appClass("com/acme/orders/OrderApplication") { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "main", "([Ljava/lang/String;)V") { code ->
                        code
                            .invokestatic(
                                ClassDesc.ofInternalName("com/acme/orders/ClinitEmitter"),
                                "entry",
                                java.lang.constant.ConstantDescs.MTD_void,
                            ).invokestatic(
                                ClassDesc.ofInternalName("com/acme/orders/DualRef"),
                                "entry",
                                java.lang.constant.ConstantDescs.MTD_void,
                            ).aconst_null()
                            .invokestatic(
                                ClassDesc.ofInternalName("com/acme/orders/AnsiScope"),
                                "blocked",
                                MethodTypeDesc.ofDescriptor("(Ljava/io/InputStream;)V"),
                            ).return_()
                    }
                }
            }

        val report =
            SbobGenerator.explain(
                FatJarUniverse.open(jar),
                targets =
                    listOf(
                        "com.acme.orders.ClinitEmitter#entry",
                        "com.acme.orders.DualRef#entry",
                        "com.acme.orders.AnsiScope#blocked",
                    ),
            )
        val clinitEntry = report.scopeSuitability.single { it.methodSignature.startsWith("com/acme/orders/ClinitEmitter#entry") }
        assertTrue(clinitEntry.cleanupTips.isEmpty())
        val dualEntry = report.scopeSuitability.single { it.methodSignature.startsWith("com/acme/orders/DualRef#entry") }
        assertTrue(dualEntry.cleanupTips.isEmpty())
        val blockedText = report.scopeSuitability.single { it.methodSignature.startsWith("com/acme/orders/AnsiScope#blocked") }
        val sb = StringBuilder()
        blockedText.appendText(sb)
        val rendered = sb.toString()
        assertFalse(rendered.contains("pure in-memory computation"))
        assertTrue(rendered.contains("none statically detected (see blocking errors below)"))
        assertFalse(rendered.contains("(id: com/acme/orders/AnsiScope#blocked"))

        val injected =
            ScopeTargetAssessment(
                methodSignature = "com/acme/X#m()V",
                displaySignature = "com.acme.X.m(): void",
                isExplicitScope = true,
                scopeId = "safe\u001b[31m\nFAKE",
                verdict = ScopeSuitabilityVerdict.GOOD_CANDIDATE,
                verdictHeadline = "OK",
                allowedEffects = emptyList(),
                blockedEffectsVsSteadyState = emptyList(),
            )
        val ansiSb = StringBuilder()
        injected.appendText(ansiSb)
        assertFalse(ansiSb.toString().contains('\u001b'))
        assertFalse(ansiSb.toString().contains("\nFAKE"))
    }

    @Test
    fun `excludes syntheticGlueClasses proxy from concrete @SbobScope while keeping real subclass and interface checks`(
        @TempDir tmp: Path,
    ) {
        val jar = buildGlueProxyJar(tmp.resolve("glue-proxy.jar"))
        val adapter =
            object : SbobFrameworkAdapter {
                override val id: String = "synthetic-glue-test"
                override val priority: Int = 100

                override fun matches(
                    universe: ClasspathUniverse,
                    options: GeneratorOptions,
                ): Boolean = true

                override fun extract(
                    universe: ClasspathUniverse,
                    options: GeneratorOptions,
                ): FrameworkContribution =
                    FrameworkContribution(
                        entryClassInternal = SyntheticSpringJarBuilder.DEFAULT_START_CLASS,
                        phaseARootClasses =
                            setOf(
                                "com/acme/orders/ConcreteBean",
                                "com/acme/orders/ConcreteBean\$Intercepted",
                                "com/acme/orders/BaseBean",
                                "com/acme/orders/RealSubBean",
                                "com/acme/orders/ProxyApi",
                                "com/acme/orders/RealApiImpl",
                                "com/acme/orders/RealApiImpl\$Intercepted",
                            ),
                        phaseAInstantiatedClasses =
                            setOf(
                                "com/acme/orders/ConcreteBean\$Intercepted",
                                "com/acme/orders/RealSubBean",
                                "com/acme/orders/RealApiImpl\$Intercepted",
                            ),
                        syntheticGlueClasses =
                            setOf(
                                "com/acme/orders/ConcreteBean\$Intercepted",
                                "com/acme/orders/RealApiImpl\$Intercepted",
                            ),
                    )
            }
        val ex =
            assertThrows(SbobFailureException::class.java) {
                SbobGenerator.analyze(FatJarUniverse.open(jar), GeneratorOptions(frameworkAdapters = listOf(adapter)))
            }
        assertEquals(ExitCode.ERR_UNBOUND_REFLECTION_OR_ESCAPE, ex.exitCode)
        val msg = ex.message.orEmpty()
        assertFalse(msg.contains("ConcreteBean.run"))
        assertTrue(msg.contains("BaseBean.run"))
        assertTrue(msg.contains("ProxyApi.run"))
        assertFalse(msg.contains("JVM_EFFECT_FS_WRITE_MUTATE"))
        assertFalse(ex.witnessChain.any { it.contains("ConcreteBean\$Intercepted") })
        assertFalse(ex.witnessChain.any { it.contains("RealApiImpl\$Intercepted") })
    }

    private fun buildGlueProxyJar(dest: Path): Path {
        val scopeAnn =
            RuntimeInvisibleAnnotationsAttribute.of(
                SyntheticSpringJarBuilder.annotation("dev/mazewall/sbob/annotations/SbobScope"),
            )
        val execDesc = MethodTypeDesc.ofDescriptor("(Ljava/lang/Runnable;)V")
        val cf =
            java.lang.classfile.ClassFile
                .of()
        return SyntheticSpringJarBuilder.buildFatJar(dest) {
            appClass("com/acme/orders/ConcreteBean") { cb ->
                cb.withMethod("run", java.lang.constant.ConstantDescs.MTD_void, java.lang.classfile.ClassFile.ACC_PUBLIC) { mb ->
                    mb.with(scopeAnn)
                    mb.withCode { it.return_() }
                }
            }
            appClass("com/acme/orders/ConcreteBean\$Intercepted", superClass = "com/acme/orders/ConcreteBean") { cb ->
                SyntheticSpringJarBuilder.addVoidMethod(cb, "run", "()V", flags = java.lang.classfile.ClassFile.ACC_PUBLIC) { code ->
                    code
                        .aconst_null()
                        .aconst_null()
                        .invokeinterface(ClassDesc.ofInternalName("java/util/concurrent/Executor"), "execute", execDesc)
                        .return_()
                }
            }
            appClass("com/acme/orders/BaseBean") { cb ->
                cb.withMethod("run", java.lang.constant.ConstantDescs.MTD_void, java.lang.classfile.ClassFile.ACC_PUBLIC) { mb ->
                    mb.with(scopeAnn)
                    mb.withCode { it.return_() }
                }
            }
            appClass("com/acme/orders/RealSubBean", superClass = "com/acme/orders/BaseBean") { cb ->
                SyntheticSpringJarBuilder.addVoidMethod(cb, "run", "()V", flags = java.lang.classfile.ClassFile.ACC_PUBLIC) { code ->
                    code
                        .aconst_null()
                        .aconst_null()
                        .invokeinterface(ClassDesc.ofInternalName("java/util/concurrent/Executor"), "execute", execDesc)
                        .return_()
                }
            }
            appClasses["com/acme/orders/ProxyApi.class"] =
                cf.build(ClassDesc.ofInternalName("com/acme/orders/ProxyApi")) { cb ->
                    cb.withVersion(69, 0)
                    cb.withFlags(
                        java.lang.classfile.ClassFile.ACC_PUBLIC or
                            java.lang.classfile.ClassFile.ACC_INTERFACE or
                            java.lang.classfile.ClassFile.ACC_ABSTRACT,
                    )
                    cb.withSuperclass(java.lang.constant.ConstantDescs.CD_Object)
                    cb.withMethod(
                        "run",
                        java.lang.constant.ConstantDescs.MTD_void,
                        java.lang.classfile.ClassFile.ACC_PUBLIC or java.lang.classfile.ClassFile.ACC_ABSTRACT,
                    ) { mb -> mb.with(scopeAnn) }
                }
            appClasses["com/acme/orders/RealApiImpl.class"] =
                cf.build(ClassDesc.ofInternalName("com/acme/orders/RealApiImpl")) { cb ->
                    cb.withVersion(69, 0)
                    cb.withFlags(java.lang.classfile.ClassFile.ACC_PUBLIC)
                    cb.withSuperclass(java.lang.constant.ConstantDescs.CD_Object)
                    cb.withInterfaceSymbols(ClassDesc.ofInternalName("com/acme/orders/ProxyApi"))
                    cb.withMethodBody(
                        "<init>",
                        java.lang.constant.ConstantDescs.MTD_void,
                        java.lang.classfile.ClassFile.ACC_PUBLIC,
                    ) { code ->
                        code
                            .aload(0)
                            .invokespecial(java.lang.constant.ConstantDescs.CD_Object, "<init>", java.lang.constant.ConstantDescs.MTD_void)
                            .return_()
                    }
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "run", "()V", flags = java.lang.classfile.ClassFile.ACC_PUBLIC) { code ->
                        code
                            .aconst_null()
                            .aconst_null()
                            .invokeinterface(ClassDesc.ofInternalName("java/util/concurrent/Executor"), "execute", execDesc)
                            .return_()
                    }
                }
            appClass("com/acme/orders/RealApiImpl\$Intercepted", superClass = "com/acme/orders/RealApiImpl") { cb ->
                SyntheticSpringJarBuilder.addVoidMethod(cb, "run", "()V", flags = java.lang.classfile.ClassFile.ACC_PUBLIC) { code ->
                    code
                        .aconst_null()
                        .invokestatic(
                            ClassDesc.ofInternalName("java/nio/file/Files"),
                            "deleteIfExists",
                            MethodTypeDesc.ofDescriptor("(Ljava/nio/file/Path;)Z"),
                        ).pop()
                        .return_()
                }
            }
        }
    }

    @Test
    fun `ignores sequential StreamSupport stream false and flags parallel true`(
        @TempDir tmp: Path,
    ) {
        val desc = MethodTypeDesc.ofDescriptor("(Ljava/util/Spliterator;Z)Ljava/util/stream/Stream;")
        val ss = ClassDesc.ofInternalName("java/util/stream/StreamSupport")
        val jar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("stream-support.jar")) {
                appClass("com/acme/orders/StreamCalls") { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "seq") { c ->
                        c
                            .aconst_null()
                            .iconst_0()
                            .invokestatic(ss, "stream", desc)
                            .pop()
                            .return_()
                    }
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "par") { c ->
                        c
                            .aconst_null()
                            .iconst_1()
                            .invokestatic(ss, "stream", desc)
                            .pop()
                            .return_()
                    }
                }
            }
        val targets = listOf("com.acme.orders.StreamCalls#seq", "com.acme.orders.StreamCalls#par")
        val byName =
            SbobGenerator
                .explain(FatJarUniverse.open(jar), targets = targets)
                .scopeSuitability
                .associateBy { it.methodSignature.substringAfter('#').substringBefore('(') }
        assertFalse(checkNotNull(byName["seq"]).findings.any { it.kind == ScopeFindingKind.SCOPE_ASYNC_ESCAPE })
        assertTrue(checkNotNull(byName["par"]).findings.any { it.kind == ScopeFindingKind.SCOPE_ASYNC_ESCAPE })
    }
}
