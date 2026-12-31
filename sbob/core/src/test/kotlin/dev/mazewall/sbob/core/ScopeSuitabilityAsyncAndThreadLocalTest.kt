package dev.mazewall.sbob.core

import dev.mazewall.sbob.schema.TriggerType
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.lang.classfile.ClassFile
import java.lang.classfile.CodeBuilder
import java.lang.classfile.attribute.SourceFileAttribute
import java.lang.constant.ClassDesc
import java.lang.constant.ConstantDescs
import java.lang.constant.DirectMethodHandleDesc
import java.lang.constant.DynamicCallSiteDesc
import java.lang.constant.MethodHandleDesc
import java.lang.constant.MethodTypeDesc
import java.nio.file.Path

class ScopeSuitabilityAsyncAndThreadLocalTest {
    @Test
    fun `distinguishes caller-only ThreadLocal read from internal scratch cache`(
        @TempDir tmp: Path,
    ) {
        val jar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("tl.jar")) {
                appClass("com/acme/orders/NamedTl", superClass = "java/lang/ThreadLocal")
                appClass("com/acme/orders/OrderApplication") { cb ->
                    cb.with(SourceFileAttribute.of("OrderApplication.java"))
                    val tlDesc = ClassDesc.ofInternalName("java/lang/ThreadLocal")
                    val namedDesc = ClassDesc.ofInternalName("com/acme/orders/NamedTl")
                    cb.withField("CTX", tlDesc, ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC)
                    cb.withField("CACHE", tlDesc, ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC)
                    cb.withField("NAMED", namedDesc, ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC)
                    cb.withField("WITH_INIT", tlDesc, ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC)
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "<clinit>", "()V", flags = ClassFile.ACC_STATIC) { code ->
                        code
                            .new_(namedDesc)
                            .dup()
                            .invokespecial(namedDesc, "<init>", ConstantDescs.MTD_void)
                            .putstatic(ClassDesc.ofInternalName("com/acme/orders/OrderApplication"), "NAMED", namedDesc)
                            .aconst_null()
                            .invokestatic(
                                tlDesc,
                                "withInitial",
                                MethodTypeDesc.ofDescriptor("(Ljava/util/function/Supplier;)Ljava/lang/ThreadLocal;"),
                            ).putstatic(ClassDesc.ofInternalName("com/acme/orders/OrderApplication"), "WITH_INIT", tlDesc)
                            .return_()
                    }
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "main", "([Ljava/lang/String;)V") { code ->
                        code
                            .getstatic(ClassDesc.ofInternalName("com/acme/orders/OrderApplication"), "CTX", tlDesc)
                            .aconst_null()
                            .invokevirtual(tlDesc, "set", MethodTypeDesc.ofDescriptor("(Ljava/lang/Object;)V"))
                            .getstatic(ClassDesc.ofInternalName("com/acme/orders/OrderApplication"), "NAMED", namedDesc)
                            .aconst_null()
                            .invokevirtual(namedDesc, "set", MethodTypeDesc.ofDescriptor("(Ljava/lang/Object;)V"))
                            .invokestatic(ClassDesc.ofInternalName("com/acme/orders/TlWorker"), "readsCallerCtx", ConstantDescs.MTD_void)
                            .invokestatic(ClassDesc.ofInternalName("com/acme/orders/TlWorker"), "readsNamedCallerTl", ConstantDescs.MTD_void)
                            .invokestatic(ClassDesc.ofInternalName("com/acme/orders/TlWorker"), "readsWithInitial", ConstantDescs.MTD_void)
                            .invokestatic(ClassDesc.ofInternalName("com/acme/orders/TlWorker"), "usesLocalCache", ConstantDescs.MTD_void)
                            .return_()
                    }
                }
                appClass("com/acme/orders/TlWorker") { cb ->
                    cb.with(SourceFileAttribute.of("TlWorker.java"))
                    val tlDesc = ClassDesc.ofInternalName("java/lang/ThreadLocal")
                    val namedDesc = ClassDesc.ofInternalName("com/acme/orders/NamedTl")
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "readsCallerCtx") { code ->
                        code.lineNumber(15)
                        code
                            .getstatic(ClassDesc.ofInternalName("com/acme/orders/OrderApplication"), "CTX", tlDesc)
                            .invokevirtual(tlDesc, "get", MethodTypeDesc.ofDescriptor("()Ljava/lang/Object;"))
                            .pop()
                            .return_()
                    }
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "readsNamedCallerTl") { code ->
                        code.lineNumber(21)
                        code
                            .getstatic(ClassDesc.ofInternalName("com/acme/orders/OrderApplication"), "NAMED", namedDesc)
                            .invokevirtual(namedDesc, "get", MethodTypeDesc.ofDescriptor("()Ljava/lang/Object;"))
                            .pop()
                            .return_()
                    }
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "readsWithInitial") { code ->
                        code
                            .getstatic(ClassDesc.ofInternalName("com/acme/orders/OrderApplication"), "WITH_INIT", tlDesc)
                            .invokevirtual(tlDesc, "get", MethodTypeDesc.ofDescriptor("()Ljava/lang/Object;"))
                            .pop()
                            .return_()
                    }
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "usesLocalCache") { code ->
                        code
                            .getstatic(ClassDesc.ofInternalName("com/acme/orders/OrderApplication"), "CACHE", tlDesc)
                            .invokevirtual(tlDesc, "get", MethodTypeDesc.ofDescriptor("()Ljava/lang/Object;"))
                            .pop()
                            .getstatic(ClassDesc.ofInternalName("com/acme/orders/OrderApplication"), "CACHE", tlDesc)
                            .aconst_null()
                            .invokevirtual(tlDesc, "set", MethodTypeDesc.ofDescriptor("(Ljava/lang/Object;)V"))
                            .return_()
                    }
                }
            }

        val callerReport =
            SbobGenerator.explain(
                FatJarUniverse.open(jar),
                targets = listOf("com.acme.orders.TlWorker#readsCallerCtx"),
            )
        val callerFinding =
            callerReport.scopeSuitability
                .single()
                .findings
                .single { it.kind == ScopeFindingKind.CALLER_THREAD_LOCAL_READ }
        assertEquals(ScopeFindingSeverity.WARNING, callerFinding.severity)
        assertTrue(callerFinding.witnesses.any { it.contains("OrderApplication.CTX") && it.contains("populated elsewhere") })

        val namedReport =
            SbobGenerator.explain(
                FatJarUniverse.open(jar),
                targets = listOf("com.acme.orders.TlWorker#readsNamedCallerTl"),
            )
        val namedFinding =
            namedReport.scopeSuitability
                .single()
                .findings
                .single { it.kind == ScopeFindingKind.CALLER_THREAD_LOCAL_READ }
        assertTrue(namedFinding.witnesses.any { it.contains("OrderApplication.NAMED") && it.contains("populated elsewhere") })

        val withInitReport =
            SbobGenerator.explain(
                FatJarUniverse.open(jar),
                targets = listOf("com.acme.orders.TlWorker#readsWithInitial"),
            )
        assertTrue(
            withInitReport.scopeSuitability
                .single()
                .findings
                .none { it.kind == ScopeFindingKind.CALLER_THREAD_LOCAL_READ },
        )

        val cacheReport =
            SbobGenerator.explain(
                FatJarUniverse.open(jar),
                targets = listOf("com.acme.orders.TlWorker#usesLocalCache"),
            )
        assertTrue(
            cacheReport.scopeSuitability
                .single()
                .findings
                .none { it.kind == ScopeFindingKind.CALLER_THREAD_LOCAL_READ },
        )
    }

    @Test
    fun `does not fail adapter-contributed WEB_ENDPOINT candidate with async signature`(
        @TempDir tmp: Path,
    ) {
        val jar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("adapter-web.jar")) {
                appClass("com/acme/orders/OrderApplication") { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "main", "([Ljava/lang/String;)V") { code ->
                        code
                            .invokestatic(
                                ClassDesc.ofInternalName("com/acme/orders/AsyncEndpoint"),
                                "handle",
                                MethodTypeDesc.ofDescriptor("()Ljava/util/concurrent/CompletableFuture;"),
                            ).pop()
                            .return_()
                    }
                }
                appClass("com/acme/orders/AsyncEndpoint") { cb ->
                    cb.withMethod(
                        "handle",
                        MethodTypeDesc.ofDescriptor("()Ljava/util/concurrent/CompletableFuture;"),
                        ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC,
                    ) { mb ->
                        mb.withCode { code ->
                            code
                                .aconst_null()
                                .invokestatic(
                                    ClassDesc.ofInternalName("java/util/concurrent/CompletableFuture"),
                                    "runAsync",
                                    MethodTypeDesc.ofDescriptor("(Ljava/lang/Runnable;)Ljava/util/concurrent/CompletableFuture;"),
                                ).areturn()
                        }
                    }
                }
            }
        val adapter =
            object : SbobFrameworkAdapter {
                override val id: String = "test-web-adapter"

                override fun matches(
                    universe: ClasspathUniverse,
                    options: GeneratorOptions,
                ): Boolean = true

                override fun extract(
                    universe: ClasspathUniverse,
                    options: GeneratorOptions,
                ): FrameworkContribution =
                    FrameworkContribution(
                        entryClassInternal = "com/acme/orders/OrderApplication",
                        scopedCandidates =
                            listOf(
                                ScopedEntrypointCandidate(
                                    id = "web:async",
                                    triggerType = TriggerType.WEB_ENDPOINT,
                                    method =
                                        MethodSignature(
                                            "com/acme/orders/AsyncEndpoint",
                                            "handle",
                                            "()Ljava/util/concurrent/CompletableFuture;",
                                        ),
                                ),
                            ),
                    )
            }
        val result = SbobGenerator.analyze(FatJarUniverse.open(jar), GeneratorOptions(frameworkAdapters = listOf(adapter)))
        assertTrue(result.jvmProfile.scopedEntrypoints.any { it.id == "web:async" })
    }

    @Test
    fun `detects method-reference handoffs Thread subclass JDK25 async pool APIs and bean live handle fields`(
        @TempDir tmp: Path,
    ) {
        val jar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("c19-async-pool.jar")) {
                appClass("com/acme/orders/MyWorkerThread", superClass = "java/lang/Thread")
                appClass("com/acme/orders/AsyncApis") { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "mhAsync") { code ->
                        emitMethodRefIndy(
                            code,
                            DirectMethodHandleDesc.Kind.STATIC,
                            "java/util/concurrent/CompletableFuture",
                            "runAsync",
                            "(Ljava/lang/Runnable;)Ljava/util/concurrent/CompletableFuture;",
                        )
                        code.return_()
                    }
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "mhPool") { code ->
                        emitMethodRefIndy(
                            code,
                            DirectMethodHandleDesc.Kind.INTERFACE_VIRTUAL,
                            "javax/sql/DataSource",
                            "getConnection",
                            "()Ljava/sql/Connection;",
                        )
                        code.return_()
                    }
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "threadSubclass") { code ->
                        val tDesc = ClassDesc.ofInternalName("com/acme/orders/MyWorkerThread")
                        code.new_(tDesc).dup().invokespecial(tDesc, "<init>", ConstantDescs.MTD_void)
                        code.invokevirtual(tDesc, "start", ConstantDescs.MTD_void).return_()
                    }
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "parallelSortCall") { code ->
                        code
                            .aconst_null()
                            .invokestatic(
                                ClassDesc.ofInternalName("java/util/Arrays"),
                                "parallelSort",
                                MethodTypeDesc.ofDescriptor("([I)V"),
                            ).return_()
                    }
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "orTimeoutCall") { code ->
                        code
                            .aconst_null()
                            .lconst_1()
                            .aconst_null()
                            .invokevirtual(
                                ClassDesc.ofInternalName("java/util/concurrent/CompletableFuture"),
                                "orTimeout",
                                MethodTypeDesc.ofDescriptor("(JLjava/util/concurrent/TimeUnit;)Ljava/util/concurrent/CompletableFuture;"),
                            ).pop()
                            .return_()
                    }
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "wsBuilderCall") { code ->
                        code
                            .aconst_null()
                            .invokevirtual(
                                ClassDesc.ofInternalName("java/net/http/HttpClient"),
                                "newWebSocketBuilder",
                                MethodTypeDesc.ofDescriptor("()Ljava/net/http/WebSocket\$Builder;"),
                            ).pop()
                            .return_()
                    }
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "jdbcBuilderCall") { code ->
                        code
                            .aconst_null()
                            .invokeinterface(
                                ClassDesc.ofInternalName("javax/sql/DataSource"),
                                "createConnectionBuilder",
                                MethodTypeDesc.ofDescriptor("()Ljava/sql/ConnectionBuilder;"),
                            ).pop()
                            .return_()
                    }
                    cb.withField("sock", ClassDesc.ofInternalName("java/net/Socket"), ClassFile.ACC_PRIVATE)
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "readsSocketField", "()V", flags = ClassFile.ACC_PUBLIC) { code ->
                        code
                            .aload(0)
                            .getfield(ClassDesc.ofInternalName("com/acme/orders/AsyncApis"), "sock", ClassDesc.ofInternalName("java/net/Socket"))
                            .pop()
                            .return_()
                    }
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "printsToStdout") { code ->
                        code
                            .getstatic(ClassDesc.ofInternalName("java/lang/System"), "out", ClassDesc.ofInternalName("java/io/PrintStream"))
                            .pop()
                            .return_()
                    }
                }
            }

        val report =
            SbobGenerator.explain(
                FatJarUniverse.open(jar),
                targets =
                    listOf(
                        "com.acme.orders.AsyncApis#mhAsync",
                        "com.acme.orders.AsyncApis#mhPool",
                        "com.acme.orders.AsyncApis#threadSubclass",
                        "com.acme.orders.AsyncApis#parallelSortCall",
                        "com.acme.orders.AsyncApis#orTimeoutCall",
                        "com.acme.orders.AsyncApis#wsBuilderCall",
                        "com.acme.orders.AsyncApis#jdbcBuilderCall",
                        "com.acme.orders.AsyncApis#readsSocketField",
                        "com.acme.orders.AsyncApis#printsToStdout",
                    ),
            )
        val byName = report.scopeSuitability.associateBy { it.methodSignature.substringAfter('#').substringBefore('(') }
        for (name in listOf("mhAsync", "threadSubclass", "parallelSortCall", "orTimeoutCall")) {
            assertTrue(
                checkNotNull(byName[name]).findings.any { it.kind == ScopeFindingKind.SCOPE_ASYNC_ESCAPE },
                "Expected SCOPE_ASYNC_ESCAPE for $name",
            )
        }
        for (name in listOf("mhPool", "wsBuilderCall", "jdbcBuilderCall", "readsSocketField")) {
            assertTrue(
                checkNotNull(byName[name]).findings.any { it.kind == ScopeFindingKind.SCOPE_LIVE_HANDLE_OR_POOL },
                "Expected SCOPE_LIVE_HANDLE_OR_POOL for $name",
            )
        }
        assertFalse(checkNotNull(byName["printsToStdout"]).hasBlockingError)
    }

    @Test
    fun `tracks withInitial plus external set distinct instance ThreadLocals ScopedValue covariant get and debug labels`(
        @TempDir tmp: Path,
    ) {
        val jar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("tl-i37.jar")) {
                appClass("com/acme/orders/CovariantTl", superClass = "java/lang/ThreadLocal") { cb ->
                    cb.withMethod("get", MethodTypeDesc.ofDescriptor("()Ljava/lang/String;"), ClassFile.ACC_PUBLIC) { mb ->
                        mb.withCode { it.aconst_null().areturn() }
                    }
                }
                appClass("com/acme/orders/TlHolder") { cb ->
                    val tlDesc = ClassDesc.ofInternalName("java/lang/ThreadLocal")
                    val svDesc = ClassDesc.ofInternalName("java/lang/ScopedValue")
                    val covDesc = ClassDesc.ofInternalName("com/acme/orders/CovariantTl")
                    cb.withField("WI_SET", tlDesc, ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC)
                    cb.withField("SV", svDesc, ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC)
                    cb.withField("COV", covDesc, ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC)
                    cb.withField("instInit", tlDesc, ClassFile.ACC_PUBLIC)
                    cb.withField("instExt", tlDesc, ClassFile.ACC_PUBLIC)
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "<clinit>", "()V", flags = ClassFile.ACC_STATIC) { code ->
                        code
                            .aconst_null()
                            .invokestatic(
                                tlDesc,
                                "withInitial",
                                MethodTypeDesc.ofDescriptor("(Ljava/util/function/Supplier;)Ljava/lang/ThreadLocal;"),
                            ).putstatic(ClassDesc.ofInternalName("com/acme/orders/TlHolder"), "WI_SET", tlDesc)
                            .return_()
                    }
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "initInst", "()V", flags = ClassFile.ACC_PUBLIC) { code ->
                        code
                            .aload(0)
                            .aconst_null()
                            .invokestatic(
                                tlDesc,
                                "withInitial",
                                MethodTypeDesc.ofDescriptor("(Ljava/util/function/Supplier;)Ljava/lang/ThreadLocal;"),
                            ).putfield(ClassDesc.ofInternalName("com/acme/orders/TlHolder"), "instInit", tlDesc)
                            .aload(0)
                            .getfield(ClassDesc.ofInternalName("com/acme/orders/TlHolder"), "instExt", tlDesc)
                            .aconst_null()
                            .invokevirtual(tlDesc, "set", MethodTypeDesc.ofDescriptor("(Ljava/lang/Object;)V"))
                            .return_()
                    }
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "readWiSet") { code ->
                        val dbgLabel = code.newLabel()
                        code
                            .getstatic(ClassDesc.ofInternalName("com/acme/orders/TlHolder"), "WI_SET", tlDesc)
                            .labelBinding(dbgLabel)
                            .lineNumber(12)
                            .invokevirtual(tlDesc, "get", MethodTypeDesc.ofDescriptor("()Ljava/lang/Object;"))
                            .pop()
                            .return_()
                    }
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "readInstExt", "()V", flags = ClassFile.ACC_PUBLIC) { code ->
                        code
                            .aload(0)
                            .getfield(ClassDesc.ofInternalName("com/acme/orders/TlHolder"), "instExt", tlDesc)
                            .invokevirtual(tlDesc, "get", MethodTypeDesc.ofDescriptor("()Ljava/lang/Object;"))
                            .pop()
                            .return_()
                    }
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "readSv") { code ->
                        code
                            .getstatic(ClassDesc.ofInternalName("com/acme/orders/TlHolder"), "SV", svDesc)
                            .invokevirtual(svDesc, "get", MethodTypeDesc.ofDescriptor("()Ljava/lang/Object;"))
                            .pop()
                            .return_()
                    }
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "readCov") { code ->
                        code
                            .getstatic(ClassDesc.ofInternalName("com/acme/orders/TlHolder"), "COV", covDesc)
                            .invokevirtual(covDesc, "get", MethodTypeDesc.ofDescriptor("()Ljava/lang/String;"))
                            .pop()
                            .return_()
                    }
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "writeWithIadd") { code ->
                        code
                            .getstatic(ClassDesc.ofInternalName("com/acme/orders/TlHolder"), "WI_SET", tlDesc)
                            .iconst_1()
                            .iconst_2()
                            .iadd()
                            .invokestatic(
                                ClassDesc.ofInternalName("java/lang/Integer"),
                                "valueOf",
                                MethodTypeDesc.ofDescriptor("(I)Ljava/lang/Integer;"),
                            ).invokevirtual(tlDesc, "set", MethodTypeDesc.ofDescriptor("(Ljava/lang/Object;)V"))
                            .return_()
                    }
                }
                appClass("com/acme/orders/OrderApplication") { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "main", "([Ljava/lang/String;)V") { code ->
                        code
                            .invokestatic(ClassDesc.ofInternalName("com/acme/orders/TlHolder"), "writeWithIadd", ConstantDescs.MTD_void)
                            .new_(ClassDesc.ofInternalName("com/acme/orders/TlHolder"))
                            .dup()
                            .invokespecial(ClassDesc.ofInternalName("com/acme/orders/TlHolder"), "<init>", ConstantDescs.MTD_void)
                            .invokevirtual(ClassDesc.ofInternalName("com/acme/orders/TlHolder"), "initInst", ConstantDescs.MTD_void)
                            .return_()
                    }
                }
            }

        val report =
            SbobGenerator.explain(
                FatJarUniverse.open(jar),
                targets =
                    listOf(
                        "com.acme.orders.TlHolder#readWiSet",
                        "com.acme.orders.TlHolder#readInstExt",
                        "com.acme.orders.TlHolder#readSv",
                        "com.acme.orders.TlHolder#readCov",
                    ),
            )
        val byName = report.scopeSuitability.associateBy { it.methodSignature.substringAfter('#').substringBefore('(') }
        val wiFinding = checkNotNull(byName["readWiSet"]).findings.single { it.kind == ScopeFindingKind.CALLER_THREAD_LOCAL_READ }
        assertTrue(wiFinding.witnesses.any { it.contains("WI_SET") && it.contains("populated elsewhere") })
        val instFinding = checkNotNull(byName["readInstExt"]).findings.single { it.kind == ScopeFindingKind.CALLER_THREAD_LOCAL_READ }
        assertTrue(instFinding.witnesses.any { it.contains("TlHolder.instExt") && it.contains("populated elsewhere") })
        assertTrue(checkNotNull(byName["readSv"]).findings.any { it.kind == ScopeFindingKind.CALLER_THREAD_LOCAL_READ })
        assertTrue(checkNotNull(byName["readCov"]).findings.any { it.kind == ScopeFindingKind.CALLER_THREAD_LOCAL_READ })
    }

    private fun emitMethodRefIndy(
        code: CodeBuilder,
        kind: DirectMethodHandleDesc.Kind,
        ownerInternal: String,
        methodName: String,
        methodDesc: String,
    ) {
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
        val targetHandle =
            MethodHandleDesc.ofMethod(
                kind,
                ClassDesc.ofInternalName(ownerInternal),
                methodName,
                MethodTypeDesc.ofDescriptor(methodDesc),
            )
        code.invokedynamic(
            DynamicCallSiteDesc.of(
                bsm,
                "run",
                MethodTypeDesc.ofDescriptor("()Ljava/lang/Runnable;"),
                ConstantDescs.MTD_void,
                targetHandle,
                ConstantDescs.MTD_void,
            ),
        )
        code.pop()
    }
}
