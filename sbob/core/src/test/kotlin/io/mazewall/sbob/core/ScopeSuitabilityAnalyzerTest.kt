package io.mazewall.sbob.core

import io.mazewall.sbob.schema.EscapeKind
import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.JvmEffect
import io.mazewall.sbob.schema.SbobFailureException
import io.mazewall.sbob.schema.SbobWaivers
import io.mazewall.sbob.schema.TriggerType
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.junit.jupiter.api.io.TempDir
import java.lang.classfile.Attributes
import java.lang.classfile.ClassFile
import java.lang.classfile.ClassSignature
import java.lang.classfile.CodeBuilder
import java.lang.classfile.Signature
import java.lang.classfile.attribute.RecordAttribute
import java.lang.classfile.attribute.RecordComponentInfo
import java.lang.classfile.attribute.RuntimeInvisibleAnnotationsAttribute
import java.lang.classfile.attribute.SignatureAttribute
import java.lang.classfile.attribute.SourceFileAttribute
import java.lang.constant.ClassDesc
import java.lang.constant.ConstantDescs
import java.lang.constant.DirectMethodHandleDesc
import java.lang.constant.DynamicCallSiteDesc
import java.lang.constant.MethodHandleDesc
import java.lang.constant.MethodTypeDesc
import java.nio.file.Path
import java.time.LocalDate
import java.util.ServiceLoader
import java.lang.classfile.MethodSignature as JvmGenericMethodSignature

class ScopeSuitabilityAnalyzerTest {
    @Test
    fun `pure parser is GOOD_CANDIDATE with plain English output and zero jargon`(
        @TempDir tmp: Path,
    ) {
        val jar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("pure.jar")) {
                appClass("com/acme/orders/OrderApplication") { cb ->
                    cb.with(SourceFileAttribute.of("OrderApplication.java"))
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "main", "([Ljava/lang/String;)V") { code ->
                        code.lineNumber(12)
                        emitFilesRead(code)
                        emitSocketConnect(code)
                        code
                            .new_(ClassDesc.ofInternalName("com/acme/orders/OrderParser"))
                            .dup()
                            .invokespecial(ClassDesc.ofInternalName("com/acme/orders/OrderParser"), "<init>", ConstantDescs.MTD_void)
                            .aconst_null()
                            .invokevirtual(
                                ClassDesc.ofInternalName("com/acme/orders/OrderParser"),
                                "parse",
                                MethodTypeDesc.ofDescriptor("(Ljava/lang/String;)Ljava/lang/String;"),
                            ).pop()
                            .return_()
                    }
                }
                appClass("com/acme/orders/OrderParser") { cb ->
                    cb.with(SourceFileAttribute.of("OrderParser.java"))
                    val scopeAnn = RuntimeInvisibleAnnotationsAttribute.of(SyntheticSpringJarBuilder.annotation(SBOB_SCOPE))
                    cb.withMethod("parse", MethodTypeDesc.ofDescriptor("(Ljava/lang/String;)Ljava/lang/String;"), ClassFile.ACC_PUBLIC) { mb ->
                        mb.with(scopeAnn)
                        mb.withCode { code ->
                            code.aload(1).areturn()
                        }
                    }
                }
            }

        val report = SbobGenerator.explain(FatJarUniverse.open(jar))
        assertEquals(1, report.scopeSuitability.size)
        val assessment = report.scopeSuitability.single()
        assertEquals(ScopeSuitabilityVerdict.GOOD_CANDIDATE, assessment.verdict)
        assertTrue(assessment.isExplicitScope)
        assertTrue(assessment.allowedEffects.isEmpty())
        assertTrue(JvmEffect.JVM_EFFECT_FS_READ in assessment.blockedEffectsVsSteadyState)
        assertTrue(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP in assessment.blockedEffectsVsSteadyState)

        val text = report.toText()
        assertTrue(text.contains("GOOD CANDIDATE FOR @SbobScope (Thread Sandbox)"))
        assertTrue(text.contains("reading files from disk"))
        assertTrue(text.contains("outbound TCP network connections"))
        assertFalse(text.contains("Stage K1"))
        assertFalse(text.contains("Pass B"))
        assertFalse(text.contains("CLONE_VM"))
        assertFalse(text.contains("POOLED_FD_BORROWER"))
        val suitabilitySection = report.renderScopeSuitabilityText()
        assertFalse(suitabilitySection.contains("JVM_EFFECT_"))
    }

    @Test
    fun `finds single-call cleanup tip and avoids false tip on diamond paths`(
        @TempDir tmp: Path,
    ) {
        val jar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("tips.jar")) {
                appClass("com/acme/orders/OrderApplication") { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "main", "([Ljava/lang/String;)V") { code ->
                        emitSocketConnect(code)
                        code
                            .invokestatic(ClassDesc.ofInternalName("com/acme/orders/TipService"), "singleCall", ConstantDescs.MTD_void)
                            .invokestatic(ClassDesc.ofInternalName("com/acme/orders/TipService"), "diamond", ConstantDescs.MTD_void)
                            .return_()
                    }
                }
                libClass("fake-logger-1.0.jar", "com/acme/log/AuditLogger") { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "write") { code ->
                        emitFilesWrite(code)
                        code.return_()
                    }
                }
                appClass("com/acme/orders/TipService") { cb ->
                    cb.with(SourceFileAttribute.of("TipService.java"))
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "singleCall") { code ->
                        code.lineNumber(42)
                        code.invokestatic(ClassDesc.ofInternalName("com/acme/log/AuditLogger"), "write", ConstantDescs.MTD_void)
                        code.return_()
                    }
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "diamond") { code ->
                        code.invokestatic(ClassDesc.ofInternalName("com/acme/orders/TipService"), "left", ConstantDescs.MTD_void)
                        code.invokestatic(ClassDesc.ofInternalName("com/acme/orders/TipService"), "right", ConstantDescs.MTD_void)
                        code.return_()
                    }
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "left") { code ->
                        code.invokestatic(ClassDesc.ofInternalName("com/acme/log/AuditLogger"), "write", ConstantDescs.MTD_void)
                        code.return_()
                    }
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "right") { code ->
                        code.invokestatic(ClassDesc.ofInternalName("com/acme/log/AuditLogger"), "write", ConstantDescs.MTD_void)
                        code.return_()
                    }
                }
            }

        val singleReport =
            SbobGenerator.explain(
                FatJarUniverse.open(jar),
                targets = listOf("com.acme.orders.TipService#singleCall"),
            )
        val single = singleReport.scopeSuitability.single()
        assertEquals(ScopeSuitabilityVerdict.GOOD_CANDIDATE, single.verdict)
        assertTrue(single.verdictHeadline.contains("1 easy improvement"))
        val tip = single.cleanupTips.single()
        assertEquals(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE, tip.effect)
        assertTrue(tip.yieldsZeroOsAccess)
        assertTrue(tip.sourceLocation.contains("TipService.java:42"))

        val diamondReport =
            SbobGenerator.explain(
                FatJarUniverse.open(jar),
                targets = listOf("com.acme.orders.TipService#diamond"),
            )
        assertTrue(
            diamondReport.scopeSuitability
                .single()
                .cleanupTips
                .isEmpty(),
        )
    }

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
    fun `blocks async escapes and live handles on SbobScope while explain exits cleanly and waivers work`(
        @TempDir tmp: Path,
    ) {
        val jar = buildHazardsJar(tmp.resolve("hazards.jar"))

        val ex = assertThrows<SbobFailureException> { SbobGenerator.analyze(FatJarUniverse.open(jar)) }
        assertEquals(ExitCode.ERR_UNBOUND_REFLECTION_OR_ESCAPE, ex.exitCode)
        assertTrue(ex.message.orEmpty().contains("sbob explain --target"))

        val explainAll =
            SbobGenerator.explain(
                FatJarUniverse.open(jar),
                targets =
                    listOf(
                        "com.acme.orders.HazardSvc#returnsFuture",
                        "com.acme.orders.HazardSvc#takesStream",
                        "com.acme.orders.HazardSvc#takesGeneric",
                        "com.acme.orders.HazardSvc#takesRecord",
                        "com.acme.orders.HazardSvc#borrowsPool",
                        "com.acme.orders.HazardSvc#safeValues",
                        "com.acme.orders.HazardSvc#safeReader",
                    ),
            )
        val byName = explainAll.scopeSuitability.associateBy { it.methodSignature.substringAfter('#').substringBefore('(') }
        assertEquals(ScopeSuitabilityVerdict.DO_NOT_USE_SBOB_SCOPE, byName["returnsFuture"]?.verdict)
        assertEquals(ScopeSuitabilityVerdict.DO_NOT_USE_SBOB_SCOPE, byName["takesStream"]?.verdict)
        assertEquals(ScopeSuitabilityVerdict.DO_NOT_USE_SBOB_SCOPE, byName["takesGeneric"]?.verdict)
        assertEquals(ScopeSuitabilityVerdict.DO_NOT_USE_SBOB_SCOPE, byName["takesRecord"]?.verdict)
        assertEquals(ScopeSuitabilityVerdict.DO_NOT_USE_SBOB_SCOPE, byName["borrowsPool"]?.verdict)
        assertFalse(byName["safeValues"]!!.hasBlockingError)
        assertFalse(byName["safeReader"]!!.hasBlockingError)

        val exactSig = "com/acme/orders/HazardSvc#returnsFuture()Ljava/util/concurrent/CompletableFuture;"
        val wrongHelperWaiver =
            SbobWaivers(
                waivers =
                    listOf(
                        SbobWaivers.WaiverEntry(
                            id = "W-HELPER",
                            caller = "java/util/concurrent/CompletableFuture#runAsync(Ljava/lang/Runnable;)Ljava/util/concurrent/CompletableFuture;",
                            escapeKind = EscapeKind.SCOPE_ASYNC_ESCAPE,
                            justification = "helper should not disarm entrypoint",
                        ),
                    ),
            )
        assertThrows<SbobFailureException> {
            SbobGenerator.analyze(FatJarUniverse.open(jar), GeneratorOptions(waivers = wrongHelperWaiver))
        }

        val validWaiver =
            SbobWaivers(
                waivers =
                    listOf(
                        SbobWaivers.WaiverEntry(
                            id = "W-ASYNC-OK",
                            caller = exactSig,
                            escapeKind = EscapeKind.SCOPE_ASYNC_ESCAPE,
                            declaredEffects = setOf(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP),
                            justification = "approved async handoff",
                            expiresOnUtc = "2030-01-01",
                        ),
                    ),
            )
        val analyzed =
            SbobGenerator.analyze(
                FatJarUniverse.open(jar),
                GeneratorOptions(waivers = validWaiver, referenceDateUtc = LocalDate.of(2026, 12, 25)),
            )
        assertTrue(
            analyzed.jvmProfile.audit.appliedWaivers
                .any { it.id == "W-ASYNC-OK" },
        )
        assertTrue(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP in analyzed.processEffects)
        val waivedExplain =
            SbobGenerator.explain(
                FatJarUniverse.open(jar),
                GeneratorOptions(waivers = validWaiver, referenceDateUtc = LocalDate.of(2026, 12, 25)),
            )
        assertEquals(ScopeSuitabilityVerdict.ALLOWED_VIA_WAIVER, waivedExplain.scopeSuitability.single().verdict)
    }

    private fun buildHazardsJar(dest: Path): Path =
        SyntheticSpringJarBuilder.buildFatJar(dest) {
            appClass("com/acme/orders/OrderApplication") { cb ->
                SyntheticSpringJarBuilder.addVoidMethod(cb, "main", "([Ljava/lang/String;)V") { code ->
                    code
                        .invokestatic(ClassDesc.ofInternalName("com/acme/orders/HazardSvc"), "returnsFuture", MethodTypeDesc.ofDescriptor("()Ljava/util/concurrent/CompletableFuture;"))
                        .pop()
                        .aconst_null()
                        .invokestatic(ClassDesc.ofInternalName("com/acme/orders/HazardSvc"), "takesStream", MethodTypeDesc.ofDescriptor("(Ljava/io/InputStream;)V"))
                        .aconst_null()
                        .invokestatic(ClassDesc.ofInternalName("com/acme/orders/HazardSvc"), "takesGeneric", MethodTypeDesc.ofDescriptor("(Ljava/util/Optional;)V"))
                        .aconst_null()
                        .invokestatic(ClassDesc.ofInternalName("com/acme/orders/HazardSvc"), "takesRecord", MethodTypeDesc.ofDescriptor("(Lcom/acme/orders/SocketBox;)V"))
                        .aconst_null()
                        .invokestatic(ClassDesc.ofInternalName("com/acme/orders/HazardSvc"), "borrowsPool", MethodTypeDesc.ofDescriptor("(Ljavax/sql/DataSource;)V"))
                        .aconst_null()
                        .aconst_null()
                        .invokestatic(ClassDesc.ofInternalName("com/acme/orders/HazardSvc"), "safeValues", MethodTypeDesc.ofDescriptor("(Ljava/io/ByteArrayInputStream;Ljava/nio/file/Path;)V"))
                        .aconst_null()
                        .invokestatic(ClassDesc.ofInternalName("com/acme/orders/HazardSvc"), "safeReader", MethodTypeDesc.ofDescriptor("(Ljava/io/StringReader;)V"))
                        .return_()
                }
            }
            appClass("com/acme/orders/SocketBox") { cb ->
                cb.withFlags(ClassFile.ACC_PUBLIC or ClassFile.ACC_FINAL)
                cb.with(RecordAttribute.of(RecordComponentInfo.of("sock", ClassDesc.ofInternalName("java/net/Socket"))))
            }
            appClass("com/acme/orders/HazardSvc") { cb ->
                val scopeAnn = RuntimeInvisibleAnnotationsAttribute.of(SyntheticSpringJarBuilder.annotation(SBOB_SCOPE))
                cb.withMethod(
                    "returnsFuture",
                    MethodTypeDesc.ofDescriptor("()Ljava/util/concurrent/CompletableFuture;"),
                    ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC,
                ) { mb ->
                    mb.with(scopeAnn)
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
                SyntheticSpringJarBuilder.addVoidMethod(cb, "takesStream", "(Ljava/io/InputStream;)V") { it.return_() }
                cb.withMethod(
                    "takesGeneric",
                    MethodTypeDesc.ofDescriptor("(Ljava/util/Optional;)V"),
                    ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC,
                ) { mb ->
                    mb.with(
                        SignatureAttribute.of(
                            JvmGenericMethodSignature.of(
                                Signature.of(ConstantDescs.CD_void),
                                Signature.ClassTypeSig.of(
                                    ClassDesc.ofInternalName("java/util/Optional"),
                                    Signature.TypeArg.of(Signature.ClassTypeSig.of(ClassDesc.ofInternalName("java/io/InputStream"))),
                                ),
                            ),
                        ),
                    )
                    mb.withCode { it.return_() }
                }
                SyntheticSpringJarBuilder.addVoidMethod(cb, "takesRecord", "(Lcom/acme/orders/SocketBox;)V") { it.return_() }
                SyntheticSpringJarBuilder.addVoidMethod(cb, "borrowsPool", "(Ljavax/sql/DataSource;)V") { code ->
                    code
                        .aload(0)
                        .invokeinterface(
                            ClassDesc.ofInternalName("javax/sql/DataSource"),
                            "getConnection",
                            MethodTypeDesc.ofDescriptor("()Ljava/sql/Connection;"),
                        ).pop()
                        .return_()
                }
                SyntheticSpringJarBuilder.addVoidMethod(cb, "safeValues", "(Ljava/io/ByteArrayInputStream;Ljava/nio/file/Path;)V") { it.return_() }
                SyntheticSpringJarBuilder.addVoidMethod(cb, "safeReader", "(Ljava/io/StringReader;)V") { it.return_() }
            }
        }

    @Test
    fun `detects loop calls native shared heap NO_EXTRA_OS_RESTRICTION and resolves interface unreached pkg and jar selectors`(
        @TempDir tmp: Path,
    ) {
        val jar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("selectors.jar")) {
                appClass("com/acme/orders/OrderApplication") { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "main", "([Ljava/lang/String;)V") { code ->
                        code
                            .new_(ClassDesc.ofInternalName("com/acme/orders/ImplWorker"))
                            .dup()
                            .invokespecial(ClassDesc.ofInternalName("com/acme/orders/ImplWorker"), "<init>", ConstantDescs.MTD_void)
                            .astore(1)
                            .iconst_0()
                            .istore(2)
                        val loopStart = code.newLabel()
                        val loopEnd = code.newLabel()
                        code
                            .labelBinding(loopStart)
                            .iload(2)
                            .bipush(5)
                            .if_icmpge(loopEnd)
                            .aload(1)
                            .invokeinterface(ClassDesc.ofInternalName("com/acme/orders/WorkerApi"), "work", ConstantDescs.MTD_void)
                            .iinc(2, 1)
                            .goto_(loopStart)
                            .labelBinding(loopEnd)
                            .invokestatic(ClassDesc.ofInternalName("com/acme/orders/NativeCaller"), "runNative", ConstantDescs.MTD_void)
                            .invokestatic(ClassDesc.ofInternalName("com/acme/orders/sub/SubHelper"), "ping", ConstantDescs.MTD_void)
                            .return_()
                    }
                }
                appClasses["com/acme/orders/WorkerApi.class"] =
                    ClassFile.of().build(ClassDesc.ofInternalName("com/acme/orders/WorkerApi")) { cb ->
                        cb.withVersion(69, 0)
                        cb.withFlags(ClassFile.ACC_PUBLIC or ClassFile.ACC_INTERFACE or ClassFile.ACC_ABSTRACT)
                        cb.withSuperclass(ConstantDescs.CD_Object)
                        cb.withMethod("work", ConstantDescs.MTD_void, ClassFile.ACC_PUBLIC or ClassFile.ACC_ABSTRACT) { _ -> }
                    }
                appClasses["com/acme/orders/ImplWorker.class"] =
                    ClassFile.of().build(ClassDesc.ofInternalName("com/acme/orders/ImplWorker")) { cb ->
                        cb.withVersion(69, 0)
                        cb.withFlags(ClassFile.ACC_PUBLIC)
                        cb.withSuperclass(ConstantDescs.CD_Object)
                        cb.withInterfaceSymbols(ClassDesc.ofInternalName("com/acme/orders/WorkerApi"))
                        cb.withMethodBody("<init>", ConstantDescs.MTD_void, ClassFile.ACC_PUBLIC) { code ->
                            code.aload(0).invokespecial(ConstantDescs.CD_Object, "<init>", ConstantDescs.MTD_void).return_()
                        }
                        SyntheticSpringJarBuilder.addVoidMethod(cb, "work", "()V", flags = ClassFile.ACC_PUBLIC) { code ->
                            emitFilesRead(code)
                            emitFilesRead(code)
                            code.return_()
                        }
                    }
                appClass("com/acme/orders/NativeCaller") { cb ->
                    SyntheticSpringJarBuilder.addNativeMethod(cb, "nativeOp", "()V")
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "runNative") { code ->
                        code.invokestatic(ClassDesc.ofInternalName("com/acme/orders/NativeCaller"), "nativeOp", ConstantDescs.MTD_void)
                        code.return_()
                    }
                }
                appClass("com/acme/orders/sub/SubHelper") { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "ping") { code ->
                        code.invokestatic(ClassDesc.ofInternalName("com/acme/lib/LibEntry"), "entry", ConstantDescs.MTD_void)
                        code.return_()
                    }
                }
                appClass("com/acme/orders/UnreachedCls") { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "draft") { it.return_() }
                }
                libClass("demo-lib-1.0.jar", "com/acme/lib/LibEntry") { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "entry") { code ->
                        code.invokestatic(ClassDesc.ofInternalName("com/acme/lib/LibInternal"), "helper", ConstantDescs.MTD_void)
                        code.return_()
                    }
                }
                libClass("demo-lib-1.0.jar", "com/acme/lib/LibInternal") { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "helper") { it.return_() }
                }
            }
        val nativeWaivers =
            SbobWaivers(
                waivers =
                    listOf(
                        SbobWaivers.WaiverEntry(
                            id = "W-NAT",
                            caller = "com/acme/orders/NativeCaller#nativeOp()V",
                            escapeKind = EscapeKind.JNI_NATIVE_SUMMARY,
                            declaredEffects = setOf(JvmEffect.JVM_EFFECT_FS_READ),
                            justification = "test native",
                        ),
                    ),
            )
        val opts = GeneratorOptions(waivers = nativeWaivers)

        val ifaceReport = SbobGenerator.explain(FatJarUniverse.open(jar), opts, targets = listOf("com.acme.orders.WorkerApi#work"))
        val iface = ifaceReport.scopeSuitability.single()
        assertTrue(iface.isReachable)
        assertTrue(iface.findings.none { it.kind == ScopeFindingKind.UNREACHED_METHOD })
        assertTrue(JvmEffect.JVM_EFFECT_FS_READ in iface.allowedEffects)
        assertEquals(ScopeSuitabilityVerdict.LOW_VALUE_SCOPE, iface.verdict)
        assertTrue(iface.findings.any { it.kind == ScopeFindingKind.CALLED_IN_LOOP })
        assertTrue(iface.findings.any { it.kind == ScopeFindingKind.NO_EXTRA_OS_RESTRICTION })

        val nativeReport = SbobGenerator.explain(FatJarUniverse.open(jar), opts, targets = listOf("com.acme.orders.NativeCaller#runNative"))
        assertEquals(ScopeSuitabilityVerdict.BETTER_AS_PORTAL_PROCESS, nativeReport.scopeSuitability.single().verdict)

        val unreachedReport = SbobGenerator.explain(FatJarUniverse.open(jar), opts, targets = listOf("com.acme.orders.UnreachedCls"))
        val unreached = unreachedReport.scopeSuitability.single()
        assertFalse(unreached.isReachable)
        assertTrue(unreached.findings.any { it.kind == ScopeFindingKind.UNREACHED_METHOD })

        val directPkg = SbobGenerator.explain(FatJarUniverse.open(jar), opts, targets = listOf("com.acme.orders.*"))
        assertFalse(directPkg.scopeSuitability.any { it.methodSignature.contains("SubHelper") })
        val recPkg = SbobGenerator.explain(FatJarUniverse.open(jar), opts, targets = listOf("com.acme.orders.**"))
        assertTrue(recPkg.scopeSuitability.any { it.methodSignature.contains("SubHelper") })

        val jarReport = SbobGenerator.explain(FatJarUniverse.open(jar), opts, targets = listOf("jar:demo-lib-*.jar"))
        assertEquals(listOf("com/acme/lib/LibEntry#entry()V"), jarReport.scopeSuitability.map { it.methodSignature })

        val zeroMatch =
            assertThrows<SbobFailureException> {
                SbobGenerator.explain(FatJarUniverse.open(jar), opts, targets = listOf("com.acme.missing.NoSuchClass"))
            }
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, zeroMatch.exitCode)

        val shadedJar = SyntheticSpringJarBuilder.buildPlainJar(tmp.resolve("shaded.jar"))
        val shadedJarErr =
            assertThrows<SbobFailureException> {
                SbobGenerator.explain(FatJarUniverse.open(shadedJar), targets = listOf("jar:foo-*.jar"))
            }
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, shadedJarErr.exitCode)
        assertTrue(shadedJarErr.message.orEmpty().contains("--target <pkg.**>"))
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

    private fun emitFilesRead(code: CodeBuilder) {
        code
            .aconst_null()
            .invokestatic(
                ClassDesc.ofInternalName("java/nio/file/Files"),
                "readString",
                MethodTypeDesc.ofDescriptor("(Ljava/nio/file/Path;)Ljava/lang/String;"),
            ).pop()
    }

    private fun emitFilesWrite(code: CodeBuilder) {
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

    private fun emitSocketConnect(code: CodeBuilder) {
        code
            .aconst_null()
            .aconst_null()
            .invokevirtual(
                ClassDesc.ofInternalName("java/net/Socket"),
                "connect",
                MethodTypeDesc.ofDescriptor("(Ljava/net/SocketAddress;)V"),
            )
    }

    private companion object {
        const val SBOB_SCOPE = "io/mazewall/sbob/annotations/SbobScope"
    }
}
