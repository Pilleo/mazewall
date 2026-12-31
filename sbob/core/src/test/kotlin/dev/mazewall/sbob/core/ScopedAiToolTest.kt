package dev.mazewall.sbob.core

import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.JvmEffect
import dev.mazewall.sbob.schema.SbobFailureException
import dev.mazewall.sbob.schema.TriggerType
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.lang.classfile.AnnotationElement
import java.lang.classfile.AnnotationValue
import java.lang.classfile.attribute.RuntimeInvisibleAnnotationsAttribute
import java.lang.constant.ClassDesc
import java.lang.constant.MethodTypeDesc
import java.nio.file.Path

class ScopedAiToolTest {
    @Test
    fun `slices in-memory adapter AI_TOOL denying all 12 effects while keeping process TCP connect`(
        @TempDir tmp: Path,
    ) {
        val jar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("ai-service.jar")) {
                appClass("com/acme/orders/ai/MarkdownSanitizer") { cb ->
                    val toolAnn = SyntheticSpringJarBuilder.annotation("com/acme/test/AiTool")
                    SyntheticSpringJarBuilder.addVoidMethod(
                        cb,
                        "clean",
                        "(Ljava/lang/String;)V",
                        visibleAnnotations = listOf(toolAnn),
                    ) { code ->
                        SyntheticSpringJarBuilder.emitLambdaInvoke(
                            code,
                            "com/acme/orders/ai/MarkdownSanitizer",
                            "lambda\$clean\$0",
                        )
                        code.return_()
                    }
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "lambda\$clean\$0", "()V") { code ->
                        code.return_()
                    }
                }
                appClass("com/acme/orders/PaymentClient") { cb ->
                    val getAnn = SyntheticSpringJarBuilder.annotation("com/acme/test/GetEndpoint")
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "charge", "()V", visibleAnnotations = listOf(getAnn)) { code ->
                        code.aconst_null()
                        code.aconst_null()
                        code.invokevirtual(
                            ClassDesc.ofInternalName("java/net/Socket"),
                            "connect",
                            MethodTypeDesc.ofDescriptor("(Ljava/net/SocketAddress;)V"),
                        )
                        code.return_()
                    }
                }
                appClass(SyntheticSpringJarBuilder.DEFAULT_START_CLASS) { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "main", "([Ljava/lang/String;)V") { code ->
                        code.new_(ClassDesc.ofInternalName("com/acme/orders/ai/MarkdownSanitizer"))
                        code.dup()
                        code.invokespecial(
                            ClassDesc.ofInternalName("com/acme/orders/ai/MarkdownSanitizer"),
                            "<init>",
                            MethodTypeDesc.ofDescriptor("()V"),
                        )
                        code.pop()
                        code.return_()
                    }
                }
            }

        val toolSig = MethodSignature("com/acme/orders/ai/MarkdownSanitizer", "clean", "(Ljava/lang/String;)V")
        val chargeSig = MethodSignature("com/acme/orders/PaymentClient", "charge", "()V")
        val adapter =
            SyntheticSpringJarBuilder.testAdapter(
                extractFn = { _, _ ->
                    FrameworkContribution(
                        entryClassInternal = SyntheticSpringJarBuilder.DEFAULT_START_CLASS,
                        phaseARootClasses = setOf("com/acme/orders/ai/MarkdownSanitizer", "com/acme/orders/PaymentClient"),
                        steadyStateRootMethods = setOf(chargeSig),
                        scopedCandidates =
                            listOf(
                                ScopedEntrypointCandidate(toolSig.toString(), toolSig, TriggerType.AI_TOOL, null),
                            ),
                    )
                },
            )

        val res = SbobGenerator.analyze(FatJarUniverse.open(jar), GeneratorOptions(frameworkAdapters = listOf(adapter)))
        assertTrue(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP in res.processEffects)
        assertTrue("com/acme/orders/ai/MarkdownSanitizer" in res.jvmProfile.classUniverse.hiddenClassLambdaHosts)

        val toolScope = res.jvmProfile.scopedEntrypoints.first { it.triggerType == TriggerType.AI_TOOL }
        assertTrue(toolScope.handlerEffects.isEmpty())
        assertTrue(toolScope.envelopeEffects.isEmpty())
        assertEquals(JvmEffect.entries.size, toolScope.deniedEffects.size)
        assertEquals(JvmEffect.entries.toSet(), toolScope.deniedEffects.toSet())
    }

    @Test
    fun `rejects @SbobScope whose handler effects exceed declared allowedEffects ceiling`(
        @TempDir tmp: Path,
    ) {
        val jar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("scope-exceed.jar")) {
                appClass("com/acme/orders/FileTool") { cb ->
                    val scopeAnn =
                        SyntheticSpringJarBuilder.annotation(
                            "dev/mazewall/sbob/annotations/SbobScope",
                            SyntheticSpringJarBuilder.stringArrayElement("allowedEffects", "JVM_EFFECT_FS_READ"),
                        )
                    SyntheticSpringJarBuilder.addVoidMethod(
                        cb,
                        "writeSecret",
                        "()V",
                        invisibleAnnotations = listOf(scopeAnn),
                    ) { code ->
                        SyntheticSpringJarBuilder.ldcString(code, "/tmp/out.txt")
                        code.invokestatic(
                            ClassDesc.ofInternalName("java/nio/file/Files"),
                            "deleteIfExists",
                            MethodTypeDesc.ofDescriptor("(Ljava/nio/file/Path;)Z"),
                        )
                        code.pop()
                        code.return_()
                    }
                }
                appClass(SyntheticSpringJarBuilder.DEFAULT_START_CLASS) { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "main", "([Ljava/lang/String;)V") { code ->
                        code.new_(ClassDesc.ofInternalName("com/acme/orders/FileTool"))
                        code.dup()
                        code.invokespecial(
                            ClassDesc.ofInternalName("com/acme/orders/FileTool"),
                            "<init>",
                            MethodTypeDesc.ofDescriptor("()V"),
                        )
                        code.pop()
                        code.return_()
                    }
                }
            }

        val ex = assertThrows(SbobFailureException::class.java) {
            SbobGenerator.analyze(FatJarUniverse.open(jar))
        }
        assertEquals(ExitCode.ERR_UNBOUND_REFLECTION_OR_ESCAPE, ex.exitCode)
    }

    @Test
    fun `unconditional reflection clinit with FS_READ does not leak into isolated @SbobScope enclave`(
        @TempDir tmp: Path,
    ) {
        val jar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("enclave-isolation.jar")) {
                libClass("global-lib.jar", "com/acme/lib/GlobalInit") { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "<clinit>", "()V") { code ->
                        code.aconst_null()
                        code.invokestatic(
                            ClassDesc.ofInternalName("java/nio/file/Files"),
                            "readString",
                            MethodTypeDesc.ofDescriptor("(Ljava/nio/file/Path;)Ljava/lang/String;"),
                        )
                        code.pop()
                        code.return_()
                    }
                }
                resource(
                    "BOOT-INF/classes/META-INF/native-image/app/reachability-metadata.json",
                    """{"reflection":[{"type":"com.acme.lib.GlobalInit"}]}""",
                )
                appClass("com/acme/orders/PureEnclave") { cb ->
                    val scopeAnn =
                        SyntheticSpringJarBuilder.annotation(
                            "dev/mazewall/sbob/annotations/SbobScope",
                            AnnotationElement.of("id", AnnotationValue.ofString("pure-enclave")),
                        )
                    SyntheticSpringJarBuilder.addVoidMethod(
                        cb,
                        "compute",
                        "(Ljava/lang/String;)V",
                        invisibleAnnotations = listOf(scopeAnn),
                    ) { code ->
                        code.return_()
                    }
                }
                appClass(SyntheticSpringJarBuilder.DEFAULT_START_CLASS) { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "main", "([Ljava/lang/String;)V") { code ->
                        code.new_(ClassDesc.ofInternalName("com/acme/orders/PureEnclave"))
                        code.dup()
                        code.invokespecial(
                            ClassDesc.ofInternalName("com/acme/orders/PureEnclave"),
                            "<init>",
                            MethodTypeDesc.ofDescriptor("()V"),
                        )
                        code.pop()
                        code.return_()
                    }
                }
            }

        val res = SbobGenerator.analyze(FatJarUniverse.open(jar))
        assertTrue(JvmEffect.JVM_EFFECT_FS_READ in res.processEffects)
        val enclave = res.jvmProfile.scopedEntrypoints.single { it.id == "pure-enclave" }
        assertTrue(enclave.handlerEffects.isEmpty())
        assertTrue(JvmEffect.JVM_EFFECT_FS_READ in enclave.deniedEffects)
    }

    @Test
    fun `propagates @SbobReflectiveCaller targets into @SbobScope local slice`(
        @TempDir tmp: Path,
    ) {
        val okJar = buildReflectiveScopeJar(tmp.resolve("refl-scope-ok.jar"), allowedEffects = null)
        val okRes = SbobGenerator.analyze(FatJarUniverse.open(okJar))
        val scope = okRes.jvmProfile.scopedEntrypoints.single { it.id == "refl-enclave" }
        assertTrue(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP in scope.handlerEffects)
        assertTrue(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP in scope.envelopeEffects)

        val tightJar = buildReflectiveScopeJar(tmp.resolve("refl-scope-tight.jar"), allowedEffects = "JVM_EFFECT_FS_READ")
        val ex = assertThrows(SbobFailureException::class.java) {
            SbobGenerator.analyze(FatJarUniverse.open(tightJar))
        }
        assertEquals(ExitCode.ERR_UNBOUND_REFLECTION_OR_ESCAPE, ex.exitCode)
    }

    private fun buildReflectiveScopeJar(
        path: Path,
        allowedEffects: String?,
    ): Path =
        SyntheticSpringJarBuilder.buildFatJar(path) {
            appClass("com/acme/orders/NetworkPlugin") { cb ->
                SyntheticSpringJarBuilder.addVoidMethod(cb, "connect", "()V") { code ->
                    code.aconst_null()
                    code.aconst_null()
                    code.invokevirtual(
                        ClassDesc.ofInternalName("java/net/Socket"),
                        "connect",
                        MethodTypeDesc.ofDescriptor("(Ljava/net/SocketAddress;)V"),
                    )
                    code.return_()
                }
            }
            appClass("com/acme/orders/ReflectiveLoader") { cb ->
                val reflAnn =
                    SyntheticSpringJarBuilder.annotation(
                        "dev/mazewall/sbob/annotations/SbobReflectiveCaller",
                        AnnotationElement.of(
                            "allowedTargets",
                            AnnotationValue.ofArray(
                                AnnotationValue.ofClass(ClassDesc.ofInternalName("com/acme/orders/NetworkPlugin")),
                            ),
                        ),
                    )
                SyntheticSpringJarBuilder.addVoidMethod(
                    cb,
                    "loadAndRun",
                    "(Ljava/lang/String;)V",
                    invisibleAnnotations = listOf(reflAnn),
                ) { code ->
                    code.aload(0)
                    code.invokestatic(
                        ClassDesc.ofInternalName("java/lang/Class"),
                        "forName",
                        MethodTypeDesc.ofDescriptor("(Ljava/lang/String;)Ljava/lang/Class;"),
                    )
                    code.pop()
                    code.return_()
                }
            }
            appClass("com/acme/orders/ReflectiveScopeBean") { cb ->
                val elements = buildList {
                    add(AnnotationElement.of("id", AnnotationValue.ofString("refl-enclave")))
                    if (allowedEffects != null) {
                        add(SyntheticSpringJarBuilder.stringArrayElement("allowedEffects", allowedEffects))
                    }
                }
                val scopeAnn = SyntheticSpringJarBuilder.annotation("dev/mazewall/sbob/annotations/SbobScope", *elements.toTypedArray())
                SyntheticSpringJarBuilder.addVoidMethod(
                    cb,
                    "run",
                    "(Ljava/lang/String;)V",
                    invisibleAnnotations = listOf(scopeAnn),
                ) { code ->
                    code.aload(1)
                    code.invokestatic(
                        ClassDesc.ofInternalName("com/acme/orders/ReflectiveLoader"),
                        "loadAndRun",
                        MethodTypeDesc.ofDescriptor("(Ljava/lang/String;)V"),
                    )
                    code.return_()
                }
            }
            resource(
                "BOOT-INF/classes/META-INF/native-image/app/reachability-metadata.json",
                """{"reflection":[{"type":"com.acme.orders.NetworkPlugin"}]}""",
            )
            appClass(SyntheticSpringJarBuilder.DEFAULT_START_CLASS) { cb ->
                SyntheticSpringJarBuilder.addVoidMethod(cb, "main", "([Ljava/lang/String;)V") { code ->
                    code.new_(ClassDesc.ofInternalName("com/acme/orders/ReflectiveScopeBean"))
                    code.dup()
                    code.invokespecial(
                        ClassDesc.ofInternalName("com/acme/orders/ReflectiveScopeBean"),
                        "<init>",
                        MethodTypeDesc.ofDescriptor("()V"),
                    )
                    code.pop()
                    code.return_()
                }
            }
        }

    @Test
    fun `dispatches interface @SbobScope virtually so concrete impl effects and async escapes fail closed`(
        @TempDir tmp: Path,
    ) {
        val jar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("iface-scope.jar")) {
                appClasses["com/acme/orders/ScopedApi.class"] =
                    java.lang.classfile.ClassFile.of().build(ClassDesc.ofInternalName("com/acme/orders/ScopedApi")) { cb ->
                        cb.withVersion(69, 0)
                        cb.withFlags(
                            java.lang.classfile.ClassFile.ACC_PUBLIC or
                                java.lang.classfile.ClassFile.ACC_INTERFACE or
                                java.lang.classfile.ClassFile.ACC_ABSTRACT,
                        )
                        cb.withSuperclass(java.lang.constant.ConstantDescs.CD_Object)
                        val scopeAnn =
                            SyntheticSpringJarBuilder.annotation(
                                "dev/mazewall/sbob/annotations/SbobScope",
                                AnnotationElement.of("id", AnnotationValue.ofString("iface-enclave")),
                                SyntheticSpringJarBuilder.stringArrayElement("allowedEffects", "JVM_EFFECT_FS_READ"),
                            )
                        cb.withMethod(
                            "execute",
                            java.lang.constant.ConstantDescs.MTD_void,
                            java.lang.classfile.ClassFile.ACC_PUBLIC or java.lang.classfile.ClassFile.ACC_ABSTRACT,
                        ) { mb ->
                            mb.with(RuntimeInvisibleAnnotationsAttribute.of(scopeAnn))
                        }
                    }
                appClasses["com/acme/orders/ScopedApiImpl.class"] =
                    java.lang.classfile.ClassFile.of().build(ClassDesc.ofInternalName("com/acme/orders/ScopedApiImpl")) { cb ->
                        cb.withVersion(69, 0)
                        cb.withFlags(java.lang.classfile.ClassFile.ACC_PUBLIC)
                        cb.withSuperclass(java.lang.constant.ConstantDescs.CD_Object)
                        cb.withInterfaceSymbols(ClassDesc.ofInternalName("com/acme/orders/ScopedApi"))
                        cb.withMethodBody(
                            "<init>",
                            java.lang.constant.ConstantDescs.MTD_void,
                            java.lang.classfile.ClassFile.ACC_PUBLIC,
                        ) { code ->
                            code
                                .aload(0)
                                .invokespecial(
                                    java.lang.constant.ConstantDescs.CD_Object,
                                    "<init>",
                                    java.lang.constant.ConstantDescs.MTD_void,
                                ).return_()
                        }
                        SyntheticSpringJarBuilder.addVoidMethod(
                            cb,
                            "execute",
                            "()V",
                            flags = java.lang.classfile.ClassFile.ACC_PUBLIC,
                        ) { code ->
                            code.aconst_null()
                            code.invokestatic(
                                ClassDesc.ofInternalName("java/nio/file/Files"),
                                "deleteIfExists",
                                MethodTypeDesc.ofDescriptor("(Ljava/nio/file/Path;)Z"),
                            )
                            code.pop()
                            code.return_()
                        }
                    }
                appClass(SyntheticSpringJarBuilder.DEFAULT_START_CLASS) { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "main", "([Ljava/lang/String;)V") { code ->
                        code
                            .new_(ClassDesc.ofInternalName("com/acme/orders/ScopedApiImpl"))
                            .dup()
                            .invokespecial(
                                ClassDesc.ofInternalName("com/acme/orders/ScopedApiImpl"),
                                "<init>",
                                java.lang.constant.ConstantDescs.MTD_void,
                            ).invokeinterface(
                                ClassDesc.ofInternalName("com/acme/orders/ScopedApi"),
                                "execute",
                                java.lang.constant.ConstantDescs.MTD_void,
                            ).return_()
                    }
                }
            }

        val ex = assertThrows(SbobFailureException::class.java) {
            SbobGenerator.analyze(FatJarUniverse.open(jar))
        }
        assertEquals(ExitCode.ERR_UNBOUND_REFLECTION_OR_ESCAPE, ex.exitCode)
        assertTrue(ex.message.orEmpty().contains("JVM_EFFECT_FS_WRITE_MUTATE"))
    }

    @Test
    fun `rejects duplicate @SbobScope ids across distinct methods with ERR_INVALID_CONFIGURATION`(
        @TempDir tmp: Path,
    ) {
        val jar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("dup-scope-id.jar")) {
                appClass("com/acme/orders/DupScopes") { cb ->
                    val dupAnn =
                        SyntheticSpringJarBuilder.annotation(
                            "dev/mazewall/sbob/annotations/SbobScope",
                            AnnotationElement.of("id", AnnotationValue.ofString("shared-enclave")),
                        )
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "first", "()V", invisibleAnnotations = listOf(dupAnn)) { it.return_() }
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "second", "()V", invisibleAnnotations = listOf(dupAnn)) { it.return_() }
                }
                appClass(SyntheticSpringJarBuilder.DEFAULT_START_CLASS) { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "main", "([Ljava/lang/String;)V") { code ->
                        code
                            .invokestatic(
                                ClassDesc.ofInternalName("com/acme/orders/DupScopes"),
                                "first",
                                java.lang.constant.ConstantDescs.MTD_void,
                            ).return_()
                    }
                }
            }

        val ex = assertThrows(SbobFailureException::class.java) {
            SbobGenerator.analyze(FatJarUniverse.open(jar))
        }
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, ex.exitCode)
        assertTrue(ex.message.orEmpty().contains("shared-enclave"))
    }

    @Test
    fun `aggregates error witnesses across all failing @SbobScope methods`(
        @TempDir tmp: Path,
    ) {
        val jar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("multi-scope-err.jar")) {
                appClass("com/acme/orders/MultiFailScopes") { cb ->
                    val scopeA =
                        SyntheticSpringJarBuilder.annotation(
                            "dev/mazewall/sbob/annotations/SbobScope",
                            AnnotationElement.of("id", AnnotationValue.ofString("scope-a")),
                        )
                    val scopeB =
                        SyntheticSpringJarBuilder.annotation(
                            "dev/mazewall/sbob/annotations/SbobScope",
                            AnnotationElement.of("id", AnnotationValue.ofString("scope-b")),
                        )
                    SyntheticSpringJarBuilder.addVoidMethod(
                        cb,
                        "takesInput",
                        "(Ljava/io/InputStream;)V",
                        invisibleAnnotations = listOf(scopeA),
                    ) { it.return_() }
                    SyntheticSpringJarBuilder.addVoidMethod(
                        cb,
                        "takesSocket",
                        "(Ljava/net/Socket;)V",
                        invisibleAnnotations = listOf(scopeB),
                    ) { it.return_() }
                }
                appClass(SyntheticSpringJarBuilder.DEFAULT_START_CLASS) { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "main", "([Ljava/lang/String;)V") { code ->
                        code
                            .aconst_null()
                            .invokestatic(
                                ClassDesc.ofInternalName("com/acme/orders/MultiFailScopes"),
                                "takesInput",
                                MethodTypeDesc.ofDescriptor("(Ljava/io/InputStream;)V"),
                            ).aconst_null()
                            .invokestatic(
                                ClassDesc.ofInternalName("com/acme/orders/MultiFailScopes"),
                                "takesSocket",
                                MethodTypeDesc.ofDescriptor("(Ljava/net/Socket;)V"),
                            ).return_()
                    }
                }
            }

        val ex = assertThrows(SbobFailureException::class.java) {
            SbobGenerator.analyze(FatJarUniverse.open(jar))
        }
        assertEquals(ExitCode.ERR_UNBOUND_REFLECTION_OR_ESCAPE, ex.exitCode)
        assertTrue(ex.witnessChain.any { it.contains("InputStream") })
        assertTrue(ex.witnessChain.any { it.contains("Socket") })
    }
}
