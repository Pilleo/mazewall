package io.mazewall.sbob.core

import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.JvmEffect
import io.mazewall.sbob.schema.SbobFailureException
import io.mazewall.sbob.schema.TriggerType
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.lang.classfile.AnnotationElement
import java.lang.classfile.AnnotationValue
import java.lang.constant.ClassDesc
import java.lang.constant.MethodTypeDesc
import java.nio.file.Path

class ScopedAiToolTest {
    @Test
    fun `slices in-memory Spring AI @Tool denying all 12 effects while keeping process TCP connect`(
        @TempDir tmp: Path,
    ) {
        val jar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("ai-service.jar")) {
                appClass("com/acme/orders/ai/MarkdownSanitizer") { cb ->
                    val toolAnn = SyntheticSpringJarBuilder.annotation("org/springframework/ai/tool/annotation/Tool")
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
                    val getAnn = SyntheticSpringJarBuilder.annotation("org/springframework/web/bind/annotation/GetMapping")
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

        val res = SbobGenerator.analyze(FatJarUniverse.open(jar))
        assertTrue(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP in res.processEffects)
        assertTrue("com/acme/orders/ai/MarkdownSanitizer" in res.jvmProfile.classUniverse.hiddenClassLambdaHosts)

        val toolScope = res.jvmProfile.scopedEntrypoints.first { it.triggerType == TriggerType.SPRING_AI_TOOL }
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
                            "io/mazewall/sbob/annotations/SbobScope",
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
                            "io/mazewall/sbob/annotations/SbobScope",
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
}
