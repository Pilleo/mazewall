package dev.mazewall.sbob.core

import dev.mazewall.sbob.schema.JvmEffect
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.ByteArrayOutputStream
import java.lang.classfile.ClassFile
import java.lang.constant.ClassDesc
import java.lang.constant.ConstantDescs
import java.lang.constant.DirectMethodHandleDesc
import java.lang.constant.DynamicCallSiteDesc
import java.lang.constant.MethodHandleDesc
import java.lang.constant.MethodTypeDesc
import java.nio.file.Files
import java.nio.file.Path
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

class XrayInvokeDynamicSweepTest {
    @TempDir
    lateinit var tempDir: Path

    @Test
    fun `sweeps invokedynamic and constant method handle descriptors and lambda-only cross-jar refs`() {
        val dir = Files.createDirectories(tempDir.resolve("indy-deps"))
        writeJar(
            dir.resolve("indy-a.jar"),
            mapOf(
                "META-INF/maven/com.indy/alpha/pom.properties" to "groupId=com.indy\nartifactId=alpha\nversion=1.0\n".toByteArray(),
                "com/indy/Alpha.class" to buildIndyAlphaClass("com/indy/Alpha"),
            ),
        )
        writeJar(
            dir.resolve("indy-b.jar"),
            mapOf(
                "META-INF/maven/com.indy/beta/pom.properties" to "groupId=com.indy\nartifactId=beta\nversion=1.0\n".toByteArray(),
                "com/indy/Beta.class" to buildIndyBetaClass("com/indy/Beta"),
            ),
        )
        writeJar(
            dir.resolve("http-client.jar"),
            mapOf(
                "META-INF/maven/com.http/http-client/pom.properties" to "groupId=com.http\nartifactId=http-client\nversion=1.0\n".toByteArray(),
                "com/http/Client.class" to buildSocketClass("com/http/Client"),
            ),
        )

        val report = DependencyXrayScanner.scanDirectory(dir)
        val alpha = report.artifacts.first { it.id == "com.indy:alpha" }
        assertTrue(XrayRiskFlag.DYNAMIC_CLASS_DEFINE in alpha.riskFlags)
        assertTrue(alpha.witnesses.any { it.detail.contains("java/net/URLClassLoader#<init> via MethodHandle") })
        val alphaGap = report.guaranteeGaps.first { it.subject == "com.indy:alpha" && it.code == XrayGuaranteeGapCode.REFLECTION_OR_DYNAMIC_DISPATCH }
        assertEquals(5, alphaGap.sampleWitnesses.size)
        assertTrue(alphaGap.sampleWitnesses.any { it.startsWith("CONSTRUCTOR_NEW_INSTANCE:") })
        assertTrue(alphaGap.sampleWitnesses.any { it.startsWith("DYNAMIC_CLASS_LOOKUP_MH:") })
        assertTrue(alphaGap.sampleWitnesses.any { it.startsWith("DYNAMIC_EVAL_OR_JNDI:") })
        assertTrue(alphaGap.sampleWitnesses.any { it.startsWith("METHOD_INVOKE:") })

        val scriptOnlyJar = tempDir.resolve("script-indy.jar")
        writeJar(
            scriptOnlyJar,
            mapOf(
                "META-INF/maven/com.indy/script/pom.properties" to "groupId=com.indy\nartifactId=script\nversion=1.0\n".toByteArray(),
                "com/indy/ScriptOnly.class" to
                    ClassFile.of().build(ClassDesc.ofInternalName("com/indy/ScriptOnly")) { cb ->
                        cb.withFlags(ClassFile.ACC_PUBLIC)
                        cb.withMethodBody("go", ConstantDescs.MTD_void, ClassFile.ACC_PUBLIC) { code ->
                            val mh =
                                MethodHandleDesc.ofMethod(
                                    DirectMethodHandleDesc.Kind.INTERFACE_VIRTUAL,
                                    ClassDesc.ofInternalName("javax/script/ScriptEngine"),
                                    "eval",
                                    MethodTypeDesc.ofDescriptor("(Ljava/lang/String;)Ljava/lang/Object;"),
                                )
                            code.invokedynamic(
                                DynamicCallSiteDesc.of(
                                    lambdaBsm(),
                                    "apply",
                                    MethodTypeDesc.ofDescriptor("()Ljava/util/function/Supplier;"),
                                    MethodTypeDesc.ofDescriptor("()Ljava/lang/Object;"),
                                    mh,
                                    MethodTypeDesc.ofDescriptor("()Ljava/lang/Object;"),
                                ),
                            )
                            code.pop()
                            code.return_()
                        }
                    },
            ),
        )
        val scriptGap =
            DependencyXrayScanner
                .scanJar(scriptOnlyJar)
                .guaranteeGaps
                .first { it.subject == "com.indy:script" && it.code == XrayGuaranteeGapCode.REFLECTION_OR_DYNAMIC_DISPATCH }
        assertTrue(scriptGap.sampleWitnesses.any { it.startsWith("DYNAMIC_EVAL_OR_JNDI:") })
        assertTrue(scriptGap.sampleWitnesses.any { it.startsWith("SCRIPT_ENGINE_EVAL:") })

        val beta = report.artifacts.first { it.id == "com.indy:beta" }
        assertTrue(XrayRiskFlag.DYNAMIC_CLASS_DEFINE in beta.riskFlags)
        assertTrue(beta.witnesses.any { it.detail.contains("java/net/URLClassLoader#newInstance via MethodHandle") })
        assertEquals(listOf("com.http:http-client"), beta.referencedHighImpactArtifacts)
        val betaGap = report.guaranteeGaps.first { it.subject == "com.indy:beta" && it.code == XrayGuaranteeGapCode.REFLECTION_OR_DYNAMIC_DISPATCH }
        assertTrue(betaGap.sampleWitnesses.any { it.startsWith("UNSAFE:") })
        assertTrue(betaGap.sampleWitnesses.any { it.startsWith("URL_CLASS_LOADER:") })
    }

    @Test
    fun `clinit analysis ignores unrelated jar implementations while catching clinit-instantiated virtual dispatch`() {
        val benignJar = tempDir.resolve("benign-clinit.jar")
        writeJar(
            benignJar,
            mapOf(
                "META-INF/maven/com.test/benign/pom.properties" to "groupId=com.test\nartifactId=benign\nversion=1.0\n".toByteArray(),
                "com/test/A.class" to buildClinitRunnableCallClass("com/test/A", instantiateTarget = null),
                "com/test/EvilRunnable.class" to buildEvilRunnableClass("com/test/EvilRunnable"),
            ),
        )
        val benignArt = DependencyXrayScanner.scanJar(benignJar).artifacts.single()
        assertTrue(JvmEffect.JVM_EFFECT_PROCESS_EXEC in benignArt.effects)
        assertFalse(XrayRiskFlag.CLINIT_OS_SINK in benignArt.riskFlags)

        val evilJar = tempDir.resolve("evil-clinit.jar")
        writeJar(
            evilJar,
            mapOf(
                "META-INF/maven/com.test/evil/pom.properties" to "groupId=com.test\nartifactId=evil\nversion=1.0\n".toByteArray(),
                "com/test/B.class" to buildClinitRunnableCallClass("com/test/B", instantiateTarget = "com/test/EvilRunnable"),
                "com/test/EvilRunnable.class" to buildEvilRunnableClass("com/test/EvilRunnable"),
            ),
        )
        val evilArt = DependencyXrayScanner.scanJar(evilJar).artifacts.single()
        assertTrue(XrayRiskFlag.CLINIT_OS_SINK in evilArt.riskFlags)
        assertTrue(JvmEffect.JVM_EFFECT_PROCESS_EXEC in evilArt.clinitEffects)
    }

    private fun buildClinitRunnableCallClass(
        internalName: String,
        instantiateTarget: String?,
    ): ByteArray =
        ClassFile.of().build(ClassDesc.ofInternalName(internalName)) { cb ->
            cb.withFlags(ClassFile.ACC_PUBLIC)
            cb.withMethodBody("<clinit>", ConstantDescs.MTD_void, ClassFile.ACC_STATIC) { code ->
                if (instantiateTarget != null) {
                    val targetDesc = ClassDesc.ofInternalName(instantiateTarget)
                    code.new_(targetDesc)
                    code.dup()
                    code.invokespecial(targetDesc, "<init>", ConstantDescs.MTD_void)
                } else {
                    code.aconst_null()
                }
                code.invokeinterface(ClassDesc.ofInternalName("java/lang/Runnable"), "run", ConstantDescs.MTD_void)
                code.return_()
            }
        }

    private fun buildEvilRunnableClass(internalName: String): ByteArray =
        ClassFile.of().build(ClassDesc.ofInternalName(internalName)) { cb ->
            cb.withFlags(ClassFile.ACC_PUBLIC)
            cb.withInterfaceSymbols(ClassDesc.ofInternalName("java/lang/Runnable"))
            cb.withMethodBody("<init>", ConstantDescs.MTD_void, ClassFile.ACC_PUBLIC) { code ->
                code.aload(0)
                code.invokespecial(ConstantDescs.CD_Object, "<init>", ConstantDescs.MTD_void)
                code.return_()
            }
            cb.withMethodBody("run", ConstantDescs.MTD_void, ClassFile.ACC_PUBLIC) { code ->
                code.new_(ClassDesc.ofInternalName("java/lang/ProcessBuilder"))
                code.dup()
                code.iconst_0()
                code.anewarray(ConstantDescs.CD_String)
                code.invokespecial(
                    ClassDesc.ofInternalName("java/lang/ProcessBuilder"),
                    "<init>",
                    MethodTypeDesc.ofDescriptor("([Ljava/lang/String;)V"),
                )
                code.invokevirtual(
                    ClassDesc.ofInternalName("java/lang/ProcessBuilder"),
                    "start",
                    MethodTypeDesc.ofDescriptor("()Ljava/lang/Process;"),
                )
                code.pop()
                code.return_()
            }
        }

    private fun lambdaBsm(): DirectMethodHandleDesc =
        MethodHandleDesc.ofMethod(
            DirectMethodHandleDesc.Kind.STATIC,
            ClassDesc.ofInternalName("java/lang/invoke/LambdaMetafactory"),
            "metafactory",
            MethodTypeDesc.ofDescriptor(
                "(Ljava/lang/invoke/MethodHandles\$Lookup;Ljava/lang/String;Ljava/lang/invoke/MethodType;" +
                    "Ljava/lang/invoke/MethodType;Ljava/lang/invoke/MethodHandle;Ljava/lang/invoke/MethodType;)Ljava/lang/invoke/CallSite;",
            ),
        )

    private fun buildIndyAlphaClass(internalName: String): ByteArray =
        ClassFile.of().build(ClassDesc.ofInternalName(internalName)) { cb ->
            cb.withFlags(ClassFile.ACC_PUBLIC)
            cb.withMethodBody("go", ConstantDescs.MTD_void, ClassFile.ACC_PUBLIC) { code ->
                val bsm = lambdaBsm()
                val handles =
                    listOf(
                        MethodHandleDesc.ofConstructor(ClassDesc.ofInternalName("java/net/URLClassLoader"), ClassDesc.ofInternalName("java/net/URL").arrayType()),
                        MethodHandleDesc.ofMethod(
                            DirectMethodHandleDesc.Kind.VIRTUAL,
                            ClassDesc.ofInternalName("java/lang/reflect/Method"),
                            "invoke",
                            MethodTypeDesc.ofDescriptor("(Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;"),
                        ),
                        MethodHandleDesc.ofMethod(
                            DirectMethodHandleDesc.Kind.VIRTUAL,
                            ClassDesc.ofInternalName("java/lang/reflect/Constructor"),
                            "newInstance",
                            MethodTypeDesc.ofDescriptor("([Ljava/lang/Object;)Ljava/lang/Object;"),
                        ),
                        MethodHandleDesc.ofMethod(
                            DirectMethodHandleDesc.Kind.INTERFACE_VIRTUAL,
                            ClassDesc.ofInternalName("javax/script/ScriptEngine"),
                            "eval",
                            MethodTypeDesc.ofDescriptor("(Ljava/lang/String;)Ljava/lang/Object;"),
                        ),
                        MethodHandleDesc.ofMethod(
                            DirectMethodHandleDesc.Kind.STATIC,
                            ClassDesc.ofInternalName("java/util/ServiceLoader"),
                            "load",
                            MethodTypeDesc.ofDescriptor("(Ljava/lang/Class;)Ljava/util/ServiceLoader;"),
                        ),
                        MethodHandleDesc.ofMethod(
                            DirectMethodHandleDesc.Kind.STATIC,
                            ClassDesc.ofInternalName("java/lang/Class"),
                            "forName",
                            MethodTypeDesc.ofDescriptor("(Ljava/lang/String;)Ljava/lang/Class;"),
                        ),
                    )
                for (mh in handles) {
                    code.invokedynamic(
                        DynamicCallSiteDesc.of(
                            bsm,
                            "apply",
                            MethodTypeDesc.ofDescriptor("()Ljava/util/function/Supplier;"),
                            MethodTypeDesc.ofDescriptor("()Ljava/lang/Object;"),
                            mh,
                            MethodTypeDesc.ofDescriptor("()Ljava/lang/Object;"),
                        ),
                    )
                    code.pop()
                }
                code.return_()
            }
        }

    private fun buildIndyBetaClass(internalName: String): ByteArray =
        ClassFile.of().build(ClassDesc.ofInternalName(internalName)) { cb ->
            cb.withFlags(ClassFile.ACC_PUBLIC)
            cb.withMethodBody("go", ConstantDescs.MTD_void, ClassFile.ACC_PUBLIC) { code ->
                val bsm = lambdaBsm()
                val newInst =
                    MethodHandleDesc.ofMethod(
                        DirectMethodHandleDesc.Kind.STATIC,
                        ClassDesc.ofInternalName("java/net/URLClassLoader"),
                        "newInstance",
                        MethodTypeDesc.ofDescriptor("([Ljava/net/URL;)Ljava/net/URLClassLoader;"),
                    )
                val clientSend =
                    MethodHandleDesc.ofMethod(
                        DirectMethodHandleDesc.Kind.VIRTUAL,
                        ClassDesc.ofInternalName("com/http/Client"),
                        "send",
                        ConstantDescs.MTD_void,
                    )
                for (mh in listOf(newInst, clientSend)) {
                    code.invokedynamic(
                        DynamicCallSiteDesc.of(
                            bsm,
                            "apply",
                            MethodTypeDesc.ofDescriptor("()Ljava/lang/Runnable;"),
                            ConstantDescs.MTD_void,
                            mh,
                            ConstantDescs.MTD_void,
                        ),
                    )
                    code.pop()
                }
                val unsafeField =
                    MethodHandleDesc.ofField(
                        DirectMethodHandleDesc.Kind.STATIC_GETTER,
                        ClassDesc.ofInternalName("sun/misc/Unsafe"),
                        "theUnsafe",
                        ClassDesc.ofInternalName("sun/misc/Unsafe"),
                    )
                code.ldc(unsafeField)
                code.pop()
                code.return_()
            }
        }

    private fun buildSocketClass(internalName: String): ByteArray =
        ClassFile.of().build(ClassDesc.ofInternalName(internalName)) { cb ->
            cb.withFlags(ClassFile.ACC_PUBLIC)
            cb.withMethodBody("send", ConstantDescs.MTD_void, ClassFile.ACC_PUBLIC) { code ->
                code.new_(ClassDesc.ofInternalName("java/net/Socket"))
                code.dup()
                code.invokespecial(ClassDesc.ofInternalName("java/net/Socket"), "<init>", ConstantDescs.MTD_void)
                code.aconst_null()
                code.invokevirtual(ClassDesc.ofInternalName("java/net/Socket"), "connect", MethodTypeDesc.ofDescriptor("(Ljava/net/SocketAddress;)V"))
                code.return_()
            }
        }

    private fun writeJar(
        dest: Path,
        entries: Map<String, ByteArray>,
    ) {
        Files.write(dest, buildJarBytes(entries))
    }

    private fun buildJarBytes(entries: Map<String, ByteArray>): ByteArray {
        val out = ByteArrayOutputStream()
        ZipOutputStream(out).use { zos ->
            for ((name, bytes) in entries.toSortedMap()) {
                zos.putNextEntry(ZipEntry(name))
                zos.write(bytes)
                zos.closeEntry()
            }
        }
        return out.toByteArray()
    }
}
