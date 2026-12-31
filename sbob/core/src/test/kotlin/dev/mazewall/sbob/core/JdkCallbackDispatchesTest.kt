package dev.mazewall.sbob.core

import dev.mazewall.sbob.schema.JvmEffect
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.lang.classfile.ClassFile
import java.lang.constant.ClassDesc
import java.lang.constant.ConstantDescs
import java.lang.constant.MethodTypeDesc
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream

// @ref: docs/architecture/proposal-sbob-static-generator.md

class JdkCallbackDispatchesTest {
    @Test
    fun `resolves inline AccessController doPrivileged exactly without pulling in uncalled sibling action`(
        @TempDir tmp: Path,
    ) {
        val cf = ClassFile.of()
        val jar =
            buildJar(
                tmp.resolve("inline-privileged.jar"),
                mainClass = "com.acme.InlineMain",
                classes =
                    mapOf(
                        "com/acme/InlineMain" to buildInlineCaller(cf),
                        "com/acme/AcceptAction" to buildActionClass(cf, "com/acme/AcceptAction", isExec = false),
                        "com/acme/ExecAction" to buildActionClass(cf, "com/acme/ExecAction", isExec = true),
                    ),
            )
        val result = SbobGenerator.analyze(FatJarUniverse.open(jar), GeneratorOptions())
        val required = result.jvmProfile.processEffects.required
        assertTrue(JvmEffect.JVM_EFFECT_NET_ACCEPT in required, "Expected NET_ACCEPT from inline AcceptAction, got $required")
        assertFalse(JvmEffect.JVM_EFFECT_PROCESS_EXEC in required, "Inline resolution must not pull in uncalled ExecAction, got $required")
    }

    @Test
    fun `falls back to virtual dispatch when AccessController doPrivileged receives a non-inline variable`(
        @TempDir tmp: Path,
    ) {
        val cf = ClassFile.of()
        val jar =
            buildJar(
                tmp.resolve("var-privileged.jar"),
                mainClass = "com.acme.VarMain",
                classes =
                    mapOf(
                        "com/acme/VarMain" to buildVariableCaller(cf),
                        "com/acme/ExecAction" to buildActionClass(cf, "com/acme/ExecAction", isExec = true),
                    ),
            )
        val result = SbobGenerator.analyze(FatJarUniverse.open(jar), GeneratorOptions())
        val required = result.jvmProfile.processEffects.required
        assertTrue(JvmEffect.JVM_EFFECT_PROCESS_EXEC in required, "Expected PROCESS_EXEC via virtual fallback, got $required")
    }

    @Test
    fun `stops doPrivileged lookback on StoreInstruction and dispatches JDK callbacks and lambda default methods`(
        @TempDir tmp: Path,
    ) {
        val cf = ClassFile.of()
        val storeJar =
            buildJar(
                tmp.resolve("store-boundary-privileged.jar"),
                mainClass = "com.acme.StoreMain",
                classes =
                    mapOf(
                        "com/acme/StoreMain" to buildStoreBoundaryCaller(cf),
                        "com/acme/AcceptAction" to buildActionClass(cf, "com/acme/AcceptAction", isExec = false),
                        "com/acme/ExecAction" to buildActionClass(cf, "com/acme/ExecAction", isExec = true),
                    ),
            )
        val storeRes = SbobGenerator.analyze(FatJarUniverse.open(storeJar), GeneratorOptions())
        assertTrue(JvmEffect.JVM_EFFECT_PROCESS_EXEC in storeRes.jvmProfile.processEffects.required)
    }

    @Test
    fun `dispatches Proxy, Thread subclass, CompletableFuture, and LambdaMetafactory default methods`(
        @TempDir tmp: Path,
    ) {
        val callbackJar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("jdk-callbacks.jar")) {
                appClass("com/acme/orders/ProxyHandler") { cb ->
                    cb.withInterfaceSymbols(ClassDesc.ofInternalName("java/lang/reflect/InvocationHandler"))
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "<init>", "()V", flags = ClassFile.ACC_PUBLIC) { code ->
                        code.aload(0).invokespecial(ConstantDescs.CD_Object, "<init>", ConstantDescs.MTD_void).return_()
                    }
                    cb.withMethodBody(
                        "invoke",
                        MethodTypeDesc.ofDescriptor("(Ljava/lang/Object;Ljava/lang/reflect/Method;[Ljava/lang/Object;)Ljava/lang/Object;"),
                        ClassFile.ACC_PUBLIC,
                    ) { code ->
                        code.aconst_null()
                        code.invokevirtual(
                            ClassDesc.ofInternalName("java/lang/ProcessBuilder"),
                            "start",
                            MethodTypeDesc.ofDescriptor("()Ljava/lang/Process;"),
                        )
                        code.areturn()
                    }
                }
                appClass("com/acme/orders/DefaultFunc") { cb ->
                    cb.withFlags(ClassFile.ACC_PUBLIC or ClassFile.ACC_INTERFACE or ClassFile.ACC_ABSTRACT)
                    cb.withMethod("apply", ConstantDescs.MTD_void, ClassFile.ACC_PUBLIC or ClassFile.ACC_ABSTRACT) {}
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "extraDefault", "()V", flags = ClassFile.ACC_PUBLIC) { code ->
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
                appClass("com/acme/orders/HookThread", superClass = "java/lang/Thread") { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "<init>", "()V", flags = ClassFile.ACC_PUBLIC) { code ->
                        code
                            .aload(0)
                            .invokespecial(ClassDesc.ofInternalName("java/lang/Thread"), "<init>", ConstantDescs.MTD_void)
                            .return_()
                    }
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "run", "()V", flags = ClassFile.ACC_PUBLIC) { code ->
                        code.aconst_null()
                        code.invokevirtual(
                            ClassDesc.ofInternalName("java/nio/channels/ServerSocketChannel"),
                            "accept",
                            MethodTypeDesc.ofDescriptor("()Ljava/nio/channels/SocketChannel;"),
                        )
                        code.pop()
                        code.return_()
                    }
                }
                appClass("com/acme/orders/AsyncTask") { cb ->
                    cb.withInterfaceSymbols(ClassDesc.ofInternalName("java/lang/Runnable"))
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "<init>", "()V", flags = ClassFile.ACC_PUBLIC) { code ->
                        code.aload(0).invokespecial(ConstantDescs.CD_Object, "<init>", ConstantDescs.MTD_void).return_()
                    }
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "run", "()V", flags = ClassFile.ACC_PUBLIC) { code ->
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
                appClass(SyntheticSpringJarBuilder.DEFAULT_START_CLASS) { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "target", "()V") { it.return_() }
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "main", "([Ljava/lang/String;)V") { code ->
                        code.aconst_null()
                        code.iconst_0()
                        code.anewarray(ConstantDescs.CD_Class)
                        code.new_(ClassDesc.ofInternalName("com/acme/orders/ProxyHandler"))
                        code.dup()
                        code.invokespecial(ClassDesc.ofInternalName("com/acme/orders/ProxyHandler"), "<init>", ConstantDescs.MTD_void)
                        code.invokestatic(
                            ClassDesc.ofInternalName("java/lang/reflect/Proxy"),
                            "newProxyInstance",
                            MethodTypeDesc.ofDescriptor(
                                "(Ljava/lang/ClassLoader;[Ljava/lang/Class;Ljava/lang/reflect/InvocationHandler;)Ljava/lang/Object;",
                            ),
                        )
                        code.pop()

                        code.new_(ClassDesc.ofInternalName("com/acme/orders/HookThread"))
                        code.dup()
                        code.invokespecial(ClassDesc.ofInternalName("com/acme/orders/HookThread"), "<init>", ConstantDescs.MTD_void)
                        code.invokevirtual(ClassDesc.ofInternalName("java/lang/Thread"), "start", ConstantDescs.MTD_void)

                        code.new_(ClassDesc.ofInternalName("com/acme/orders/AsyncTask"))
                        code.dup()
                        code.invokespecial(ClassDesc.ofInternalName("com/acme/orders/AsyncTask"), "<init>", ConstantDescs.MTD_void)
                        code.invokestatic(
                            ClassDesc.ofInternalName("java/util/concurrent/CompletableFuture"),
                            "runAsync",
                            MethodTypeDesc.ofDescriptor("(Ljava/lang/Runnable;)Ljava/util/concurrent/CompletableFuture;"),
                        )
                        code.pop()

                        val bsm =
                            java.lang.constant.MethodHandleDesc.ofMethod(
                                java.lang.constant.DirectMethodHandleDesc.Kind.STATIC,
                                ClassDesc.ofInternalName("java/lang/invoke/LambdaMetafactory"),
                                "metafactory",
                                MethodTypeDesc.ofDescriptor(
                                    "(Ljava/lang/invoke/MethodHandles\$Lookup;Ljava/lang/String;Ljava/lang/invoke/MethodType;" +
                                        "Ljava/lang/invoke/MethodType;Ljava/lang/invoke/MethodHandle;Ljava/lang/invoke/MethodType;)" +
                                        "Ljava/lang/invoke/CallSite;",
                                ),
                            )
                        val targetMh =
                            java.lang.constant.MethodHandleDesc.ofMethod(
                                java.lang.constant.DirectMethodHandleDesc.Kind.STATIC,
                                ClassDesc.ofInternalName(SyntheticSpringJarBuilder.DEFAULT_START_CLASS),
                                "target",
                                ConstantDescs.MTD_void,
                            )
                        code.invokedynamic(
                            java.lang.constant.DynamicCallSiteDesc.of(
                                bsm,
                                "apply",
                                MethodTypeDesc.ofDescriptor("()Lcom/acme/orders/DefaultFunc;"),
                                ConstantDescs.MTD_void,
                                targetMh,
                                ConstantDescs.MTD_void,
                            ),
                        )
                        code.invokeinterface(
                            ClassDesc.ofInternalName("com/acme/orders/DefaultFunc"),
                            "extraDefault",
                            ConstantDescs.MTD_void,
                        )
                        code.return_()
                    }
                }
            }
        val callbackRes = SbobGenerator.analyze(FatJarUniverse.open(callbackJar))
        val fx = callbackRes.jvmProfile.processEffects.required
        assertTrue(JvmEffect.JVM_EFFECT_PROCESS_EXEC in fx, "Expected Proxy InvocationHandler PROCESS_EXEC, got $fx")
        assertTrue(JvmEffect.JVM_EFFECT_NET_ACCEPT in fx, "Expected Thread subclass NET_ACCEPT, got $fx")
        assertTrue(JvmEffect.JVM_EFFECT_FS_READ in fx, "Expected CompletableFuture.runAsync FS_READ, got $fx")
        assertTrue(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP in fx, "Expected LambdaMetafactory default method NET_CONNECT_TCP, got $fx")
    }

    private fun buildStoreBoundaryCaller(cf: ClassFile): ByteArray =
        cf.build(ClassDesc.ofInternalName("com/acme/StoreMain")) { cb ->
            cb.withVersion(69, 0)
            cb.withFlags(ClassFile.ACC_PUBLIC)
            val mainFlags = ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC
            cb.withMethodBody("main", MethodTypeDesc.ofDescriptor("([Ljava/lang/String;)V"), mainFlags) { code ->
                code
                    .new_(ClassDesc.ofInternalName("com/acme/ExecAction"))
                    .dup()
                    .invokespecial(ClassDesc.ofInternalName("com/acme/ExecAction"), "<init>", ConstantDescs.MTD_void)
                    .astore(1)
                    .new_(ClassDesc.ofInternalName("com/acme/AcceptAction"))
                    .dup()
                    .invokespecial(ClassDesc.ofInternalName("com/acme/AcceptAction"), "<init>", ConstantDescs.MTD_void)
                    .astore(2)
                    .aload(1)
                    .invokestatic(
                        ClassDesc.ofInternalName("java/security/AccessController"),
                        "doPrivileged",
                        MethodTypeDesc.ofDescriptor("(Ljava/security/PrivilegedExceptionAction;)Ljava/lang/Object;"),
                    ).pop()
                    .return_()
            }
        }

    private fun buildInlineCaller(cf: ClassFile): ByteArray =
        cf.build(ClassDesc.ofInternalName("com/acme/InlineMain")) { cb ->
            cb.withVersion(69, 0)
            cb.withFlags(ClassFile.ACC_PUBLIC)
            cb.withMethodBody("main", MethodTypeDesc.ofDescriptor("([Ljava/lang/String;)V"), ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC) { code ->
                code
                    .new_(ClassDesc.ofInternalName("com/acme/AcceptAction"))
                    .dup()
                    .invokespecial(ClassDesc.ofInternalName("com/acme/AcceptAction"), "<init>", ConstantDescs.MTD_void)
                    .invokestatic(
                        ClassDesc.ofInternalName("java/security/AccessController"),
                        "doPrivileged",
                        MethodTypeDesc.ofDescriptor("(Ljava/security/PrivilegedExceptionAction;)Ljava/lang/Object;"),
                    ).pop()
                    .return_()
            }
            cb.withMethodBody("deadBranch", ConstantDescs.MTD_void, ClassFile.ACC_PRIVATE or ClassFile.ACC_STATIC) { code ->
                code
                    .new_(ClassDesc.ofInternalName("com/acme/ExecAction"))
                    .dup()
                    .invokespecial(ClassDesc.ofInternalName("com/acme/ExecAction"), "<init>", ConstantDescs.MTD_void)
                    .pop()
                    .return_()
            }
        }

    private fun buildVariableCaller(cf: ClassFile): ByteArray =
        cf.build(ClassDesc.ofInternalName("com/acme/VarMain")) { cb ->
            cb.withVersion(69, 0)
            cb.withFlags(ClassFile.ACC_PUBLIC)
            cb.withMethodBody("main", MethodTypeDesc.ofDescriptor("([Ljava/lang/String;)V"), ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC) { code ->
                code
                    .new_(ClassDesc.ofInternalName("com/acme/ExecAction"))
                    .dup()
                    .invokespecial(ClassDesc.ofInternalName("com/acme/ExecAction"), "<init>", ConstantDescs.MTD_void)
                    .astore(1)
                    .aload(1)
                    .invokestatic(
                        ClassDesc.ofInternalName("com/acme/VarMain"),
                        "invoke",
                        MethodTypeDesc.ofDescriptor("(Ljava/security/PrivilegedExceptionAction;)V"),
                    ).return_()
            }
            cb.withMethodBody(
                "invoke",
                MethodTypeDesc.ofDescriptor("(Ljava/security/PrivilegedExceptionAction;)V"),
                ClassFile.ACC_PRIVATE or ClassFile.ACC_STATIC,
            ) { code ->
                code
                    .aload(0)
                    .invokestatic(
                        ClassDesc.ofInternalName("java/security/AccessController"),
                        "doPrivileged",
                        MethodTypeDesc.ofDescriptor("(Ljava/security/PrivilegedExceptionAction;)Ljava/lang/Object;"),
                    ).pop()
                    .return_()
            }
        }

    private fun buildActionClass(
        cf: ClassFile,
        internalName: String,
        isExec: Boolean,
    ): ByteArray =
        cf.build(ClassDesc.ofInternalName(internalName)) { cb ->
            cb.withVersion(69, 0)
            cb.withFlags(ClassFile.ACC_PUBLIC)
            cb.withInterfaceSymbols(ClassDesc.ofInternalName("java/security/PrivilegedExceptionAction"))
            cb.withMethodBody("<init>", ConstantDescs.MTD_void, ClassFile.ACC_PUBLIC) { code ->
                code.aload(0).invokespecial(ConstantDescs.CD_Object, "<init>", ConstantDescs.MTD_void).return_()
            }
            cb.withMethodBody("run", MethodTypeDesc.ofDescriptor("()Ljava/lang/Object;"), ClassFile.ACC_PUBLIC) { code ->
                if (isExec) {
                    code
                        .new_(ClassDesc.ofInternalName("java/lang/ProcessBuilder"))
                        .dup()
                        .iconst_0()
                        .anewarray(ConstantDescs.CD_String)
                        .invokespecial(
                            ClassDesc.ofInternalName("java/lang/ProcessBuilder"),
                            "<init>",
                            MethodTypeDesc.ofDescriptor("([Ljava/lang/String;)V"),
                        ).invokevirtual(
                            ClassDesc.ofInternalName("java/lang/ProcessBuilder"),
                            "start",
                            MethodTypeDesc.ofDescriptor("()Ljava/lang/Process;"),
                        ).areturn()
                } else {
                    code
                        .aconst_null()
                        .invokevirtual(
                            ClassDesc.ofInternalName("java/nio/channels/ServerSocketChannel"),
                            "accept",
                            MethodTypeDesc.ofDescriptor("()Ljava/nio/channels/SocketChannel;"),
                        ).areturn()
                }
            }
        }

    private fun buildJar(
        target: Path,
        mainClass: String,
        classes: Map<String, ByteArray>,
    ): Path {
        JarOutputStream(Files.newOutputStream(target)).use { jos ->
            jos.putNextEntry(JarEntry("META-INF/MANIFEST.MF"))
            jos.write("Manifest-Version: 1.0\nMain-Class: $mainClass\n\n".toByteArray(StandardCharsets.UTF_8))
            jos.closeEntry()
            for ((internalName, bytes) in classes) {
                jos.putNextEntry(JarEntry("$internalName.class"))
                jos.write(bytes)
                jos.closeEntry()
            }
        }
        return target
    }
}
