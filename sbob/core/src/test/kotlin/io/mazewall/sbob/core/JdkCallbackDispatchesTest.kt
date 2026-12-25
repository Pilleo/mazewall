package io.mazewall.sbob.core

import io.mazewall.sbob.schema.JvmEffect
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
