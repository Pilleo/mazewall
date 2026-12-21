package io.mazewall.sbob.core

import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.SbobFailureException
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.lang.constant.ClassDesc
import java.lang.constant.MethodTypeDesc
import java.nio.file.Path

class LookupEscapeTest {
    @Test
    fun `classifies MethodHandles Lookup member lookups as Stage 4 escapes and folds constant findClass`(
        @TempDir tmp: Path,
    ) {
        val appLookupJar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("app-lookup-escape.jar")) {
                appClass(SyntheticSpringJarBuilder.DEFAULT_START_CLASS) { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "main", "([Ljava/lang/String;)V") { code ->
                        code.aconst_null()
                        code.aconst_null()
                        code.aconst_null()
                        code.aconst_null()
                        code.invokevirtual(
                            ClassDesc.ofInternalName("java/lang/invoke/MethodHandles\$Lookup"),
                            "findVirtual",
                            MethodTypeDesc.ofDescriptor("(Ljava/lang/Class;Ljava/lang/String;Ljava/lang/invoke/MethodType;)Ljava/lang/invoke/MethodHandle;"),
                        )
                        code.pop()
                        code.return_()
                    }
                }
            }
        val appEx = assertThrows(SbobFailureException::class.java) {
            SbobGenerator.analyze(FatJarUniverse.open(appLookupJar))
        }
        assertEquals(ExitCode.ERR_UNBOUND_REFLECTION_OR_ESCAPE, appEx.exitCode)
        assertTrue(appEx.message.orEmpty().contains("findVirtual"))

        val libLookupJar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("lib-lookup-escape.jar")) {
                appClass(SyntheticSpringJarBuilder.DEFAULT_START_CLASS) { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "main", "([Ljava/lang/String;)V") { code ->
                        code.invokestatic(
                            ClassDesc.ofInternalName("org/example/LibLookup"),
                            "invoke",
                            MethodTypeDesc.ofDescriptor("()V"),
                        )
                        code.return_()
                    }
                }
                libClass("lib-lookup.jar", "org/example/LibLookup") { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "invoke", "()V") { code ->
                        code.aconst_null()
                        code.aconst_null()
                        code.aconst_null()
                        code.aconst_null()
                        code.invokevirtual(
                            ClassDesc.ofInternalName("java/lang/invoke/MethodHandles\$Lookup"),
                            "findStatic",
                            MethodTypeDesc.ofDescriptor("(Ljava/lang/Class;Ljava/lang/String;Ljava/lang/invoke/MethodType;)Ljava/lang/invoke/MethodHandle;"),
                        )
                        code.pop()
                        code.return_()
                    }
                }
            }
        val libRes = SbobGenerator.analyze(FatJarUniverse.open(libLookupJar))
        assertTrue(
            libRes.jvmProfile.audit.boundedLibraryEscapes
                .any { it.contains("DYNAMIC_METHOD_HANDLE_LOOKUP:org/example/LibLookup#invoke") },
            "Expected library findStatic in boundedLibraryEscapes: ${libRes.jvmProfile.audit.boundedLibraryEscapes}",
        )

        val strictEx =
            assertThrows(SbobFailureException::class.java) {
                SbobGenerator.analyze(
                    FatJarUniverse.open(libLookupJar),
                    GeneratorOptions(strictLibraryClassLoading = true),
                )
            }
        assertEquals(ExitCode.ERR_UNBOUND_REFLECTION_OR_ESCAPE, strictEx.exitCode)

        val sinkLookupJar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("lib-lookup-sink.jar")) {
                appClass(SyntheticSpringJarBuilder.DEFAULT_START_CLASS) { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "main", "([Ljava/lang/String;)V") { code ->
                        code.invokestatic(
                            ClassDesc.ofInternalName("org/example/LibSinkLookup"),
                            "invoke",
                            MethodTypeDesc.ofDescriptor("()V"),
                        )
                        code.return_()
                    }
                }
                libClass("lib-sink-lookup.jar", "org/example/LibSinkLookup") { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "invoke", "()V") { code ->
                        code.aconst_null()
                        code.ldc(ClassDesc.ofInternalName("java/lang/ProcessBuilder"))
                        SyntheticSpringJarBuilder.ldcString(code, "start")
                        code.aconst_null()
                        code.invokevirtual(
                            ClassDesc.ofInternalName("java/lang/invoke/MethodHandles\$Lookup"),
                            "findVirtual",
                            MethodTypeDesc.ofDescriptor("(Ljava/lang/Class;Ljava/lang/String;Ljava/lang/invoke/MethodType;)Ljava/lang/invoke/MethodHandle;"),
                        )
                        code.pop()
                        code.return_()
                    }
                }
            }
        val sinkEx =
            assertThrows(SbobFailureException::class.java) {
                SbobGenerator.analyze(FatJarUniverse.open(sinkLookupJar))
            }
        assertEquals(ExitCode.ERR_UNBOUND_REFLECTION_OR_ESCAPE, sinkEx.exitCode)

        val bindJar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("app-lookup-bind.jar")) {
                appClass(SyntheticSpringJarBuilder.DEFAULT_START_CLASS) { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "main", "([Ljava/lang/String;)V") { code ->
                        code.aconst_null()
                        code.aconst_null()
                        code.aconst_null()
                        code.aconst_null()
                        code.invokevirtual(
                            ClassDesc.ofInternalName("java/lang/invoke/MethodHandles\$Lookup"),
                            "bind",
                            MethodTypeDesc.ofDescriptor("(Ljava/lang/Object;Ljava/lang/String;Ljava/lang/invoke/MethodType;)Ljava/lang/invoke/MethodHandle;"),
                        )
                        code.pop()
                        code.return_()
                    }
                }
            }
        val bindEx =
            assertThrows(SbobFailureException::class.java) {
                SbobGenerator.analyze(FatJarUniverse.open(bindJar))
            }
        assertEquals(ExitCode.ERR_UNBOUND_REFLECTION_OR_ESCAPE, bindEx.exitCode)

        val constFindClassJar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("const-lookup-findclass.jar")) {
                appClass("com/acme/orders/FoldedLookupTarget")
                appClass(SyntheticSpringJarBuilder.DEFAULT_START_CLASS) { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "main", "([Ljava/lang/String;)V") { code ->
                        code.aconst_null()
                        SyntheticSpringJarBuilder.ldcString(code, "com.acme.orders.FoldedLookupTarget")
                        code.invokevirtual(
                            ClassDesc.ofInternalName("java/lang/invoke/MethodHandles\$Lookup"),
                            "findClass",
                            MethodTypeDesc.ofDescriptor("(Ljava/lang/String;)Ljava/lang/Class;"),
                        )
                        code.pop()
                        code.return_()
                    }
                }
            }
        val foldedRes = SbobGenerator.analyze(FatJarUniverse.open(constFindClassJar))
        assertTrue("com/acme/orders/FoldedLookupTarget" in foldedRes.callGraph.reachableClasses)
    }
}
