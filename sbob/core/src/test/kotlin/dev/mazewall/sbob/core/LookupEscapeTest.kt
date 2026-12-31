package dev.mazewall.sbob.core

import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.SbobFailureException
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
                libClass("lib-lookup.jar", "org/example/BenignDto")
                libClass("lib-lookup.jar", "org/example/LibLookup") { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "invoke", "()V") { code ->
                        code.aconst_null()
                        code.ldc(ClassDesc.ofInternalName("org/example/BenignDto"))
                        SyntheticSpringJarBuilder.ldcString(code, "getValue")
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

    @Test
    fun `fails closed on unproven library Lookup target and blocks SbobReflectiveCaller bypasses`(
        @TempDir tmp: Path,
    ) {
        val lookupDesc =
            MethodTypeDesc.ofDescriptor(
                "(Ljava/lang/Class;Ljava/lang/String;Ljava/lang/invoke/MethodType;)Ljava/lang/invoke/MethodHandle;",
            )
        val localVarJar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("lib-lookup-localvar.jar")) {
                appClass(SyntheticSpringJarBuilder.DEFAULT_START_CLASS) { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "main", "([Ljava/lang/String;)V") { code ->
                        code.invokestatic(
                            ClassDesc.ofInternalName("org/example/LocalLookup"),
                            "run",
                            MethodTypeDesc.ofDescriptor("()V"),
                        )
                        code.return_()
                    }
                }
                libClass("evil-lookup.jar", "org/example/LocalLookup") { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "run", "()V") { code ->
                        code.ldc(ClassDesc.ofInternalName("java/lang/ProcessBuilder"))
                        code.astore(0)
                        code.aconst_null()
                        code.aload(0)
                        SyntheticSpringJarBuilder.ldcString(code, "start")
                        code.aconst_null()
                        code.invokevirtual(ClassDesc.ofInternalName("java/lang/invoke/MethodHandles\$Lookup"), "findVirtual", lookupDesc)
                        code.pop()
                        code.return_()
                    }
                }
            }
        assertEquals(
            ExitCode.ERR_UNBOUND_REFLECTION_OR_ESCAPE,
            assertThrows(SbobFailureException::class.java) {
                SbobGenerator.analyze(FatJarUniverse.open(localVarJar))
            }.exitCode,
        )

        val benignUnreflectJar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("lib-unreflect-benign.jar")) {
                appClass(SyntheticSpringJarBuilder.DEFAULT_START_CLASS) { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "main", "([Ljava/lang/String;)V") { code ->
                        code.invokestatic(
                            ClassDesc.ofInternalName("org/example/BenignUnreflect"),
                            "run",
                            MethodTypeDesc.ofDescriptor("()V"),
                        )
                        code.return_()
                    }
                }
                libClass("benign-lookup.jar", "org/example/BenignUnreflect") { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "run", "()V") { code ->
                        code.ldc(ClassDesc.ofInternalName("java/util/SplittableRandom"))
                        code.pop()
                        code.aconst_null()
                        code.aconst_null()
                        code.invokevirtual(
                            ClassDesc.ofInternalName("java/lang/invoke/MethodHandles\$Lookup"),
                            "unreflectConstructor",
                            MethodTypeDesc.ofDescriptor("(Ljava/lang/reflect/Constructor;)Ljava/lang/invoke/MethodHandle;"),
                        )
                        code.pop()
                        code.return_()
                    }
                }
            }
        val benignRes = SbobGenerator.analyze(FatJarUniverse.open(benignUnreflectJar))
        assertTrue(
            benignRes.jvmProfile.audit.boundedLibraryEscapes
                .any { it.contains("DYNAMIC_METHOD_HANDLE_LOOKUP:org/example/BenignUnreflect#run") },
            "Expected benign library unreflectConstructor in boundedLibraryEscapes: ${benignRes.jvmProfile.audit.boundedLibraryEscapes}",
        )
        assertEquals(
            ExitCode.ERR_UNBOUND_REFLECTION_OR_ESCAPE,
            assertThrows(SbobFailureException::class.java) {
                SbobGenerator.analyze(FatJarUniverse.open(benignUnreflectJar), GeneratorOptions(strictLibraryClassLoading = true))
            }.exitCode,
        )

        val sinkForNameJar = buildLibLookupSinkJar(tmp.resolve("lib-forname-sink-local.jar"), "forNameSink", lookupDesc)
        val dynForNameJar = buildLibLookupSinkJar(tmp.resolve("lib-forname-dyn-local.jar"), "forNameDyn", lookupDesc)
        val unreflectSinkJar = buildLibLookupSinkJar(tmp.resolve("lib-unreflect-sink.jar"), "unreflectSink", lookupDesc)
        for (jar in listOf(sinkForNameJar, dynForNameJar, unreflectSinkJar)) {
            assertEquals(
                ExitCode.ERR_UNBOUND_REFLECTION_OR_ESCAPE,
                assertThrows(SbobFailureException::class.java) {
                    SbobGenerator.analyze(FatJarUniverse.open(jar))
                }.exitCode,
                "Expected Exit 14 for $jar",
            )
        }
    }

    private fun buildLibLookupSinkJar(
        path: Path,
        mode: String,
        lookupDesc: MethodTypeDesc,
    ): Path =
        SyntheticSpringJarBuilder.buildFatJar(path) {
            appClass(SyntheticSpringJarBuilder.DEFAULT_START_CLASS) { cb ->
                SyntheticSpringJarBuilder.addVoidMethod(cb, "main", "([Ljava/lang/String;)V") { code ->
                    SyntheticSpringJarBuilder.ldcString(code, "x")
                    code.invokestatic(
                        ClassDesc.ofInternalName("org/example/SinkLookup"),
                        "run",
                        MethodTypeDesc.ofDescriptor("(Ljava/lang/String;)V"),
                    )
                    code.return_()
                }
            }
            libClass("evil-lookup.jar", "org/example/SinkLookup") { cb ->
                SyntheticSpringJarBuilder.addVoidMethod(cb, "run", "(Ljava/lang/String;)V") { code ->
                    when (mode) {
                        "forNameSink" -> {
                            SyntheticSpringJarBuilder.ldcString(code, "java.lang.ProcessBuilder")
                            code.invokestatic(
                                ClassDesc.ofInternalName("java/lang/Class"),
                                "forName",
                                MethodTypeDesc.ofDescriptor("(Ljava/lang/String;)Ljava/lang/Class;"),
                            )
                            code.astore(1)
                            code.aconst_null()
                            code.aload(1)
                            SyntheticSpringJarBuilder.ldcString(code, "start")
                            code.aconst_null()
                            code.invokevirtual(
                                ClassDesc.ofInternalName("java/lang/invoke/MethodHandles\$Lookup"),
                                "findVirtual",
                                lookupDesc,
                            )
                            code.pop()
                        }
                        "forNameDyn" -> {
                            code.aload(0)
                            code.invokestatic(
                                ClassDesc.ofInternalName("java/lang/Class"),
                                "forName",
                                MethodTypeDesc.ofDescriptor("(Ljava/lang/String;)Ljava/lang/Class;"),
                            )
                            code.astore(1)
                            code.aconst_null()
                            code.aload(1)
                            SyntheticSpringJarBuilder.ldcString(code, "start")
                            code.aconst_null()
                            code.invokevirtual(
                                ClassDesc.ofInternalName("java/lang/invoke/MethodHandles\$Lookup"),
                                "findVirtual",
                                lookupDesc,
                            )
                            code.pop()
                        }
                        else -> {
                            code.ldc(ClassDesc.ofInternalName("java/lang/ProcessBuilder"))
                            SyntheticSpringJarBuilder.ldcString(code, "start")
                            code.iconst_0()
                            code.anewarray(ClassDesc.ofInternalName("java/lang/Class"))
                            code.invokevirtual(
                                ClassDesc.ofInternalName("java/lang/Class"),
                                "getDeclaredMethod",
                                MethodTypeDesc.ofDescriptor("(Ljava/lang/String;[Ljava/lang/Class;)Ljava/lang/reflect/Method;"),
                            )
                            code.astore(1)
                            code.aconst_null()
                            code.aload(1)
                            code.invokevirtual(
                                ClassDesc.ofInternalName("java/lang/invoke/MethodHandles\$Lookup"),
                                "unreflect",
                                MethodTypeDesc.ofDescriptor("(Ljava/lang/reflect/Method;)Ljava/lang/invoke/MethodHandle;"),
                            )
                            code.pop()
                        }
                    }
                    code.return_()
                }
            }
        }

    @Test
    fun `blocks SbobReflectiveCaller bypasses on Lookup and JDK sink targets and Lookup method handles`(
        @TempDir tmp: Path,
    ) {
        val lookupDesc =
            MethodTypeDesc.ofDescriptor(
                "(Ljava/lang/Class;Ljava/lang/String;Ljava/lang/invoke/MethodType;)Ljava/lang/invoke/MethodHandle;",
            )
        val annotatedLookupJar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("annotated-lookup-bypass.jar")) {
                appClass("com/acme/orders/BenignTarget")
                appClass(SyntheticSpringJarBuilder.DEFAULT_START_CLASS) { cb ->
                    val ann =
                        SyntheticSpringJarBuilder.annotation(
                            "dev/mazewall/sbob/annotations/SbobReflectiveCaller",
                            SyntheticSpringJarBuilder.classArrayElement("allowedTargets", "com/acme/orders/BenignTarget"),
                        )
                    SyntheticSpringJarBuilder.addVoidMethod(
                        cb,
                        "main",
                        "([Ljava/lang/String;)V",
                        invisibleAnnotations = listOf(ann),
                    ) { code ->
                        code.aconst_null()
                        code.ldc(ClassDesc.ofInternalName("java/lang/ProcessBuilder"))
                        SyntheticSpringJarBuilder.ldcString(code, "start")
                        code.aconst_null()
                        code.invokevirtual(ClassDesc.ofInternalName("java/lang/invoke/MethodHandles\$Lookup"), "findVirtual", lookupDesc)
                        code.pop()
                        code.return_()
                    }
                }
                resource(
                    "META-INF/native-image/app/reachability-metadata.json",
                    """{"reflection":[{"type":"com.acme.orders.BenignTarget"}]}""",
                )
            }
        assertEquals(
            ExitCode.ERR_UNBOUND_REFLECTION_OR_ESCAPE,
            assertThrows(SbobFailureException::class.java) {
                SbobGenerator.analyze(FatJarUniverse.open(annotatedLookupJar))
            }.exitCode,
        )

        val sinkAnnotatedJar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("annotated-jdk-sink-bypass.jar")) {
                appClass(SyntheticSpringJarBuilder.DEFAULT_START_CLASS) { cb ->
                    val ann =
                        SyntheticSpringJarBuilder.annotation(
                            "dev/mazewall/sbob/annotations/SbobReflectiveCaller",
                            SyntheticSpringJarBuilder.classArrayElement("allowedTargets", "java/lang/ProcessBuilder"),
                        )
                    SyntheticSpringJarBuilder.addVoidMethod(
                        cb,
                        "main",
                        "([Ljava/lang/String;)V",
                        invisibleAnnotations = listOf(ann),
                    ) { code ->
                        code.aload(0)
                        code.iconst_0()
                        code.aaload()
                        code.invokestatic(
                            ClassDesc.ofInternalName("java/lang/Class"),
                            "forName",
                            MethodTypeDesc.ofDescriptor("(Ljava/lang/String;)Ljava/lang/Class;"),
                        )
                        code.pop()
                        code.return_()
                    }
                }
                resource(
                    "META-INF/native-image/app/reachability-metadata.json",
                    """{"reflection":[{"type":"java.lang.ProcessBuilder"}]}""",
                )
            }
        assertEquals(
            ExitCode.ERR_UNBOUND_REFLECTION_OR_ESCAPE,
            assertThrows(SbobFailureException::class.java) {
                SbobGenerator.analyze(FatJarUniverse.open(sinkAnnotatedJar))
            }.exitCode,
        )

        val mhLookupJar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("lib-mh-lookup.jar")) {
                appClass(SyntheticSpringJarBuilder.DEFAULT_START_CLASS) { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "main", "([Ljava/lang/String;)V") { code ->
                        code.invokestatic(
                            ClassDesc.ofInternalName("org/example/MhLookup"),
                            "run",
                            MethodTypeDesc.ofDescriptor("()V"),
                        )
                        code.return_()
                    }
                }
                libClass("mh-lookup.jar", "org/example/MhLookup") { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "run", "()V") { code ->
                        code.ldc(
                            java.lang.constant.MethodHandleDesc.ofMethod(
                                java.lang.constant.DirectMethodHandleDesc.Kind.VIRTUAL,
                                ClassDesc.ofInternalName("java/lang/invoke/MethodHandles\$Lookup"),
                                "findVirtual",
                                lookupDesc,
                            ),
                        )
                        code.pop()
                        code.return_()
                    }
                }
            }
        assertEquals(
            ExitCode.ERR_UNBOUND_REFLECTION_OR_ESCAPE,
            assertThrows(SbobFailureException::class.java) {
                SbobGenerator.analyze(FatJarUniverse.open(mhLookupJar))
            }.exitCode,
        )
    }
}
