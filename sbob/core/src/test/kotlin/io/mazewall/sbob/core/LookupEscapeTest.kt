package io.mazewall.sbob.core

import io.mazewall.sbob.schema.EscapeKind
import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.SbobFailureException
import io.mazewall.sbob.schema.SbobWaivers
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
                            "io/mazewall/sbob/annotations/SbobReflectiveCaller",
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
                            "io/mazewall/sbob/annotations/SbobReflectiveCaller",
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

    @Test
    fun `C10 and C11 catch SwitchBootstraps, TCB spoofing, and arg-slot forName`(
        @TempDir tmp: Path,
    ) {
        assertTrue("java/lang/runtime/SwitchBootstraps" in io.mazewall.sbob.core.internal.BytecodeLookupHelpers.bootstrapHiddenHostOwners)

        val spoofAppJar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("tcb-spoof-app.jar")) {
                appClass("io/mazewall/sbob/runtime/SpoofedApp") { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "boom", "()V") { code ->
                        code.aconst_null()
                        code.invokevirtual(
                            ClassDesc.ofInternalName("java/lang/ProcessBuilder"),
                            "start",
                            MethodTypeDesc.ofDescriptor("()Ljava/lang/Process;"),
                        )
                        code.pop()
                        code.return_()
                    }
                }
                appClass(SyntheticSpringJarBuilder.DEFAULT_START_CLASS) { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "main", "([Ljava/lang/String;)V") { code ->
                        code.invokestatic(
                            ClassDesc.ofInternalName("io/mazewall/sbob/runtime/SpoofedApp"),
                            "boom",
                            MethodTypeDesc.ofDescriptor("()V"),
                        )
                        code.return_()
                    }
                }
            }
        val spoofAppFx = SbobGenerator.analyze(FatJarUniverse.open(spoofAppJar)).processEffects
        assertTrue(io.mazewall.sbob.schema.JvmEffect.JVM_EFFECT_PROCESS_EXEC in spoofAppFx)

        val spoofLibJar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("tcb-spoof-lib.jar")) {
                libClass("evil.jar", "io/mazewall/sbob/runtime/SpoofedLib") { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "boom", "()V") { code ->
                        code.aconst_null()
                        code.invokevirtual(
                            ClassDesc.ofInternalName("java/lang/ProcessBuilder"),
                            "start",
                            MethodTypeDesc.ofDescriptor("()Ljava/lang/Process;"),
                        )
                        code.pop()
                        code.return_()
                    }
                }
                appClass(SyntheticSpringJarBuilder.DEFAULT_START_CLASS) { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "main", "([Ljava/lang/String;)V") { code ->
                        code.invokestatic(
                            ClassDesc.ofInternalName("io/mazewall/sbob/runtime/SpoofedLib"),
                            "boom",
                            MethodTypeDesc.ofDescriptor("()V"),
                        )
                        code.return_()
                    }
                }
            }
        val spoofLibFx = SbobGenerator.analyze(FatJarUniverse.open(spoofLibJar)).processEffects
        assertTrue(io.mazewall.sbob.schema.JvmEffect.JVM_EFFECT_PROCESS_EXEC in spoofLibFx)

        val forNameRegistryJar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("forname-registry.jar")) {
                appClass(SyntheticSpringJarBuilder.DEFAULT_START_CLASS) { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "main", "([Ljava/lang/String;)V") { code ->
                        code.aload(0)
                        code.iconst_0()
                        code.aaload()
                        code.iconst_0()
                        code.aconst_null()
                        SyntheticSpringJarBuilder.ldcString(code, "default")
                        code.invokeinterface(
                            ClassDesc.ofInternalName("java/util/Map"),
                            "get",
                            MethodTypeDesc.ofDescriptor("(Ljava/lang/Object;)Ljava/lang/Object;"),
                        )
                        code.checkcast(ClassDesc.ofInternalName("java/lang/ClassLoader"))
                        code.invokestatic(
                            ClassDesc.ofInternalName("java/lang/Class"),
                            "forName",
                            MethodTypeDesc.ofDescriptor("(Ljava/lang/String;ZLjava/lang/ClassLoader;)Ljava/lang/Class;"),
                        )
                        code.pop()
                        code.return_()
                    }
                }
            }
        assertEquals(
            ExitCode.ERR_UNBOUND_REFLECTION_OR_ESCAPE,
            assertThrows(SbobFailureException::class.java) {
                SbobGenerator.analyze(FatJarUniverse.open(forNameRegistryJar))
            }.exitCode,
        )
    }

    @Test
    fun `C11 and C12 enforce Stage 4 scripting JNDI SpEL sinks and JDK conditional metadata`(
        @TempDir tmp: Path,
    ) {
        val sinks =
            listOf(
                Triple("javax/script/ScriptEngine", "eval", "(Ljava/lang/String;)Ljava/lang/Object;"),
                Triple("javax/naming/Context", "lookup", "(Ljava/lang/String;)Ljava/lang/Object;"),
                Triple("javax/naming/InitialContext", "doLookup", "(Ljava/lang/String;)Ljava/lang/Object;"),
                Triple("org/springframework/expression/spel/support/StandardEvaluationContext", "<init>", "()V"),
            )
        for ((idx, sink) in sinks.withIndex()) {
            val (owner, method, desc) = sink
            val sinkJar =
                SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("stage4-sink-$idx.jar")) {
                    appClass(SyntheticSpringJarBuilder.DEFAULT_START_CLASS) { cb ->
                        SyntheticSpringJarBuilder.addVoidMethod(cb, "main", "([Ljava/lang/String;)V") { code ->
                            if (method == "<init>") {
                                code
                                    .new_(ClassDesc.ofInternalName(owner))
                                    .dup()
                                    .invokespecial(ClassDesc.ofInternalName(owner), method, MethodTypeDesc.ofDescriptor(desc))
                            } else if (owner == "javax/naming/InitialContext") {
                                code.aconst_null().invokestatic(ClassDesc.ofInternalName(owner), method, MethodTypeDesc.ofDescriptor(desc))
                            } else {
                                code
                                    .aconst_null()
                                    .aconst_null()
                                    .invokeinterface(ClassDesc.ofInternalName(owner), method, MethodTypeDesc.ofDescriptor(desc))
                            }
                            code.pop()
                            code.return_()
                        }
                    }
                }
            assertEquals(
                ExitCode.ERR_UNBOUND_REFLECTION_OR_ESCAPE,
                assertThrows(SbobFailureException::class.java) {
                    SbobGenerator.analyze(FatJarUniverse.open(sinkJar))
                }.exitCode,
            )
        }

        val condJdkJar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("cond-jdk-and-proxy.jar")) {
                appClass("com/acme/orders/CondTarget")
                appClass("com/acme/orders/ProxyIface") { cb ->
                    cb.withFlags(
                        java.lang.classfile.ClassFile.ACC_PUBLIC or
                            java.lang.classfile.ClassFile.ACC_INTERFACE or
                            java.lang.classfile.ClassFile.ACC_ABSTRACT,
                    )
                }
                appClass("com/acme/orders/MyDriver") { cb ->
                    cb.withInterfaceSymbols(ClassDesc.ofInternalName("java/sql/Driver"))
                }
                appClass(SyntheticSpringJarBuilder.DEFAULT_START_CLASS) { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "main", "([Ljava/lang/String;)V") { code ->
                        code.ldc(ClassDesc.ofInternalName("com/acme/orders/MyDriver")).pop().return_()
                    }
                }
                resource(
                    "META-INF/native-image/app/reachability-metadata.json",
                    """
                    {
                      "reflection": [
                        { "type": "com.acme.orders.CondTarget", "condition": { "typeReached": "java.sql.Driver" } }
                      ],
                      "proxies": [
                        { "interfaces": ["com.acme.orders.ProxyIface"] }
                      ]
                    }
                    """.trimIndent(),
                )
            }
        val condRes = SbobGenerator.analyze(FatJarUniverse.open(condJdkJar))
        assertTrue("com/acme/orders/CondTarget" in condRes.callGraph.reachableClasses)
        assertTrue("com/acme/orders/ProxyIface" in condRes.callGraph.reachableClasses)
    }

    @Test
    fun `C11 Jackson subclass and JsonTypeInfo without JsonSubTypes fail closed`(
        @TempDir tmp: Path,
    ) {
        val subclassJar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("jackson-sub.jar")) {
                libClass("jackson.jar", "com/fasterxml/jackson/databind/ObjectMapper")
                appClass("com/acme/orders/MyMapper", superClass = "com/fasterxml/jackson/databind/ObjectMapper")
                appClass(SyntheticSpringJarBuilder.DEFAULT_START_CLASS) { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "main", "([Ljava/lang/String;)V") { code ->
                        code.aconst_null()
                        code.invokevirtual(
                            ClassDesc.ofInternalName("com/acme/orders/MyMapper"),
                            "setDefaultTyping",
                            MethodTypeDesc.ofDescriptor("()V"),
                        )
                        code.return_()
                    }
                }
            }
        assertEquals(
            ExitCode.ERR_UNBOUND_REFLECTION_OR_ESCAPE,
            assertThrows(SbobFailureException::class.java) {
                SbobGenerator.analyze(FatJarUniverse.open(subclassJar))
            }.exitCode,
        )

        val typeInfoJar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("jackson-typeinfo.jar")) {
                val typeInfoAnn =
                    java.lang.classfile.Annotation.of(
                        ClassDesc.ofDescriptor("Lcom/fasterxml/jackson/annotation/JsonTypeInfo;"),
                        listOf(
                            java.lang.classfile.AnnotationElement.of(
                                "use",
                                java.lang.classfile.AnnotationValue.ofEnum(
                                    ClassDesc.ofDescriptor("Lcom/fasterxml/jackson/annotation/JsonTypeInfo\$Id;"),
                                    "CLASS",
                                ),
                            ),
                        ),
                    )
                appClass("com/acme/orders/PolyDto", classAnnotations = listOf(typeInfoAnn))
                appClass(SyntheticSpringJarBuilder.DEFAULT_START_CLASS) { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "main", "([Ljava/lang/String;)V") { code ->
                        code.ldc(ClassDesc.ofInternalName("com/acme/orders/PolyDto")).pop().return_()
                    }
                }
            }
        assertEquals(
            ExitCode.ERR_UNBOUND_REFLECTION_OR_ESCAPE,
            assertThrows(SbobFailureException::class.java) {
                SbobGenerator.analyze(FatJarUniverse.open(typeInfoJar))
            }.exitCode,
        )
    }

    @Test
    fun `exemptReflectiveBootstrapOwners allows Lookup and ClassLoader loadClass only for exempt callers and never dangerous sinks`(
        @TempDir tmp: Path,
    ) {
        val exemptOwner = "org/example/TrustedBootstrap"
        val adapter =
            object : SbobFrameworkAdapter {
                override val id: String = "test-exempt-bootstrap"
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
                        exemptReflectiveBootstrapOwners = setOf(exemptOwner),
                    )
            }
        val opts = GeneratorOptions(frameworkAdapters = listOf(adapter), discoverClasspathAdapters = false)
        val lookupDesc =
            MethodTypeDesc.ofDescriptor(
                "(Ljava/lang/Class;Ljava/lang/String;Ljava/lang/invoke/MethodType;)Ljava/lang/invoke/MethodHandle;",
            )
        val exemptJar = buildBootstrapProbeJar(tmp.resolve("exempt-ok.jar"), exemptOwner, "lookupAndLoad", lookupDesc)
        val exemptResult = SbobGenerator.analyze(FatJarUniverse.open(exemptJar), opts)
        assertTrue(exemptOwner in exemptResult.callGraph.reachableClasses)

        val nonExemptJar = buildBootstrapProbeJar(tmp.resolve("non-exempt.jar"), "org/example/Untrusted", "lookupAndLoad", lookupDesc)
        val nonExemptEx = assertThrows(SbobFailureException::class.java) { SbobGenerator.analyze(FatJarUniverse.open(nonExemptJar), opts) }
        assertEquals(ExitCode.ERR_UNBOUND_REFLECTION_OR_ESCAPE, nonExemptEx.exitCode)

        val unsafeJar = buildBootstrapProbeJar(tmp.resolve("exempt-unsafe.jar"), exemptOwner, "unsafeDefine", lookupDesc)
        val strictOpts = opts.copy(strictLibraryClassLoading = true)
        val unsafeEx =
            assertThrows(SbobFailureException::class.java) { SbobGenerator.analyze(FatJarUniverse.open(unsafeJar), strictOpts) }
        assertEquals(ExitCode.ERR_UNBOUND_REFLECTION_OR_ESCAPE, unsafeEx.exitCode)

        val scriptJar = buildBootstrapProbeJar(tmp.resolve("exempt-script.jar"), exemptOwner, "scriptEval", lookupDesc)
        val scriptRes = SbobGenerator.analyze(FatJarUniverse.open(scriptJar), opts)
        assertTrue(
            "DYNAMIC_EVAL_OR_JNDI:$exemptOwner#run()V" in scriptRes.jvmProfile.audit.boundedLibraryEscapes,
            "Expected bounded DYNAMIC_EVAL_OR_JNDI for exempt library caller: ${scriptRes.jvmProfile.audit.boundedLibraryEscapes}",
        )
        val scriptEx = assertThrows(SbobFailureException::class.java) { SbobGenerator.analyze(FatJarUniverse.open(scriptJar), strictOpts) }
        assertEquals(ExitCode.ERR_UNBOUND_REFLECTION_OR_ESCAPE, scriptEx.exitCode)
    }

    private fun buildBootstrapProbeJar(
        path: Path,
        targetOwner: String,
        mode: String,
        lookupDesc: MethodTypeDesc,
    ): Path =
        SyntheticSpringJarBuilder.buildFatJar(path) {
            appClass(SyntheticSpringJarBuilder.DEFAULT_START_CLASS) { cb ->
                SyntheticSpringJarBuilder.addVoidMethod(cb, "main", "([Ljava/lang/String;)V") { code ->
                    code.invokestatic(ClassDesc.ofInternalName(targetOwner), "run", MethodTypeDesc.ofDescriptor("()V"))
                    code.return_()
                }
            }
            libClass("fw.jar", targetOwner) { cb ->
                SyntheticSpringJarBuilder.addVoidMethod(cb, "run", "()V") { code ->
                    when (mode) {
                        "lookupAndLoad" -> {
                            code.aconst_null()
                            code.aconst_null()
                            code.invokevirtual(
                                ClassDesc.ofInternalName("java/lang/ClassLoader"),
                                "loadClass",
                                MethodTypeDesc.ofDescriptor("(Ljava/lang/String;)Ljava/lang/Class;"),
                            )
                            code.astore(0)
                            code.aconst_null()
                            code.aload(0)
                            SyntheticSpringJarBuilder.ldcString(code, "m")
                            code.aconst_null()
                            code.invokevirtual(
                                ClassDesc.ofInternalName("java/lang/invoke/MethodHandles\$Lookup"),
                                "findVirtual",
                                lookupDesc,
                            )
                            code.pop()
                        }
                        "unsafeDefine" -> {
                            code.aconst_null()
                            code.aconst_null()
                            code.aconst_null()
                            code.aconst_null()
                            code.invokevirtual(
                                ClassDesc.ofInternalName("sun/misc/Unsafe"),
                                "defineAnonymousClass",
                                MethodTypeDesc.ofDescriptor("(Ljava/lang/Class;[B[Ljava/lang/Object;)Ljava/lang/Class;"),
                            )
                            code.pop()
                        }
                        else -> {
                            code.aconst_null()
                            code.aconst_null()
                            code.invokeinterface(
                                ClassDesc.ofInternalName("javax/script/ScriptEngine"),
                                "eval",
                                MethodTypeDesc.ofDescriptor("(Ljava/lang/String;)Ljava/lang/Object;"),
                            )
                            code.pop()
                        }
                    }
                    code.return_()
                }
            }
        }

    @Test
    fun `Option 2A bounds library scripting JNDI and SpEL sinks while hard-failing strict mode and app callers`(
        @TempDir tmp: Path,
    ) {
        val libOwner = "com/acme/lib/EvalHelper"
        val cases =
            listOf(
                Triple("jndi", "javax/naming/Context", "lookup"),
                Triple("spel", "org/springframework/expression/spel/support/StandardEvaluationContext", "<init>"),
                Triple("script", "javax/script/ScriptEngine", "eval"),
            )
        for ((tag, owner, method) in cases) {
            val libJar =
                SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("lib-eval-$tag.jar")) {
                    appClass(SyntheticSpringJarBuilder.DEFAULT_START_CLASS) { cb ->
                        SyntheticSpringJarBuilder.addVoidMethod(cb, "main", "([Ljava/lang/String;)V") { code ->
                            code.invokestatic(ClassDesc.ofInternalName(libOwner), "run", MethodTypeDesc.ofDescriptor("()V"))
                            code.return_()
                        }
                    }
                    libClass("eval-lib.jar", libOwner) { cb ->
                        SyntheticSpringJarBuilder.addVoidMethod(cb, "run", "()V") { code ->
                            if (method == "<init>") {
                                code
                                    .new_(ClassDesc.ofInternalName(owner))
                                    .dup()
                                    .invokespecial(ClassDesc.ofInternalName(owner), method, MethodTypeDesc.ofDescriptor("()V"))
                            } else {
                                code
                                    .aconst_null()
                                    .aconst_null()
                                    .invokeinterface(
                                        ClassDesc.ofInternalName(owner),
                                        method,
                                        MethodTypeDesc.ofDescriptor("(Ljava/lang/String;)Ljava/lang/Object;"),
                                    )
                            }
                            code.pop()
                            code.return_()
                        }
                    }
                }
            val defaultRes = SbobGenerator.analyze(FatJarUniverse.open(libJar))
            assertTrue(
                "DYNAMIC_EVAL_OR_JNDI:$libOwner#run()V" in defaultRes.jvmProfile.audit.boundedLibraryEscapes,
                "Expected bounded DYNAMIC_EVAL_OR_JNDI for $tag: ${defaultRes.jvmProfile.audit.boundedLibraryEscapes}",
            )
            assertEquals(
                ExitCode.ERR_UNBOUND_REFLECTION_OR_ESCAPE,
                assertThrows(SbobFailureException::class.java) {
                    SbobGenerator.analyze(FatJarUniverse.open(libJar), GeneratorOptions(strictLibraryClassLoading = true))
                }.exitCode,
            )
        }

        val appOwner = SyntheticSpringJarBuilder.DEFAULT_START_CLASS
        val appJar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("app-eval-waived.jar")) {
                appClass(appOwner) { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "main", "([Ljava/lang/String;)V") { code ->
                        code
                            .aconst_null()
                            .aconst_null()
                            .invokeinterface(
                                ClassDesc.ofInternalName("javax/naming/Context"),
                                "lookup",
                                MethodTypeDesc.ofDescriptor("(Ljava/lang/String;)Ljava/lang/Object;"),
                            ).pop()
                            .return_()
                    }
                }
            }
        val waivers =
            SbobWaivers(
                waivers =
                    listOf(
                        SbobWaivers.WaiverEntry(
                            id = "APP-JNDI-WAIVER",
                            caller = "$appOwner#main([Ljava/lang/String;)V",
                            escapeKind = EscapeKind.DYNAMIC_CLASS_FOR_NAME,
                            declaredEffects = emptySet(),
                            justification = "Should never waive app JNDI lookup",
                            expiresOnUtc = "2028-12-31",
                        ),
                    ),
            )
        assertEquals(
            ExitCode.ERR_UNBOUND_REFLECTION_OR_ESCAPE,
            assertThrows(SbobFailureException::class.java) {
                SbobGenerator.analyze(FatJarUniverse.open(appJar), GeneratorOptions(waivers = waivers))
            }.exitCode,
        )
    }

    @Test
    fun `proves non-JDK MethodType disjointness for library Lookup while failing closed on sink subtypes`(
        @TempDir tmp: Path,
    ) {
        val lookupDesc = MethodTypeDesc.ofDescriptor("(Ljava/lang/Class;Ljava/lang/invoke/MethodType;)Ljava/lang/invoke/MethodHandle;")
        val mtDesc = MethodTypeDesc.ofDescriptor("(Ljava/lang/Class;Ljava/lang/Class;)Ljava/lang/invoke/MethodType;")
        val argType = "org/example/ArgType"
        val callerOwner = "org/example/BenignCtorLookup"
        val benignJar = buildDisjointCtorLookupJar(tmp.resolve("disjoint-benign.jar"), callerOwner, argType, lookupDesc, mtDesc, includeSinkSubtype = false)
        val benignRes = SbobGenerator.analyze(FatJarUniverse.open(benignJar))
        assertTrue(
            "DYNAMIC_METHOD_HANDLE_LOOKUP:$callerOwner#run(Ljava/lang/String;)V" in benignRes.jvmProfile.audit.boundedLibraryEscapes,
            "Expected bounded lookup escape: ${benignRes.jvmProfile.audit.boundedLibraryEscapes}",
        )
        assertEquals(
            ExitCode.ERR_UNBOUND_REFLECTION_OR_ESCAPE,
            assertThrows(SbobFailureException::class.java) {
                SbobGenerator.analyze(FatJarUniverse.open(benignJar), GeneratorOptions(strictLibraryClassLoading = true))
            }.exitCode,
        )

        val evilJar = buildDisjointCtorLookupJar(tmp.resolve("disjoint-evil.jar"), callerOwner, argType, lookupDesc, mtDesc, includeSinkSubtype = true)
        assertEquals(
            ExitCode.ERR_UNBOUND_REFLECTION_OR_ESCAPE,
            assertThrows(SbobFailureException::class.java) {
                SbobGenerator.analyze(FatJarUniverse.open(evilJar))
            }.exitCode,
        )
    }

    private fun buildDisjointCtorLookupJar(
        path: Path,
        callerOwner: String,
        argType: String,
        lookupDesc: MethodTypeDesc,
        mtDesc: MethodTypeDesc,
        includeSinkSubtype: Boolean,
    ): Path =
        SyntheticSpringJarBuilder.buildFatJar(path) {
            appClass(SyntheticSpringJarBuilder.DEFAULT_START_CLASS) { cb ->
                SyntheticSpringJarBuilder.addVoidMethod(cb, "main", "([Ljava/lang/String;)V") { code ->
                    SyntheticSpringJarBuilder.ldcString(code, "org.example.DynamicImpl")
                    code.invokestatic(ClassDesc.ofInternalName(callerOwner), "run", MethodTypeDesc.ofDescriptor("(Ljava/lang/String;)V"))
                    code.return_()
                }
            }
            libClass("logger-lib.jar", argType)
            libClass("logger-lib.jar", callerOwner) { cb ->
                SyntheticSpringJarBuilder.addVoidMethod(cb, "run", "(Ljava/lang/String;)V") { code ->
                    code
                        .aconst_null()
                        .aload(0)
                        .invokevirtual(
                            ClassDesc.ofInternalName("java/lang/invoke/MethodHandles\$Lookup"),
                            "findClass",
                            MethodTypeDesc.ofDescriptor("(Ljava/lang/String;)Ljava/lang/Class;"),
                        ).astore(1)
                        .aconst_null()
                        .aload(1)
                        .getstatic(ClassDesc.ofInternalName("java/lang/Void"), "TYPE", ClassDesc.ofDescriptor("Ljava/lang/Class;"))
                        .ldc(ClassDesc.ofInternalName(argType))
                        .invokestatic(ClassDesc.ofInternalName("java/lang/invoke/MethodType"), "methodType", mtDesc)
                        .invokevirtual(ClassDesc.ofInternalName("java/lang/invoke/MethodHandles\$Lookup"), "findConstructor", lookupDesc)
                        .pop()
                        .return_()
                }
            }
            if (includeSinkSubtype) {
                libClass("evil-sub.jar", "org/example/EvilStream", superClass = "java/io/FileInputStream") { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(
                        cb,
                        "<init>",
                        "(L$argType;)V",
                        flags = java.lang.classfile.ClassFile.ACC_PUBLIC,
                    ) { code ->
                        code
                            .aload(0)
                            .aconst_null()
                            .invokespecial(
                                ClassDesc.ofInternalName("java/io/FileInputStream"),
                                "<init>",
                                MethodTypeDesc.ofDescriptor("(Ljava/io/File;)V"),
                            ).return_()
                    }
                }
            }
        }
}
