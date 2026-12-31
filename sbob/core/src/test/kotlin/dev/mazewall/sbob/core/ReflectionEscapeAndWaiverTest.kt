package dev.mazewall.sbob.core

import dev.mazewall.sbob.schema.EscapeKind
import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.JvmEffect
import dev.mazewall.sbob.schema.SbobFailureException
import dev.mazewall.sbob.schema.SbobWaivers
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.lang.constant.ClassDesc
import java.lang.constant.MethodTypeDesc
import java.nio.file.Path
import java.time.LocalDate

class ReflectionEscapeAndWaiverTest {
    @Test
    fun `rejects unannotated variable Class_forName with exit code 14 and BFS witness chain`(
        @TempDir tmp: Path,
    ) {
        val jar = buildReflectiveApp(tmp.resolve("unbound-refl.jar"), annotated = false, includeMetadata = false)
        val ex = assertThrows(SbobFailureException::class.java) {
            SbobGenerator.analyze(FatJarUniverse.open(jar))
        }
        assertEquals(ExitCode.ERR_UNBOUND_REFLECTION_OR_ESCAPE, ex.exitCode)
        assertTrue(ex.witnessChain.isNotEmpty())
        assertTrue(ex.witnessChain.last().contains("PluginLoader#loadPlugin"))
    }

    @Test
    fun `accepts @SbobReflectiveCaller paired with reachability-metadata and wires targets into C_AOT`(
        @TempDir tmp: Path,
    ) {
        val jar = buildReflectiveApp(tmp.resolve("bound-refl.jar"), annotated = true, includeMetadata = true)
        val result = SbobGenerator.analyze(FatJarUniverse.open(jar))
        assertTrue("com/acme/orders/StripePlugin" in result.callGraph.reachableClasses)
        assertTrue(
            result.jvmProfile.audit.appliedWaivers
            .isEmpty(),
        )
    }

    @Test
    fun `waives variable Class_forName when valid and rejects expired waiver with exit code 19`(
        @TempDir tmp: Path,
    ) {
        val jar = buildReflectiveApp(tmp.resolve("waived-refl.jar"), annotated = false, includeMetadata = false)
        val activeWaiver =
            SbobWaivers(
                waivers = listOf(
                    SbobWaivers.WaiverEntry(
                        id = "W-REFL-01",
                        caller = "com/acme/orders/PluginLoader#loadPlugin(Ljava/lang/String;)V",
                        escapeKind = EscapeKind.DYNAMIC_CLASS_FOR_NAME,
                        allowedTargets = listOf("com/acme/orders/StripePlugin"),
                        declaredEffects = setOf(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP),
                        justification = "Static payment SPI list",
                        expiresOnUtc = "2027-06-01",
                    ),
                ),
            )
        val okRes = SbobGenerator.analyze(
            FatJarUniverse.open(jar),
            GeneratorOptions(waivers = activeWaiver, referenceDateUtc = LocalDate.of(2026, 12, 17)),
        )
        assertEquals(
            "W-REFL-01",
            okRes.jvmProfile.audit.appliedWaivers
            .single()
            .id,
        )
        assertNotNull(okRes.jvmProfile.audit.referenceDateUtc)
        assertTrue("com/acme/orders/StripePlugin" in okRes.callGraph.reachableClasses)
        assertTrue(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP in okRes.processEffects)

        val expiredWaiver =
            SbobWaivers(
                waivers = listOf(
                    activeWaiver.waivers.single().copy(expiresOnUtc = "2025-01-01"),
                ),
            )
        val ex = assertThrows(SbobFailureException::class.java) {
            SbobGenerator.analyze(
                FatJarUniverse.open(jar),
                GeneratorOptions(waivers = expiredWaiver, referenceDateUtc = LocalDate.of(2026, 12, 17)),
            )
        }
        assertEquals(ExitCode.ERR_EXPIRED_WAIVER, ex.exitCode)
    }

    @Test
    fun `rejects unsafe Jackson activateDefaultTyping with exit code 14`(
        @TempDir tmp: Path,
    ) {
        val jar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("jackson-unsafe.jar")) {
                appClass(SyntheticSpringJarBuilder.DEFAULT_START_CLASS) { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "main", "([Ljava/lang/String;)V") { code ->
                        code.aconst_null()
                        code.invokevirtual(
                            ClassDesc.ofInternalName("com/fasterxml/jackson/databind/ObjectMapper"),
                            "activateDefaultTyping",
                            MethodTypeDesc.ofDescriptor("()Lcom/fasterxml/jackson/databind/ObjectMapper;"),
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
    fun `rejects Lookup defineHiddenClassWithClassData with exit code 14`(
        @TempDir tmp: Path,
    ) {
        val jar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("hidden-classdata.jar")) {
                appClass(SyntheticSpringJarBuilder.DEFAULT_START_CLASS) { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "main", "([Ljava/lang/String;)V") { code ->
                        code.aconst_null()
                        code.aconst_null()
                        code.aconst_null()
                        code.iconst_0()
                        code.aconst_null()
                        code.invokevirtual(
                            ClassDesc.ofInternalName("java/lang/invoke/MethodHandles\$Lookup"),
                            "defineHiddenClassWithClassData",
                            MethodTypeDesc.ofDescriptor(
                                "([BLjava/lang/Object;Z[Ljava/lang/invoke/MethodHandles\$Lookup\$ClassOption;)" +
                                    "Ljava/lang/invoke/MethodHandles\$Lookup;",
                            ),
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
    fun `waives FFI Linker downcallHandle and propagates declaredEffects to process and steady state`(
        @TempDir tmp: Path,
    ) {
        val jar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("ffi-waiver.jar")) {
                appClass("com/acme/orders/NativeController") { cb ->
                    val scopeAnn = SyntheticSpringJarBuilder.annotation("dev/mazewall/sbob/annotations/SbobScope")
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "callFfi", "()V", invisibleAnnotations = listOf(scopeAnn)) { code ->
                        code.aconst_null()
                        code.aconst_null()
                        code.aconst_null()
                        code.invokeinterface(
                            ClassDesc.ofInternalName("java/lang/foreign/Linker"),
                            "downcallHandle",
                            MethodTypeDesc.ofDescriptor(
                                "(Ljava/lang/foreign/FunctionDescriptor;[Ljava/lang/foreign/Linker\$Option;)" +
                                    "Ljava/lang/invoke/MethodHandle;",
                            ),
                        )
                        code.pop()
                        code.return_()
                    }
                }
            }
        val unwaived = assertThrows(SbobFailureException::class.java) {
            SbobGenerator.analyze(FatJarUniverse.open(jar))
        }
        assertEquals(ExitCode.ERR_UNBOUND_REFLECTION_OR_ESCAPE, unwaived.exitCode)

        val waiver =
            SbobWaivers(
                waivers = listOf(
                    SbobWaivers.WaiverEntry(
                        id = "W-FFI-01",
                        caller = "com/acme/orders/NativeController#callFfi()V",
                        escapeKind = EscapeKind.FFI_DOWNCALL,
                        declaredEffects = setOf(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP),
                        justification = "Pinned native socket FFI bridge",
                        expiresOnUtc = "2027-06-01",
                    ),
                ),
            )
        val okRes = SbobGenerator.analyze(
            FatJarUniverse.open(jar),
            GeneratorOptions(waivers = waiver, referenceDateUtc = LocalDate.of(2026, 12, 17)),
        )
        assertTrue(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP in okRes.processEffects)
        assertTrue(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP in okRes.steadyStateEffects)
        assertEquals(
            "W-FFI-01",
            okRes.jvmProfile.audit.appliedWaivers
                .single()
                .id,
        )
    }

    @Test
    fun `parses legacy reflect-config jni-config and proxy-config json alongside reachability-metadata`(
        @TempDir tmp: Path,
    ) {
        val jar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("legacy-metadata.jar")) {
                appClass(SyntheticSpringJarBuilder.DEFAULT_START_CLASS) { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "main", "([Ljava/lang/String;)V") { code ->
                        code.return_()
                    }
                }
                libClass("sample-lib.jar", "org/example/ReflectTarget")
                libClass("sample-lib.jar", "org/example/JniCallbackTarget") { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "onCallback", "()V") { code ->
                        code.return_()
                    }
                }
                libClass("sample-lib.jar", "org/example/ProxyContractA")
                libClass("sample-lib.jar", "org/example/ProxyContractB")
                resource(
                    "META-INF/native-image/org/example/reflect-config.json",
                    """[{"name": "org.example.ReflectTarget"}]""",
                )
                resource(
                    "META-INF/native-image/org/example/jni-config.json",
                    """[{"name": "org.example.JniCallbackTarget"}]""",
                )
                resource(
                    "META-INF/native-image/org/example/proxy-config.json",
                    """[{"interfaces": ["org.example.ProxyContractA", "org.example.ProxyContractB"]}]""",
                )
            }
        val res = SbobGenerator.analyze(FatJarUniverse.open(jar))
        assertTrue("org/example/ReflectTarget" in res.callGraph.reachableClasses)
        assertTrue("org/example/JniCallbackTarget" in res.callGraph.reachableClasses)
        assertTrue(
            listOf("org/example/ProxyContractA", "org/example/ProxyContractB") in res.callGraph.dynamicProxyTuples,
        )
    }

    @Test
    fun `folds 3-arg Class forName and Spring ClassUtils constant targets and tracks StringConcatFactory lambda hosts`(
        @TempDir tmp: Path,
    ) {
        val jar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("folding-and-concat.jar")) {
                appClass("com/acme/orders/TargetViaThreeArg")
                appClass("com/acme/orders/TargetViaClassUtils")
                appClass(SyntheticSpringJarBuilder.DEFAULT_START_CLASS) { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "main", "([Ljava/lang/String;)V") { code ->
                        // 3-arg Class.forName("com.acme.orders.TargetViaThreeArg", false, ClassLoader.getSystemClassLoader())
                        SyntheticSpringJarBuilder.ldcString(code, "com.acme.orders.TargetViaThreeArg")
                        code.iconst_0()
                        code.invokestatic(
                            ClassDesc.ofInternalName("java/lang/ClassLoader"),
                            "getSystemClassLoader",
                            MethodTypeDesc.ofDescriptor("()Ljava/lang/ClassLoader;"),
                        )
                        code.invokestatic(
                            ClassDesc.ofInternalName("java/lang/Class"),
                            "forName",
                            MethodTypeDesc.ofDescriptor("(Ljava/lang/String;ZLjava/lang/ClassLoader;)Ljava/lang/Class;"),
                        )
                        code.pop()

                        // Adapter-registered reflective lookup wrapper ClassLookup.isPresent("com.acme.orders.TargetViaClassUtils", null)
                        SyntheticSpringJarBuilder.ldcString(code, "com.acme.orders.TargetViaClassUtils")
                        code.aconst_null()
                        code.invokestatic(
                            ClassDesc.ofInternalName("com/acme/framework/ClassLookup"),
                            "isPresent",
                            MethodTypeDesc.ofDescriptor("(Ljava/lang/String;Ljava/lang/ClassLoader;)Z"),
                        )
                        code.pop()

                        // invokedynamic backed by StringConcatFactory
                        val makeConcatBsm =
                            java.lang.constant.ConstantDescs.ofCallsiteBootstrap(
                                ClassDesc.ofInternalName("java/lang/invoke/StringConcatFactory"),
                                "makeConcat",
                                ClassDesc.ofInternalName("java/lang/invoke/CallSite"),
                            )
                        code.aload(0)
                        code.invokedynamic(
                            java.lang.constant.DynamicCallSiteDesc.of(
                                makeConcatBsm,
                                "makeConcat",
                                MethodTypeDesc.ofDescriptor("([Ljava/lang/String;)Ljava/lang/String;"),
                            ),
                        )
                        code.pop()
                        code.return_()
                    }
                }
            }
        val lookupAdapter =
            SyntheticSpringJarBuilder.testAdapter(
                id = "lookup-wrapper-adapter",
                extractFn = { _, _ ->
                    FrameworkContribution(
                        entryClassInternal = SyntheticSpringJarBuilder.DEFAULT_START_CLASS,
                        reflectiveLookupWrappers =
                            listOf(
                                ReflectiveLookupWrapper(
                                    ownerInternal = "com/acme/framework/ClassLookup",
                                    lookupMethods = setOf("forName", "isPresent"),
                                    presenceCheckMethods = setOf("isPresent"),
                                ),
                            ),
                    )
                },
            )
        val res = SbobGenerator.analyze(FatJarUniverse.open(jar), GeneratorOptions(frameworkAdapters = listOf(lookupAdapter)))
        assertTrue("com/acme/orders/TargetViaThreeArg" in res.callGraph.reachableClasses)
        assertTrue("com/acme/orders/TargetViaClassUtils" in res.callGraph.reachableClasses)
        assertTrue(SyntheticSpringJarBuilder.DEFAULT_START_CLASS in res.jvmProfile.classUniverse.hiddenClassLambdaHosts)
    }

    @Test
    fun `records library Class forName and defineClass in boundedLibraryEscapes under Option 2A while enforcing strict app and native checks`(
        @TempDir tmp: Path,
    ) {
        val libDynamicJar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("lib-dynamic-escape.jar")) {
                appClass(SyntheticSpringJarBuilder.DEFAULT_START_CLASS) { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "main", "([Ljava/lang/String;)V") { code ->
                        SyntheticSpringJarBuilder.ldcString(code, "x")
                        code.invokestatic(
                            ClassDesc.ofInternalName("org/thirdparty/DriverShim"),
                            "load",
                            MethodTypeDesc.ofDescriptor("(Ljava/lang/String;)V"),
                        )
                        code.return_()
                    }
                }
                libClass("thirdparty.jar", "org/thirdparty/DriverShim") { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "load", "(Ljava/lang/String;)V") { code ->
                        code.aload(0)
                        code.invokestatic(
                            ClassDesc.ofInternalName("java/lang/Class"),
                            "forName",
                            MethodTypeDesc.ofDescriptor("(Ljava/lang/String;)Ljava/lang/Class;"),
                        )
                        code.pop()
                        code.aconst_null()
                        code.aconst_null()
                        code.aconst_null()
                        code.iconst_0()
                        code.iconst_0()
                        code.invokevirtual(
                            ClassDesc.ofInternalName("java/lang/ClassLoader"),
                            "defineClass",
                            MethodTypeDesc.ofDescriptor("(Ljava/lang/String;[BII)Ljava/lang/Class;"),
                        )
                        code.pop()
                        code.return_()
                    }
                }
            }

        val permissiveResult = SbobGenerator.analyze(FatJarUniverse.open(libDynamicJar))
        assertTrue(
            "DYNAMIC_CLASS_FOR_NAME:org/thirdparty/DriverShim#load(Ljava/lang/String;)V" in
                permissiveResult.jvmProfile.audit.boundedLibraryEscapes,
        )
        assertTrue(
            "DYNAMIC_DEFINE_CLASS:org/thirdparty/DriverShim#load(Ljava/lang/String;)V" in
                permissiveResult.jvmProfile.audit.boundedLibraryEscapes,
        )

        val strictEx = assertThrows(SbobFailureException::class.java) {
            SbobGenerator.analyze(
                FatJarUniverse.open(libDynamicJar),
                GeneratorOptions(strictLibraryClassLoading = true),
            )
        }
        assertEquals(ExitCode.ERR_UNBOUND_REFLECTION_OR_ESCAPE, strictEx.exitCode)

        val libUnmodeledNativeJar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("lib-unmodeled-native.jar")) {
                appClass(SyntheticSpringJarBuilder.DEFAULT_START_CLASS) { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "main", "([Ljava/lang/String;)V") { code ->
                        code.invokestatic(
                            ClassDesc.ofInternalName("org/thirdparty/NativeLib"),
                            "ping",
                            MethodTypeDesc.ofDescriptor("()V"),
                        )
                        code.return_()
                    }
                }
                libClass("native.jar", "org/thirdparty/NativeLib") { cb ->
                    cb.withMethod(
                        "ping",
                        MethodTypeDesc.ofDescriptor("()V"),
                        java.lang.classfile.ClassFile.ACC_PUBLIC or java.lang.classfile.ClassFile.ACC_STATIC or java.lang.classfile.ClassFile.ACC_NATIVE,
                    ) { }
                }
            }
        val nativeEx = assertThrows(SbobFailureException::class.java) {
            SbobGenerator.analyze(FatJarUniverse.open(libUnmodeledNativeJar))
        }
        assertEquals(ExitCode.ERR_UNMODELED_NATIVE_METHOD, nativeEx.exitCode)
    }

    private fun buildReflectiveApp(
        path: Path,
        annotated: Boolean,
        includeMetadata: Boolean,
    ): Path =
        SyntheticSpringJarBuilder.buildFatJar(path) {
            appClass("com/acme/orders/StripePlugin")
            appClass("com/acme/orders/PluginLoader") { cb ->
                val invis =
                    if (annotated) {
                        listOf(
                            SyntheticSpringJarBuilder.annotation(
                                "dev/mazewall/sbob/annotations/SbobReflectiveCaller",
                                SyntheticSpringJarBuilder.classArrayElement("allowedTargets", "com/acme/orders/StripePlugin"),
                            ),
                        )
                    } else {
                        emptyList()
                    }
                SyntheticSpringJarBuilder.addVoidMethod(cb, "loadPlugin", "(Ljava/lang/String;)V", invisibleAnnotations = invis) { code ->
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
            appClass(SyntheticSpringJarBuilder.DEFAULT_START_CLASS) { cb ->
                SyntheticSpringJarBuilder.addVoidMethod(cb, "main", "([Ljava/lang/String;)V") { code ->
                    val desc = MethodTypeDesc.ofDescriptor("(Ljava/lang/String;)V")
                    SyntheticSpringJarBuilder.ldcString(code, "stripe")
                    code.invokestatic(ClassDesc.ofInternalName("com/acme/orders/PluginLoader"), "loadPlugin", desc)
                    code.return_()
                }
            }
            if (includeMetadata) {
                resource(
                    "META-INF/native-image/app/reachability-metadata.json",
                    """
                    {
                      "reflection": [
                        {
                          "type": "com.acme.orders.StripePlugin",
                          "condition": { "typeReached": "com.acme.orders.PluginLoader" }
                        }
                      ]
                    }
                    """.trimIndent(),
                )
            }
        }
}
