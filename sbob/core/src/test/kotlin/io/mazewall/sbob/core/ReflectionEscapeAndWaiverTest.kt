package io.mazewall.sbob.core

import io.mazewall.sbob.schema.EscapeKind
import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.JvmEffect
import io.mazewall.sbob.schema.SbobFailureException
import io.mazewall.sbob.schema.SbobWaivers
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
                    val mapping = SyntheticSpringJarBuilder.annotation("org/springframework/web/bind/annotation/GetMapping")
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "callFfi", "()V", visibleAnnotations = listOf(mapping)) { code ->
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
                                "io/mazewall/sbob/annotations/SbobReflectiveCaller",
                                SyntheticSpringJarBuilder.classArrayElement("allowedTargets", "com/acme/orders/StripePlugin"),
                            ),
                        )
                    } else {
                        emptyList()
                    }
                SyntheticSpringJarBuilder.addVoidMethod(
                    cb,
                    "loadPlugin",
                    "(Ljava/lang/String;)V",
                    invisibleAnnotations = invis,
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
            appClass(SyntheticSpringJarBuilder.DEFAULT_START_CLASS) { cb ->
                SyntheticSpringJarBuilder.addVoidMethod(cb, "main", "([Ljava/lang/String;)V") { code ->
                    SyntheticSpringJarBuilder.ldcString(code, "stripe")
                    code.invokestatic(
                        ClassDesc.ofInternalName("com/acme/orders/PluginLoader"),
                        "loadPlugin",
                        MethodTypeDesc.ofDescriptor("(Ljava/lang/String;)V"),
                    )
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
