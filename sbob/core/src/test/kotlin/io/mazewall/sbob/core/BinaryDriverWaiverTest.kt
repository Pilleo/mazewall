package io.mazewall.sbob.core

import io.mazewall.sbob.schema.EscapeKind
import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.JvmEffect
import io.mazewall.sbob.schema.SbobFailureException
import io.mazewall.sbob.schema.SbobWaivers
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.lang.classfile.ClassBuilder
import java.lang.classfile.ClassFile
import java.lang.classfile.CodeBuilder
import java.lang.constant.ClassDesc
import java.lang.constant.MethodTypeDesc
import java.nio.file.Path
import java.time.LocalDate

/** JDBC-style drivers: `ServiceLoader` providers, JNI upcall seeding, wildcard JNI waivers and phase split. */
class BinaryDriverWaiverTest {
    private val refDate = LocalDate.of(2026, 12, 17)
    private val nativeOwner = "org/duckdb/DuckDBNative"
    private val nativeSig = "$nativeOwner#open()V"

    @Test
    fun `META-INF services provider reached only by interface dispatch from a Pass B handler contributes its sink`(
        @TempDir tmp: Path,
    ) {
        val jar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("jdbc-provider.jar")) {
                libClass("acme-jdbc.jar", "com/drv/AcmeDriver") { cb ->
                    cb.withInterfaceSymbols(ClassDesc.ofInternalName("java/sql/Driver"))
                    cb.withMethodBody(
                        "connect",
                        MethodTypeDesc.ofDescriptor("(Ljava/lang/String;Ljava/util/Properties;)Ljava/sql/Connection;"),
                        ClassFile.ACC_PUBLIC,
                    ) { code ->
                        emitSocketConnect(code)
                        code.aconst_null()
                        code.areturn()
                    }
                }
                libEntry("acme-jdbc.jar", "META-INF/services/java.sql.Driver", "com.drv.AcmeDriver\n".encodeToByteArray())
                appClass("com/acme/orders/DbController") { cb ->
                    val mapping = SyntheticSpringJarBuilder.annotation("org/springframework/web/bind/annotation/GetMapping")
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "query", "()V", visibleAnnotations = listOf(mapping)) { code ->
                        code.aconst_null()
                        code.aconst_null()
                        code.aconst_null()
                        code.invokeinterface(
                            ClassDesc.ofInternalName("java/sql/Driver"),
                            "connect",
                            MethodTypeDesc.ofDescriptor("(Ljava/lang/String;Ljava/util/Properties;)Ljava/sql/Connection;"),
                        )
                        code.pop()
                        code.return_()
                    }
                }
            }

        val res = SbobGenerator.analyze(FatJarUniverse.open(jar))
        assertTrue(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP in res.steadyStateEffects)
        assertTrue(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP in res.jvmProfile.processEffects.required)
    }

    @Test
    fun `reachability-metadata jni types in the universe are seeded and unknown ones are ignored`(
        @TempDir tmp: Path,
    ) {
        fun build(
            name: String,
            jniTypes: List<String>,
        ): Path =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve(name)) {
                libClass("cb.jar", "com/acme/jni/Callback") { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "onEvent", "()V", flags = ClassFile.ACC_PUBLIC) { code ->
                        emitProcessStart(code)
                        code.return_()
                    }
                }
                val entries = jniTypes.joinToString(",") { "{ \"type\": \"$it\" }" }
                resource("META-INF/native-image/app/reachability-metadata.json", "{ \"jni\": [ $entries ] }")
            }

        val seeded = SbobGenerator.analyze(FatJarUniverse.open(build("seeded.jar", listOf("com.acme.jni.Callback", "com.missing.Nope"))))
        assertTrue(JvmEffect.JVM_EFFECT_PROCESS_EXEC in seeded.processEffects)
        assertTrue("com/acme/jni/Callback" in seeded.callGraph.instantiatedTypes)
        assertFalse("com/missing/Nope" in seeded.callGraph.reachableClasses)

        val unseeded = SbobGenerator.analyze(FatJarUniverse.open(build("unseeded.jar", listOf("com.missing.Nope"))))
        assertFalse(JvmEffect.JVM_EFFECT_PROCESS_EXEC in unseeded.processEffects)
    }

    @Test
    fun `package-prefix JNI waiver with a phase split drops startup-only effects and records covered methods`(
        @TempDir tmp: Path,
    ) {
        val jar = buildNativeDriverApp(tmp.resolve("duck.jar"), nativeOwner)
        val split =
            jniWaiver(
                "W-DUCK",
                "org/duckdb/" + "**",
                declared = setOf(JvmEffect.JVM_EFFECT_FS_READ, JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE, JvmEffect.JVM_EFFECT_NATIVE_LIB_LOAD),
                steady = setOf(JvmEffect.JVM_EFFECT_FS_READ),
                preInit = nativeOwner,
            )
        val res = analyze(jar, split)
        val effects = res.jvmProfile.processEffects
        assertTrue(JvmEffect.JVM_EFFECT_FS_READ in res.steadyStateEffects)
        assertFalse(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE in res.steadyStateEffects)
        assertTrue(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE in effects.steadyStatePostStartupDrop)
        assertTrue(JvmEffect.JVM_EFFECT_NATIVE_LIB_LOAD in effects.steadyStatePostStartupDrop)
        assertTrue(nativeOwner in res.jvmProfile.classUniverse.phase0PreInitClasses)
        val applied = res.jvmProfile.audit.appliedWaivers
            .single()
        assertEquals("W-DUCK", applied.id)
        assertEquals(listOf(nativeSig), applied.coveredMethods)
        assertEquals(split.auditDigest(), applied.sha256)

        val noSplit = analyze(jar, split.copy(steadyStateEffects = null, phase0PreInitClass = null))
        assertTrue(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE in noSplit.steadyStateEffects)
        assertFalse(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE in noSplit.jvmProfile.processEffects.steadyStatePostStartupDrop)
        assertFalse(nativeOwner in noSplit.jvmProfile.classUniverse.phase0PreInitClasses)
    }

    @Test
    fun `class-wide waiver matches while a near-miss package prefix is rejected as unmodeled`(
        @TempDir tmp: Path,
    ) {
        val jar = buildNativeDriverApp(tmp.resolve("duck2.jar"), "org/duckdb2/Native")
        val ex = assertThrows(SbobFailureException::class.java) {
            analyze(jar, jniWaiver("W-NEAR", "org/duckdb/" + "**", declared = setOf(JvmEffect.JVM_EFFECT_FS_READ)))
        }
        assertEquals(ExitCode.ERR_UNMODELED_NATIVE_METHOD, ex.exitCode)

        val ok = analyze(jar, jniWaiver("W-CLASS", "org/duckdb2/Native#*", declared = setOf(JvmEffect.JVM_EFFECT_FS_READ)))
        assertTrue(JvmEffect.JVM_EFFECT_FS_READ in ok.processEffects)
        assertEquals(
            listOf("org/duckdb2/Native#open()V"),
            ok.jvmProfile.audit.appliedWaivers
            .single()
            .coveredMethods,
        )
    }

    @Test
    fun `exact waiver beats a broader prefix waiver for the same native method`(
        @TempDir tmp: Path,
    ) {
        val jar = buildNativeDriverApp(tmp.resolve("duck3.jar"), nativeOwner)
        val res =
            analyze(
                jar,
                jniWaiver("W-PREFIX", "org/duckdb/" + "**", declared = setOf(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP)),
                jniWaiver("W-EXACT", nativeSig, declared = setOf(JvmEffect.JVM_EFFECT_FS_READ)),
            )
        assertTrue(JvmEffect.JVM_EFFECT_FS_READ in res.processEffects)
        assertFalse(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP in res.processEffects)
        val applied = res.jvmProfile.audit.appliedWaivers
            .single()
        assertEquals("W-EXACT", applied.id)
        assertTrue(applied.coveredMethods.isEmpty())
    }

    @Test
    fun `cuts off phase0PreInitClass Java loader methods from Pass B only when steadyStateEffects splits phases`(
        @TempDir tmp: Path,
    ) {
        val loaderClass = "org/driver/DriverLoader"
        val driverNative = "org/driver/NativeDriver"
        val jar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("driver-phase0-split.jar")) {
                libClass("drv.jar", loaderClass) { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "initialize", "()V") { code ->
                        emitProcessStart(code)
                        code.return_()
                    }
                }
                libClass("drv.jar", driverNative) { cb ->
                    SyntheticSpringJarBuilder.addNativeMethod(cb, "open", "()V")
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "connect", "()V") { code ->
                        code.invokestatic(ClassDesc.ofInternalName(loaderClass), "initialize", MethodTypeDesc.ofDescriptor("()V"))
                        code.invokestatic(ClassDesc.ofInternalName(driverNative), "open", MethodTypeDesc.ofDescriptor("()V"))
                        code.return_()
                    }
                }
                appClass("com/acme/orders/DbController") { cb ->
                    val mapping = SyntheticSpringJarBuilder.annotation("org/springframework/web/bind/annotation/GetMapping")
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "query", "()V", visibleAnnotations = listOf(mapping)) { code ->
                        code.invokestatic(ClassDesc.ofInternalName(driverNative), "connect", MethodTypeDesc.ofDescriptor("()V"))
                        code.return_()
                    }
                }
                appClass(SyntheticSpringJarBuilder.DEFAULT_START_CLASS) { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "main", "([Ljava/lang/String;)V") { code ->
                        code.invokestatic(ClassDesc.ofInternalName(driverNative), "connect", MethodTypeDesc.ofDescriptor("()V"))
                        code.return_()
                    }
                }
            }

        val splitRes =
            analyze(
                jar,
                jniWaiver(
                    "W-DRV-SPLIT",
                    "$driverNative#*",
                    declared = setOf(JvmEffect.JVM_EFFECT_FS_READ, JvmEffect.JVM_EFFECT_NATIVE_LIB_LOAD),
                    steady = setOf(JvmEffect.JVM_EFFECT_FS_READ),
                    preInit = loaderClass,
                ),
            )
        assertTrue(JvmEffect.JVM_EFFECT_PROCESS_EXEC in splitRes.processEffects)
        assertFalse(JvmEffect.JVM_EFFECT_PROCESS_EXEC in splitRes.steadyStateEffects)
        assertTrue(JvmEffect.JVM_EFFECT_PROCESS_EXEC in splitRes.jvmProfile.processEffects.steadyStatePostStartupDrop)
        assertTrue(loaderClass in splitRes.jvmProfile.classUniverse.phase0PreInitClasses)

        val unsplitRes =
            analyze(
                jar,
                jniWaiver(
                    "W-DRV-NOSPLIT",
                    "$driverNative#*",
                    declared = setOf(JvmEffect.JVM_EFFECT_FS_READ, JvmEffect.JVM_EFFECT_NATIVE_LIB_LOAD),
                    steady = null,
                    preInit = loaderClass,
                ),
            )
        assertTrue(JvmEffect.JVM_EFFECT_PROCESS_EXEC in unsplitRes.steadyStateEffects)
        assertFalse(JvmEffect.JVM_EFFECT_PROCESS_EXEC in unsplitRes.jvmProfile.processEffects.steadyStatePostStartupDrop)
    }

    private fun analyze(
        jar: Path,
        vararg entries: SbobWaivers.WaiverEntry,
    ): GeneratorResult =
        SbobGenerator.analyze(
            FatJarUniverse.open(jar),
            GeneratorOptions(waivers = SbobWaivers(waivers = entries.toList()), referenceDateUtc = refDate),
        )

    private fun jniWaiver(
        id: String,
        caller: String,
        declared: Set<JvmEffect>,
        steady: Set<JvmEffect>? = null,
        preInit: String? = null,
    ) = SbobWaivers.WaiverEntry(
        id = id,
        caller = caller,
        escapeKind = EscapeKind.JNI_NATIVE_SUMMARY,
        declaredEffects = declared,
        justification = "Audited embedded database JNI driver",
        steadyStateEffects = steady,
        phase0PreInitClass = preInit,
    )

    /** App whose `main` (Pass A) and `@GetMapping` handler (Pass B) both call native `[owner].open()V`. */
    private fun buildNativeDriverApp(
        path: Path,
        owner: String,
    ): Path =
        SyntheticSpringJarBuilder.buildFatJar(path) {
            libClass("driver.jar", owner) { cb -> SyntheticSpringJarBuilder.addNativeMethod(cb, "open", "()V") }
            appClass("com/acme/orders/DbController") { cb ->
                val mapping = SyntheticSpringJarBuilder.annotation("org/springframework/web/bind/annotation/GetMapping")
                SyntheticSpringJarBuilder.addVoidMethod(cb, "query", "()V", visibleAnnotations = listOf(mapping)) { code ->
                    code.invokestatic(ClassDesc.ofInternalName(owner), "open", MethodTypeDesc.ofDescriptor("()V"))
                    code.return_()
                }
            }
            appClass(SyntheticSpringJarBuilder.DEFAULT_START_CLASS) { cb: ClassBuilder ->
                SyntheticSpringJarBuilder.addVoidMethod(cb, "main", "([Ljava/lang/String;)V") { code ->
                    code.invokestatic(ClassDesc.ofInternalName(owner), "open", MethodTypeDesc.ofDescriptor("()V"))
                    code.return_()
                }
            }
        }

    @Test
    fun `JNI_NATIVE_SUMMARY allowedTargets seeds upcall classes only when covered native method is reached`(
        @TempDir tmp: Path,
    ) {
        val jar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("jni-allowed-targets.jar")) {
                libClass("drv.jar", nativeOwner) { cb ->
                    SyntheticSpringJarBuilder.addNativeMethod(cb, "open", "()V")
                }
                libClass("drv.jar", "org/duckdb/UpcallTarget") { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "onNativeCallback", "()V", flags = ClassFile.ACC_PUBLIC) { code ->
                        code.return_()
                    }
                }
                libClass("drv.jar", "org/duckdb/UnusedNative") { cb ->
                    SyntheticSpringJarBuilder.addNativeMethod(cb, "open", "()V")
                }
                libClass("drv.jar", "org/duckdb/UnreachedCallback") { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "neverCalled", "()V", flags = ClassFile.ACC_PUBLIC) { code ->
                        code.return_()
                    }
                }
                appClass(SyntheticSpringJarBuilder.DEFAULT_START_CLASS) { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "main", "([Ljava/lang/String;)V") { code ->
                        code.invokestatic(ClassDesc.ofInternalName(nativeOwner), "open", MethodTypeDesc.ofDescriptor("()V"))
                        code.return_()
                    }
                }
            }
        val waivers =
            SbobWaivers(
                waivers =
                    listOf(
                        SbobWaivers.WaiverEntry(
                            id = "W-JNI-REACHED",
                            caller = "$nativeOwner#*",
                            escapeKind = EscapeKind.JNI_NATIVE_SUMMARY,
                            allowedTargets = listOf("org/duckdb/UpcallTarget"),
                            declaredEffects = setOf(JvmEffect.JVM_EFFECT_NATIVE_LIB_LOAD),
                            justification = "Audited JNI upcall class",
                        ),
                        SbobWaivers.WaiverEntry(
                            id = "W-JNI-UNREACHED",
                            caller = "org/duckdb/UnusedNative#*",
                            escapeKind = EscapeKind.JNI_NATIVE_SUMMARY,
                            allowedTargets = listOf("org/duckdb/UnreachedCallback"),
                            declaredEffects = setOf(JvmEffect.JVM_EFFECT_NATIVE_LIB_LOAD),
                            justification = "Audited unreached JNI upcall class",
                        ),
                    ),
            )

        val res =
            SbobGenerator.analyze(
                FatJarUniverse.open(jar),
                GeneratorOptions(waivers = waivers, referenceDateUtc = refDate),
            )
        assertTrue("org/duckdb/UpcallTarget" in res.callGraph.reachableClasses)
        assertTrue(MethodSignature("org/duckdb/UpcallTarget", "onNativeCallback", "()V") in res.callGraph.phaseAMethods)
        assertFalse("org/duckdb/UnreachedCallback" in res.callGraph.reachableClasses)
        assertFalse(MethodSignature("org/duckdb/UnreachedCallback", "neverCalled", "()V") in res.callGraph.phaseAMethods)
    }

    private fun emitSocketConnect(code: CodeBuilder) {
        code.new_(ClassDesc.ofInternalName("java/net/Socket"))
        code.dup()
        SyntheticSpringJarBuilder.ldcString(code, "db.internal")
        code.iconst_1()
        code.invokespecial(ClassDesc.ofInternalName("java/net/Socket"), "<init>", MethodTypeDesc.ofDescriptor("(Ljava/lang/String;I)V"))
        code.pop()
    }

    private fun emitProcessStart(code: CodeBuilder) {
        code.aconst_null()
        code.invokevirtual(
            ClassDesc.ofInternalName("java/lang/ProcessBuilder"),
            "start",
            MethodTypeDesc.ofDescriptor("()Ljava/lang/Process;"),
        )
        code.pop()
    }
}
