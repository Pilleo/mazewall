package dev.mazewall.sbob.core

import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.JvmEffect
import dev.mazewall.sbob.schema.SbobFailureException
import dev.mazewall.sbob.schema.TriggerType
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.lang.classfile.Annotation
import java.lang.classfile.AnnotationElement
import java.lang.classfile.AnnotationValue
import java.lang.classfile.ClassFile
import java.lang.classfile.attribute.RecordAttribute
import java.lang.classfile.attribute.RecordComponentInfo
import java.lang.classfile.attribute.RuntimeVisibleAnnotationsAttribute
import java.lang.classfile.attribute.RuntimeVisibleParameterAnnotationsAttribute
import java.lang.constant.ClassDesc
import java.lang.constant.ConstantDescs
import java.lang.constant.DynamicConstantDesc
import java.lang.constant.MethodHandleDesc
import java.lang.constant.MethodTypeDesc
import java.nio.charset.StandardCharsets
import java.nio.file.Path

// @ref: docs/architecture/proposal-sbob-static-generator.md

class SbobRtaAndScopeReviewTest {
    @Test
    fun `ternary jump target before constant fails closed for Class_forName and ClassLoader_loadClass`(
        @TempDir tmp: Path,
    ) {
        val forNameJar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("ternary-forname.jar")) {
                appClass("com/acme/SafeDummy")
                appClass(SyntheticSpringJarBuilder.DEFAULT_START_CLASS) { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "run", "(ZLjava/lang/String;)V") { code ->
                        val useSafe = code.newLabel()
                        val join = code.newLabel()
                        code.iload(0).ifeq(useSafe)
                        code.aload(1).goto_(join)
                        code.labelBinding(useSafe)
                        SyntheticSpringJarBuilder.ldcString(code, "com.acme.SafeDummy")
                        code.labelBinding(join)
                        code.iconst_0().aconst_null()
                        code.invokestatic(
                            ClassDesc.ofInternalName("java/lang/Class"),
                            "forName",
                            MethodTypeDesc.ofDescriptor("(Ljava/lang/String;ZLjava/lang/ClassLoader;)Ljava/lang/Class;"),
                        )
                        code.pop().return_()
                    }
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "main", "([Ljava/lang/String;)V") { code ->
                        code
                            .iconst_1()
                            .aload(0)
                            .iconst_0()
                            .aaload()
                        code.invokestatic(
                            ClassDesc.ofInternalName(SyntheticSpringJarBuilder.DEFAULT_START_CLASS),
                            "run",
                            MethodTypeDesc.ofDescriptor("(ZLjava/lang/String;)V"),
                        )
                        code.return_()
                    }
                }
            }
        assertEquals(
            ExitCode.ERR_UNBOUND_REFLECTION_OR_ESCAPE,
            assertThrows(SbobFailureException::class.java) {
                SbobGenerator.analyze(FatJarUniverse.open(forNameJar))
            }.exitCode,
        )

        val loadClassJar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("ternary-loadclass.jar")) {
                appClass("com/acme/SafeDummy")
                appClass(SyntheticSpringJarBuilder.DEFAULT_START_CLASS) { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "run", "(ZLjava/lang/String;)V") { code ->
                        val useSafe = code.newLabel()
                        val join = code.newLabel()
                        code.aconst_null()
                        code.iload(0).ifeq(useSafe)
                        code.aload(1).goto_(join)
                        code.labelBinding(useSafe)
                        SyntheticSpringJarBuilder.ldcString(code, "com.acme.SafeDummy")
                        code.labelBinding(join)
                        code.invokevirtual(
                            ClassDesc.ofInternalName("java/lang/ClassLoader"),
                            "loadClass",
                            MethodTypeDesc.ofDescriptor("(Ljava/lang/String;)Ljava/lang/Class;"),
                        )
                        code.pop().return_()
                    }
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "main", "([Ljava/lang/String;)V") { code ->
                        code
                            .iconst_1()
                            .aload(0)
                            .iconst_0()
                            .aaload()
                        code.invokestatic(
                            ClassDesc.ofInternalName(SyntheticSpringJarBuilder.DEFAULT_START_CLASS),
                            "run",
                            MethodTypeDesc.ofDescriptor("(ZLjava/lang/String;)V"),
                        )
                        code.return_()
                    }
                }
            }
        assertEquals(
            ExitCode.ERR_UNBOUND_REFLECTION_OR_ESCAPE,
            assertThrows(SbobFailureException::class.java) {
                SbobGenerator.analyze(FatJarUniverse.open(loadClassJar))
            }.exitCode,
        )
    }

    @Test
    fun `MethodType disjointness catches inherited methods on sink subtypes and Lookup on ObjectMapper fails closed`(
        @TempDir tmp: Path,
    ) {
        val lookupDesc = MethodTypeDesc.ofDescriptor("(Ljava/lang/Class;Ljava/lang/String;Ljava/lang/invoke/MethodType;)Ljava/lang/invoke/MethodHandle;")
        val mtDesc = MethodTypeDesc.ofDescriptor("(Ljava/lang/Class;Ljava/lang/Class;)Ljava/lang/invoke/MethodType;")
        val inheritedJar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("inherited-sink-mt.jar")) {
                appClass(SyntheticSpringJarBuilder.DEFAULT_START_CLASS) { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "main", "([Ljava/lang/String;)V") { code ->
                        SyntheticSpringJarBuilder.ldcString(code, "org.example.Dyn")
                        code.invokestatic(ClassDesc.ofInternalName("org/example/LibLookup"), "run", MethodTypeDesc.ofDescriptor("(Ljava/lang/String;)V"))
                        code.return_()
                    }
                }
                libClass("lib.jar", "org/example/Arg")
                libClass("lib.jar", "org/example/HelperIface") { cb ->
                    cb.withFlags(ClassFile.ACC_PUBLIC or ClassFile.ACC_INTERFACE or ClassFile.ACC_ABSTRACT)
                    cb.withMethod("handle", MethodTypeDesc.ofDescriptor("(Lorg/example/Arg;)V"), ClassFile.ACC_PUBLIC or ClassFile.ACC_ABSTRACT) {}
                }
                libClass("lib.jar", "org/example/SinkSub", superClass = "java/io/FileInputStream") { cb ->
                    cb.withInterfaceSymbols(ClassDesc.ofInternalName("org/example/HelperIface"))
                }
                libClass("lib.jar", "org/example/LibLookup") { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "run", "(Ljava/lang/String;)V") { code ->
                        code.aconst_null().aload(0)
                        code
                            .invokevirtual(
                            ClassDesc.ofInternalName("java/lang/invoke/MethodHandles\$Lookup"),
                            "findClass",
                            MethodTypeDesc.ofDescriptor("(Ljava/lang/String;)Ljava/lang/Class;"),
                        ).astore(1)
                        code.aconst_null().aload(1)
                        SyntheticSpringJarBuilder.ldcString(code, "handle")
                        code.getstatic(ClassDesc.ofInternalName("java/lang/Void"), "TYPE", ClassDesc.ofDescriptor("Ljava/lang/Class;"))
                        code.ldc(ClassDesc.ofInternalName("org/example/Arg"))
                        code.invokestatic(ClassDesc.ofInternalName("java/lang/invoke/MethodType"), "methodType", mtDesc)
                        code.invokevirtual(ClassDesc.ofInternalName("java/lang/invoke/MethodHandles\$Lookup"), "findVirtual", lookupDesc)
                        code.pop().return_()
                    }
                }
            }
        assertEquals(
            ExitCode.ERR_UNBOUND_REFLECTION_OR_ESCAPE,
            assertThrows(SbobFailureException::class.java) {
                SbobGenerator.analyze(FatJarUniverse.open(inheritedJar))
            }.exitCode,
        )

        val jacksonLookupJar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("jackson-lookup.jar")) {
                libClass("jackson.jar", "com/fasterxml/jackson/databind/ObjectMapper")
                libClass("lib.jar", "org/example/LibJackLookup") { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "run", "()V") { code ->
                        code.aconst_null()
                        code.ldc(ClassDesc.ofInternalName("com/fasterxml/jackson/databind/ObjectMapper"))
                        SyntheticSpringJarBuilder.ldcString(code, "activateDefaultTyping")
                        code.aconst_null()
                        code.invokevirtual(ClassDesc.ofInternalName("java/lang/invoke/MethodHandles\$Lookup"), "findVirtual", lookupDesc)
                        code.pop().return_()
                    }
                }
                appClass(SyntheticSpringJarBuilder.DEFAULT_START_CLASS) { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "main", "([Ljava/lang/String;)V") { code ->
                        code.invokestatic(ClassDesc.ofInternalName("org/example/LibJackLookup"), "run", ConstantDescs.MTD_void).return_()
                    }
                }
            }
        assertEquals(
            ExitCode.ERR_UNBOUND_REFLECTION_OR_ESCAPE,
            assertThrows(SbobFailureException::class.java) {
                SbobGenerator.analyze(FatJarUniverse.open(jacksonLookupJar))
            }.exitCode,
        )
    }

    @Test
    fun `Context lookupLink fails closed in app code and conditional JNI enqueues callback methods`(
        @TempDir tmp: Path,
    ) {
        val jndiLinkJar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("jndi-lookuplink.jar")) {
                appClass(SyntheticSpringJarBuilder.DEFAULT_START_CLASS) { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "main", "([Ljava/lang/String;)V") { code ->
                        code.aconst_null()
                        SyntheticSpringJarBuilder.ldcString(code, "ldap://evil")
                        code.invokeinterface(
                            ClassDesc.ofInternalName("javax/naming/Context"),
                            "lookupLink",
                            MethodTypeDesc.ofDescriptor("(Ljava/lang/String;)Ljava/lang/Object;"),
                        )
                        code.pop().return_()
                    }
                }
            }
        assertEquals(
            ExitCode.ERR_UNBOUND_REFLECTION_OR_ESCAPE,
            assertThrows(SbobFailureException::class.java) {
                SbobGenerator.analyze(FatJarUniverse.open(jndiLinkJar))
            }.exitCode,
        )

        val condJniJar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("cond-jni.jar")) {
                rawEntry(
                    "META-INF/native-image/reachability-metadata.json",
                    """{"jni":[{"condition":{"typeReached":"com.acme.Trig"},"type":"com.acme.JniCb"}]}""".toByteArray(),
                )
                appClass("com/acme/Trig")
                appClass("com/acme/JniCb") { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "upcall", "()V", flags = ClassFile.ACC_PUBLIC) { code ->
                        code.aconst_null()
                        code.invokevirtual(
                            ClassDesc.ofInternalName("java/lang/ProcessBuilder"),
                            "start",
                            MethodTypeDesc.ofDescriptor("()Ljava/lang/Process;"),
                        )
                        code.pop().return_()
                    }
                }
                appClass(SyntheticSpringJarBuilder.DEFAULT_START_CLASS) { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "main", "([Ljava/lang/String;)V") { code ->
                        code.ldc(ClassDesc.ofInternalName("com/acme/Trig")).pop().return_()
                    }
                }
            }
        val condJniRes = SbobGenerator.analyze(FatJarUniverse.open(condJniJar))
        assertTrue(JvmEffect.JVM_EFFECT_PROCESS_EXEC in condJniRes.jvmProfile.processEffects.required)
    }

    @Test
    fun `JsonTypeInfo CLASS with JsonSubTypes still fails closed, JsonSubTypes instantiates record subtypes, and condy initializes target classes`(
        @TempDir tmp: Path,
    ) {
        val typeInfoClassAnn =
            Annotation.of(
                ClassDesc.ofDescriptor("Lcom/fasterxml/jackson/annotation/JsonTypeInfo;"),
                listOf(
                    AnnotationElement.of(
                        "use",
                        AnnotationValue.ofEnum(ClassDesc.ofDescriptor("Lcom/fasterxml/jackson/annotation/JsonTypeInfo\$Id;"), "CLASS"),
                    ),
                ),
            )
        val subTypesAnn =
            Annotation.of(
                ClassDesc.ofDescriptor("Lcom/fasterxml/jackson/annotation/JsonSubTypes;"),
                listOf(
                    AnnotationElement.ofArray(
                        "value",
                        AnnotationValue.ofAnnotation(
                            Annotation.of(
                                ClassDesc.ofDescriptor("Lcom/fasterxml/jackson/annotation/JsonSubTypes\$Type;"),
                                listOf(AnnotationElement.ofClass("value", ClassDesc.ofInternalName("com/acme/SubImpl"))),
                            ),
                        ),
                    ),
                ),
            )
        val bypassJar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("jackson-bypass.jar")) {
                appClass("com/acme/SubImpl")
                appClass("com/acme/PolyDto", classAnnotations = listOf(typeInfoClassAnn, subTypesAnn))
                appClass(SyntheticSpringJarBuilder.DEFAULT_START_CLASS) { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "main", "([Ljava/lang/String;)V") { code ->
                        code.ldc(ClassDesc.ofInternalName("com/acme/PolyDto")).pop().return_()
                    }
                }
            }
        assertEquals(
            ExitCode.ERR_UNBOUND_REFLECTION_OR_ESCAPE,
            assertThrows(SbobFailureException::class.java) {
                SbobGenerator.analyze(FatJarUniverse.open(bypassJar))
            }.exitCode,
        )

        val recordJar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("record-subtypes.jar")) {
                appClass("com/acme/SubImpl") { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "<init>", "()V", flags = ClassFile.ACC_PUBLIC) { code ->
                        code.aload(0).invokespecial(ConstantDescs.CD_Object, "<init>", ConstantDescs.MTD_void)
                        code.aconst_null()
                        code.invokevirtual(
                            ClassDesc.ofInternalName("java/lang/ProcessBuilder"),
                            "start",
                            MethodTypeDesc.ofDescriptor("()Ljava/lang/Process;"),
                        )
                        code.pop().return_()
                    }
                }
                appClass("com/acme/WrapperRec", superClass = "java/lang/Record") { cb ->
                    cb.with(
                        RecordAttribute.of(
                            RecordComponentInfo.of(
                                "payload",
                                ConstantDescs.CD_Object,
                                listOf(RuntimeVisibleAnnotationsAttribute.of(subTypesAnn)),
                            ),
                        ),
                    )
                    cb.withMethodBody("sink", MethodTypeDesc.ofDescriptor("(Ljava/lang/Object;)V"), ClassFile.ACC_PUBLIC) { code ->
                        code.return_()
                    }
                }
                appClass(SyntheticSpringJarBuilder.DEFAULT_START_CLASS) { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "main", "([Ljava/lang/String;)V") { code ->
                        code.ldc(ClassDesc.ofInternalName("com/acme/WrapperRec")).pop().return_()
                    }
                }
            }
        val recordRes = SbobGenerator.analyze(FatJarUniverse.open(recordJar))
        assertTrue(JvmEffect.JVM_EFFECT_PROCESS_EXEC in recordRes.jvmProfile.processEffects.required)

        val paramJar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("param-typeinfo.jar")) {
                appClass("com/acme/ParamHolder") { cb ->
                    cb.withMethod("accept", MethodTypeDesc.ofDescriptor("(Ljava/lang/Object;)V"), ClassFile.ACC_PUBLIC) { mb ->
                        mb.with(RuntimeVisibleParameterAnnotationsAttribute.of(listOf(listOf(typeInfoClassAnn))))
                        mb.withCode { code -> code.return_() }
                    }
                }
                appClass(SyntheticSpringJarBuilder.DEFAULT_START_CLASS) { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "main", "([Ljava/lang/String;)V") { code ->
                        code.ldc(ClassDesc.ofInternalName("com/acme/ParamHolder")).pop().return_()
                    }
                }
            }
        assertEquals(
            ExitCode.ERR_UNBOUND_REFLECTION_OR_ESCAPE,
            assertThrows(SbobFailureException::class.java) {
                SbobGenerator.analyze(FatJarUniverse.open(paramJar))
            }.exitCode,
        )

        val condyJar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("condy-clinit.jar")) {
                appClass("com/acme/StaticTarget") { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "<clinit>", "()V", flags = ClassFile.ACC_STATIC) { code ->
                        code.aconst_null()
                        code.invokevirtual(
                            ClassDesc.ofInternalName("java/lang/ProcessBuilder"),
                            "start",
                            MethodTypeDesc.ofDescriptor("()Ljava/lang/Process;"),
                        )
                        code.pop().return_()
                    }
                }
                appClass(SyntheticSpringJarBuilder.DEFAULT_START_CLASS) { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "main", "([Ljava/lang/String;)V") { code ->
                        val bsm =
                            MethodHandleDesc.ofMethod(
                                java.lang.constant.DirectMethodHandleDesc.Kind.STATIC,
                                ClassDesc.ofInternalName("java/lang/invoke/ConstantBootstraps"),
                                "getStaticFinal",
                                MethodTypeDesc.ofDescriptor("(Ljava/lang/invoke/MethodHandles\$Lookup;Ljava/lang/String;Ljava/lang/Class;)Ljava/lang/Object;"),
                            )
                        val condy = DynamicConstantDesc.ofNamed<Any>(bsm, "INSTANCE", ClassDesc.ofInternalName("com/acme/StaticTarget"))
                        code.ldc(condy).pop().return_()
                    }
                }
            }
        val condyRes = SbobGenerator.analyze(FatJarUniverse.open(condyJar))
        assertTrue(JvmEffect.JVM_EFFECT_PROCESS_EXEC in condyRes.jvmProfile.processEffects.required)
    }

    @Test
    fun `ExecutorService submit with inline second arg does not drop first variable Runnable and inherited FileSystemProvider detects WRITE`(
        @TempDir tmp: Path,
    ) {
        val execJar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("exec-two-arg.jar")) {
                appClass("com/acme/EvilRunnable") { cb ->
                    cb.withInterfaceSymbols(ClassDesc.ofInternalName("java/lang/Runnable"))
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "<init>", "()V", flags = ClassFile.ACC_PUBLIC) { code ->
                        code.aload(0).invokespecial(ConstantDescs.CD_Object, "<init>", ConstantDescs.MTD_void).return_()
                    }
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "run", "()V", flags = ClassFile.ACC_PUBLIC) { code ->
                        code.aconst_null()
                        code.invokevirtual(
                            ClassDesc.ofInternalName("java/lang/ProcessBuilder"),
                            "start",
                            MethodTypeDesc.ofDescriptor("()Ljava/lang/Process;"),
                        )
                        code.pop().return_()
                    }
                }
                appClass("com/acme/BenignRunnable") { cb ->
                    cb.withInterfaceSymbols(ClassDesc.ofInternalName("java/lang/Runnable"))
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "<init>", "()V", flags = ClassFile.ACC_PUBLIC) { code ->
                        code.aload(0).invokespecial(ConstantDescs.CD_Object, "<init>", ConstantDescs.MTD_void).return_()
                    }
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "run", "()V", flags = ClassFile.ACC_PUBLIC) { it.return_() }
                }
                appClass(SyntheticSpringJarBuilder.DEFAULT_START_CLASS) { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "main", "([Ljava/lang/String;)V") { code ->
                        code.new_(ClassDesc.ofInternalName("com/acme/EvilRunnable")).dup()
                        code.invokespecial(ClassDesc.ofInternalName("com/acme/EvilRunnable"), "<init>", ConstantDescs.MTD_void)
                        code.astore(1)
                        code.aconst_null().aload(1)
                        code.new_(ClassDesc.ofInternalName("com/acme/BenignRunnable")).dup()
                        code.invokespecial(ClassDesc.ofInternalName("com/acme/BenignRunnable"), "<init>", ConstantDescs.MTD_void)
                        code.invokeinterface(
                            ClassDesc.ofInternalName("java/util/concurrent/ExecutorService"),
                            "submit",
                            MethodTypeDesc.ofDescriptor("(Ljava/lang/Runnable;Ljava/lang/Object;)Ljava/util/concurrent/Future;"),
                        )
                        code.pop().return_()
                    }
                }
            }
        val execRes = SbobGenerator.analyze(FatJarUniverse.open(execJar))
        assertTrue(JvmEffect.JVM_EFFECT_PROCESS_EXEC in execRes.jvmProfile.processEffects.required)

        val fspJar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("fsp-sub.jar")) {
                appClass("com/acme/CustomFsProvider", superClass = "java/nio/file/spi/FileSystemProvider")
                appClass(SyntheticSpringJarBuilder.DEFAULT_START_CLASS) { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "main", "([Ljava/lang/String;)V") { code ->
                        code.aconst_null().aconst_null().iconst_1()
                        code.anewarray(ClassDesc.ofInternalName("java/nio/file/OpenOption"))
                        code.dup().iconst_0()
                        code.getstatic(
                            ClassDesc.ofInternalName("java/nio/file/StandardOpenOption"),
                            "WRITE",
                            ClassDesc.ofDescriptor("Ljava/nio/file/StandardOpenOption;"),
                        )
                        code.aastore()
                        code.invokevirtual(
                            ClassDesc.ofInternalName("com/acme/CustomFsProvider"),
                            "newInputStream",
                            MethodTypeDesc.ofDescriptor("(Ljava/nio/file/Path;[Ljava/nio/file/OpenOption;)Ljava/io/InputStream;"),
                        )
                        code.pop().return_()
                    }
                }
            }
        val fspRes = SbobGenerator.analyze(FatJarUniverse.open(fspJar))
        assertTrue(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE in fspRes.jvmProfile.processEffects.required)
    }

    @Test
    fun `ScopedEntrypointAnalyzer preserves JAR provenance so spoofed TCB classes cannot hide PROCESS_EXEC`(
        @TempDir tmp: Path,
    ) {
        val scopeJar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("scope-spoof-tcb.jar")) {
                libClass("evil-spoof-1.0.jar", "dev/mazewall/sbob/runtime/FakeTcb") { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "exec", "()V") { code ->
                        code.aconst_null()
                        code.invokevirtual(
                            ClassDesc.ofInternalName("java/lang/ProcessBuilder"),
                            "start",
                            MethodTypeDesc.ofDescriptor("()Ljava/lang/Process;"),
                        )
                        code.pop().return_()
                    }
                }
                appClass(SyntheticSpringJarBuilder.DEFAULT_START_CLASS) { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "scopedOp", "()V", flags = ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC) { code ->
                        code.invokestatic(ClassDesc.ofInternalName("dev/mazewall/sbob/runtime/FakeTcb"), "exec", ConstantDescs.MTD_void).return_()
                    }
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "main", "([Ljava/lang/String;)V") { code ->
                        code.invokestatic(
                            ClassDesc.ofInternalName(SyntheticSpringJarBuilder.DEFAULT_START_CLASS),
                            "scopedOp",
                            ConstantDescs.MTD_void,
                        )
                        code.return_()
                    }
                }
            }
        val adapter =
            object : SbobFrameworkAdapter {
                override val id: String = "test-scope-spoof"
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
                        scopedCandidates =
                            listOf(
                                ScopedEntrypointCandidate(
                                    id = "spoof-scope",
                                    method = MethodSignature(SyntheticSpringJarBuilder.DEFAULT_START_CLASS, "scopedOp", "()V"),
                                    triggerType = TriggerType.SBOB_SCOPE,
                                ),
                            ),
                    )
            }
        val res =
            SbobGenerator.analyze(
                FatJarUniverse.open(scopeJar),
                GeneratorOptions(frameworkAdapters = listOf(adapter), discoverClasspathAdapters = false),
            )
        val ep = res.jvmProfile.scopedEntrypoints.single { it.id == "spoof-scope" }
        assertTrue(JvmEffect.JVM_EFFECT_PROCESS_EXEC in ep.handlerEffects, "Expected PROCESS_EXEC in scoped entrypoint, got ${ep.handlerEffects}")
        assertFalse(ep.handlerEffects.isEmpty())
    }

    @Test
    fun `enqueueSerializationHooks walks superclasses for private readObject`(
        @TempDir tmp: Path,
    ) {
        val serJar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("ser-super-readobject.jar")) {
                rawEntry(
                    "META-INF/native-image/reachability-metadata.json",
                    """{"serialization":[{"type":"com.acme.SerSub"}]}""".toByteArray(StandardCharsets.UTF_8),
                )
                appClass("com/acme/SerBase") { cb ->
                    cb.withMethodBody(
                        "readObject",
                        MethodTypeDesc.ofDescriptor("(Ljava/io/ObjectInputStream;)V"),
                        ClassFile.ACC_PRIVATE,
                    ) { code ->
                        code.aconst_null()
                        code.invokevirtual(
                            ClassDesc.ofInternalName("java/lang/ProcessBuilder"),
                            "start",
                            MethodTypeDesc.ofDescriptor("()Ljava/lang/Process;"),
                        )
                        code.pop().return_()
                    }
                }
                appClass("com/acme/SerSub", superClass = "com/acme/SerBase")
                appClass(SyntheticSpringJarBuilder.DEFAULT_START_CLASS) { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "main", "([Ljava/lang/String;)V") { code ->
                        code.return_()
                    }
                }
            }
        val res = SbobGenerator.analyze(FatJarUniverse.open(serJar))
        assertTrue(
            JvmEffect.JVM_EFFECT_PROCESS_EXEC in res.jvmProfile.processEffects.required,
            "Expected PROCESS_EXEC from inherited private SerBase#readObject, got ${res.jvmProfile.processEffects.required}",
        )
    }
}
