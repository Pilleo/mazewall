package dev.mazewall.sbob.core

import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.JvmEffect
import dev.mazewall.sbob.schema.SbobFailureException
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.lang.classfile.ClassFile
import java.lang.classfile.attribute.ModuleAttribute
import java.lang.constant.ClassDesc
import java.lang.constant.DirectMethodHandleDesc
import java.lang.constant.DynamicCallSiteDesc
import java.lang.constant.MethodHandleDesc
import java.lang.constant.MethodTypeDesc
import java.lang.constant.ModuleDesc
import java.nio.file.Path

class ReachabilityMetadataAndTcbTest {
    @Test
    fun `prunes Mazewall TCB and adapter build-tool bodies while preserving exempt bootstrap listener`(
        @TempDir tmp: Path,
    ) {
        val jar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("tcb-and-aot-pruning.jar")) {
                appClass(SyntheticSpringJarBuilder.DEFAULT_START_CLASS) { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "main", "([Ljava/lang/String;)V") { code ->
                        val voidDesc = MethodTypeDesc.ofDescriptor("()V")
                        code.invokestatic(ClassDesc.ofInternalName("com/acme/framework/BuildTimeAotProcessor"), "run", voidDesc)
                        code.invokestatic(ClassDesc.ofInternalName("com/acme/framework/StageK1BootstrapListener"), "touch", voidDesc)
                        code.invokestatic(ClassDesc.ofInternalName("dev/mazewall/sbob/runtime/SbobKernelLockdown"), "engage", voidDesc)
                        code.return_()
                    }
                }
                libClass("framework-build.jar", "com/acme/framework/BuildTimeAotProcessor") { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "run", "()V") { code ->
                        val voidDesc = MethodTypeDesc.ofDescriptor("()V")
                        code.invokestatic(ClassDesc.ofInternalName("com/acme/buildonly/UnreachableBuildTool"), "execBuild", voidDesc)
                        code.return_()
                    }
                }
                libClass("framework-build.jar", "com/acme/buildonly/UnreachableBuildTool") { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "execBuild", "()V") { code ->
                        val procDesc = MethodTypeDesc.ofDescriptor("()Ljava/lang/Process;")
                        code.aconst_null()
                        code.invokevirtual(ClassDesc.ofInternalName("java/lang/ProcessBuilder"), "start", procDesc)
                        code.pop()
                        code.return_()
                    }
                }
                libClass("framework-runtime.jar", "com/acme/framework/StageK1BootstrapListener") { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "touch", "()V") { code ->
                        val forNameDesc = MethodTypeDesc.ofDescriptor("(Ljava/lang/String;)Ljava/lang/Class;")
                        SyntheticSpringJarBuilder.ldcString(code, "unused")
                        code.invokestatic(ClassDesc.ofInternalName("java/lang/Class"), "forName", forNameDesc)
                        code.pop()
                        code.return_()
                    }
                }
                val tcbPom = "groupId=dev.mazewall\nartifactId=sbob-runtime\nversion=1.0.0\n".encodeToByteArray()
                libEntry("sbob-runtime.jar", "META-INF/maven/dev.mazewall/sbob-runtime/pom.properties", tcbPom)
                libClass("sbob-runtime.jar", "dev/mazewall/sbob/runtime/SbobKernelLockdown") { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "engage", "()V") { code ->
                        val dcDesc =
                            "(Ljava/lang/foreign/FunctionDescriptor;[Ljava/lang/foreign/Linker\$Option;)Ljava/lang/invoke/MethodHandle;"
                        code.aconst_null()
                        code.aconst_null()
                        code.aconst_null()
                        val linker = ClassDesc.ofInternalName("java/lang/foreign/Linker")
                        code.invokeinterface(linker, "downcallHandle", MethodTypeDesc.ofDescriptor(dcDesc))
                        code.pop()
                        code.return_()
                    }
                }
            }
        val adapter =
            SyntheticSpringJarBuilder.testAdapter(
                id = "tcb-adapter",
                extractFn = { _, _ ->
                    FrameworkContribution(
                        entryClassInternal = SyntheticSpringJarBuilder.DEFAULT_START_CLASS,
                        isolatedBuildToolClassPrefixes = setOf("com/acme/framework/BuildTimeAotProcessor"),
                        exemptReflectiveBootstrapOwners = setOf("com/acme/framework/StageK1BootstrapListener"),
                    )
                },
            )
        val res = SbobGenerator.analyze(FatJarUniverse.open(jar), GeneratorOptions(frameworkAdapters = listOf(adapter)))
        val audit = res.jvmProfile.audit
        assertTrue("com/acme/framework/StageK1BootstrapListener" in res.callGraph.reachableClasses)
        assertTrue("com/acme/buildonly/UnreachableBuildTool" !in res.callGraph.reachableClasses)
        assertTrue(audit.boundedLibraryEscapes.isEmpty())
        assertTrue(JvmEffect.JVM_EFFECT_PROCESS_EXEC !in res.processEffects)
    }

    @Test
    fun `corroborates TCB JAR via JPMS module-info and rejects spoofed module-info`(
        @TempDir tmp: Path,
    ) {
        val okJar = buildJpmsTcbJar(tmp.resolve("tcb-jpms-ok.jar"), "tcb.jar", "dev.mazewall.sbob.runtime")
        assertTrue(JvmEffect.JVM_EFFECT_PROCESS_EXEC !in SbobGenerator.analyze(FatJarUniverse.open(okJar)).processEffects)
        val spoofJar = buildJpmsTcbJar(tmp.resolve("tcb-jpms-spoof.jar"), "spoof.jar", "com.evil.spoof")
        assertTrue(JvmEffect.JVM_EFFECT_PROCESS_EXEC in SbobGenerator.analyze(FatJarUniverse.open(spoofJar)).processEffects)
    }

    private fun buildJpmsTcbJar(
        path: Path,
        jarName: String,
        moduleName: String,
    ): Path {
        val modAttr = ModuleAttribute.of(ModuleDesc.of(moduleName)) {}
        val modBytes = ClassFile.of().buildModule(modAttr)
        val fake = ClassDesc.ofInternalName("dev/mazewall/sbob/runtime/Fake")
        val pb = ClassDesc.ofInternalName("java/lang/ProcessBuilder")
        return SyntheticSpringJarBuilder.buildFatJar(path) {
            appClass(SyntheticSpringJarBuilder.DEFAULT_START_CLASS) { cb ->
                SyntheticSpringJarBuilder.addVoidMethod(cb, "main", "([Ljava/lang/String;)V") { code ->
                    code.invokestatic(fake, "boom", MethodTypeDesc.ofDescriptor("()V"))
                    code.return_()
                }
            }
            libEntry(jarName, "module-info.class", modBytes)
            libClass(jarName, "dev/mazewall/sbob/runtime/Fake") { cb ->
                SyntheticSpringJarBuilder.addVoidMethod(cb, "boom", "()V") { code ->
                    code.aconst_null()
                    code.invokevirtual(pb, "start", MethodTypeDesc.ofDescriptor("()Ljava/lang/Process;"))
                    code.pop()
                    code.return_()
                }
            }
        }
    }

    @Test
    fun `enqueues explicit unconditional and conditional reflective methods by parameterTypes without pulling sibling overloads`(
        @TempDir tmp: Path,
    ) {
        val jar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("explicit-reflective-methods.jar")) {
                fun helperClass(name: String) =
                    libClass("sample-lib.jar", name) { cb ->
                        SyntheticSpringJarBuilder.addVoidMethod(cb, "ping", "()V") { code -> code.return_() }
                    }

                fun emitPingCall(
                    code: java.lang.classfile.CodeBuilder,
                    target: String,
                ) {
                    code.invokestatic(
                        ClassDesc.ofInternalName(target),
                        "ping",
                        MethodTypeDesc.ofDescriptor("()V"),
                    )
                    code.return_()
                }

                helperClass("org/example/MatchedTarget")
                helperClass("org/example/WrongOverloadTarget")
                helperClass("org/example/SiblingTarget")
                helperClass("org/example/CondCalleeReached")
                helperClass("org/example/CondCalleeUnreached")
                libClass("sample-lib.jar", "org/example/BaseFactory") { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "createComponent", "(I[Ljava/lang/String;)V") { code ->
                        emitPingCall(code, "org/example/MatchedTarget")
                    }
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "createComponent", "(Ljava/lang/String;)V") { code ->
                        emitPingCall(code, "org/example/WrongOverloadTarget")
                    }
                }
                libClass("sample-lib.jar", "org/example/SubFactory", superClass = "org/example/BaseFactory") { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "siblingUnmentioned", "()V") { code ->
                        emitPingCall(code, "org/example/SiblingTarget")
                    }
                }
                libClass("sample-lib.jar", "org/example/ReachedTrigger") { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "touch", "()V") { code -> code.return_() }
                }
                libClass("sample-lib.jar", "org/example/UnreachedTrigger")
                libClass("sample-lib.jar", "org/example/CondTargetA") { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "activate", "()V") { code ->
                        emitPingCall(code, "org/example/CondCalleeReached")
                    }
                }
                libClass("sample-lib.jar", "org/example/CondTargetB") { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "activate", "()V") { code ->
                        emitPingCall(code, "org/example/CondCalleeUnreached")
                    }
                }
                appClass(SyntheticSpringJarBuilder.DEFAULT_START_CLASS) { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "main", "([Ljava/lang/String;)V") { code ->
                        code.invokestatic(
                            ClassDesc.ofInternalName("org/example/ReachedTrigger"),
                            "touch",
                            MethodTypeDesc.ofDescriptor("()V"),
                        )
                        code.return_()
                    }
                }
                resource(
                    "META-INF/native-image/app/reachability-metadata.json",
                    """
                    {
                      "reflection": [
                        {
                          "type": "org.example.SubFactory",
                          "methods": [
                            { "name": "createComponent", "parameterTypes": ["int", "java.lang.String[]"] }
                          ]
                        },
                        {
                          "type": "org.example.CondTargetA",
                          "condition": { "typeReached": "org.example.ReachedTrigger" },
                          "methods": [
                            { "name": "activate", "parameterTypes": [] }
                          ]
                        },
                        {
                          "type": "org.example.CondTargetB",
                          "condition": { "typeReached": "org.example.UnreachedTrigger" },
                          "methods": [
                            { "name": "activate", "parameterTypes": [] }
                          ]
                        }
                      ]
                    }
                    """.trimIndent(),
                )
            }

        val res = SbobGenerator.analyze(FatJarUniverse.open(jar))
        assertTrue(MethodSignature("org/example/MatchedTarget", "ping", "()V") in res.callGraph.phaseAMethods)
        assertTrue(MethodSignature("org/example/CondCalleeReached", "ping", "()V") in res.callGraph.phaseAMethods)
        assertFalse(MethodSignature("org/example/WrongOverloadTarget", "ping", "()V") in res.callGraph.phaseAMethods)
        assertFalse(MethodSignature("org/example/SiblingTarget", "ping", "()V") in res.callGraph.phaseAMethods)
        assertFalse(MethodSignature("org/example/CondCalleeUnreached", "ping", "()V") in res.callGraph.phaseAMethods)
        assertFalse("org/example/CondCalleeUnreached" in res.callGraph.reachableClasses)
        assertFalse("org/example/CondTargetB" in res.callGraph.reachableClasses)
    }

    @Test
    fun `enqueues allPublicMethods and allDeclaredMethods wildcards while ignoring queryAll flags`(
        @TempDir tmp: Path,
    ) {
        val jar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("wildcard-reflective-methods.jar")) {
                fun helperClass(name: String) =
                    libClass("sample-lib.jar", name) { cb ->
                        SyntheticSpringJarBuilder.addVoidMethod(cb, "ping", "()V") { code -> code.return_() }
                    }

                fun emitPingCall(
                    code: java.lang.classfile.CodeBuilder,
                    target: String,
                ) {
                    code.invokestatic(
                        ClassDesc.ofInternalName(target),
                        "ping",
                        MethodTypeDesc.ofDescriptor("()V"),
                    )
                    code.return_()
                }

                val accPublic = java.lang.classfile.ClassFile.ACC_PUBLIC
                val accPrivate = java.lang.classfile.ClassFile.ACC_PRIVATE
                val accProtected = java.lang.classfile.ClassFile.ACC_PROTECTED

                listOf(
                    "org/example/PubBaseCallee",
                    "org/example/PubSubCallee",
                    "org/example/PubPrivCallee",
                    "org/example/PubBasePrivCallee",
                    "org/example/DeclPrivCallee",
                    "org/example/DeclProtCallee",
                    "org/example/DeclPubCallee",
                    "org/example/DeclBasePrivCallee",
                    "org/example/CondPubReachedCallee",
                    "org/example/CondPubUnreachedCallee",
                    "org/example/QueryPubCallee",
                    "org/example/QueryDeclCallee",
                ).forEach(::helperClass)

                libClass("sample-lib.jar", "org/example/PubBase") { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "inheritedPub", "()V", flags = accPublic) { code ->
                        emitPingCall(code, "org/example/PubBaseCallee")
                    }
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "basePriv", "()V", flags = accPrivate) { code ->
                        emitPingCall(code, "org/example/PubBasePrivCallee")
                    }
                }
                libClass("sample-lib.jar", "org/example/PubSub", superClass = "org/example/PubBase") { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "ownPub", "()V", flags = accPublic) { code ->
                        emitPingCall(code, "org/example/PubSubCallee")
                    }
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "ownPriv", "()V", flags = accPrivate) { code ->
                        emitPingCall(code, "org/example/PubPrivCallee")
                    }
                }
                libClass("sample-lib.jar", "org/example/DeclBase") { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "basePriv", "()V", flags = accPrivate) { code ->
                        emitPingCall(code, "org/example/DeclBasePrivCallee")
                    }
                }
                libClass("sample-lib.jar", "org/example/DeclSub", superClass = "org/example/DeclBase") { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "ownPriv", "()V", flags = accPrivate) { code ->
                        emitPingCall(code, "org/example/DeclPrivCallee")
                    }
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "ownProt", "()V", flags = accProtected) { code ->
                        emitPingCall(code, "org/example/DeclProtCallee")
                    }
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "ownPub", "()V", flags = accPublic) { code ->
                        emitPingCall(code, "org/example/DeclPubCallee")
                    }
                }
                libClass("sample-lib.jar", "org/example/ReachedTrigger") { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "touch", "()V") { code -> code.return_() }
                }
                libClass("sample-lib.jar", "org/example/UnreachedTrigger")
                libClass("sample-lib.jar", "org/example/CondPubReached") { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "run", "()V", flags = accPublic) { code ->
                        emitPingCall(code, "org/example/CondPubReachedCallee")
                    }
                }
                libClass("sample-lib.jar", "org/example/CondPubUnreached") { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "run", "()V", flags = accPublic) { code ->
                        emitPingCall(code, "org/example/CondPubUnreachedCallee")
                    }
                }
                libClass("sample-lib.jar", "org/example/QueryOnlyTarget") { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "pubMethod", "()V", flags = accPublic) { code ->
                        emitPingCall(code, "org/example/QueryPubCallee")
                    }
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "privMethod", "()V", flags = accPrivate) { code ->
                        emitPingCall(code, "org/example/QueryDeclCallee")
                    }
                }
                appClass(SyntheticSpringJarBuilder.DEFAULT_START_CLASS) { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "main", "([Ljava/lang/String;)V") { code ->
                        code.invokestatic(
                            ClassDesc.ofInternalName("org/example/ReachedTrigger"),
                            "touch",
                            MethodTypeDesc.ofDescriptor("()V"),
                        )
                        code.return_()
                    }
                }
                resource(
                    "META-INF/native-image/app/reachability-metadata.json",
                    """
                    {
                      "reflection": [
                        { "type": "org.example.PubSub", "allPublicMethods": true },
                        { "type": "org.example.DeclSub", "allDeclaredMethods": true },
                        {
                          "type": "org.example.CondPubReached",
                          "condition": { "typeReached": "org.example.ReachedTrigger" },
                          "allPublicMethods": true
                        },
                        {
                          "type": "org.example.CondPubUnreached",
                          "condition": { "typeReached": "org.example.UnreachedTrigger" },
                          "allPublicMethods": true
                        },
                        {
                          "type": "org.example.QueryOnlyTarget",
                          "queryAllPublicMethods": true,
                          "queryAllDeclaredMethods": true
                        }
                      ]
                    }
                    """.trimIndent(),
                )
            }

        val res = SbobGenerator.analyze(FatJarUniverse.open(jar))
        val phaseA = res.callGraph.phaseAMethods
        assertTrue(MethodSignature("org/example/PubBaseCallee", "ping", "()V") in phaseA)
        assertTrue(MethodSignature("org/example/PubSubCallee", "ping", "()V") in phaseA)
        assertFalse(MethodSignature("org/example/PubPrivCallee", "ping", "()V") in phaseA)
        assertFalse(MethodSignature("org/example/PubBasePrivCallee", "ping", "()V") in phaseA)
        assertTrue(MethodSignature("org/example/DeclPrivCallee", "ping", "()V") in phaseA)
        assertTrue(MethodSignature("org/example/DeclProtCallee", "ping", "()V") in phaseA)
        assertTrue(MethodSignature("org/example/DeclPubCallee", "ping", "()V") in phaseA)
        assertFalse(MethodSignature("org/example/DeclBasePrivCallee", "ping", "()V") in phaseA)
        assertTrue(MethodSignature("org/example/CondPubReachedCallee", "ping", "()V") in phaseA)
        assertFalse(MethodSignature("org/example/CondPubUnreachedCallee", "ping", "()V") in phaseA)
        assertFalse("org/example/CondPubUnreached" in res.callGraph.reachableClasses)
        assertFalse(MethodSignature("org/example/QueryPubCallee", "ping", "()V") in phaseA)
        assertFalse(MethodSignature("org/example/QueryDeclCallee", "ping", "()V") in phaseA)
    }

    @Test
    fun `admits implementing JBoss Logging companion when logger interface is initialized`(
        @TempDir tmp: Path,
    ) {
        val jar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("jboss-logging-companion.jar")) {
                val ifaceFlags =
                    java.lang.classfile.ClassFile.ACC_PUBLIC or
                        java.lang.classfile.ClassFile.ACC_INTERFACE or
                        java.lang.classfile.ClassFile.ACC_ABSTRACT
                libClass("hib.jar", "org/example/SampleLogger") { cb ->
                    cb.withFlags(ifaceFlags)
                }
                libClass("hib.jar", "org/example/SampleLogger_\$logger") { cb ->
                    cb.withInterfaceSymbols(ClassDesc.ofInternalName("org/example/SampleLogger"))
                    SyntheticSpringJarBuilder.addVoidMethod(
                        cb,
                        "<init>",
                        "()V",
                        flags = java.lang.classfile.ClassFile.ACC_PUBLIC,
                    ) { code ->
                        code.aload(0)
                        code.invokespecial(
                            ClassDesc.ofInternalName("java/lang/Object"),
                            "<init>",
                            MethodTypeDesc.ofDescriptor("()V"),
                        )
                        code.return_()
                    }
                }
                libClass("hib.jar", "org/example/SampleLogger_\$bundle")
                libClass("hib.jar", "org/example/DeadLogger") { cb ->
                    cb.withFlags(ifaceFlags)
                }
                libClass("hib.jar", "org/example/DeadLogger_\$logger") { cb ->
                    cb.withInterfaceSymbols(ClassDesc.ofInternalName("org/example/DeadLogger"))
                }
                appClass(SyntheticSpringJarBuilder.DEFAULT_START_CLASS) { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "main", "([Ljava/lang/String;)V") { code ->
                        code.invokestatic(
                            ClassDesc.ofInternalName("org/example/SampleLogger"),
                            "touch",
                            MethodTypeDesc.ofDescriptor("()V"),
                        )
                        code.return_()
                    }
                }
            }

        val res = SbobGenerator.analyze(FatJarUniverse.open(jar))
        assertTrue("org/example/SampleLogger_\$logger" in res.callGraph.reachableClasses)
        assertTrue(MethodSignature("org/example/SampleLogger_\$logger", "<init>", "()V") in res.callGraph.phaseAMethods)
        assertFalse("org/example/SampleLogger_\$bundle" in res.callGraph.reachableClasses)
        assertFalse("org/example/DeadLogger_\$logger" in res.callGraph.reachableClasses)
    }

    @Test
    fun `closes JVMS 5_5 superinterface default method link-time types while keeping dead interfaces pruned`(
        @TempDir tmp: Path,
    ) {
        val ifaceFlags =
            java.lang.classfile.ClassFile.ACC_PUBLIC or
                java.lang.classfile.ClassFile.ACC_INTERFACE or
                java.lang.classfile.ClassFile.ACC_ABSTRACT
        val jar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("superinterface-linktime.jar")) {
                libClass("hib.jar", "org/example/RetIface") { cb -> cb.withFlags(ifaceFlags) }
                libClass("hib.jar", "org/example/RetImpl") { cb ->
                    cb.withInterfaceSymbols(ClassDesc.ofInternalName("org/example/RetIface"))
                }
                libClass("hib.jar", "org/example/OptionsIface") { cb ->
                    cb.withFlags(ifaceFlags)
                    cb.withMethodBody(
                        "resolve",
                        MethodTypeDesc.ofDescriptor("()Lorg/example/RetIface;"),
                        java.lang.classfile.ClassFile.ACC_PUBLIC,
                    ) { code ->
                        code.aconst_null()
                        code.checkcast(ClassDesc.ofInternalName("org/example/RetImpl"))
                        code.areturn()
                    }
                }
                libClass("hib.jar", "org/example/OptionsImpl") { cb ->
                    cb.withInterfaceSymbols(ClassDesc.ofInternalName("org/example/OptionsIface"))
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "touch", "()V") { code -> code.return_() }
                }
                libClass("hib.jar", "org/example/DeadRet")
                libClass("hib.jar", "org/example/DeadIface") { cb ->
                    cb.withFlags(ifaceFlags)
                    cb.withMethodBody(
                        "dead",
                        MethodTypeDesc.ofDescriptor("()Lorg/example/DeadRet;"),
                        java.lang.classfile.ClassFile.ACC_PUBLIC,
                    ) { code ->
                        code.aconst_null()
                        code.areturn()
                    }
                }
                appClass(SyntheticSpringJarBuilder.DEFAULT_START_CLASS) { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "main", "([Ljava/lang/String;)V") { code ->
                        code.invokestatic(
                            ClassDesc.ofInternalName("org/example/OptionsImpl"),
                            "touch",
                            MethodTypeDesc.ofDescriptor("()V"),
                        )
                        code.return_()
                    }
                }
            }

        val res = SbobGenerator.analyze(FatJarUniverse.open(jar))
        assertTrue("org/example/OptionsIface" in res.callGraph.reachableClasses)
        assertTrue("org/example/RetIface" in res.callGraph.reachableClasses)
        assertTrue("org/example/RetImpl" in res.callGraph.reachableClasses)
        assertFalse("org/example/DeadIface" in res.callGraph.reachableClasses)
        assertFalse("org/example/DeadRet" in res.callGraph.reachableClasses)
    }

    @Test
    fun `rejects invokedynamic Class forName method reference with exit code 14`(
        @TempDir tmp: Path,
    ) {
        val jar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("class-forname-mref.jar")) {
                appClass(SyntheticSpringJarBuilder.DEFAULT_START_CLASS) { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "main", "([Ljava/lang/String;)V") { code ->
                        val bsmDesc =
                            "(Ljava/lang/invoke/MethodHandles\$Lookup;Ljava/lang/String;Ljava/lang/invoke/MethodType;" +
                                "Ljava/lang/invoke/MethodType;Ljava/lang/invoke/MethodHandle;Ljava/lang/invoke/MethodType;)" +
                                "Ljava/lang/invoke/CallSite;"
                        val lm = ClassDesc.ofInternalName("java/lang/invoke/LambdaMetafactory")
                        val bsmMtd = MethodTypeDesc.ofDescriptor(bsmDesc)
                        val bsm = MethodHandleDesc.ofMethod(DirectMethodHandleDesc.Kind.STATIC, lm, "metafactory", bsmMtd)
                        val cls = ClassDesc.ofInternalName("java/lang/Class")
                        val forNameType = MethodTypeDesc.ofDescriptor("(Ljava/lang/String;)Ljava/lang/Class;")
                        val forNameHandle = MethodHandleDesc.ofMethod(DirectMethodHandleDesc.Kind.STATIC, cls, "forName", forNameType)
                        code.invokedynamic(
                            DynamicCallSiteDesc.of(
                                bsm,
                                "apply",
                                MethodTypeDesc.ofDescriptor("()Ljava/util/function/Function;"),
                                MethodTypeDesc.ofDescriptor("(Ljava/lang/Object;)Ljava/lang/Object;"),
                                forNameHandle,
                                forNameType,
                            ),
                        )
                        code.pop().return_()
                    }
                }
            }
        val ex = assertThrows(SbobFailureException::class.java) { SbobGenerator.analyze(FatJarUniverse.open(jar)) }
        assertEquals(ExitCode.ERR_UNBOUND_REFLECTION_OR_ESCAPE, ex.exitCode)
    }
}
