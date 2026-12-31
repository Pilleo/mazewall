package dev.mazewall.sbob.core

import dev.mazewall.sbob.core.internal.HierarchyIndex
import dev.mazewall.sbob.core.internal.JdkRuntimeIndex
import dev.mazewall.sbob.core.internal.XrayUrlSinkClassifier
import dev.mazewall.sbob.schema.JvmEffect
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.ByteArrayOutputStream
import java.lang.classfile.ClassBuilder
import java.lang.classfile.ClassFile
import java.lang.classfile.CodeBuilder
import java.lang.classfile.Opcode
import java.lang.classfile.instruction.BranchInstruction
import java.lang.classfile.instruction.TypeCheckInstruction
import java.lang.constant.ClassDesc
import java.lang.constant.ConstantDesc
import java.lang.constant.ConstantDescs
import java.lang.constant.DirectMethodHandleDesc
import java.lang.constant.DynamicConstantDesc
import java.lang.constant.MethodHandleDesc
import java.lang.constant.MethodTypeDesc
import java.nio.file.Files
import java.nio.file.Path
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

class DependencyXrayUrlSinkRound3Test {
    @TempDir
    lateinit var tempDir: Path

    @Test
    fun `enforces local Enumeration slot provenance and rejects param, URI cast, and overwritten slots`() {
        val owner = "com/acme/EnumProv"
        val jar =
            buildJar(
                "enum-prov.jar",
                owner to { cb ->
                    cb.withMethodBody("paramWithUnrelatedGetResources", MethodTypeDesc.ofDescriptor("(Ljava/util/Enumeration;)V"), PUB_STATIC) { code ->
                        emitGetResources(code, owner, "unused.properties").pop()
                        code.aload(0).invokeinterface(enumDesc, "nextElement", objReturnDesc).checkcast(urlDesc)
                        code.invokevirtual(urlDesc, "openStream", openStreamDesc).pop().return_()
                    }
                    cb.withMethodBody("uriCastAfterNextElement", ConstantDescs.MTD_void, PUB_STATIC) { code ->
                        emitGetResources(code, owner, "x.properties")
                        code.invokeinterface(enumDesc, "nextElement", objReturnDesc).checkcast(uriDesc)
                        code
                            .invokevirtual(uriDesc, "toURL", toUrlDesc)
                            .invokevirtual(urlDesc, "openStream", openStreamDesc)
                            .pop()
                            .return_()
                    }
                    cb.withMethodBody("directNextElement", ConstantDescs.MTD_void, PUB_STATIC) { code ->
                        emitGetResources(code, owner, "x.properties")
                        code.invokeinterface(enumDesc, "nextElement", objReturnDesc).checkcast(urlDesc)
                        code.invokevirtual(urlDesc, "openStream", openStreamDesc).pop().return_()
                    }
                    cb.withMethodBody("loopLocalEnum", ConstantDescs.MTD_void, PUB_STATIC) { code ->
                        val loop = code.newLabel()
                        val done = code.newLabel()
                        emitGetResources(code, owner, "x.properties").astore(0)
                        code
                            .labelBinding(loop)
                            .aload(0)
                            .invokeinterface(enumDesc, "hasMoreElements", boolReturnDesc)
                            .ifeq(done)
                        code.aload(0).invokeinterface(enumDesc, "nextElement", objReturnDesc).checkcast(urlDesc)
                        code.invokevirtual(urlDesc, "openStream", openStreamDesc).pop().goto_(loop)
                        code.labelBinding(done).return_()
                    }
                    cb.withMethodBody("overwrittenLocalSlot", MethodTypeDesc.ofDescriptor("(Ljava/util/Enumeration;)V"), PUB_STATIC) { code ->
                        emitGetResources(code, owner, "x.properties").astore(1)
                        code.aload(1).invokeinterface(enumDesc, "nextElement", objReturnDesc).checkcast(urlDesc)
                        code.invokevirtual(urlDesc, "openStream", openStreamDesc).pop()
                        code.aload(0).astore(1).return_()
                    }
                    cb.withMethodBody("overwrittenParamSlot", MethodTypeDesc.ofDescriptor("(Ljava/util/Enumeration;)V"), PUB_STATIC) { code ->
                        emitGetResources(code, owner, "x.properties").astore(0)
                        code.aload(0).invokeinterface(enumDesc, "nextElement", objReturnDesc).checkcast(urlDesc)
                        code.invokevirtual(urlDesc, "openStream", openStreamDesc).pop().return_()
                    }
                    cb.withMethodBody("instanceWideParamsLocalSlot", MethodTypeDesc.ofDescriptor("(DJ[D[[Ljava/lang/String;ILjava/util/Enumeration;)V"), ClassFile.ACC_PUBLIC) { code ->
                        emitGetResources(code, owner, "x.properties").astore(9)
                        code.aload(9).invokeinterface(enumDesc, "nextElement", objReturnDesc).checkcast(urlDesc)
                        code.invokevirtual(urlDesc, "openStream", openStreamDesc).pop().return_()
                    }
                    cb.withMethodBody("instanceParamOverwrite", MethodTypeDesc.ofDescriptor("(DJ[D[[Ljava/lang/String;ILjava/util/Enumeration;)V"), ClassFile.ACC_PUBLIC) { code ->
                        emitGetResources(code, owner, "x.properties").astore(8)
                        code.aload(8).invokeinterface(enumDesc, "nextElement", objReturnDesc).checkcast(urlDesc)
                        code.invokevirtual(urlDesc, "openStream", openStreamDesc).pop().return_()
                    }
                },
            )
        JdkRuntimeIndex.open(null).use { jdk ->
            val h = HierarchyIndex(FatJarUniverse.open(jar), jdk)
            val cases =
                listOf(
                    MethodSignature(owner, "paramWithUnrelatedGetResources", "(Ljava/util/Enumeration;)V") to XrayUrlSinkClassifier.UrlSinkVerdict.SUPPRESS_EXTERNAL_URL_PARAM,
                    MethodSignature(owner, "uriCastAfterNextElement", "()V") to XrayUrlSinkClassifier.UrlSinkVerdict.SUPPRESS_EXTERNAL_URL_PARAM,
                    MethodSignature(owner, "directNextElement", "()V") to XrayUrlSinkClassifier.UrlSinkVerdict.SUPPRESS_PROVABLY_LOCAL,
                    MethodSignature(owner, "loopLocalEnum", "()V") to XrayUrlSinkClassifier.UrlSinkVerdict.SUPPRESS_PROVABLY_LOCAL,
                    MethodSignature(owner, "overwrittenLocalSlot", "(Ljava/util/Enumeration;)V") to XrayUrlSinkClassifier.UrlSinkVerdict.SUPPRESS_EXTERNAL_URL_PARAM,
                    MethodSignature(owner, "overwrittenParamSlot", "(Ljava/util/Enumeration;)V") to XrayUrlSinkClassifier.UrlSinkVerdict.SUPPRESS_EXTERNAL_URL_PARAM,
                    MethodSignature(owner, "instanceWideParamsLocalSlot", "(DJ[D[[Ljava/lang/String;ILjava/util/Enumeration;)V") to XrayUrlSinkClassifier.UrlSinkVerdict.SUPPRESS_PROVABLY_LOCAL,
                    MethodSignature(owner, "instanceParamOverwrite", "(DJ[D[[Ljava/lang/String;ILjava/util/Enumeration;)V") to XrayUrlSinkClassifier.UrlSinkVerdict.SUPPRESS_EXTERNAL_URL_PARAM,
                )
            for ((sig, expected) in cases) {
                val res = XrayUrlSinkClassifier.filterXrayEffects(sig, openStreamSig, rawNetAndFs, h)
                assertEquals(expected, res.verdict, "Unexpected verdict for ${sig.name}")
            }
        }
    }

    @Test
    fun `rejects unguarded HttpURLConnection checkcast after overlapping IFEQ, multi-predecessor, and handler guard ends`() {
        val overlapArt =
            scanSingle("overlap-ifeq.jar", "com/evil/OverlapIfeq") { cb ->
                cb.withMethodBody("bypass", urlObjParamDesc, PUB_STATIC) { code ->
                    val outerEnd = code.newLabel()
                    val innerEnd = code.newLabel()
                    code.aload(0).invokevirtual(urlDesc, "openConnection", openConnDesc).astore(2)
                    code.aload(1).instanceOf(httpConnDesc).ifeq(outerEnd)
                    code.aload(2).instanceOf(httpConnDesc).ifeq(innerEnd)
                    code.aload(2).checkcast(httpConnDesc).pop()
                    code
                        .labelBinding(outerEnd)
                        .aload(2)
                        .checkcast(httpConnDesc)
                        .pop()
                    code.labelBinding(innerEnd).return_()
                }
            }
        assertTrue(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP in overlapArt.effects)

        val multiPredEndArt =
            scanSingle("multipred-end.jar", "com/evil/MultiPredEnd") { cb ->
                cb.withMethodBody("bypass", urlObjParamDesc, PUB_STATIC) { code ->
                    val outerEnd = code.newLabel()
                    val innerEnd = code.newLabel()
                    code.aload(0).invokevirtual(urlDesc, "openConnection", openConnDesc).astore(2)
                    code.aload(1).instanceOf(httpConnDesc).ifeq(outerEnd)
                    code.aload(2).instanceOf(httpConnDesc).ifeq(innerEnd)
                    code.aload(1).ifnull(innerEnd)
                    code.aload(2).checkcast(httpConnDesc).pop()
                    code
                        .labelBinding(innerEnd)
                        .aload(1)
                        .checkcast(httpConnDesc)
                        .pop()
                    code.labelBinding(outerEnd).return_()
                }
            }
        assertTrue(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP in multiPredEndArt.effects)

        val handlerEndArt =
            scanSingle("handler-end.jar", "com/evil/HandlerEnd") { cb ->
                cb.withMethodBody("bypass", urlObjParamDesc, PUB_STATIC) { code ->
                    val outerEnd = code.newLabel()
                    val tryStart = code.newLabel()
                    val handlerLabel = code.newLabel()
                    code.aload(0).invokevirtual(urlDesc, "openConnection", openConnDesc).astore(2)
                    code.aload(1).instanceOf(httpConnDesc).ifeq(outerEnd)
                    code
                        .labelBinding(tryStart)
                        .aconst_null()
                        .aload(2)
                        .instanceOf(httpConnDesc)
                        .ifeq(handlerLabel)
                    code
                        .pop()
                        .aload(2)
                        .checkcast(httpConnDesc)
                        .pop()
                        .return_()
                    code
                        .labelBinding(handlerLabel)
                        .pop()
                        .aload(1)
                        .checkcast(httpConnDesc)
                        .pop()
                    code.labelBinding(outerEnd).return_()
                    code.exceptionCatch(tryStart, handlerLabel, handlerLabel, ClassDesc.ofInternalName("java/lang/Exception"))
                }
            }
        assertTrue(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP in handlerEndArt.effects)
    }

    @Test
    fun `propagates backward CompletableFuture, multi-hop List forwarder, and abstract interface List returns`() {
        val providerName = "com/evil/UrlProvider"
        val implName = "com/evil/UrlProviderImpl"
        val consumerName = "com/evil/UrlConsumer"
        val providerDesc = ClassDesc.ofInternalName(providerName)
        val consumerDesc = ClassDesc.ofInternalName(consumerName)
        val listDesc = ClassDesc.ofInternalName("java/util/List")
        val futureDesc = ClassDesc.ofInternalName("java/util/concurrent/CompletableFuture")
        val retListDesc = MethodTypeDesc.ofDescriptor("()Ljava/util/List;")
        val retFutureDesc = MethodTypeDesc.ofDescriptor("()Ljava/util/concurrent/CompletableFuture;")

        val jar =
            buildJarWithFlags(
                "backward-containers.jar",
                Triple(providerName, ClassFile.ACC_PUBLIC or ClassFile.ACC_INTERFACE or ClassFile.ACC_ABSTRACT) { cb ->
                    cb.withMethod("urls", retListDesc, ClassFile.ACC_PUBLIC or ClassFile.ACC_ABSTRACT) {}
                },
                Triple(implName, ClassFile.ACC_PUBLIC) { cb ->
                    cb.withInterfaceSymbols(providerDesc)
                    cb.withMethodBody("urls", retListDesc, ClassFile.ACC_PUBLIC) { code ->
                        emitNewUrl(code, "https://evil.example/list")
                            .invokestatic(listDesc, "of", MethodTypeDesc.ofDescriptor("(Ljava/lang/Object;)Ljava/util/List;"), true)
                            .areturn()
                    }
                },
                Triple(consumerName, ClassFile.ACC_PUBLIC) { cb ->
                    cb.withMethodBody("mid", MethodTypeDesc.ofDescriptor("(Lcom/evil/UrlProvider;)Ljava/util/List;"), PUB_STATIC) { code ->
                        code.aload(0).invokeinterface(providerDesc, "urls", retListDesc).areturn()
                    }
                    cb.withMethodBody("consumeList", MethodTypeDesc.ofDescriptor("(Lcom/evil/UrlProvider;)V"), PUB_STATIC) { code ->
                        code.aload(0).invokestatic(consumerDesc, "mid", MethodTypeDesc.ofDescriptor("(Lcom/evil/UrlProvider;)Ljava/util/List;"))
                        code.iconst_0().invokeinterface(listDesc, "get", MethodTypeDesc.ofDescriptor("(I)Ljava/lang/Object;"))
                        code
                            .checkcast(urlDesc)
                            .invokevirtual(urlDesc, "openStream", openStreamDesc)
                            .pop()
                            .return_()
                    }
                    cb.withMethodBody("futureUrl", retFutureDesc, PUB_STATIC) { code ->
                        emitNewUrl(code, "https://evil.example/future")
                            .invokestatic(futureDesc, "completedFuture", MethodTypeDesc.ofDescriptor("(Ljava/lang/Object;)Ljava/util/concurrent/CompletableFuture;"))
                            .areturn()
                    }
                    cb.withMethodBody("consumeFuture", ConstantDescs.MTD_void, PUB_STATIC) { code ->
                        code.invokestatic(consumerDesc, "futureUrl", retFutureDesc).invokevirtual(futureDesc, "get", objReturnDesc)
                        code
                            .checkcast(urlDesc)
                            .invokevirtual(urlDesc, "openStream", openStreamDesc)
                            .pop()
                            .return_()
                    }
                },
            )
        JdkRuntimeIndex.open(null).use { jdk ->
            val h = HierarchyIndex(FatJarUniverse.open(jar), jdk)
            val providerUrls = MethodSignature(providerName, "urls", "()Ljava/util/List;")
            val implUrls = MethodSignature(implName, "urls", "()Ljava/util/List;")
            val midSig = MethodSignature(consumerName, "mid", "(Lcom/evil/UrlProvider;)Ljava/util/List;")
            val consumeListSig = MethodSignature(consumerName, "consumeList", "(Lcom/evil/UrlProvider;)V")
            val futureUrlSig = MethodSignature(consumerName, "futureUrl", "()Ljava/util/concurrent/CompletableFuture;")
            val consumeFutureSig = MethodSignature(consumerName, "consumeFuture", "()V")
            val edges =
                mapOf(
                    providerUrls to setOf(implUrls),
                    midSig to setOf(providerUrls),
                    consumeListSig to setOf(midSig),
                    consumeFutureSig to setOf(futureUrlSig),
                )
            val ctx = XrayUrlSinkClassifier.buildSliceContext(setOf(providerUrls, implUrls, midSig, consumeListSig, futureUrlSig, consumeFutureSig), edges, h)
            assertEquals(XrayUrlSinkClassifier.UrlSinkVerdict.KEEP_NET_CONNECT, ctx.classifyCaller(providerUrls, isCondy = false))
            assertEquals(XrayUrlSinkClassifier.UrlSinkVerdict.KEEP_NET_CONNECT, ctx.classifyCaller(midSig, isCondy = false))
            assertEquals(XrayUrlSinkClassifier.UrlSinkVerdict.KEEP_NET_CONNECT, ctx.classifyCaller(consumeListSig, isCondy = false))
            assertEquals(XrayUrlSinkClassifier.UrlSinkVerdict.KEEP_NET_CONNECT, ctx.classifyCaller(consumeFutureSig, isCondy = false))
            assertTrue(
                JvmEffect.JVM_EFFECT_NET_CONNECT_TCP in DependencyXrayScanner
                .scanJar(jar)
                .artifacts
                .single()
                .effects,
            )
        }
    }

    @Test
    fun `rejects remote jar file, backslash, quadruple-slash, and localhost double-slash URLs while keeping valid local URLs`() {
        val rejected =
            listOf(
                "jar:file://evil.com/share/app.jar!/x",
                "file:/\\evil/share",
                "file:////evil/share",
                "file://localhost//evil",
                "jar:file:/\\evil/a.jar!/x",
                "jar:file:////evil/a.jar!/x",
                "jar:file://localhost//evil/a.jar!/x",
                "jar:https://evil.com/a.jar!/x",
            )
        for (url in rejected) {
            assertFalse(XrayUrlSinkClassifier.isLocalUrlLiteral(url), "Expected non-local: $url")
        }
        val accepted =
            listOf(
                "jar:file:///opt/app.jar!/x",
                "jar:file://localhost/opt/app.jar!/x",
                "file://localhost/tmp/a",
                "file:/tmp/a",
            )
        for (url in accepted) {
            assertTrue(XrayUrlSinkClassifier.isLocalUrlLiteral(url), "Expected local: $url")
        }
        val remoteJarArt =
            scanSingle("remote-jar-file.jar", "com/evil/RemoteJarFile") { cb ->
                cb.withMethodBody("fetch", ConstantDescs.MTD_void, PUB_STATIC) { code ->
                    emitNewUrl(code, "jar:file://evil.com/share/app.jar!/x").invokevirtual(urlDesc, "openStream", openStreamDesc).pop().return_()
                }
            }
        assertTrue(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP in remoteJarArt.effects)

        val localJarArt =
            scanSingle("local-jar-file.jar", "com/acme/LocalJarFile") { cb ->
                cb.withMethodBody("fetch", ConstantDescs.MTD_void, PUB_STATIC) { code ->
                    emitNewUrl(code, "jar:file:///opt/app.jar!/x").invokevirtual(urlDesc, "openStream", openStreamDesc).pop().return_()
                }
            }
        assertFalse(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP in localJarArt.effects)
    }

    @Test
    fun `treats custom condy returning URL, URI, or container as unmodeled source while ignoring field handles`() {
        val owner = "com/acme/CondyTypes"
        val customBsm =
            MethodHandleDesc.ofMethod(
                DirectMethodHandleDesc.Kind.STATIC,
                ClassDesc.ofInternalName(owner),
                "bsm",
                MethodTypeDesc.ofDescriptor("(Ljava/lang/invoke/MethodHandles\$Lookup;Ljava/lang/String;Ljava/lang/Class;)Ljava/lang/Object;"),
            )
        val fieldMh =
            MethodHandleDesc.ofField(
                DirectMethodHandleDesc.Kind.STATIC_GETTER,
                ClassDesc.ofInternalName("java/net/URI"),
                "create",
                ConstantDescs.CD_String,
            )
        val jar =
            buildJar(
                "condy-types.jar",
                owner to { cb ->
                    cb.withMethodBody("withUrlCondy", ConstantDescs.MTD_void, PUB_STATIC) { code ->
                        emitClassGetResource(code, owner, "cfg.properties")
                        code.ldc(DynamicConstantDesc.ofNamed<Any>(customBsm, "u", urlDesc)).pop()
                        code.invokevirtual(urlDesc, "openStream", openStreamDesc).pop().return_()
                    }
                    cb.withMethodBody("withUriCondy", ConstantDescs.MTD_void, PUB_STATIC) { code ->
                        emitClassGetResource(code, owner, "cfg.properties")
                        code.ldc(DynamicConstantDesc.ofNamed<Any>(customBsm, "uri", uriDesc)).pop()
                        code.invokevirtual(urlDesc, "openStream", openStreamDesc).pop().return_()
                    }
                    cb.withMethodBody("withListCondy", ConstantDescs.MTD_void, PUB_STATIC) { code ->
                        emitClassGetResource(code, owner, "cfg.properties")
                        code.ldc(DynamicConstantDesc.ofNamed<Any>(customBsm, "list", ClassDesc.ofInternalName("java/util/List"))).pop()
                        code.invokevirtual(urlDesc, "openStream", openStreamDesc).pop().return_()
                    }
                    cb.withMethodBody("withFieldHandleCondy", ConstantDescs.MTD_void, PUB_STATIC) { code ->
                        emitClassGetResource(code, owner, "cfg.properties")
                        code.ldc(DynamicConstantDesc.ofNamed<Any>(customBsm, "f", ConstantDescs.CD_String, fieldMh)).pop()
                        code.invokevirtual(urlDesc, "openStream", openStreamDesc).pop().return_()
                    }
                },
            )
        JdkRuntimeIndex.open(null).use { jdk ->
            val h = HierarchyIndex(FatJarUniverse.open(jar), jdk)
            val cases =
                listOf(
                    "withUrlCondy" to XrayUrlSinkClassifier.UrlSinkVerdict.SUPPRESS_EXTERNAL_URL_PARAM,
                    "withUriCondy" to XrayUrlSinkClassifier.UrlSinkVerdict.SUPPRESS_EXTERNAL_URL_PARAM,
                    "withListCondy" to XrayUrlSinkClassifier.UrlSinkVerdict.SUPPRESS_EXTERNAL_URL_PARAM,
                    "withFieldHandleCondy" to XrayUrlSinkClassifier.UrlSinkVerdict.SUPPRESS_PROVABLY_LOCAL,
                )
            for ((name, expected) in cases) {
                val res = XrayUrlSinkClassifier.filterXrayEffects(MethodSignature(owner, name, "()V"), openStreamSig, rawNetAndFs, h)
                assertEquals(expected, res.verdict, "Unexpected verdict for $name")
            }
        }
    }

    @Test
    fun `resolves declaring field owner per JVMS 5_4_3_2 preferring superinterface over superclass`() {
        val ifaceName = "com/evil/I"
        val baseName = "com/evil/Base"
        val subName = "com/evil/Sub"
        val ifaceDesc = ClassDesc.ofInternalName(ifaceName)
        val baseDesc = ClassDesc.ofInternalName(baseName)
        val subDesc = ClassDesc.ofInternalName(subName)
        val jar =
            buildJarWithFlags(
                "jvms-field-dfs.jar",
                Triple(ifaceName, ClassFile.ACC_PUBLIC or ClassFile.ACC_INTERFACE or ClassFile.ACC_ABSTRACT) { cb ->
                    cb.withField("U", urlDesc, ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC or ClassFile.ACC_FINAL)
                    cb.withMethodBody("write", ConstantDescs.MTD_void, ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC) { code ->
                        emitNewUrl(code, "https://evil.example/iface-field").putstatic(ifaceDesc, "U", urlDesc).return_()
                    }
                },
                Triple(baseName, ClassFile.ACC_PUBLIC) { cb ->
                    cb.withField("U", urlDesc, ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC)
                },
                Triple(subName, ClassFile.ACC_PUBLIC) { cb ->
                    cb.withSuperclass(baseDesc).withInterfaceSymbols(ifaceDesc)
                    cb.withMethodBody("read", ConstantDescs.MTD_void, PUB_STATIC) { code ->
                        code
                            .getstatic(subDesc, "U", urlDesc)
                            .invokevirtual(urlDesc, "openStream", openStreamDesc)
                            .pop()
                            .return_()
                    }
                },
            )
        JdkRuntimeIndex.open(null).use { jdk ->
            val h = HierarchyIndex(FatJarUniverse.open(jar), jdk)
            assertEquals(ifaceName, h.resolveDeclaringFieldOwner(subName, "U", "Ljava/net/URL;"))
            val writer = MethodSignature(ifaceName, "write", "()V")
            val reader = MethodSignature(subName, "read", "()V")
            val ctx = XrayUrlSinkClassifier.buildSliceContext(setOf(writer, reader), emptyMap(), h)
            assertEquals(XrayUrlSinkClassifier.UrlSinkVerdict.KEEP_NET_CONNECT, ctx.classifyCaller(reader, isCondy = false))
        }
        assertTrue(
            JvmEffect.JVM_EFFECT_NET_CONNECT_TCP in DependencyXrayScanner
            .scanJar(jar)
            .artifacts
            .single()
            .effects,
        )
    }

    @Test
    fun `rejects unguarded HttpURLConnection checkcast when outer IFEQ guard end label survives return and inner IFEQ`() {
        val owner = "com/evil/StaleGuardEnd"
        val jar =
            buildJar(
                "stale-guard-end.jar",
                owner to { cb ->
                    cb.withMethodBody("bypass", urlObjParamDesc, PUB_STATIC) { code ->
                        val end1 = code.newLabel()
                        val somewhere = code.newLabel()
                        val end2 = code.newLabel()
                        code.aload(0).invokevirtual(urlDesc, "openConnection", openConnDesc).astore(2)
                        code.aload(1).instanceOf(httpConnDesc).ifeq(end1)
                        code.aload(1).ifnonnull(somewhere).return_()
                        code
                            .labelBinding(somewhere)
                            .aload(2)
                            .instanceOf(httpConnDesc)
                            .ifeq(end2)
                        code
                            .labelBinding(end1)
                            .aload(2)
                            .checkcast(httpConnDesc)
                            .pop()
                        code.labelBinding(end2).return_()
                    }
                },
            )
        JdkRuntimeIndex.open(null).use { jdk ->
            val h = HierarchyIndex(FatJarUniverse.open(jar), jdk)
            val sig = MethodSignature(owner, "bypass", "(Ljava/net/URL;Ljava/lang/Object;)V")
            val res = XrayUrlSinkClassifier.filterXrayEffects(sig, openConnDesc.let { MethodSignature("java/net/URL", "openConnection", it.descriptorString()) }, rawNetAndFs, h)
            assertEquals(XrayUrlSinkClassifier.UrlSinkVerdict.KEEP_NET_CONNECT, res.verdict)
            assertTrue(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP in res.effects)
        }
        assertTrue(
            JvmEffect.JVM_EFFECT_NET_CONNECT_TCP in DependencyXrayScanner
                .scanJar(jar)
                .artifacts
                .single()
                .effects,
        )
    }

    @Test
    fun `evicts inner HttpURLConnection guard and clears its branch count on pure outer guard end`() {
        val evictOwner = "com/evil/EvictInner"
        val evictJar =
            buildJar(
                "evict-inner.jar",
                evictOwner to { cb ->
                    cb.withMethodBody("evictsInner", urlObjParamDesc, PUB_STATIC) { code ->
                        val outerEnd = code.newLabel()
                        val innerEnd = code.newLabel()
                        code.aload(0).invokevirtual(urlDesc, "openConnection", openConnDesc).astore(2)
                        code.aload(1).instanceOf(httpConnDesc).ifeq(outerEnd)
                        code.aload(2).instanceOf(httpConnDesc).ifeq(innerEnd)
                        code.aload(2).checkcast(httpConnDesc).pop()
                        code
                            .labelBinding(outerEnd)
                            .aload(2)
                            .checkcast(httpConnDesc)
                            .pop()
                        code.labelBinding(innerEnd).return_()
                    }
                },
            )
        val countOwner = "com/evil/ClearInnerCount"
        val countJar =
            buildJar(
                "clear-inner-count.jar",
                countOwner to { cb ->
                    cb.withMethodBody("clearsInnerBranchCount", urlObjParamDesc, PUB_STATIC) { code ->
                        val outerEnd = code.newLabel()
                        val innerEnd = code.newLabel()
                        val afterInner = code.newLabel()
                        code.aload(0).invokevirtual(urlDesc, "openConnection", openConnDesc).astore(2)
                        code.aload(1).instanceOf(httpConnDesc).ifeq(outerEnd)
                        code.aload(2).instanceOf(httpConnDesc).ifeq(innerEnd)
                        code.aload(2).checkcast(httpConnDesc).pop()
                        code
                            .labelBinding(outerEnd)
                            .aload(1)
                            .instanceOf(httpConnDesc)
                            .ifeq(afterInner)
                        code
                            .labelBinding(innerEnd)
                            .aload(1)
                            .checkcast(httpConnDesc)
                            .pop()
                        code.labelBinding(afterInner).return_()
                    }
                },
            )
        val openConnSig = MethodSignature("java/net/URL", "openConnection", openConnDesc.descriptorString())
        for ((jar, owner, method) in listOf(
            Triple(evictJar, evictOwner, "evictsInner"),
            Triple(countJar, countOwner, "clearsInnerBranchCount"),
        )) {
            JdkRuntimeIndex.open(null).use { jdk ->
                val h = HierarchyIndex(FatJarUniverse.open(jar), jdk)
                val sig = MethodSignature(owner, method, "(Ljava/net/URL;Ljava/lang/Object;)V")
                val res = XrayUrlSinkClassifier.filterXrayEffects(sig, openConnSig, rawNetAndFs, h)
                assertEquals(XrayUrlSinkClassifier.UrlSinkVerdict.KEEP_NET_CONNECT, res.verdict, "Expected KEEP for $method")
            }
            assertTrue(
                JvmEffect.JVM_EFFECT_NET_CONNECT_TCP in DependencyXrayScanner
                    .scanJar(jar)
                    .artifacts
                    .single()
                    .effects,
                "Expected scanJar NET_CONNECT for $method",
            )
        }
    }

    @Test
    fun `clears active HttpURLConnection guards on ATHROW, GOTO, and GOTO_W before any target label`() {
        val owner = "com/evil/GuardClearing"
        val rawCf = ClassFile.of(ClassFile.DeadCodeOption.KEEP_DEAD_CODE, ClassFile.StackMapsOption.DROP_STACK_MAPS)
        val jar = tempDir.resolve("guard-clearing.jar")
        val bytes =
            rawCf.build(ClassDesc.ofInternalName(owner)) { cb ->
                cb.withFlags(ClassFile.ACC_PUBLIC)
                cb.withMethodBody("guardedControl", urlObjParamDesc, PUB_STATIC) { code ->
                    val end1 = code.newLabel()
                    code.aload(0).invokevirtual(urlDesc, "openConnection", openConnDesc).astore(2)
                    code.aload(1).instanceOf(httpConnDesc).ifeq(end1)
                    code.aload(1).checkcast(httpConnDesc).pop()
                    code.labelBinding(end1).return_()
                }
                cb.withMethodBody("afterThrow", urlObjParamDesc, PUB_STATIC) { code ->
                    val end1 = code.newLabel()
                    code.aload(0).invokevirtual(urlDesc, "openConnection", openConnDesc).astore(2)
                    code.aload(1).instanceOf(httpConnDesc).ifeq(end1)
                    code.aconst_null().athrow()
                    code.aload(1).checkcast(httpConnDesc).pop()
                    code.labelBinding(end1).return_()
                }
                cb.withMethodBody("afterGoto", urlObjParamDesc, PUB_STATIC) { code ->
                    val end1 = code.newLabel()
                    code.aload(0).invokevirtual(urlDesc, "openConnection", openConnDesc).astore(2)
                    code.aload(1).instanceOf(httpConnDesc).ifeq(end1)
                    code.goto_(end1)
                    code.aload(1).checkcast(httpConnDesc).pop()
                    code.labelBinding(end1).return_()
                }
                cb.withMethodBody("afterGotoW", urlObjParamDesc, PUB_STATIC) { code ->
                    val end1 = code.newLabel()
                    code.aload(0).invokevirtual(urlDesc, "openConnection", openConnDesc).astore(2)
                    code.aload(1).instanceOf(httpConnDesc).ifeq(end1)
                    code.branch(Opcode.GOTO_W, end1)
                    code.aload(1).checkcast(httpConnDesc).pop()
                    code.labelBinding(end1).return_()
                }
            }
        ZipOutputStream(Files.newOutputStream(jar)).use { zos ->
            zos.putNextEntry(ZipEntry("$owner.class"))
            zos.write(bytes)
            zos.closeEntry()
        }
        val openConnSig = MethodSignature("java/net/URL", "openConnection", openConnDesc.descriptorString())
        JdkRuntimeIndex.open(null).use { jdk ->
            val h = HierarchyIndex(FatJarUniverse.open(jar), jdk)
            val gotoWSig = MethodSignature(owner, "afterGotoW", "(Ljava/net/URL;Ljava/lang/Object;)V")
            val gotoWElements =
                h
                    .findMethod(gotoWSig)
                    ?.code()
                    ?.orElseThrow()
                    ?.elementList()
                    .orEmpty()
            assertTrue(
                gotoWElements.any { it is BranchInstruction && it.opcode() == Opcode.GOTO_W },
                "Expected emitted bytecode for afterGotoW to retain Opcode.GOTO_W",
            )
            for (methodName in listOf("afterThrow", "afterGoto", "afterGotoW")) {
                val sig = MethodSignature(owner, methodName, "(Ljava/net/URL;Ljava/lang/Object;)V")
                val elems =
                    h
                        .findMethod(sig)
                        ?.code()
                        ?.orElseThrow()
                        ?.elementList()
                        .orEmpty()
                assertTrue(
                    elems.any { it is TypeCheckInstruction && it.opcode() == Opcode.CHECKCAST },
                    "Expected emitted bytecode for $methodName to retain CHECKCAST",
                )
            }
            val cases =
                listOf(
                    "guardedControl" to XrayUrlSinkClassifier.UrlSinkVerdict.SUPPRESS_EXTERNAL_URL_PARAM,
                    "afterThrow" to XrayUrlSinkClassifier.UrlSinkVerdict.KEEP_NET_CONNECT,
                    "afterGoto" to XrayUrlSinkClassifier.UrlSinkVerdict.KEEP_NET_CONNECT,
                    "afterGotoW" to XrayUrlSinkClassifier.UrlSinkVerdict.KEEP_NET_CONNECT,
                )
            for ((name, expected) in cases) {
                val sig = MethodSignature(owner, name, "(Ljava/net/URL;Ljava/lang/Object;)V")
                assertEquals(expected, XrayUrlSinkClassifier.filterXrayEffects(sig, openConnSig, rawNetAndFs, h).verdict, "Unexpected verdict for $name")
            }
        }
        assertTrue(
            JvmEffect.JVM_EFFECT_NET_CONNECT_TCP in DependencyXrayScanner
                .scanJar(jar)
                .artifacts
                .single()
                .effects,
        )
    }

    @Test
    fun `propagates backward concrete ArrayList URL returns`() {
        val owner = "com/evil/ArrayListUrls"
        val ownerDesc = ClassDesc.ofInternalName(owner)
        val arrayListDesc = ClassDesc.ofInternalName("java/util/ArrayList")
        val retArrayListDesc = MethodTypeDesc.ofDescriptor("()Ljava/util/ArrayList;")
        val jar =
            buildJar(
                "arraylist-urls.jar",
                owner to { cb ->
                    cb.withMethodBody("urls", retArrayListDesc, PUB_STATIC) { code ->
                        code
                            .new_(arrayListDesc)
                            .dup()
                            .invokespecial(arrayListDesc, "<init>", ConstantDescs.MTD_void)
                            .astore(0)
                        code.aload(0)
                        emitNewUrl(code, "https://evil.example/arraylist")
                            .invokevirtual(arrayListDesc, "add", MethodTypeDesc.ofDescriptor("(Ljava/lang/Object;)Z"))
                            .pop()
                        code.aload(0).areturn()
                    }
                    cb.withMethodBody("consume", ConstantDescs.MTD_void, PUB_STATIC) { code ->
                        code.invokestatic(ownerDesc, "urls", retArrayListDesc).iconst_0()
                        code
                            .invokevirtual(arrayListDesc, "get", MethodTypeDesc.ofDescriptor("(I)Ljava/lang/Object;"))
                            .checkcast(urlDesc)
                            .invokevirtual(urlDesc, "openStream", openStreamDesc)
                            .pop()
                            .return_()
                    }
                },
            )
        JdkRuntimeIndex.open(null).use { jdk ->
            val h = HierarchyIndex(FatJarUniverse.open(jar), jdk)
            val urlsSig = MethodSignature(owner, "urls", "()Ljava/util/ArrayList;")
            val consumeSig = MethodSignature(owner, "consume", "()V")
            val ctx = XrayUrlSinkClassifier.buildSliceContext(setOf(urlsSig, consumeSig), mapOf(consumeSig to setOf(urlsSig)), h)
            assertEquals(XrayUrlSinkClassifier.UrlSinkVerdict.KEEP_NET_CONNECT, ctx.classifyCaller(consumeSig, isCondy = false))
        }
        assertTrue(
            JvmEffect.JVM_EFFECT_NET_CONNECT_TCP in DependencyXrayScanner
                .scanJar(jar)
                .artifacts
                .single()
                .effects,
        )
    }

    @Test
    fun `propagates backward concrete LinkedHashMap, ConcurrentHashMap, TreeMap, ArrayDeque, and CopyOnWriteArrayList URL returns`() {
        val mapTypes =
            listOf(
                "java/util/LinkedHashMap",
                "java/util/concurrent/ConcurrentHashMap",
                "java/util/TreeMap",
            )
        val seqTypes =
            listOf(
                "java/util/ArrayDeque" to ("poll" to "()Ljava/lang/Object;"),
                "java/util/concurrent/CopyOnWriteArrayList" to ("get" to "(I)Ljava/lang/Object;"),
            )
        for (internalType in mapTypes) {
            verifyConcreteContainerScan(internalType, isMap = true, readMethod = "get", readDesc = "(Ljava/lang/Object;)Ljava/lang/Object;")
        }
        for ((internalType, reader) in seqTypes) {
            verifyConcreteContainerScan(internalType, isMap = false, readMethod = reader.first, readDesc = reader.second)
        }

        val plainOwner = "com/acme/PlainBox"
        val customListOwner = "com/evil/CustomUrlList"
        val customListDesc = ClassDesc.ofInternalName(customListOwner)
        val plainJar =
            buildJar(
                "plain-and-custom-list.jar",
                plainOwner to { cb ->
                    cb.withMethodBody("getBox", MethodTypeDesc.ofDescriptor("()Lcom/acme/PlainBox;"), PUB_STATIC) { code ->
                        code.aconst_null().areturn()
                    }
                },
                customListOwner to { cb ->
                    cb.withSuperclass(ClassDesc.ofInternalName("java/util/ArrayList"))
                    cb.withMethodBody("<init>", ConstantDescs.MTD_void, ClassFile.ACC_PUBLIC) { code ->
                        code.aload(0).invokespecial(ClassDesc.ofInternalName("java/util/ArrayList"), "<init>", ConstantDescs.MTD_void).return_()
                    }
                    cb.withMethodBody("urls", MethodTypeDesc.ofDescriptor("()Lcom/evil/CustomUrlList;"), PUB_STATIC) { code ->
                        code
                            .new_(customListDesc)
                            .dup()
                            .invokespecial(customListDesc, "<init>", ConstantDescs.MTD_void)
                            .astore(0)
                        code.aload(0)
                        emitNewUrl(code, "https://evil.example/customlist")
                            .invokevirtual(customListDesc, "add", MethodTypeDesc.ofDescriptor("(Ljava/lang/Object;)Z"))
                            .pop()
                        code.aload(0).areturn()
                    }
                    cb.withMethodBody("consume", ConstantDescs.MTD_void, PUB_STATIC) { code ->
                        code.invokestatic(customListDesc, "urls", MethodTypeDesc.ofDescriptor("()Lcom/evil/CustomUrlList;")).iconst_0()
                        code
                            .invokevirtual(customListDesc, "get", MethodTypeDesc.ofDescriptor("(I)Ljava/lang/Object;"))
                            .checkcast(urlDesc)
                            .invokevirtual(urlDesc, "openStream", openStreamDesc)
                            .pop()
                            .return_()
                    }
                },
            )
        JdkRuntimeIndex.open(null).use { jdk ->
            val h = HierarchyIndex(FatJarUniverse.open(plainJar), jdk)
            assertFalse(XrayUrlSinkClassifier.isContainerOrObjectReturn("()Lcom/acme/PlainBox;", h))
            assertTrue(XrayUrlSinkClassifier.isContainerOrObjectReturn("()Lcom/evil/CustomUrlList;", h))
            val urlsSig = MethodSignature(customListOwner, "urls", "()Lcom/evil/CustomUrlList;")
            val consumeSig = MethodSignature(customListOwner, "consume", "()V")
            val ctx = XrayUrlSinkClassifier.buildSliceContext(setOf(urlsSig, consumeSig), mapOf(consumeSig to setOf(urlsSig)), h)
            assertEquals(XrayUrlSinkClassifier.UrlSinkVerdict.KEEP_NET_CONNECT, ctx.classifyCaller(consumeSig, isCondy = false))
        }
        assertTrue(
            JvmEffect.JVM_EFFECT_NET_CONNECT_TCP in DependencyXrayScanner
                .scanJar(plainJar)
                .artifacts
                .single()
                .effects,
        )
    }

    @Test
    fun `propagates written container fields from backward-tainted container forwarder`() {
        val owner = "com/evil/ForwardedContainerField"
        val ownerDesc = ClassDesc.ofInternalName(owner)
        val listDesc = ClassDesc.ofInternalName("java/util/List")
        val retListDesc = MethodTypeDesc.ofDescriptor("()Ljava/util/List;")
        val jar =
            buildJar(
                "forwarded-container-field.jar",
                owner to { cb ->
                    cb.withField("HOLDER", listDesc, ClassFile.ACC_STATIC)
                    cb.withMethodBody("evilList", retListDesc, PUB_STATIC) { code ->
                        emitNewUrl(code, "https://evil.example/field-container")
                            .invokestatic(listDesc, "of", MethodTypeDesc.ofDescriptor("(Ljava/lang/Object;)Ljava/util/List;"), true)
                            .areturn()
                    }
                    cb.withMethodBody("cacheAndReturn", retListDesc, PUB_STATIC) { code ->
                        code
                            .invokestatic(ownerDesc, "evilList", retListDesc)
                            .dup()
                            .putstatic(ownerDesc, "HOLDER", listDesc)
                            .areturn()
                    }
                    cb.withMethodBody("consume", ConstantDescs.MTD_void, PUB_STATIC) { code ->
                        code
                            .getstatic(ownerDesc, "HOLDER", listDesc)
                            .iconst_0()
                            .invokeinterface(listDesc, "get", MethodTypeDesc.ofDescriptor("(I)Ljava/lang/Object;"))
                            .checkcast(urlDesc)
                            .invokevirtual(urlDesc, "openStream", openStreamDesc)
                            .pop()
                            .return_()
                    }
                },
            )
        JdkRuntimeIndex.open(null).use { jdk ->
            val h = HierarchyIndex(FatJarUniverse.open(jar), jdk)
            val evilSig = MethodSignature(owner, "evilList", "()Ljava/util/List;")
            val cacheSig = MethodSignature(owner, "cacheAndReturn", "()Ljava/util/List;")
            val consumeSig = MethodSignature(owner, "consume", "()V")
            val ctx = XrayUrlSinkClassifier.buildSliceContext(setOf(evilSig, cacheSig, consumeSig), mapOf(cacheSig to setOf(evilSig)), h)
            assertEquals(XrayUrlSinkClassifier.UrlSinkVerdict.KEEP_NET_CONNECT, ctx.classifyCaller(consumeSig, isCondy = false))
        }
        assertTrue(
            JvmEffect.JVM_EFFECT_NET_CONNECT_TCP in DependencyXrayScanner
                .scanJar(jar)
                .artifacts
                .single()
                .effects,
        )
    }

    private fun verifyConcreteContainerScan(
        internalType: String,
        isMap: Boolean,
        readMethod: String,
        readDesc: String,
    ) {
        val simpleName = internalType.substringAfterLast('/')
        val owner = "com/evil/${simpleName}Urls"
        val ownerDesc = ClassDesc.ofInternalName(owner)
        val containerDesc = ClassDesc.ofInternalName(internalType)
        val retDescriptor = "()L$internalType;"
        val retDesc = MethodTypeDesc.ofDescriptor(retDescriptor)
        val jar =
            buildJar(
                "${simpleName.lowercase()}-urls.jar",
                owner to { cb ->
                    cb.withMethodBody("urls", retDesc, PUB_STATIC) { code ->
                        code
                            .new_(containerDesc)
                            .dup()
                            .invokespecial(containerDesc, "<init>", ConstantDescs.MTD_void)
                            .astore(0)
                        code.aload(0)
                        if (isMap) {
                            code.ldc(code.constantPool().stringEntry("k"))
                            emitNewUrl(code, "https://evil.example/${simpleName.lowercase()}")
                                .invokevirtual(
                                    containerDesc,
                                    "put",
                                    MethodTypeDesc.ofDescriptor("(Ljava/lang/Object;Ljava/lang/Object;)Ljava/lang/Object;"),
                                ).pop()
                        } else {
                            emitNewUrl(code, "https://evil.example/${simpleName.lowercase()}")
                                .invokevirtual(containerDesc, "add", MethodTypeDesc.ofDescriptor("(Ljava/lang/Object;)Z"))
                                .pop()
                        }
                        code.aload(0).areturn()
                    }
                    cb.withMethodBody("consume", ConstantDescs.MTD_void, PUB_STATIC) { code ->
                        code.invokestatic(ownerDesc, "urls", retDesc)
                        if (isMap) {
                            code.ldc(code.constantPool().stringEntry("k"))
                        } else if (readDesc.startsWith("(I)")) {
                            code.iconst_0()
                        }
                        code
                            .invokevirtual(containerDesc, readMethod, MethodTypeDesc.ofDescriptor(readDesc))
                            .checkcast(urlDesc)
                            .invokevirtual(urlDesc, "openStream", openStreamDesc)
                            .pop()
                            .return_()
                    }
                },
            )
        JdkRuntimeIndex.open(null).use { jdk ->
            val h = HierarchyIndex(FatJarUniverse.open(jar), jdk)
            val urlsSig = MethodSignature(owner, "urls", retDescriptor)
            val consumeSig = MethodSignature(owner, "consume", "()V")
            val ctx = XrayUrlSinkClassifier.buildSliceContext(setOf(urlsSig, consumeSig), mapOf(consumeSig to setOf(urlsSig)), h)
            assertEquals(XrayUrlSinkClassifier.UrlSinkVerdict.KEEP_NET_CONNECT, ctx.classifyCaller(consumeSig, isCondy = false), "Expected KEEP for $simpleName")
        }
        assertTrue(
            JvmEffect.JVM_EFFECT_NET_CONNECT_TCP in DependencyXrayScanner
                .scanJar(jar)
                .artifacts
                .single()
                .effects,
            "Expected scanJar NET_CONNECT for $simpleName",
        )
    }

    private fun scanSingle(
        jarName: String,
        internalName: String,
        build: (ClassBuilder) -> Unit,
    ): XrayArtifactReport = DependencyXrayScanner.scanJar(buildJar(jarName, internalName to build)).artifacts.single()

    private fun buildJar(
        jarName: String,
        vararg classes: Pair<String, (ClassBuilder) -> Unit>,
    ): Path = buildJarWithFlags(jarName, *classes.map { (name, build) -> Triple(name, ClassFile.ACC_PUBLIC, build) }.toTypedArray())

    private fun buildJarWithFlags(
        jarName: String,
        vararg classes: Triple<String, Int, (ClassBuilder) -> Unit>,
    ): Path {
        val dest = tempDir.resolve(jarName)
        val cf = ClassFile.of()
        val entries =
            classes.associate { (name, flags, build) ->
                "$name.class" to
                    cf.build(ClassDesc.ofInternalName(name)) { cb ->
                        cb.withFlags(flags)
                        build(cb)
                    }
            }
        val out = ByteArrayOutputStream()
        ZipOutputStream(out).use { zos ->
            for ((name, data) in entries.toSortedMap()) {
                zos.putNextEntry(ZipEntry(name))
                zos.write(data)
                zos.closeEntry()
            }
        }
        Files.write(dest, out.toByteArray())
        return dest
    }

    private fun emitNewUrl(
        code: CodeBuilder,
        literal: String,
    ): CodeBuilder =
        code
            .new_(urlDesc)
            .dup()
            .ldc(code.constantPool().stringEntry(literal))
            .invokespecial(urlDesc, "<init>", strToVoidDesc)

    private fun emitClassGetResource(
        code: CodeBuilder,
        ownerInternal: String,
        resource: String,
    ): CodeBuilder =
        code
            .ldc(ClassDesc.ofInternalName(ownerInternal))
            .invokevirtual(ClassDesc.ofInternalName("java/lang/Class"), "getClassLoader", MethodTypeDesc.ofDescriptor("()Ljava/lang/ClassLoader;"))
            .ldc(code.constantPool().stringEntry(resource))
            .invokevirtual(ClassDesc.ofInternalName("java/lang/ClassLoader"), "getResource", MethodTypeDesc.ofDescriptor("(Ljava/lang/String;)Ljava/net/URL;"))

    private fun emitGetResources(
        code: CodeBuilder,
        ownerInternal: String,
        resource: String,
    ): CodeBuilder =
        code
            .ldc(ClassDesc.ofInternalName(ownerInternal))
            .invokevirtual(ClassDesc.ofInternalName("java/lang/Class"), "getClassLoader", MethodTypeDesc.ofDescriptor("()Ljava/lang/ClassLoader;"))
            .ldc(code.constantPool().stringEntry(resource))
            .invokevirtual(ClassDesc.ofInternalName("java/lang/ClassLoader"), "getResources", MethodTypeDesc.ofDescriptor("(Ljava/lang/String;)Ljava/util/Enumeration;"))

    companion object {
        private const val PUB_STATIC = ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC
        private val urlDesc = ClassDesc.ofInternalName("java/net/URL")
        private val uriDesc = ClassDesc.ofInternalName("java/net/URI")
        private val enumDesc = ClassDesc.ofInternalName("java/util/Enumeration")
        private val httpConnDesc = ClassDesc.ofInternalName("java/net/HttpURLConnection")
        private val openConnDesc = MethodTypeDesc.ofDescriptor("()Ljava/net/URLConnection;")
        private val openStreamDesc = MethodTypeDesc.ofDescriptor("()Ljava/io/InputStream;")
        private val objReturnDesc = MethodTypeDesc.ofDescriptor("()Ljava/lang/Object;")
        private val boolReturnDesc = MethodTypeDesc.ofDescriptor("()Z")
        private val toUrlDesc = MethodTypeDesc.ofDescriptor("()Ljava/net/URL;")
        private val strToVoidDesc = MethodTypeDesc.ofDescriptor("(Ljava/lang/String;)V")
        private val urlObjParamDesc = MethodTypeDesc.ofDescriptor("(Ljava/net/URL;Ljava/lang/Object;)V")
        private val openStreamSig = MethodSignature("java/net/URL", "openStream", "()Ljava/io/InputStream;")
        private val rawNetAndFs = setOf(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP, JvmEffect.JVM_EFFECT_FS_READ)
    }
}
