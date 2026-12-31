package dev.mazewall.sbob.core

import dev.mazewall.sbob.schema.JvmEffect
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.lang.constant.ClassDesc
import java.lang.constant.MethodTypeDesc
import java.nio.file.Path

class SteadyStateDropAndIoUringTest {
    @Test
    fun `drops startup bind native load and scratch write in steady state while retaining Epoll NET_ACCEPT`(
        @TempDir tmp: Path,
    ) {
        val jar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("netty-epoll.jar")) {
                libClass("netty-transport-native-epoll.jar", "io/netty/channel/epoll/Epoll")
                libClass("netty-transport-native-epoll.jar", "io/netty/channel/epoll/EpollIoHandler") { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "process", "()V") { code ->
                        code.return_()
                    }
                }
                rawEntry("META-INF/native/libnetty_transport_native_epoll_x86_64.so", "ELF".encodeToByteArray())
                appClass(SyntheticSpringJarBuilder.DEFAULT_START_CLASS) { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "main", "([Ljava/lang/String;)V") { code ->
                        code.new_(ClassDesc.ofInternalName("io/netty/channel/epoll/Epoll"))
                        code.dup()
                        code.invokespecial(
                            ClassDesc.ofInternalName("io/netty/channel/epoll/Epoll"),
                            "<init>",
                            MethodTypeDesc.ofDescriptor("()V"),
                        )
                        code.pop()
                        code.new_(ClassDesc.ofInternalName("io/netty/channel/epoll/EpollIoHandler"))
                        code.dup()
                        code.invokespecial(
                            ClassDesc.ofInternalName("io/netty/channel/epoll/EpollIoHandler"),
                            "<init>",
                            MethodTypeDesc.ofDescriptor("()V"),
                        )
                        code.pop()
                        code.return_()
                    }
                }
            }

        val res = SbobGenerator.analyze(FatJarUniverse.open(jar))
        val effects = res.jvmProfile.processEffects
        assertTrue(JvmEffect.JVM_EFFECT_NET_ACCEPT in effects.required)
        assertTrue(JvmEffect.JVM_EFFECT_NET_BIND_LISTEN in effects.steadyStatePostStartupDrop)
        assertTrue(JvmEffect.JVM_EFFECT_NATIVE_LIB_LOAD in effects.steadyStatePostStartupDrop)
        assertTrue(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE in effects.steadyStatePostStartupDrop)
        assertFalse(JvmEffect.JVM_EFFECT_NET_ACCEPT in effects.steadyStatePostStartupDrop)
        assertTrue("io/netty/channel/epoll/Epoll" in res.jvmProfile.classUniverse.phase0PreInitClasses)
        assertTrue("io_uring_setup" in checkNotNull(res.baseProfile.spec.subtract).syscalls)
        assertTrue(res.jvmProfile.nativeLibraries.startupScratchUnpack)
    }

    @Test
    fun `admits JVM_EFFECT_IO_URING and preserves io_uring syscalls when Netty 4_2 IoUringIoHandler is reachable`(
        @TempDir tmp: Path,
    ) {
        val jar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("netty-iouring.jar")) {
                libClass("netty-transport-native-io_uring.jar", "io/netty/channel/uring/IoUring")
                libClass("netty-transport-native-io_uring.jar", "io/netty/channel/uring/IoUringIoHandler")
                appClass(SyntheticSpringJarBuilder.DEFAULT_START_CLASS) { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "main", "([Ljava/lang/String;)V") { code ->
                        code.new_(ClassDesc.ofInternalName("io/netty/channel/uring/IoUringIoHandler"))
                        code.dup()
                        code.invokespecial(
                            ClassDesc.ofInternalName("io/netty/channel/uring/IoUringIoHandler"),
                            "<init>",
                            MethodTypeDesc.ofDescriptor("()V"),
                        )
                        code.pop()
                        code.return_()
                    }
                }
            }

        val res = SbobGenerator.analyze(FatJarUniverse.open(jar))
        assertTrue(JvmEffect.JVM_EFFECT_IO_URING in res.processEffects)
        assertTrue("io/netty/channel/uring/IoUring" in res.jvmProfile.classUniverse.phase0PreInitClasses)
        assertFalse("io_uring_setup" in checkNotNull(res.baseProfile.spec.subtract).syscalls)
    }

    @Test
    fun `models Netty 4_2 QUIC and macOS DNS native methods without process exec or fs write`(
        @TempDir tmp: Path,
    ) {
        val nativeFlags =
            java.lang.classfile.ClassFile.ACC_PUBLIC or
                java.lang.classfile.ClassFile.ACC_STATIC or
                java.lang.classfile.ClassFile.ACC_NATIVE
        val jar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("netty-quic-macos-dns.jar")) {
                libClass("netty-codec-classes-quic.jar", "io/netty/handler/codec/quic/BoringSSL") { cb ->
                    cb.withMethod("SSLContext_new", MethodTypeDesc.ofDescriptor("()J"), nativeFlags) { }
                }
                libClass(
                    "netty-resolver-dns-classes-macos.jar",
                    "io/netty/resolver/dns/macos/MacOSDnsServerAddressStreamProvider",
                ) { cb ->
                    cb.withMethod("resolvers", MethodTypeDesc.ofDescriptor("()[Ljava/lang/Object;"), nativeFlags) { }
                }
                appClass(SyntheticSpringJarBuilder.DEFAULT_START_CLASS) { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "main", "([Ljava/lang/String;)V") { code ->
                        code.invokestatic(
                            ClassDesc.ofInternalName("io/netty/handler/codec/quic/BoringSSL"),
                            "SSLContext_new",
                            MethodTypeDesc.ofDescriptor("()J"),
                        )
                        code.pop2()
                        code.invokestatic(
                            ClassDesc.ofInternalName("io/netty/resolver/dns/macos/MacOSDnsServerAddressStreamProvider"),
                            "resolvers",
                            MethodTypeDesc.ofDescriptor("()[Ljava/lang/Object;"),
                        )
                        code.pop()
                        code.return_()
                    }
                }
            }

        val res = SbobGenerator.analyze(FatJarUniverse.open(jar))
        val effects = res.jvmProfile.processEffects
        assertTrue(JvmEffect.JVM_EFFECT_FS_READ in effects.required)
        assertTrue(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP in effects.required)
        assertTrue(JvmEffect.JVM_EFFECT_NET_DATAGRAM in effects.required)
        assertTrue(JvmEffect.JVM_EFFECT_NET_BIND_LISTEN in effects.steadyStatePostStartupDrop)
        assertTrue(JvmEffect.JVM_EFFECT_NATIVE_LIB_LOAD in effects.steadyStatePostStartupDrop)
        assertTrue(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE in effects.steadyStatePostStartupDrop)
        assertFalse(JvmEffect.JVM_EFFECT_PROCESS_EXEC in effects.required)
    }

    @Test
    fun `models Netty 4_2 CleanerJava24Linker FFM downcallHandle without adding OS effects`(
        @TempDir tmp: Path,
    ) {
        val jar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("netty-cleaner-ffm.jar")) {
                libClass("netty-common.jar", "io/netty/util/internal/CleanerJava24Linker\$Holder") { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(
                        cb,
                        "<clinit>",
                        "()V",
                        flags = java.lang.classfile.ClassFile.ACC_STATIC,
                    ) { code ->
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
                appClass(SyntheticSpringJarBuilder.DEFAULT_START_CLASS) { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "main", "([Ljava/lang/String;)V") { code ->
                        code.new_(ClassDesc.ofInternalName("io/netty/util/internal/CleanerJava24Linker\$Holder"))
                        code.dup()
                        code.invokespecial(
                            ClassDesc.ofInternalName("io/netty/util/internal/CleanerJava24Linker\$Holder"),
                            "<init>",
                            MethodTypeDesc.ofDescriptor("()V"),
                        )
                        code.pop()
                        code.return_()
                    }
                }
            }

        val res = SbobGenerator.analyze(FatJarUniverse.open(jar))
        val effects = res.jvmProfile.processEffects
        assertFalse(JvmEffect.JVM_EFFECT_PROCESS_EXEC in effects.required)
        assertFalse(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE in effects.required)
        assertFalse(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP in effects.required)
        assertFalse(JvmEffect.JVM_EFFECT_FFI_DOWNCALL in effects.required)
        assertTrue(
            res.jvmProfile.audit.appliedWaivers
                .isEmpty(),
        )
    }

    @Test
    fun `ignores absent IoUring Class_forName probe and drops NetUtil clinit PROCESS_EXEC in steady state`(
        @TempDir tmp: Path,
    ) {
        val jar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("netty-probe-and-netutil.jar")) {
                libClass("netty-common.jar", "io/netty/util/NetUtil") { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(
                        cb,
                        "<clinit>",
                        "()V",
                        flags = java.lang.classfile.ClassFile.ACC_STATIC,
                    ) { code ->
                        code.aconst_null()
                        code.invokevirtual(
                            ClassDesc.ofInternalName("java/lang/ProcessBuilder"),
                            "start",
                            MethodTypeDesc.ofDescriptor("()Ljava/lang/Process;"),
                        )
                        code.pop()
                        code.return_()
                    }
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "touch", "()V") { code ->
                        code.return_()
                    }
                }
                appClass("com/acme/orders/ProbeController") { cb ->
                    val scopeAnn = SyntheticSpringJarBuilder.annotation("dev/mazewall/sbob/annotations/SbobScope")
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "handle", "()V", invisibleAnnotations = listOf(scopeAnn)) { code ->
                        SyntheticSpringJarBuilder.ldcString(code, "io.netty.channel.uring.IoUring")
                        code.invokestatic(
                            ClassDesc.ofInternalName("java/lang/Class"),
                            "forName",
                            MethodTypeDesc.ofDescriptor("(Ljava/lang/String;)Ljava/lang/Class;"),
                        )
                        code.pop()
                        code.invokestatic(
                            ClassDesc.ofInternalName("io/netty/util/NetUtil"),
                            "touch",
                            MethodTypeDesc.ofDescriptor("()V"),
                        )
                        code.return_()
                    }
                }
            }

        val res = SbobGenerator.analyze(FatJarUniverse.open(jar))
        val effects = res.jvmProfile.processEffects
        assertFalse(JvmEffect.JVM_EFFECT_IO_URING in effects.required)
        assertFalse("io/netty/channel/uring/IoUring" in res.jvmProfile.classUniverse.phase0PreInitClasses)
        assertTrue("io/netty/util/NetUtil" in res.jvmProfile.classUniverse.phase0PreInitClasses)
        assertTrue(JvmEffect.JVM_EFFECT_PROCESS_EXEC in effects.steadyStatePostStartupDrop)
    }

    @Test
    fun `does not seed Netty SingleThreadIoEventLoop Runnable pump into Pass B`(
        @TempDir tmp: Path,
    ) {
        val jar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("netty-eventloop-passb.jar")) {
                libClass("netty-transport.jar", "io/netty/channel/SingleThreadIoEventLoop") { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(
                        cb,
                        "runTask",
                        "(Ljava/lang/Runnable;)V",
                        flags = java.lang.classfile.ClassFile.ACC_PUBLIC,
                    ) { code ->
                        code.aload(1)
                        code.invokeinterface(
                            ClassDesc.ofInternalName("java/lang/Runnable"),
                            "run",
                            MethodTypeDesc.ofDescriptor("()V"),
                        )
                        code.return_()
                    }
                }
                libClass("netty-transport-native-epoll.jar", "io/netty/channel/epoll/EpollIoHandler") { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "process", "()V") { code ->
                        code.return_()
                    }
                }
                appClass("com/acme/orders/StartupExecTask") { cb ->
                    cb.withInterfaceSymbols(ClassDesc.ofInternalName("java/lang/Runnable"))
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
                    SyntheticSpringJarBuilder.addVoidMethod(
                        cb,
                        "run",
                        "()V",
                        flags = java.lang.classfile.ClassFile.ACC_PUBLIC,
                    ) { code ->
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
                        code.new_(ClassDesc.ofInternalName("io/netty/channel/epoll/EpollIoHandler"))
                        code.dup()
                        code.invokespecial(
                            ClassDesc.ofInternalName("io/netty/channel/epoll/EpollIoHandler"),
                            "<init>",
                            MethodTypeDesc.ofDescriptor("()V"),
                        )
                        code.pop()
                        code.new_(ClassDesc.ofInternalName("com/acme/orders/StartupExecTask"))
                        code.dup()
                        code.invokespecial(
                            ClassDesc.ofInternalName("com/acme/orders/StartupExecTask"),
                            "<init>",
                            MethodTypeDesc.ofDescriptor("()V"),
                        )
                        code.invokestatic(
                            ClassDesc.ofInternalName("io/netty/channel/SingleThreadIoEventLoop"),
                            "runTask",
                            MethodTypeDesc.ofDescriptor("(Ljava/lang/Runnable;)V"),
                        )
                        code.return_()
                    }
                }
            }

        val steadyStateAdapter =
            SyntheticSpringJarBuilder.testAdapter(
                id = "steady-state-adapter",
                extractFn = { _, _ ->
                    FrameworkContribution(
                        entryClassInternal = SyntheticSpringJarBuilder.DEFAULT_START_CLASS,
                        steadyStateRootMethods = emptySet(),
                    )
                },
            )
        val res = SbobGenerator.analyze(FatJarUniverse.open(jar), GeneratorOptions(frameworkAdapters = listOf(steadyStateAdapter)))
        val effects = res.jvmProfile.processEffects
        assertTrue(JvmEffect.JVM_EFFECT_PROCESS_EXEC in effects.required)
        assertTrue(JvmEffect.JVM_EFFECT_PROCESS_EXEC in effects.steadyStatePostStartupDrop)
    }

    @Test
    fun `omits raw Netty Epoll Native from phase0PreInitClasses while retaining Epoll and NetUtil`(
        @TempDir tmp: Path,
    ) {
        val jar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("epoll-preinit.jar")) {
                libClass("netty-transport-native-epoll.jar", "io/netty/channel/epoll/Epoll")
                libClass("netty-transport-native-epoll.jar", "io/netty/channel/epoll/Native")
                libClass("netty-common.jar", "io/netty/util/NetUtil")
                appClass(SyntheticSpringJarBuilder.DEFAULT_START_CLASS) { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "main", "([Ljava/lang/String;)V") { code ->
                        for (cls in listOf("io/netty/channel/epoll/Epoll", "io/netty/channel/epoll/Native", "io/netty/util/NetUtil")) {
                            code.new_(ClassDesc.ofInternalName(cls))
                            code.dup()
                            code.invokespecial(ClassDesc.ofInternalName(cls), "<init>", MethodTypeDesc.ofDescriptor("()V"))
                            code.pop()
                        }
                        code.return_()
                    }
                }
            }
        val res = SbobGenerator.analyze(FatJarUniverse.open(jar))
        val preInit = res.jvmProfile.classUniverse.phase0PreInitClasses
        assertTrue("io/netty/channel/epoll/Epoll" in preInit)
        assertTrue("io/netty/util/NetUtil" in preInit)
        assertFalse("io/netty/channel/epoll/Native" in preInit)
    }

    @Test
    fun `enforces JNI provenance rejects libsecuring false match and includes io_uring upcalls`() {
        val catalog = dev.mazewall.sbob.core.internal.JniLibraryCatalog
        assertEquals("custom-jni", catalog.findMatchingCatalogId("META-INF/native/libsecuring.so"))
        assertEquals(
            "io.netty:netty-transport-native-io_uring:4.2",
            catalog.findMatchingCatalogId("META-INF/native/libnetty_transport_native_io_uring_x86_64.so"),
        )
        assertEquals(
            "io.netty:netty-transport-native-epoll:4.2",
            catalog.findMatchingCatalogId("META-INF/native/libnetty_transport_native_epoll_x86_64.so"),
        )
        val ioUring = catalog.builtinModels.single { it.catalogId == "io.netty:netty-transport-native-io_uring:4.2" }
        assertTrue(ioUring.jniUpcallTargets.isNotEmpty())

        // Reject appClasses and wrong JAR families for built-in JNI and FFI models
        val epollClass = "io/netty/channel/epoll/Native"
        val cleanerHolder = "io/netty/util/internal/CleanerJava24Linker\$Holder#<clinit>()V"
        assertTrue(catalog.findBuiltinForClass(epollClass, appClasses = setOf(epollClass)) == null)
        assertTrue(catalog.findBuiltinForClass(epollClass, classToLibraryJar = mapOf(epollClass to "evil-spoof.jar")) == null)
        assertTrue(catalog.findBuiltinForClass(epollClass, classToLibraryJar = mapOf(epollClass to "netty-transport-native-epoll-4.2.jar")) != null)
        assertTrue(catalog.findBuiltinFfi(cleanerHolder, appClasses = setOf("io/netty/util/internal/CleanerJava24Linker\$Holder")) == null)
        assertTrue(
            catalog.findBuiltinFfi(
                cleanerHolder,
                classToLibraryJar = mapOf("io/netty/util/internal/CleanerJava24Linker\$Holder" to "evil-spoof.jar"),
            ) == null,
        )
        assertTrue(
            catalog.findBuiltinFfi(
                cleanerHolder,
                classToLibraryJar = mapOf("io/netty/util/internal/CleanerJava24Linker\$Holder" to "netty-common-4.2.20.Final.jar"),
            ) != null,
        )
        // Older Tomcat APR classes outside Tomcat 11 allowlist must not auto-match
        assertTrue(catalog.findBuiltinForClass("org/apache/tomcat/jni/Proc") == null)
        assertTrue(
            catalog.findBuiltinForClass(
                "org/apache/tomcat/jni/Library",
                classToLibraryJar = mapOf("org/apache/tomcat/jni/Library" to "tomcat-embed-core-11.0.0.jar"),
            ) != null,
        )
        assertTrue(
            catalog.findBuiltinForClass(
                "org/apache/tomcat/jni/Pool",
                classToLibraryJar = mapOf("org/apache/tomcat/jni/Pool" to "tomcat-embed-core-11.0.30.jar"),
            ) != null,
        )
    }
}
