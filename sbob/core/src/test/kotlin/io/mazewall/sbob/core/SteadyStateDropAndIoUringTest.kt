package io.mazewall.sbob.core

import io.mazewall.sbob.schema.JvmEffect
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
}
