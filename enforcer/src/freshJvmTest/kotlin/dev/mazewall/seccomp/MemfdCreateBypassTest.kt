package dev.mazewall.seccomp

import dev.mazewall.enforcer.api.*
import dev.mazewall.enforcer.api.BaseIntegrationTest
import dev.mazewall.enforcer.api.ContainedExecutors
import dev.mazewall.enforcer.api.EnabledIfLinuxAndSupported
import dev.mazewall.enforcer.api.NeedsFreshJvm
import dev.mazewall.enforcer.api.Policy
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.nativeScope
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.lifecycle.*
import dev.mazewall.platform.process.*
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.syscall.*
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.NativeArg
import dev.mazewall.platform.syscall.Syscall
import org.junit.jupiter.api.Test
import java.util.concurrent.Executors
import kotlin.test.assertTrue

@NeedsFreshJvm
class MemfdCreateBypassTest : BaseIntegrationTest() {
    @Test
    @EnabledIfLinuxAndSupported
    fun `NO_EXEC blocks memfd_create as of recent security update`() {
        val executor = Executors.newSingleThreadExecutor()
        try {
            executor
                .submit {
                    ContainedExecutors.installOnCurrentThread(ProcessPolicyBuilder.denyList().blockProcessCreation().build())

                    val arch = Arch.current()
                    // memfd_create IS blocked by NO_EXEC
                    val res =
                        nativeScope {
                            val name = allocateFrom("test_memfd")

LinuxNative.raw.syscall(
    arch[Syscall.MEMFD_CREATE].toLong(),
    NativeArg.MemoryArg(name),
    NativeArg.NullArg,
    NativeArg.NullArg,
)
                        }
                    assertTrue(res is LinuxNative.SyscallResult.Error && res.errno == NativeConstants.EPERM, "Expected EPERM, got $res")
                }.get()
        } finally {
            executor.shutdown()
        }
    }

    @Test
    @EnabledIfLinuxAndSupported
    fun `memfd_create is blocked when explicitly added to policy`() {
        val executor = Executors.newSingleThreadExecutor()
        try {
            executor
                .submit {
                    val combined =
                        ProcessPolicyBuilder
                            .denyList()
                            .block(Syscall.MEMFD_CREATE)
                            .build()

                    ContainedExecutors.installOnCurrentThread(combined)

                    val arch = Arch.current()
                    val res =
                        nativeScope {
                            val name = allocateFrom("test_memfd_blocked")

LinuxNative.raw.syscall(
    arch[Syscall.MEMFD_CREATE].toLong(),
    NativeArg.MemoryArg(name),
    NativeArg.NullArg,
    NativeArg.NullArg,
)
                        }
                    assertTrue(res is LinuxNative.SyscallResult.Error && res.errno == NativeConstants.EPERM, "Expected EPERM, got $res")
                }.get()
        } finally {
            executor.shutdown()
        }
    }
}
