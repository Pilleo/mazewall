package dev.mazewall.seccomp

import dev.mazewall.enforcer.api.*
import dev.mazewall.enforcer.api.Policy
import dev.mazewall.enforcer.api.compile
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.lifecycle.*
import dev.mazewall.platform.process.*
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.syscall.*
import dev.mazewall.platform.syscall.Arch
import org.junit.jupiter.api.Test
import java.util.concurrent.Executors
import kotlin.test.assertFailsWith

class PureJavaBpfEngineBypassTest {
    @Test
    fun `direct state machine calls throw IllegalStateException from virtual thread`() {
        val virtualThreadExecutor = Executors.newVirtualThreadPerTaskExecutor()

        virtualThreadExecutor
            .submit {
            val built = SeccompInstallationState.FilterBuilt(dev.mazewall.ffi.memory.ManagedSegment.NULL)
            assertFailsWith<IllegalStateException> {
                built.lockPrivileges()
            }
        }.get()
    }

    @Test
    fun `PureJavaBpfEngine install still throws IllegalStateException from virtual thread`() {
        val policy = ProcessPolicyBuilder
            .denyList()
            .blockNetwork()
            .blockProcessCreation()
            .build()
            .definition
            .compile(Arch.current())
        val virtualThreadExecutor = Executors.newVirtualThreadPerTaskExecutor()

        virtualThreadExecutor
            .submit {
            assertFailsWith<IllegalStateException> {
                PureJavaBpfEngine.install(policy)
            }
        }.get()
    }
}
