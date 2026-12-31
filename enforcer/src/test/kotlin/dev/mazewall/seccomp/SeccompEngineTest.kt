package dev.mazewall.seccomp

import dev.mazewall.enforcer.api.*
import dev.mazewall.enforcer.api.CompiledSandbox
import dev.mazewall.enforcer.api.Policy
import dev.mazewall.enforcer.api.compile
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.lifecycle.*
import dev.mazewall.platform.process.*
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.syscall.*
import org.junit.jupiter.api.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

class SeccompEngineTest {
    @Test
    fun `default installOnProcess throws UnsupportedOperationException`() {
        val dummyEngine = object : SeccompEngine<EngineState> {
            override val state: EngineState
                get() = object : EngineState.Unprivileged {}

            override fun install(policy: CompiledSandbox<*>): SeccompEngine<EngineState.Loaded> = error("not used in default installOnProcess test")

            override val isSupported: Boolean
                get() = true
        }

        val emptyPolicy = ProcessPolicyBuilder.denyList().denyExecutableMappings().build()
        val arch = dev.mazewall.platform.syscall.Arch
            .current()
        val compiledSandbox = emptyPolicy.definition.compile(arch)

        val exception = assertFailsWith<UnsupportedOperationException> {
            dummyEngine.installOnProcess(compiledSandbox)
        }

        assertEquals("Global process containment is not supported by this engine.", exception.message)
    }

    @Test
    fun `TSYNC failure text does not blame sibling no_new_privs`() {
        val eacces = PureJavaBpfEngine.tsyncFailureDetail(13, null)
        assertTrue(eacces.contains("calling thread"))
        assertTrue(eacces.contains("divergent"))
        assertTrue(eacces.contains("do not each need no_new_privs"))
        val tid = PureJavaBpfEngine.tsyncFailureDetail(null, 42L)
        assertTrue(tid.contains("tid=42"))
    }
}
