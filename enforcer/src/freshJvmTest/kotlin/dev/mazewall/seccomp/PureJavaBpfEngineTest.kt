package dev.mazewall.seccomp

import dev.mazewall.enforcer.api.*
import dev.mazewall.enforcer.api.BaseIntegrationTest
import dev.mazewall.enforcer.api.CompiledSandbox
import dev.mazewall.enforcer.api.ContainmentViolationDetector
import dev.mazewall.enforcer.api.EnabledIfLinuxAndSupported
import dev.mazewall.enforcer.api.NeedsFreshJvm
import dev.mazewall.enforcer.api.Policy
import dev.mazewall.enforcer.api.compile
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.lifecycle.*
import dev.mazewall.platform.process.*
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.syscall.*
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.Syscall
import org.junit.jupiter.api.Test
import java.util.concurrent.Executors
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

@NeedsFreshJvm
class PureJavaBpfEngineTest : BaseIntegrationTest() {
    @Test
    @EnabledIfLinuxAndSupported
    fun `test PureJavaBpfEngine blocks execve`() {
        val executor = Executors.newSingleThreadExecutor()
        try {
            val result =
                executor
                    .submit<Boolean> {
                        // We allow mmap exec because on cold CI JVM, ProcessBuilder.start()
                        // might trigger JIT compilation which requires executable memory.
                        val policy = ProcessPolicyBuilder
                            .denyList()
                            .base(ProcessPolicyBuilder.denyList().blockProcessCreation().build())
                            .allowMmapExec()
                            .build()
                        PureJavaBpfEngine.install(policy.definition.compile(Arch.current()))
                        try {
                            ProcessBuilder("echo", "hello").start()
                            false
                        } catch (e: java.io.IOException) {
                            ContainmentViolationDetector.diagnose(e) != null
                        }
                    }.get()
            assertTrue(result == true, "execve should have been blocked by PureJavaBpfEngine")
        } finally {
            executor.shutdown()
        }
    }

    @Test
    @EnabledIfLinuxAndSupported
    fun `test PureJavaBpfEngine isSupported`() {
        assertTrue(PureJavaBpfEngine.isSupported, "PureJavaBpfEngine should be supported on Linux")
    }

    @Test
    @EnabledIfLinuxAndSupported
    fun `test PureJavaBpfEngine with large policy`() {
        val safeSyscalls =
            listOf(
                Syscall.EXECVE,
                Syscall.EXECVEAT,
                Syscall.FORK,
                Syscall.VFORK,
                Syscall.CONNECT,
                Syscall.SOCKET,
                Syscall.BIND,
                Syscall.LISTEN,
                Syscall.ACCEPT,
                Syscall.ACCEPT4,
                Syscall.SENDTO,
                Syscall.SENDMSG,
                Syscall.MEMFD_CREATE,
                Syscall.IO_URING_SETUP,
                Syscall.BPF,
                Syscall.PTRACE,
                Syscall.PROCESS_VM_WRITEV,
                Syscall.PROCESS_VM_READV,
                Syscall.USERFAULTFD,
                Syscall.UNSHARE,
                Syscall.SETNS,
            )
        val builder = ProcessPolicyBuilder.denyList()
        // Block a reasonable number of safe syscalls to exercise BPF generation
        safeSyscalls.take(20).forEach { builder.block(it) }
        val policy = builder.build()

        val executor = Executors.newSingleThreadExecutor()
        try {
            executor
                .submit {
                    PureJavaBpfEngine.install(policy.definition.compile(Arch.current()))
                }.get()
        } finally {
            executor.shutdown()
        }
    }

    @Test
    fun `test SeccompEngine default implementation`() {
        val engine =
            object : SeccompEngine<EngineState> {
                override val state: EngineState = object : EngineState.Unprivileged {}
                override val isSupported: Boolean = true

                override fun install(policy: CompiledSandbox<*>): SeccompEngine<EngineState.Loaded> {
                    return this as SeccompEngine<EngineState.Loaded>
                }
            }
        // Should throw UnsupportedOperationException as per default impl
        assertFailsWith<UnsupportedOperationException> {
            engine.installOnProcess(
                ProcessPolicyBuilder
                .denyList()
                .blockNetwork()
                .blockProcessCreation()
                .build()
                .definition
                .compile(Arch.current()),
            )
        }
    }

    @Test
    @EnabledIfLinuxAndSupported
    fun `test PureJavaBpfEngine exposes verified state on successful installation`() {
        val executor = Executors.newSingleThreadExecutor()
        try {
            val state = executor
                .submit<EngineState> {
                // We allow mmap exec because on cold CI JVM, any activity here
                // might trigger JIT compilation which requires executable memory.
                val policy = ProcessPolicyBuilder
                    .denyList()
                    .base(
                        ProcessPolicyBuilder
                        .denyList()
                        .blockNetwork()
                        .blockProcessCreation()
                        .build(),
                    ).allowMmapExec()
                    .build()
                PureJavaBpfEngine.install(policy.definition.compile(Arch.current()))
                PureJavaBpfEngine.state
            }.get()
            assertTrue(state is EngineState.Loaded, "Expected EngineState.Loaded, got $state")
        } finally {
            executor.shutdown()
        }
    }
}
