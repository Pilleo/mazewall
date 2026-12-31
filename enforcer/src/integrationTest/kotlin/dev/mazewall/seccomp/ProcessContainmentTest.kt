package dev.mazewall.seccomp

import dev.mazewall.enforcer.api.*
import dev.mazewall.enforcer.api.BaseIntegrationTest
import dev.mazewall.enforcer.api.ContainedExecutors
import dev.mazewall.enforcer.api.EnabledIfLinuxAndSupported
import dev.mazewall.enforcer.api.IsolatedProcessTester
import dev.mazewall.enforcer.api.Platform
import dev.mazewall.enforcer.api.Policy
import dev.mazewall.enforcer.api.PolicyScope
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.lifecycle.*
import dev.mazewall.platform.process.*
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.syscall.*
import dev.mazewall.platform.syscall.Syscall
import dev.mazewall.testing.ContainmentDenial
import org.junit.jupiter.api.Test
import java.io.IOException
import java.nio.channels.Selector
import java.util.concurrent.atomic.AtomicReference
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertSame

class ProcessContainmentTest : BaseIntegrationTest() {
    fun testProcessWide() {
        val safeGlobalPolicy =
            ProcessPolicyBuilder
                .denyList()
                .block(Syscall.EXECVE, Syscall.EXECVEAT, Syscall.IO_URING_SETUP, Syscall.IO_URING_ENTER)
                .allowMmapExec()
                .allowNonThreadClone()
                .build()

        ContainedExecutors.installOnProcess(safeGlobalPolicy)
        ContainmentDenial.requireDenied {
            ProcessBuilder("echo", "should-fail").start()
        }
    }

    fun testInheritance() {
        val policy =
            ProcessPolicyBuilder
                .denyList()
                .base(ProcessPolicyBuilder.denyList().blockProcessCreation().build())
                .allowMmapExec()
                .build()
        ContainedExecutors.installOnProcess(policy)

        verifyInheritedDenial {
            ProcessBuilder("echo", "should-fail").start()
        }
    }

    private fun verifyInheritedDenial(operation: () -> Unit) {
        val outcome = AtomicReference<Result<Unit>>()
        val thread = Thread {
            val result = runCatching { ContainmentDenial.requireDenied(operation = operation) }
            outcome.set(result)
        }
        thread.start()
        var interruption: InterruptedException? = null
        var restoreInterrupt = Thread.interrupted()
        try {
            // Native callers are bounded by the ORIGINAL IsolatedProcessTester process deadline.
            // Direct host callers have no disposable-process bound: their operation must retire
            // cooperatively (as the held-child control does). A join timeout alone cannot safely
            // retire an arbitrary live JVM thread, so do not escape it or invent another budget.
            while (thread.isAlive) {
                try {
                    thread.join()
                } catch (caught: InterruptedException) {
                    restoreInterrupt = true
                    if (interruption == null) interruption = caught
                }
            }
            val result = requireNotNull(outcome.get())
            val failure = result.exceptionOrNull()
            val exceptional = failure?.let { ContainmentDenial.prioritizedExceptional(it) }
            if (exceptional is Error) throw exceptional
            if (exceptional is InterruptedException) {
                restoreInterrupt = true
                throw exceptional
            }
            interruption?.let { throw it }
            result.getOrThrow()
        } finally {
            if (restoreInterrupt) Thread.currentThread().interrupt()
        }
    }

    fun testNioStability() {
        // Warm up NIO and Networking before installing the filter.
        Selector.open().close()
        try {
            java.net.Socket().connect(java.net.InetSocketAddress("127.0.0.1", 1), 1)
        } catch (e: IOException) {
            System.out.println("Warmup connection failed as expected: ${e.message}")
        }

        val noNetworkAllowJit = ProcessPolicyBuilder
            .denyList()
            .base(
                ProcessPolicyBuilder
                .denyList()
                .allowNonThreadClone()
                .blockNetwork()
                .build(),
            ).allowMmapExec()
            .build()
        ContainedExecutors.installOnProcess(noNetworkAllowJit)

        val selector = Selector.open()
        selector.close()

        ContainmentDenial.requireDenied {
            java.net.Socket().connect(java.net.InetSocketAddress("127.0.0.1", 80))
        }
    }

    fun testThreadDepth() {
        val safeSyscalls =
            listOf(
                Syscall.EXECVE,
                Syscall.EXECVEAT,
                Syscall.FORK,
                Syscall.VFORK,
                Syscall.MEMFD_SECRET,
                Syscall.CONNECT,
                Syscall.SOCKET,
                Syscall.BIND,
                Syscall.LISTEN,
                Syscall.ACCEPT,
                Syscall.ACCEPT4,
                Syscall.SENDTO,
                Syscall.SENDMSG,
                Syscall.MEMFD_CREATE,
                Syscall.BPF,
                Syscall.PTRACE,
                Syscall.PROCESS_VM_WRITEV,
                Syscall.PROCESS_VM_READV,
                Syscall.USERFAULTFD,
                Syscall.UNSHARE,
                Syscall.SETNS,
                Syscall.MOUNT,
                Syscall.UMOUNT2,
                Syscall.PIVOT_ROOT,
                Syscall.CHROOT,
                Syscall.INIT_MODULE,
                Syscall.FINIT_MODULE,
                Syscall.GETPID,
                Syscall.GETPPID,
                Syscall.GETUID,
                Syscall.GETEUID,
                Syscall.GETGID,
                Syscall.GETEGID,
                Syscall.GETTID,
                Syscall.GETCWD,
                Syscall.UMASK,
            )

        for (i in 0 until 32) {
            ContainedExecutors.installOnCurrentThread(
                ProcessPolicyBuilder
                    .denyList()
                    .block(safeSyscalls[i])
                    .allowMmapExec()
                    .allowNonThreadClone()
                    .build(),
            )
        }

        val installation = runCatching {
            ContainedExecutors.installOnCurrentThread(
                ProcessPolicyBuilder
                    .denyList()
                    .block(safeSyscalls[32])
                    .allowMmapExec()
                    .allowNonThreadClone()
                    .build(),
            )
        }
        val failure = installation.exceptionOrNull() ?: throw IllegalStateException("Should have failed")
        val depthFailure = failure as? IllegalStateException ?: throw failure
        check(requireNotNull(depthFailure.message).contains("32 seccomp filters"))
    }

    fun testHotspotJitSurvivesNoExecHotspot() {
        ContainedExecutors.installOnProcess(ProcessPolicyBuilder.denyList().blockProcessCreation().build())
        var acc = 0L
        repeat(80_000) { i ->
            acc += (i * 31L) xor i.toLong()
        }
        if (acc == Long.MIN_VALUE) {
            throw IllegalStateException("unreachable")
        }
        ContainmentDenial.requireDenied {
            ProcessBuilder("echo", "should-fail").start()
        }
    }

    @Test
    @EnabledIfLinuxAndSupported
    fun `process-wide NO_EXEC_HOTSPOT survives JIT work and still blocks exec`() {
        IsolatedProcessTester.runIsolatedMethod(this::class.java.name, "testHotspotJitSurvivesNoExecHotspot")
    }

    @Test
    @EnabledIfLinuxAndSupported
    fun `installOnProcess applies containment globally`() {
        IsolatedProcessTester.runIsolatedMethod(this::class.java.name, "testProcessWide")
    }

    @Test
    @EnabledIfLinuxAndSupported
    fun `subsequent threads inherit process-wide filter`() {
        IsolatedProcessTester.runIsolatedMethod(this::class.java.name, "testInheritance")
    }

    @Test
    @EnabledIfLinuxAndSupported
    fun `process-wide NO_NETWORK does not break NIO selector`() {
        IsolatedProcessTester.runIsolatedMethod(this::class.java.name, "testNioStability")
    }

    @Test
    @EnabledIfLinuxAndSupported
    fun `thread-local installation respects filter depth`() {
        IsolatedProcessTester.runIsolatedMethod(this::class.java.name, "testThreadDepth")
    }

    fun testLandlockSupportLimits() {
        val policyWithFs = WorkerPolicyBuilder
            .denyList()
            .allowMmapExec()
            .allowFsRead("/etc")
            .build()
        val failure = assertFailsWith<IllegalArgumentException> {
            @Suppress("UNCHECKED_CAST") // SUPPRESSION-RATIONALE: [type-erasure-proof] Intentionally casts WorkerPolicyBuilder output to verify runtime scope guard.
            ContainedExecutors.installOnProcess(policyWithFs as Policy<PolicyScope.ProcessWideSafe, Uncompiled>)
        }
        check(failure.message.orEmpty().contains("worker filesystem intent"))
    }

    @Test
    @EnabledIfLinuxAndSupported
    fun `installOnProcess rejects cast worker filesystem intent before Landlock`() {
        IsolatedProcessTester.runIsolatedMethod(this::class.java.name, "testLandlockSupportLimits")
    }
}
