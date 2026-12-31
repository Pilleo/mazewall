package dev.mazewall.seccomp

import dev.mazewall.*
import dev.mazewall.enforcer.api.*
import dev.mazewall.enforcer.api.ContainedExecutors
import dev.mazewall.enforcer.api.PartialInstallationException
import dev.mazewall.enforcer.api.StacktraceScopingPolicy
import dev.mazewall.enforcer.internal.supervisor.*
import dev.mazewall.enforcer.state.ContainmentStateRegistry
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.lifecycle.*
import dev.mazewall.platform.process.*
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.syscall.*
import org.junit.jupiter.api.Test
import java.util.concurrent.ExecutionException
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.*

@NeedsFreshJvm
class FailedSupervisorInstallationIntegrationTest : BaseIntegrationTest() {
    @Test
    @EnabledIfLinuxAndSupported
    fun `connection failure after native installation prevents same worker retry`() {
        assertFailedInstallationCannotRunTask(failConnection = true)
    }

    @Test
    @EnabledIfLinuxAndSupported
    fun `descriptor transfer failure after native installation prevents same worker retry`() {
        assertFailedInstallationCannotRunTask(failConnection = false)
    }

    private fun assertFailedInstallationCannotRunTask(failConnection: Boolean) {
        val manager = SupervisorDaemonManager.getInstance()
        manager.getOrSpawnSharedDaemon()
        val native = LinuxNative.snapshot()
        val failedCalls = AtomicInteger()
        LinuxNative.setEngine(object : NativeEngine by native {
            override val networking = object : NativeNetworking by native.networking {
                override fun connect(
                    sockfd: FileDescriptor<*, FdState.Open, FdOwnership>,
                    addr: ManagedSegment,
                    addrlen: Int,
                ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> =
                    if (failConnection) {
                        failedCalls.incrementAndGet()
                        LinuxNative.SyscallResult.Error(13, -1L)
                    } else {
                        native.networking.connect(sockfd, addr, addrlen)
                    }

                override fun sendmsg(
                    sockfd: FileDescriptor<*, FdState.Open, FdOwnership>,
                    msg: ManagedSegment,
                    flags: Int,
                ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                    failedCalls.incrementAndGet()
                    return LinuxNative.SyscallResult.Error(5, -1L)
                }
            }
        })
        val scoping = object : StacktraceScopingPolicy {
            override val handlers = mapOf<Syscall, (Int, List<Any>, List<StackTraceElement>) -> Boolean>(
                Syscall.CONNECT to { _, _, _ -> true },
            )
        }
        val executed = AtomicInteger()
        val policy = ProcessPolicyBuilder
            .denyList()
            .denyExecutableMappings()
            .allowMmapExec()
            .build()
        try {
            Executors.newSingleThreadExecutor().use { worker ->
                val initial = assertFailsWith<ExecutionException> {
                    worker
                        .submit {
                        ContainedExecutors.installOnCurrentThread(policy, scoping).use { receipt ->
                            receipt.requireInstalled()
                            executed.incrementAndGet()
                        }
                    }.get(10, TimeUnit.SECONDS)
                }
                assertTrue(assertIs<PartialInstallationException>(initial.cause, initial.stackTraceToString()).progress.seccompApplied, initial.stackTraceToString())
                assertEquals(1, worker.submit<Int> { ContainmentStateRegistry.threadState.filterDepth }.get(10, TimeUnit.SECONDS))
                assertTrue(failedCalls.get() > 0)
                val setupCalls = failedCalls.get()
                val retry = assertFailsWith<ExecutionException> {
                    worker
                        .submit {
                        ContainedExecutors.installOnCurrentThread(policy, scoping).use { receipt ->
                            receipt.requireInstalled()
                            executed.incrementAndGet()
                        }
                    }.get(10, TimeUnit.SECONDS)
                }
                assertIs<PartialInstallationException>(retry.cause)
                assertSame(initial.cause, retry.cause, "quarantine must preserve the original installation failure")
                val plainRejected = assertFailsWith<ExecutionException> {
                    worker
                        .submit {
                        ContainedExecutors.installOnCurrentThread(policy).use { receipt ->
                            receipt.requireInstalled()
                            executed.incrementAndGet()
                        }
                    }.get(10, TimeUnit.SECONDS)
                }
                assertSame(initial.cause, plainRejected.cause)
                assertEquals(setupCalls, failedCalls.get(), "retry must fail before attempting another handshake")
                assertEquals(0, executed.get(), "a failed permanent installation must never authorize a later task")
                assertEquals(1, worker.submit<Int> { ContainmentStateRegistry.threadState.filterDepth }.get(10, TimeUnit.SECONDS))
            }
        } finally {
            LinuxNative.setEngine(native)
            manager.stop()
        }
    }
}
