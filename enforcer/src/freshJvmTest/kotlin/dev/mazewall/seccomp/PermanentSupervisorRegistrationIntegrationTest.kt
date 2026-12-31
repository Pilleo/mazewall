package dev.mazewall.seccomp

import dev.mazewall.enforcer.api.*
import dev.mazewall.enforcer.api.BaseIntegrationTest
import dev.mazewall.enforcer.api.ContainedExecutors
import dev.mazewall.enforcer.api.EnabledIfLinuxAndSupported
import dev.mazewall.enforcer.api.NeedsFreshJvm
import dev.mazewall.enforcer.api.Policy
import dev.mazewall.enforcer.api.ScopingHandler
import dev.mazewall.enforcer.api.StacktraceScopingPolicy
import dev.mazewall.enforcer.state.ContainmentStateRegistry
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.lifecycle.*
import dev.mazewall.platform.process.*
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.syscall.*
import dev.mazewall.platform.syscall.Syscall
import org.junit.jupiter.api.Test
import java.nio.file.Files
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.*

@NeedsFreshJvm
class PermanentSupervisorRegistrationIntegrationTest : BaseIntegrationTest() {
    @Test
    @EnabledIfLinuxAndSupported
    fun `sequential and nested tasks retain one permanent supervisor runtime`() {
        val file = Files.createTempFile("permanent-supervisor-", ".txt").toFile()
        file.writeText("registered")
        val calls = AtomicInteger()
        val handlers = mutableMapOf<Syscall, ScopingHandler>(
                Syscall.OPENAT to { _, args, _ ->
                    if (args.any { it.toString().contains(file.name) }) calls.incrementAndGet()
                    true
                },
                Syscall.OPEN to { _, args, _ ->
                    if (args.any { it.toString().contains(file.name) }) calls.incrementAndGet()
                    true
                },
                Syscall.OPENAT2 to { _, args, _ ->
                    if (args.any { it.toString().contains(file.name) }) calls.incrementAndGet()
                    true
                },
            )
        val scoping = object : StacktraceScopingPolicy {
            override val handlers: Map<Syscall, ScopingHandler> = handlers
        }
        val policy =
            ProcessPolicyBuilder
                .denyList()
                .allowMmapExec()
                .block(Syscall.CREAT)
                .build()
        try {
            Executors.newSingleThreadExecutor().use { raw ->
                repeat(2) {
                    assertEquals(
                        "registered",
                        raw
                            .submit<String> {
                        ContainedExecutors.installOnCurrentThread(policy, scoping).use { receipt ->
                            receipt.requireInstalled()
                            file.readText()
                        }
                    }.get(10, TimeUnit.SECONDS),
                    )
                }
                val depth = raw
                    .submit<Int> {
                    ContainedExecutors.installOnCurrentThread(policy, scoping).use { outer ->
                        outer.requireInstalled()
                        val lease = ContainedExecutors.installOnCurrentThread(policy, scoping).requireInstalled()
                        lease.close()
                        lease.close()
                        assertEquals("registered", file.readText())
                        ContainmentStateRegistry.threadState.filterDepth
                    }
                }.get(10, TimeUnit.SECONDS)
                assertEquals(1, depth, "sequential and nested task leases must not stack filters")
                assertTrue(calls.get() >= 3, "all target accesses must reach the registered scoping handler")
                val originalOpen = handlers.getValue(Syscall.OPEN)
                val originalOpenAt = handlers.getValue(Syscall.OPENAT)
                handlers.remove(Syscall.OPEN)
                val missing = assertFailsWith<java.util.concurrent.ExecutionException> {
                    raw
                        .submit {
                            dev.mazewall.enforcer.internal.supervisor.SupervisorInstaller
                                .acquireTaskSession(scoping)
                                .retire()
                        }.get(10, TimeUnit.SECONDS)
                }
                assertTrue(
                    missing.cause
                        ?.message
                        .orEmpty()
                        .contains("Cannot replace the scoping policy"),
                )
                handlers[Syscall.OPEN] = { _, _, _ -> false }
                val changed = assertFailsWith<java.util.concurrent.ExecutionException> {
                    raw
                        .submit {
                            dev.mazewall.enforcer.internal.supervisor.SupervisorInstaller
                                .acquireTaskSession(scoping)
                                .retire()
                        }.get(10, TimeUnit.SECONDS)
                }
                assertTrue(
                    changed.cause
                        ?.message
                        .orEmpty()
                        .contains("Cannot replace the scoping policy"),
                )
                handlers[Syscall.OPEN] = originalOpen
                assertTrue(handlers[Syscall.OPENAT] === originalOpenAt)
                raw
                    .submit {
                        dev.mazewall.enforcer.internal.supervisor.SupervisorInstaller
                            .acquireTaskSession(scoping)
                            .retire()
                    }.get(10, TimeUnit.SECONDS)
                val callsBefore = calls.get()
                assertEquals("registered", raw.submit<String> { file.readText() }.get(10, TimeUnit.SECONDS))
                assertTrue(calls.get() > callsBefore, "first immutable dispatch must remain active")
                val other = object : StacktraceScopingPolicy {
                    override val handlers = scoping.handlers
                }
                val failure = assertFailsWith<java.util.concurrent.ExecutionException> {
                    raw
                        .submit<String> {
                        ContainedExecutors.installOnCurrentThread(policy, other).use { receipt ->
                            receipt.requireInstalled()
                            file.readText()
                        }
                    }.get(10, TimeUnit.SECONDS)
                }
                assertTrue(
                    failure.cause
                    ?.message
                    .orEmpty()
                    .contains("Cannot replace the scoping policy"),
                )
            }
        } finally {
            file.delete()
            dev.mazewall.enforcer.internal.supervisor.SupervisorDaemonManager
                .getInstance()
                .stop()
        }
    }
}
