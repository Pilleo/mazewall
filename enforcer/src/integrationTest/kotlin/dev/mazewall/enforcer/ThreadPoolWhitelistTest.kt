package dev.mazewall.enforcer

import dev.mazewall.enforcer.api.*
import dev.mazewall.enforcer.api.BaseIntegrationTest
import dev.mazewall.enforcer.api.ContainedExecutors
import dev.mazewall.enforcer.api.Policy
import dev.mazewall.enforcer.state.ContainmentStateRegistry
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.lifecycle.*
import dev.mazewall.platform.process.*
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.syscall.*
import dev.mazewall.platform.syscall.SeccompAction
import dev.mazewall.platform.syscall.Syscall
import org.junit.jupiter.api.Test
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class ThreadPoolWhitelistTest : BaseIntegrationTest() {
    @Test
    fun `thread pool whitelist execution exhaustion`() {
        val executor = Executors.newSingleThreadExecutor()

        val policy = ProcessPolicyBuilder
            .denyList()
            .defaultAction(SeccompAction.ACT_LOG)
            .allow(Syscall.READ, Syscall.WRITE)
            .build()

        try {
        repeat(35) {
            assertEquals(
                1,
                executor
                    .submit<Int> {
                ContainedExecutors.installOnCurrentThread(policy).use { receipt ->
                    receipt.requireInstalled()
                    ContainmentStateRegistry.threadState.filterDepth
                }
            }.get(10, TimeUnit.SECONDS),
            )
        }

        // Removing WRITE changes its action from ALLOW to LOG: writes remain allowed but are audited.
        val tighterPolicy = ProcessPolicyBuilder
            .denyList()
            .defaultAction(SeccompAction.ACT_LOG)
            .allow(Syscall.READ)
            .build()

        assertEquals(
            2,
            executor
                .submit<Int> {
            // The original nested wrappers installed the outer policy before the inner one.
            ContainedExecutors.installOnCurrentThread(policy).use { outer ->
                outer.requireInstalled()
                ContainedExecutors.installOnCurrentThread(tighterPolicy).use { inner ->
                    inner.requireInstalled()
                    ContainmentStateRegistry.threadState.filterDepth
                }
            }
        }.get(10, TimeUnit.SECONDS),
        )
        assertEquals(
            2,
            executor
                .submit<Int> {
                    ContainedExecutors.installOnCurrentThread(tighterPolicy).use { receipt ->
                        receipt.requireInstalled()
                        ContainmentStateRegistry.threadState.filterDepth
                    }
                }.get(10, TimeUnit.SECONDS),
        )
        } finally {
            executor.shutdown()
            assertTrue(executor.awaitTermination(10, TimeUnit.SECONDS))
        }
    }
}
