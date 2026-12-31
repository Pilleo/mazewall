package dev.mazewall.enforcer.internal.supervisor

import dev.mazewall.enforcer.api.*
import dev.mazewall.enforcer.api.DefaultStacktraceScopingPolicy
import dev.mazewall.enforcer.api.ScopingHandler
import dev.mazewall.enforcer.api.StacktraceScopingPolicy
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.lifecycle.*
import dev.mazewall.platform.process.*
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.syscall.*
import dev.mazewall.platform.syscall.Syscall
import org.junit.jupiter.api.Test
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class StacktraceScopingPolicyTest {
    @Test
    fun `default scoping policy always returns true`() {
        val policy = DefaultStacktraceScopingPolicy
        assertTrue(policy.handlers.isEmpty())
    }

    @Test
    fun `custom scoping policy authorizes based on stack trace package`() {
        val policy = object : StacktraceScopingPolicy {
            override val handlers = mapOf<Syscall, ScopingHandler>(
                Syscall.OPENAT to { tid, args, stack ->
                    stack.any { it.className.startsWith("dev.mazewall.legit") }
                },
            )
        }

        val legitStack = listOf(
            StackTraceElement("dev.mazewall.legit.Workload", "run", "Workload.kt", 10),
            StackTraceElement("java.lang.Thread", "run", "Thread.java", 120),
        )
        val maliciousStack = listOf(
            StackTraceElement("dev.mazewall.evil.Exploit", "run", "Exploit.kt", 66),
            StackTraceElement("java.lang.Thread", "run", "Thread.java", 120),
        )

        assertTrue(policy.handlers[Syscall.OPENAT]?.invoke(1234, listOf("/etc/hosts"), legitStack) ?: true)
        assertFalse(policy.handlers[Syscall.OPENAT]?.invoke(1234, listOf("/etc/hosts"), maliciousStack) ?: true)
    }
}
