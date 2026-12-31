package dev.mazewall.enforcer

import dev.mazewall.enforcer.api.NeedsFreshJvm
import dev.mazewall.enforcer.api.Platform
import dev.mazewall.enforcer.api.ProcessPolicyBuilder
import dev.mazewall.enforcer.api.StacktraceScopingPolicy
import dev.mazewall.enforcer.internal.supervisor.SupervisorInstaller
import dev.mazewall.platform.syscall.SeccompAction
import dev.mazewall.platform.syscall.Syscall
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.condition.EnabledOnOs
import org.junit.jupiter.api.condition.OS

@EnabledOnOs(OS.LINUX)
@NeedsFreshJvm
class ProcessSpawnStacktraceTest {
    @Test
    fun `execve and execveat stacktrace scoping fails closed upfront`() {
        assumeTrue(Platform.isSupported(), "Platform seccomp/USER_NOTIF unsupported")

        val handler: (Int, List<Any>, List<StackTraceElement>) -> Boolean = { _, _, _ -> true }
        val policy = ProcessPolicyBuilder
            .denyList()
            .addAction(SeccompAction.ACT_NOTIFY, Syscall.EXECVE)
            .addAction(SeccompAction.ACT_NOTIFY, Syscall.EXECVEAT)
            .allowMmapExec()
            .build()

        for (syscall in listOf(Syscall.EXECVE, Syscall.EXECVEAT)) {
            val scopingPolicy = object : StacktraceScopingPolicy {
                override val handlers = mapOf(syscall to handler)
            }
            val ex = assertThrows(IllegalArgumentException::class.java) {
                SupervisorInstaller.installSupervisedFilterForThread(policy.definition, scopingPolicy)
            }
            assertTrue(ex.message!!.contains(syscall.name), "Expected $syscall in message: ${ex.message}")
            assertTrue(ex.message!!.contains("MazewallProcess"), "Expected MazewallProcess guidance in message: ${ex.message}")
            assertTrue(ex.message!!.contains("SealedProcessSpawner"), "Expected SealedProcessSpawner guidance in message: ${ex.message}")
        }
    }
}
