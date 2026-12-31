package dev.mazewall.enforcer.api

import dev.mazewall.platform.lifecycle.SandboxedPath
import dev.mazewall.platform.syscall.SeccompAction
import dev.mazewall.platform.syscall.Syscall
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class PolicyIntentContractTest {
    @Test
    fun `active empty filesystem intersection remains active after template reconstruction`() {
        val left = WorkerPolicyBuilder
            .denyList()
            .denyExecutableMappings()
            .allowFsRead("/input/a")
            .build()
        val right = WorkerPolicyBuilder
            .denyList()
            .denyExecutableMappings()
            .allowFsRead("/input/b")
            .build()
        val intersection = PolicyDefinition.intersection(left.definition, right.definition)

        assertTrue(intersection.enforceLandlock)
        assertTrue(intersection.allowedFsReadPaths.isEmpty())

        val rebuilt = PolicyBuilder<PolicyScope.ThreadLocalOnly>().base(intersection).build()

        assertTrue(rebuilt.enforceLandlock, "A deny-all template must not become unrestricted")
        assertTrue(rebuilt.allowedFsReadPaths.isEmpty())
        assertTrue(rebuilt.allowedFsWritePaths.isEmpty())
        assertEquals(SeccompAction.ACT_ALLOW, rebuilt.syscallActions[Syscall.OPENAT])
    }

    @Test
    fun `fresh empty filesystem construction remains explicitly unrestricted`() {
        val policy = PolicyBuilder<PolicyScope.ThreadLocalOnly>().build()
        assertFalse(policy.enforceLandlock)
        assertTrue(policy.allowedFsReadPaths.isEmpty())
        assertTrue(policy.allowedFsWritePaths.isEmpty())
    }

    @Test
    fun `builder branches own independent grants and retain the template filesystem intent`() {
        val template = PolicyBuilder<PolicyScope.ThreadLocalOnly>()
            .base(PolicyDefinition(enforceLandlock = true))
            .customViolationPhrase("template")
        val reader = template.allowFsRead("/input").build()
        val writer = template.allowFsWrite("/output").build()
        val denyAll = template.build()
        template.block(Syscall.CONNECT).customViolationPhrase("later")

        assertTrue(denyAll.enforceLandlock)
        assertTrue(denyAll.allowedFsReadPaths.isEmpty())
        assertTrue(denyAll.allowedFsWritePaths.isEmpty())
        assertEquals(setOf(SandboxedPath.of("/input", allowNonExistent = true)), reader.allowedFsReadPaths)
        assertTrue(reader.allowedFsWritePaths.isEmpty())
        assertEquals(setOf(SandboxedPath.of("/output", allowNonExistent = true)), writer.allowedFsWritePaths)
        assertTrue(writer.allowedFsReadPaths.isEmpty())
        for (snapshot in listOf(reader, writer, denyAll)) {
            assertTrue(snapshot.isSyscallAllowed(Syscall.CONNECT))
            assertEquals(listOf("template"), snapshot.customViolationPhrases)
        }
    }

    @Test
    fun `built syscall permissions cannot be changed through a mutable collection view`() {
        val definition = PolicyBuilder<PolicyScope.ThreadLocalOnly>()
            .block(Syscall.EXECVE)
            .build()

        assertThrows(UnsupportedOperationException::class.java) {
            (definition.syscallActions as MutableMap<Syscall, SeccompAction>).clear()
        }
        assertFalse(definition.isSyscallAllowed(Syscall.EXECVE))
    }

    @Test
    fun `built filesystem permissions cannot be changed through a mutable collection view`() {
        val definition = PolicyBuilder<PolicyScope.ThreadLocalOnly>()
            .allowFsRead("/input/a")
            .allowFsRead("/input/b")
            .build()

        assertThrows(UnsupportedOperationException::class.java) {
            (definition.allowedFsReadPaths as MutableSet<SandboxedPath>).clear()
        }
        assertEquals(2, definition.allowedFsReadPaths.size)
        assertTrue(definition.enforceLandlock)
    }

    @Test
    fun `composed syscall permissions cannot be changed through a mutable collection view`() {
        val first = PolicyBuilder<PolicyScope.ThreadLocalOnly>().block(Syscall.EXECVE).build()
        val second = PolicyBuilder<PolicyScope.ThreadLocalOnly>().block(Syscall.CONNECT).build()
        val composed = PolicyDefinition.intersection(first, second)

        assertThrows(UnsupportedOperationException::class.java) {
            (composed.syscallActions as MutableMap<Syscall, SeccompAction>).clear()
        }
        assertFalse(composed.isSyscallAllowed(Syscall.EXECVE))
        assertFalse(composed.isSyscallAllowed(Syscall.CONNECT))
    }

    @Test
    fun `denyProcessCreation and combineAll return frozen collection snapshots`() {
        val definition = ProcessPolicyBuilder
            .denyList()
            .blockProcessCreation()
            .build()
            .definition
        val other =
            PolicyDefinition<PolicyScope.ProcessWideSafe>(
                syscallActions = mapOf(Syscall.GETPID to SeccompAction.ACT_ERRNO()),
                customViolationPhrases = listOf("phrase-1"),
            )
        val combined = PolicyDefinition.combineAll(listOf(definition, other))

        assertThrows(UnsupportedOperationException::class.java) {
            (definition.syscallActions as MutableMap<Syscall, SeccompAction>).clear()
        }
        assertThrows(UnsupportedOperationException::class.java) {
            (combined.syscallActions as MutableMap<Syscall, SeccompAction>).clear()
        }
        assertThrows(UnsupportedOperationException::class.java) {
            (combined.allowedFsReadPaths as MutableSet<SandboxedPath>).clear()
        }
        assertThrows(UnsupportedOperationException::class.java) {
            (combined.customViolationPhrases as MutableList<String>).clear()
        }
        assertFalse(combined.isSyscallAllowed(Syscall.EXECVE))
        assertFalse(combined.isSyscallAllowed(Syscall.GETPID))
        assertEquals(listOf("phrase-1"), combined.customViolationPhrases)
    }
}
