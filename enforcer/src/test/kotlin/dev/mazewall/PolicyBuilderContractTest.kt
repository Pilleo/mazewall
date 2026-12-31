package dev.mazewall.enforcer.api

import dev.mazewall.enforcer.api.*
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.lifecycle.*
import dev.mazewall.platform.process.*
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.syscall.*
import dev.mazewall.platform.syscall.SeccompAction
import dev.mazewall.platform.syscall.Syscall
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotEquals
import org.junit.jupiter.api.Assertions.assertSame
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.parallel.Isolated

@Isolated
class PolicyBuilderContractTest {
    @Test
    fun `fluent methods return same instance`() {
        val b = ProcessPolicyBuilder.denyList().denyExecutableMappings()
        assertSame(b, b.block(Syscall.EXECVE), "block should return same instance")
        assertSame(b, b.allow(Syscall.READ), "allow should return same instance")
        assertSame(b, b.defaultAction(SeccompAction.ACT_ERRNO()), "defaultAction should return same instance")
    }

    @Test
    fun `build creates snapshot not aliased by subsequent mutations`() {
        val b = ProcessPolicyBuilder.denyList().denyExecutableMappings()
        val def1 = b.block(Syscall.EXECVE).build()

        // Mutate after build
        b.block(Syscall.CONNECT)

        // def1 should not contain CONNECT
        assertTrue(def1.syscallActions.containsKey(Syscall.EXECVE), "def1 should have EXECVE")
        assertTrue(
            !def1.syscallActions.containsKey(Syscall.CONNECT) ||
                def1.syscallActions[Syscall.CONNECT] != SeccompAction.ACT_ERRNO(),
            "def1 should not have CONNECT from post-build mutation",
        )
    }

    @Test
    fun `build twice yields different definitions`() {
        val b = ProcessPolicyBuilder.denyList().denyExecutableMappings()
        val def1 = b.block(Syscall.EXECVE).build()

        // Mutate and build again
        b.block(Syscall.CONNECT)
        val def2 = b.build()

        // def1 should remain stable and unaffected by subsequent builder mutation
        assertFalse(def1.syscallActions.containsKey(Syscall.CONNECT), "def1 should not contain subsequent CONNECT rule")
        assertNotEquals(def1, def2, "def1 and def2 should differ")

        // def1 and def2 should be different (or def2 has more blocks)
        assertTrue(def2.syscallActions.containsKey(Syscall.CONNECT), "def2 should have CONNECT")
    }

    @Test
    fun `raw PolicyDefinition construction snapshots all collection inputs`() {
        val actions = mutableMapOf<Syscall, SeccompAction>(Syscall.GETPID to SeccompAction.ACT_ERRNO())
        val readPaths = mutableSetOf(SandboxedPath.of("/tmp", allowNonExistent = true))
        val writePaths = mutableSetOf(SandboxedPath.of("/var/tmp", allowNonExistent = true))
        val phrases = mutableListOf("denied_phrase")
        val regex = Regex("denied_.*")
        val regexes = mutableListOf(regex)

        val raw =
            PolicyDefinition<PolicyScope.ThreadLocalOnly>(
                syscallActions = actions,
                allowedFsReadPaths = readPaths,
                allowedFsWritePaths = writePaths,
                customViolationPhrases = phrases,
                customViolationRegexes = regexes,
            )
        val initialHash = raw.hashCode()
        val baseline =
            PolicyDefinition<PolicyScope.ThreadLocalOnly>(
                syscallActions = mapOf(Syscall.GETPID to SeccompAction.ACT_ERRNO()),
                allowedFsReadPaths = setOf(SandboxedPath.of("/tmp", allowNonExistent = true)),
                allowedFsWritePaths = setOf(SandboxedPath.of("/var/tmp", allowNonExistent = true)),
                customViolationPhrases = listOf("denied_phrase"),
                customViolationRegexes = listOf(regex),
            )

        actions[Syscall.GETPID] = SeccompAction.ACT_ALLOW
        actions[Syscall.EXECVE] = SeccompAction.ACT_KILL_PROCESS
        readPaths.add(SandboxedPath.of("/etc", allowNonExistent = true))
        writePaths.add(SandboxedPath.of("/opt", allowNonExistent = true))
        phrases.add("extra_phrase")
        regexes.add(Regex("extra_.*"))

        assertFalse(raw.isSyscallAllowed(Syscall.GETPID))
        assertTrue(raw.isSyscallAllowed(Syscall.EXECVE))
        assertEquals(1, raw.allowedFsReadPaths.size)
        assertEquals(1, raw.allowedFsWritePaths.size)
        assertEquals(listOf("denied_phrase"), raw.customViolationPhrases)
        assertEquals(listOf(regex), raw.customViolationRegexes)
        assertEquals(baseline, raw)
        assertEquals(initialHash, raw.hashCode())
        assertUnmodifiableCollections(raw)
    }

    @Test
    fun `PolicyDefinition copy snapshots mutable collection inputs`() {
        val base = WorkerPolicyBuilder.denyList().build().definition
        val copyActions = mutableMapOf<Syscall, SeccompAction>(Syscall.GETPID to SeccompAction.ACT_ERRNO())
        val copyReads = mutableSetOf(SandboxedPath.of("/tmp", allowNonExistent = true))
        val copyWrites = mutableSetOf(SandboxedPath.of("/var/tmp", allowNonExistent = true))
        val copyPhrases = mutableListOf("copy_phrase")
        val copyRegex = Regex("copy_.*")
        val copyRegexes = mutableListOf(copyRegex)

        val copied =
            base.copy(
                syscallActions = copyActions,
                allowedFsReadPaths = copyReads,
                allowedFsWritePaths = copyWrites,
                customViolationPhrases = copyPhrases,
                customViolationRegexes = copyRegexes,
            )

        copyActions[Syscall.GETPID] = SeccompAction.ACT_ALLOW
        copyReads.clear()
        copyWrites.clear()
        copyPhrases.clear()
        copyRegexes.clear()

        assertFalse(copied.isSyscallAllowed(Syscall.GETPID))
        assertEquals(1, copied.allowedFsReadPaths.size)
        assertEquals(1, copied.allowedFsWritePaths.size)
        assertEquals(listOf("copy_phrase"), copied.customViolationPhrases)
        assertEquals(listOf(copyRegex), copied.customViolationRegexes)
        assertUnmodifiableCollections(copied)
    }

    @Test
    fun `PolicyCompilationCache key stays stable after caller mutates source map`() {
        PolicyCompilationCache.clear()
        try {
            val arch = Arch.AMD64
            val callerActions = mutableMapOf<Syscall, SeccompAction>(Syscall.EXECVE to SeccompAction.ACT_ERRNO())
            val policy = PolicyDefinition<PolicyScope.ProcessWideSafe>(syscallActions = callerActions)
            val first = PolicyCompilationCache.getOrCompile(policy, arch)

            callerActions[Syscall.EXECVE] = SeccompAction.ACT_ALLOW
            callerActions[Syscall.CONNECT] = SeccompAction.ACT_KILL_PROCESS

            val second = PolicyCompilationCache.getOrCompile(policy, arch)
            assertSame(first, second)
            assertEquals(1, PolicyCompilationCache.entryCount())
            assertFalse(policy.isSyscallAllowed(Syscall.EXECVE))
            assertTrue(policy.isSyscallAllowed(Syscall.CONNECT))
        } finally {
            PolicyCompilationCache.clear()
        }
    }

    @Test
    fun `process builder rejects raw filesystem intent before adopting it`() {
        val path = SandboxedPath.of("/tmp/forged", allowNonExistent = true)
        val withPaths = PolicyDefinition<PolicyScope.ProcessWideSafe>(allowedFsReadPaths = setOf(path))
        val activeEmpty = PolicyDefinition<PolicyScope.ProcessWideSafe>(enforceLandlock = true)
        val builder = ProcessPolicyBuilder.denyList()
        val pathFailure = assertThrows(IllegalArgumentException::class.java) { builder.base(withPaths) }
        val emptyFailure = assertThrows(IllegalArgumentException::class.java) { builder.base(activeEmpty) }

        assertTrue(pathFailure.message.orEmpty().contains("worker filesystem intent"))
        assertTrue(emptyFailure.message.orEmpty().contains("worker filesystem intent"))
        assertFalse(builder.build().definition.enforceLandlock)
        assertTrue(
            builder
                .build()
                .definition
                .allowedFsReadPaths
                .isEmpty(),
        )
    }

    @Test
    fun `process preset copy rejects filesystem intent`() {
        val path = SandboxedPath.of("/tmp/forged", allowNonExistent = true)
        val noExec = ProcessPolicyBuilder
            .denyList()
            .blockProcessCreation()
            .build()
            .definition
        val noNet = ProcessPolicyBuilder
            .denyList()
            .allowNonThreadClone()
            .blockNetwork()
            .build()
            .definition
        val presetFailure =
            assertThrows(IllegalArgumentException::class.java) {
                noExec.copy(allowedFsReadPaths = setOf(path))
            }
        val combined = PolicyDefinition.intersection(noExec, noNet)
        val combinedFailure =
            assertThrows(IllegalArgumentException::class.java) {
                combined.copy(enforceLandlock = true)
            }
        assertTrue(presetFailure.message.orEmpty().contains("worker filesystem intent"))
        assertTrue(combinedFailure.message.orEmpty().contains("worker filesystem intent"))
        assertFalse(noExec.enforceLandlock)
    }

    @Test
    fun `process copy and install reject filesystem intent that worker construction keeps`() {
        val process = ProcessPolicyBuilder.denyList().build().definition
        val path = SandboxedPath.of("/tmp/forged", allowNonExistent = true)
        val copyFailure =
            assertThrows(IllegalArgumentException::class.java) {
                process.copy(allowedFsReadPaths = setOf(path))
            }
        val installFailure =
            assertThrows(IllegalArgumentException::class.java) {
                ContainedExecutors.installOnProcess(
                    Policy(PolicyDefinition<PolicyScope.ProcessWideSafe>(enforceLandlock = true)),
                )
            }
        assertTrue(copyFailure.message.orEmpty().contains("worker filesystem intent"))
        assertTrue(installFailure.message.orEmpty().contains("worker filesystem intent"))

        val worker = WorkerPolicyBuilder.denyList().filesystem(FileSystemPolicy.DenyAll).build()
        assertTrue(worker.definition.enforceLandlock)
        assertEquals(SeccompAction.ACT_ERRNO(), process.copy(syscallActions = mapOf(Syscall.GETPID to SeccompAction.ACT_ERRNO())).syscallActions[Syscall.GETPID])
    }

    @Test
    fun `process install rejects ACT_NOTIFY before supervisor acquisition`() {
        val childrenBefore = childPids()
        val defaultFailure =
            assertThrows(UnsupportedOperationException::class.java) {
                ContainedExecutors.installOnDedicatedProcess(
                    Policy(PolicyDefinition<PolicyScope.ProcessWideSafe>(defaultAction = SeccompAction.ACT_NOTIFY)),
                )
            }
        val explicitFailure =
            assertThrows(UnsupportedOperationException::class.java) {
                ContainedExecutors.installOnProcess(
                    Policy(PolicyDefinition<PolicyScope.ProcessWideSafe>(syscallActions = mapOf(Syscall.OPEN to SeccompAction.ACT_NOTIFY))),
                )
            }
        assertTrue(defaultFailure.message.orEmpty().contains("Process-wide supervised"))
        assertTrue(explicitFailure.message.orEmpty().contains("Process-wide supervised"))
        assertEquals(emptySet<Long>(), childPids() - childrenBefore)
    }

    private fun childPids(): Set<Long> {
        val pids = mutableSetOf<Long>()
        ProcessHandle.current().children().forEach { pids.add(it.pid()) }
        return pids
    }

    private fun assertUnmodifiableCollections(definition: PolicyDefinition<*>) {
        assertThrows(UnsupportedOperationException::class.java) {
            (definition.syscallActions as MutableMap<*, *>).clear()
        }
        assertThrows(UnsupportedOperationException::class.java) {
            (definition.allowedFsReadPaths as MutableSet<*>).clear()
        }
        assertThrows(UnsupportedOperationException::class.java) {
            (definition.allowedFsWritePaths as MutableSet<*>).clear()
        }
        assertThrows(UnsupportedOperationException::class.java) {
            (definition.customViolationPhrases as MutableList<*>).clear()
        }
        assertThrows(UnsupportedOperationException::class.java) {
            (definition.customViolationRegexes as MutableList<*>).clear()
        }
    }

    @Test
    fun `snapshotAsThreadLocal preserves allowIoUringWithKernelRestriction and regex equality is structural`() {
        val builder = PolicyBuilder<PolicyScope.ProcessWideSafe>()
        builder.allowIoUringWithKernelRestriction = true
        val snapshot = builder.snapshotAsThreadLocal()
        assertEquals(true, snapshot.allowIoUringWithKernelRestriction)

        val base = PolicyBuilder<PolicyScope.ProcessWideSafe>().build()
        val left = base.copyExtended(customViolationRegexes = listOf(Regex("deny-\\d+", RegexOption.IGNORE_CASE)))
        val right = base.copyExtended(customViolationRegexes = listOf(Regex("deny-\\d+", RegexOption.IGNORE_CASE)))
        val diffOpts = base.copyExtended(customViolationRegexes = listOf(Regex("deny-\\d+")))

        assertEquals(left, right)
        assertEquals(left.hashCode(), right.hashCode())
        assertEquals(1, PolicyDefinition.combine(left, right).customViolationRegexes.size)
        assertEquals(false, left == diffOpts)
    }
}
