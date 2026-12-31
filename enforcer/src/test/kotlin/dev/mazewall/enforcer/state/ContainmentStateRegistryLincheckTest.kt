package dev.mazewall.enforcer.state

import dev.mazewall.platform.syscall.SeccompAction
import dev.mazewall.platform.syscall.Syscall
import org.jetbrains.lincheck.datastructures.Operation
import org.jetbrains.lincheck.datastructures.StressOptions
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test

class ContainmentStateRegistryLincheckTest {
    init {
        ContainmentStateRegistry.processState = ContainerState()
    }

    @BeforeEach
    fun resetBefore() {
        ContainmentStateRegistry.processState = ContainerState()
    }

    @AfterEach
    fun resetAfter() {
        ContainmentStateRegistry.processState = ContainerState()
    }

    @Operation
    fun incrementDepth() {
        ContainmentStateRegistry.updateProcessState { current ->
            current.copy(filterDepth = current.filterDepth + 1)
        }
    }

    @Operation
    fun denyExecve() {
        ContainmentStateRegistry.updateProcessState { current ->
            current.copy(syscallActions = current.syscallActions + (Syscall.EXECVE to SeccompAction.ACT_ERRNO(1)))
        }
    }

    @Operation
    fun isExecveDenied(): Boolean = ContainmentStateRegistry.resolveCurrentState().effectiveAction(Syscall.EXECVE) is SeccompAction.ACT_ERRNO

    @Operation
    fun readDepthWithLock(): Int = ContainmentStateRegistry.withProcessReadLock { ContainmentStateRegistry.resolveCurrentState().filterDepth }

    @Test
    fun `ContainmentStateRegistry concurrent updates and reads remain linearizable under stress`() {
        StressOptions()
            .threads(2)
            .actorsPerThread(2)
            .actorsBefore(0)
            .actorsAfter(0)
            .iterations(25)
            .invocationsPerIteration(100)
            .check(this::class)
    }
}
