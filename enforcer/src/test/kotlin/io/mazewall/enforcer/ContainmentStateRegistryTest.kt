package io.mazewall.enforcer

import io.mazewall.enforcer.api.*
import io.mazewall.enforcer.state.ContainerState
import io.mazewall.enforcer.state.ContainmentStateRegistry
import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.memory.ManagedSegment
import io.mazewall.platform.engine.*
import io.mazewall.platform.fd.*
import io.mazewall.platform.lifecycle.*
import io.mazewall.platform.process.*
import io.mazewall.platform.socket.*
import io.mazewall.platform.syscall.*
import io.mazewall.seccomp.SeccompInstallationState
import io.mazewall.testing.awaitOrFail
import io.mazewall.testing.getOrFail
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows

internal class ContainmentStateRegistryTest {
    @AfterEach
    fun teardown() {
        ContainmentStateRegistry.threadState = ContainerState()
        ContainmentStateRegistry.processState = ContainerState()
    }

    @Test
    fun `test ProcessStateRegistry update`() {
        val originalState = ContainmentStateRegistry.processState
        assertNotNull(originalState)

        try {
            ContainmentStateRegistry.updateProcessState { state ->
                state.copy(filterDepth = 100)
            }

            assertEquals(100, ContainmentStateRegistry.processState.filterDepth)
        } finally {
            // Restore state to avoid polluting other tests
            ContainmentStateRegistry.processState = originalState
        }
    }

    @Test
    fun `test ProcessStateRegistry concurrent updates and state resolutions`() {
        val originalState = ContainmentStateRegistry.processState
        val executor = java.util.concurrent.Executors
            .newFixedThreadPool(8)
        val ready = java.util.concurrent.CountDownLatch(8)
        val start = java.util.concurrent.CountDownLatch(1)
        val exceptions = java.util.concurrent.CopyOnWriteArrayList<Throwable>()

        try {
            val tasks = mutableListOf<java.util.concurrent.Future<*>>()

            // Spawn 4 threads updating the process state
            repeat(4) {
                tasks.add(
                    executor.submit {
                    ready.countDown()
                    start.awaitOrFail("all registry workers released")
                    repeat(1_000) {
                        try {
                            ContainmentStateRegistry.updateProcessState { state ->
                                state.copy(filterDepth = state.filterDepth + 1)
                            }
                        } catch (t: Throwable) {
                            exceptions.add(t)
                        }
                    }
                },
                )
            }

            // Spawn 4 threads concurrently resolving current state
            repeat(4) {
                tasks.add(
                    executor.submit {
                    ready.countDown()
                    start.awaitOrFail("all registry workers released")
                    repeat(1_000) {
                        try {
                            val resolved = ContainmentStateRegistry.resolveCurrentState()
                            assertNotNull(resolved)
                        } catch (t: Throwable) {
                            exceptions.add(t)
                        }
                    }
                },
                )
            }

            ready.awaitOrFail("all eight registry workers ready")
            start.countDown()

            // Wait for all tasks to complete
            tasks.forEachIndexed { index, task -> task.getOrFail("registry worker $index completed 1000 operations") }

            // Check if any exceptions were thrown
            assertTrue(exceptions.isEmpty(), "Expected no concurrent modification exceptions, but got: ${exceptions.map { it.stackTraceToString() }}")
        } finally {
            start.countDown()
            executor.shutdownNow()
            assertTrue(executor.awaitTermination(5, java.util.concurrent.TimeUnit.SECONDS), "registry workers terminated")
            ContainmentStateRegistry.processState = originalState
        }
    }

    @Test
    fun `test state getting and setting`() {
        val original = ContainmentStateRegistry.threadState
        assertNotNull(original)

        val newState = ContainerState(filterDepth = 42)
        ContainmentStateRegistry.threadState = newState
        assertEquals(newState, ContainmentStateRegistry.threadState)
        assertEquals(42, ContainmentStateRegistry.threadState.filterDepth)
    }

    @Test
    fun `test resolveCurrentState caches resolved state and invalidates correctly`() {
        val state1 = ContainmentStateRegistry.resolveCurrentState()
        val state2 = ContainmentStateRegistry.resolveCurrentState()

        // They must be the exact same instance due to caching!
        assertTrue(state1 === state2, "Expected cached state to be returned on subsequent resolves")

        // Invalidate thread state
        ContainmentStateRegistry.threadState = ContainerState(filterDepth = 1)
        val state3 = ContainmentStateRegistry.resolveCurrentState()
        assertTrue(state1 !== state3, "Expected new resolved state after thread state modification")
        assertEquals(1, state3.filterDepth)

        val state4 = ContainmentStateRegistry.resolveCurrentState()
        assertTrue(state3 === state4, "Expected cached state after new thread state resolution")

        // Invalidate process state
        ContainmentStateRegistry.processState = ContainerState(filterDepth = 5)
        val state5 = ContainmentStateRegistry.resolveCurrentState()
        assertTrue(state4 !== state5, "Expected new resolved state after process state modification")
        assertEquals(6, state5.filterDepth) // 1 (thread) + 5 (process)

        val state6 = ContainmentStateRegistry.resolveCurrentState()
        assertTrue(state5 === state6, "Expected cached state after new process state resolution")
    }

    @Test
    fun `sanitizeThreadState throws UnsupportedOperationException`() {
        val exception = assertThrows<UnsupportedOperationException> {
            ContainmentStateRegistry.sanitizeThreadState()
        }
        val message = exception.message ?: ""
        assertTrue(
            message.contains("permanent") || message.contains("thread") || message.contains("lifetime"),
            "Exception message should mention permanent restrictions or thread lifetime, got: $message",
        )
    }

    @Test
    fun `sanitizeThreadState has return type Nothing`() {
        // In Kotlin, a function returning Nothing compiles to Void in Java bytecode.
        // The Java reflection API returns java.lang.Void.class for the return type.
        val method = ContainmentStateRegistry::class.java.getDeclaredMethod("sanitizeThreadState")
        assertEquals(
            Void::class.java,
            method.returnType,
            "Return type should be java.lang.Void (which represents Kotlin's Nothing)",
        )
    }

    @Test
    fun `sanitizeThreadState does not clear threadState on throw`() {
        val initialState = ContainerState(filterDepth = 3)
        ContainmentStateRegistry.threadState = initialState

        assertThrows<UnsupportedOperationException> {
            ContainmentStateRegistry.sanitizeThreadState()
        }

        assertEquals(
            3,
            ContainmentStateRegistry.threadState.filterDepth,
            "threadState should not be cleared after sanitizeThreadState throws",
        )
    }

    companion object {
        private val dummyError = RuntimeException("err")
        private val dummyFailed = SeccompInstallationState.Failed("step", 1, dummyError)
        private val dummyFilterBuilt = SeccompInstallationState.FilterBuilt(ManagedSegment.NULL)
        private val dummyPrivLocked = SeccompInstallationState.PrivilegesLocked(ManagedSegment.NULL)

        data class RankedEngineState(
            val name: String,
            val state: SeccompInstallationState,
            val rank: Int,
        )

        private val rankedEngineStates = listOf(
            RankedEngineState("uninitialized", SeccompInstallationState.Uninitialized, 0),
            RankedEngineState("failed", dummyFailed, 1),
            RankedEngineState("filter built", dummyFilterBuilt, 2),
            RankedEngineState("privileges locked", dummyPrivLocked, 3),
            RankedEngineState("syscall applied", SeccompInstallationState.SystemCallApplied, 4),
            RankedEngineState("prctl applied", SeccompInstallationState.FallbackPrctlApplied, 4),
            RankedEngineState("verified", SeccompInstallationState.Verified, 5),
        )

        @JvmStatic
        fun engineStateCombinations(): java.util.stream.Stream<org.junit.jupiter.params.provider.Arguments> =
            rankedEngineStates
                .flatMap { thread ->
                rankedEngineStates.map { process ->
                    val expected = if (thread.rank >= process.rank) thread else process
                    org.junit.jupiter.params.provider.Arguments.of(
                        thread.name,
                        process.name,
                        thread.state,
                        process.state,
                        expected.state,
                    )
                }
            }.stream()

        @JvmStatic
        fun allowedSyscallsCombinations(): java.util.stream.Stream<org.junit.jupiter.params.provider.Arguments> =
            java.util.stream.Stream.of(
                org.junit.jupiter.params.provider.Arguments.of(
                    null,
                    setOf(io.mazewall.platform.syscall.Syscall.READ, io.mazewall.platform.syscall.Syscall.WRITE),
                    setOf(io.mazewall.platform.syscall.Syscall.READ, io.mazewall.platform.syscall.Syscall.WRITE),
                ),
                org.junit.jupiter.params.provider.Arguments.of(
                    setOf(io.mazewall.platform.syscall.Syscall.READ, io.mazewall.platform.syscall.Syscall.WRITE),
                    null,
                    setOf(io.mazewall.platform.syscall.Syscall.READ, io.mazewall.platform.syscall.Syscall.WRITE),
                ),
                org.junit.jupiter.params.provider.Arguments.of(
                    setOf(io.mazewall.platform.syscall.Syscall.READ, io.mazewall.platform.syscall.Syscall.WRITE, io.mazewall.platform.syscall.Syscall.OPEN),
                    setOf(io.mazewall.platform.syscall.Syscall.WRITE, io.mazewall.platform.syscall.Syscall.CLOSE),
                    setOf(io.mazewall.platform.syscall.Syscall.WRITE),
                ),
                org.junit.jupiter.params.provider.Arguments.of(
                    setOf(io.mazewall.platform.syscall.Syscall.READ),
                    setOf(io.mazewall.platform.syscall.Syscall.WRITE),
                    emptySet<io.mazewall.platform.syscall.Syscall>(),
                ),
            )
    }

    @org.junit.jupiter.params.ParameterizedTest(name = "thread {0} + process {1} -> highest-ranked state")
    @org.junit.jupiter.params.provider.MethodSource("engineStateCombinations")
    fun `test composite mergeEngineStates resolution`(
        threadName: String,
        processName: String,
        threadEngineState: SeccompInstallationState,
        processEngineState: SeccompInstallationState,
        expectedMergedEngineState: SeccompInstallationState,
    ) {
        ContainmentStateRegistry.threadState = ContainerState(engineState = threadEngineState)
        ContainmentStateRegistry.processState = ContainerState(engineState = processEngineState)

        val resolved = ContainmentStateRegistry.resolveCurrentState()
        assertEquals(
            expectedMergedEngineState,
            resolved.engineState,
            "thread $threadName plus process $processName must retain the highest-ranked state",
        )
    }

    @org.junit.jupiter.params.ParameterizedTest(name = "thread allows={0}, process allows={1} -> merged allows={2}")
    @org.junit.jupiter.params.provider.CsvSource(
        "true,  true,  true",
        "true,  false, false",
        "false, true,  false",
        "false, false, false",
    )
    fun `test composite security capability flags conjunction`(
        threadAllows: Boolean,
        processAllows: Boolean,
        expectedMergedAllows: Boolean,
    ) {
        ContainmentStateRegistry.threadState = ContainerState(
            allowsMmapExec = threadAllows,
            allowsNonThreadClone = threadAllows,
            allowsUnsafePrctl = threadAllows,
        )
        ContainmentStateRegistry.processState = ContainerState(
            allowsMmapExec = processAllows,
            allowsNonThreadClone = processAllows,
            allowsUnsafePrctl = processAllows,
        )

        val resolved = ContainmentStateRegistry.resolveCurrentState()
        assertEquals(expectedMergedAllows, resolved.allowsMmapExec)
        assertEquals(expectedMergedAllows, resolved.allowsNonThreadClone)
        assertEquals(expectedMergedAllows, resolved.allowsUnsafePrctl)
    }

    @org.junit.jupiter.params.ParameterizedTest(name = "thread {0} + process {1} -> merged {2}")
    @org.junit.jupiter.params.provider.MethodSource("allowedSyscallsCombinations")
    fun `test composite allowedSyscalls set intersection`(
        threadAllowed: Set<Syscall>?,
        processAllowed: Set<Syscall>?,
        expectedMerged: Set<Syscall>?,
    ) {
        fun allowListState(allowed: Set<Syscall>?): ContainerState =
            if (allowed == null) {
                ContainerState()
            } else {
                ContainerState(
                    defaultAction = SeccompAction.ACT_ERRNO(),
                    syscallActions = allowed.associateWith { SeccompAction.ACT_ALLOW },
                )
            }

        ContainmentStateRegistry.threadState = allowListState(threadAllowed)
        ContainmentStateRegistry.processState = allowListState(processAllowed)

        val resolved = ContainmentStateRegistry.resolveCurrentState()
        assertEquals(expectedMerged, resolved.allowedSyscalls)
    }

    private fun parseAction(name: String): io.mazewall.platform.syscall.SeccompAction =
        when (name.trim()) {
        "ACT_KILL_PROCESS" -> io.mazewall.platform.syscall.SeccompAction.ACT_KILL_PROCESS
        "ACT_KILL_THREAD" -> io.mazewall.platform.syscall.SeccompAction.ACT_KILL_THREAD
        "ACT_TRAP" -> io.mazewall.platform.syscall.SeccompAction.ACT_TRAP
        "ACT_ERRNO" ->
            io.mazewall.platform.syscall.SeccompAction
            .ACT_ERRNO()
        "ACT_NOTIFY" -> io.mazewall.platform.syscall.SeccompAction.ACT_NOTIFY
        "ACT_LOG" -> io.mazewall.platform.syscall.SeccompAction.ACT_LOG
        else -> io.mazewall.platform.syscall.SeccompAction.ACT_ALLOW
    }

    @org.junit.jupiter.params.ParameterizedTest(name = "thread action {0} vs process action {1} -> merged {2}")
    @org.junit.jupiter.params.provider.CsvSource(
        "ACT_ALLOW,        ACT_ERRNO,        ACT_ERRNO",
        "ACT_ERRNO,        ACT_ALLOW,        ACT_ERRNO",
        "ACT_ERRNO,        ACT_KILL_PROCESS, ACT_KILL_PROCESS",
        "ACT_KILL_PROCESS, ACT_ERRNO,        ACT_KILL_PROCESS",
        "ACT_KILL_THREAD,  ACT_KILL_PROCESS, ACT_KILL_PROCESS",
    )
    fun `test composite seccomp action priority resolution`(
        threadActionName: String,
        processActionName: String,
        expectedMergedActionName: String,
    ) {
        val threadAction = parseAction(threadActionName)
        val processAction = parseAction(processActionName)
        val expectedMergedAction = parseAction(expectedMergedActionName)

        ContainmentStateRegistry.threadState = ContainerState(
            defaultAction = threadAction,
            syscallActions = mapOf(io.mazewall.platform.syscall.Syscall.READ to threadAction),
        )
        ContainmentStateRegistry.processState = ContainerState(
            defaultAction = processAction,
            syscallActions = mapOf(io.mazewall.platform.syscall.Syscall.READ to processAction),
        )

        val resolved = ContainmentStateRegistry.resolveCurrentState()
        assertEquals(expectedMergedAction, resolved.defaultAction)
        assertEquals(expectedMergedAction, resolved.syscallActions[io.mazewall.platform.syscall.Syscall.READ])
    }

    @Test
    fun `resolveCurrentState merges thread and process states using canonical Linux rank`() {
        val errno = SeccompAction.ACT_ERRNO(NativeConstants.EACCES)
        val notify = SeccompAction.ACT_NOTIFY
        val trace = SeccompAction.ACT_TRACE(7)
        val pairs =
            listOf(
                Triple(trace, errno, errno),
                Triple(errno, trace, errno),
                Triple(trace, notify, notify),
                Triple(notify, trace, notify),
                Triple(notify, errno, errno),
                Triple(errno, notify, errno),
            )
        for ((threadAction, processAction, expected) in pairs) {
            ContainmentStateRegistry.threadState =
                ContainerState(
                    defaultAction = threadAction,
                    syscallActions = mapOf(Syscall.GETPPID to threadAction),
                )
            ContainmentStateRegistry.processState =
                ContainerState(
                    defaultAction = processAction,
                    syscallActions = mapOf(Syscall.GETPPID to processAction),
                )
            val resolved = ContainmentStateRegistry.resolveCurrentState()
            assertEquals(expected, resolved.defaultAction, "default merge $threadAction vs $processAction")
            assertEquals(
                expected,
                resolved.syscallActions[Syscall.GETPPID],
                "explicit GETPPID merge $threadAction vs $processAction",
            )
        }

        // Tie control on explicit syscallActions preserves the thread-local action payload.
        val eperm = SeccompAction.ACT_ERRNO(NativeConstants.EPERM)
        ContainmentStateRegistry.threadState =
            ContainerState(syscallActions = mapOf(Syscall.GETPPID to eperm))
        ContainmentStateRegistry.processState =
            ContainerState(syscallActions = mapOf(Syscall.GETPPID to errno))
        assertEquals(
            eperm,
            ContainmentStateRegistry.resolveCurrentState().syscallActions[Syscall.GETPPID],
        )
    }

    @Test
    fun `resolveCurrentState intersects explicit exceptions with opposite state defaults in both directions`() {
        val eperm = SeccompAction.ACT_ERRNO(NativeConstants.EPERM)

        // Restrictive process default + thread LOG/ALLOW exceptions.
        ContainmentStateRegistry.processState =
            ContainerState(
                defaultAction = eperm,
                syscallActions = mapOf(Syscall.READ to SeccompAction.ACT_ALLOW),
            )
        ContainmentStateRegistry.threadState =
            ContainerState(
                defaultAction = SeccompAction.ACT_ALLOW,
                syscallActions =
                    mapOf(
                        Syscall.WRITE to SeccompAction.ACT_LOG,
                        Syscall.GETPPID to SeccompAction.ACT_ALLOW,
                        Syscall.READ to SeccompAction.ACT_LOG,
                    ),
            )
        val processRestrictiveMerged = ContainmentStateRegistry.resolveCurrentState()
        assertEquals(eperm, processRestrictiveMerged.effectiveAction(Syscall.WRITE))
        assertEquals(eperm, processRestrictiveMerged.effectiveAction(Syscall.GETPPID))
        assertEquals(SeccompAction.ACT_LOG, processRestrictiveMerged.effectiveAction(Syscall.READ))
        assertEquals(emptySet<Syscall>(), processRestrictiveMerged.allowedSyscalls)

        // Reverse direction: restrictive thread default + process LOG/ALLOW exceptions.
        ContainmentStateRegistry.threadState =
            ContainerState(
                defaultAction = eperm,
                syscallActions = mapOf(Syscall.READ to SeccompAction.ACT_ALLOW),
            )
        ContainmentStateRegistry.processState =
            ContainerState(
                defaultAction = SeccompAction.ACT_ALLOW,
                syscallActions =
                    mapOf(
                        Syscall.WRITE to SeccompAction.ACT_LOG,
                        Syscall.GETPPID to SeccompAction.ACT_ALLOW,
                    ),
            )
        val threadRestrictiveMerged = ContainmentStateRegistry.resolveCurrentState()
        assertEquals(eperm, threadRestrictiveMerged.effectiveAction(Syscall.WRITE))
        assertEquals(eperm, threadRestrictiveMerged.effectiveAction(Syscall.GETPPID))
        assertEquals(SeccompAction.ACT_ALLOW, threadRestrictiveMerged.effectiveAction(Syscall.READ))
        assertEquals(setOf(Syscall.READ), threadRestrictiveMerged.allowedSyscalls)
    }

    @Test
    fun `withProcessReadLock permits concurrent readers and is mutually exclusive with withProcessWriteLock`() {
        val readerEntered = java.util.concurrent.CountDownLatch(2)
        val releaseReaders = java.util.concurrent.CountDownLatch(1)
        val writerEntered = java.util.concurrent.CountDownLatch(1)
        val executor = java.util.concurrent.Executors
            .newFixedThreadPool(3)
        try {
            val f1 =
                executor.submit<Int> {
                    ContainmentStateRegistry.withProcessReadLock {
                        readerEntered.countDown()
                        releaseReaders.awaitOrFail("concurrent read locks allowed together")
                        1
                    }
                }
            val f2 =
                executor.submit<Int> {
                    ContainmentStateRegistry.withProcessReadLock {
                        readerEntered.countDown()
                        releaseReaders.awaitOrFail("second read lock allowed concurrently")
                        2
                    }
                }
            readerEntered.awaitOrFail("both readers hold readLock concurrently")
            val fWrite =
                executor.submit<Int> {
                    ContainmentStateRegistry.withProcessWriteLock {
                        writerEntered.countDown()
                        ContainmentStateRegistry.withProcessWriteLock { 3 }
                    }
                }
            assertEquals(1, writerEntered.count, "writer must wait while readers hold readLock")
            releaseReaders.countDown()
            assertEquals(1, f1.getOrFail("reader 1 completed"))
            assertEquals(2, f2.getOrFail("reader 2 completed"))
            writerEntered.awaitOrFail("writer enters once readers release")
            assertEquals(3, fWrite.getOrFail("reentrant writeLock completed"))
        } finally {
            releaseReaders.countDown()
            executor.shutdownNow()
            assertTrue(executor.awaitTermination(5, java.util.concurrent.TimeUnit.SECONDS))
        }
    }
}
