@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.profiler.testing

import io.mazewall.profiler.api.FdKind
import io.mazewall.profiler.api.NetworkEndpoint
import io.mazewall.profiler.api.NonBlockingSpec
import io.mazewall.profiler.api.ObservedFdMetadata
import io.mazewall.profiler.api.ViolationRule
import io.mazewall.profiler.internal.testing.NonBlockingEventMeta
import io.mazewall.profiler.internal.testing.NonBlockingObservation
import io.mazewall.profiler.internal.testing.NonBlockingPurityEvaluator
import io.mazewall.profiler.internal.testing.ObservedTestSyscall
import io.mazewall.profiler.internal.testing.TaskCorrelation
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class NonBlockingPurityEvaluatorTest {
    @Test
    fun `ignores Poller, GC, compiler, mazewall helpers, and idle workers while flagging blocking syscalls on active carriers`() {
        val spec =
            NonBlockingSpec
                .builder()
                .scopeName("carrier-purity")
                .ignoreClasspathJars(true)
                .forbidContendedFutex(true)
                .build()
        val evaluator = NonBlockingPurityEvaluator(spec)

        val excludedNames = listOf("Read-Poller", "Write-Poller", "Poller", "G1 Young RemSet", "C2 CompilerThread0", "mazewall-test-inspector")
        for (name in excludedNames) {
            evaluator.evaluateSyscall(
                NonBlockingObservation(
                    syscall = ObservedTestSyscall.CLOCK_NANOSLEEP,
                    syscallNumber = 230,
                    fdMeta = null,
                    pathOperand = null,
                    pollHasNonZeroTimeout = false,
                    correlation = corr(threadName = name, osThreadName = name, carrierName = null, active = true),
                ),
            )
        }
        // Idle worker (isTaskActive == false)
        evaluator.evaluateSyscall(
            NonBlockingObservation(
                syscall = ObservedTestSyscall.FUTEX,
                syscallNumber = 202,
                fdMeta = null,
                pathOperand = null,
                pollHasNonZeroTimeout = false,
                correlation = corr(threadName = "ForkJoinPool-1-worker-1", osThreadName = "ForkJoinPool-1-", carrierName = "ForkJoinPool-1-worker-1", active = false),
            ),
        )
        // Classpath JAR read ignored when ignoreClasspathJars = true
        evaluator.evaluateSyscall(
            NonBlockingObservation(
                syscall = ObservedTestSyscall.OPENAT,
                syscallNumber = 257,
                fdMeta = null,
                pathOperand = "/opt/app/lib/demo.jar",
                pollHasNonZeroTimeout = false,
                correlation = activeCarrier(),
            ),
        )
        // Non-blocking socket allowed
        evaluator.evaluateSyscall(
            NonBlockingObservation(
                syscall = ObservedTestSyscall.READ,
                syscallNumber = 0,
                fdMeta = fdMeta(fd = 10, kind = FdKind.EXTERNAL_NETWORK_SOCKET, nonBlocking = true, peer = NetworkEndpoint("127.0.0.1", 8080)),
                pathOperand = null,
                pollHasNonZeroTimeout = false,
                correlation = activeCarrier(),
            ),
        )
        // Event loop selector poll ignored
        evaluator.evaluateSyscall(
            NonBlockingObservation(
                syscall = ObservedTestSyscall.PPOLL,
                syscallNumber = 271,
                fdMeta = fdMeta(fd = 11, kind = FdKind.EVENT_LOOP_SELECTOR, nonBlocking = true),
                pathOperand = null,
                pollHasNonZeroTimeout = true,
                correlation = activeCarrier(),
            ),
        )
        assertTrue(evaluator.violations().isEmpty(), "Expected 0 violations for excluded/non-blocking events, got ${evaluator.violations()}")

        // Positive triggers on active ForkJoinPool carrier (with Linux 15-char truncated osThreadName)
        evaluator.evaluateSyscall(
            NonBlockingObservation(
                syscall = ObservedTestSyscall.READ,
                syscallNumber = 0,
                fdMeta = fdMeta(fd = 12, kind = FdKind.REGULAR_FILE_APP, nonBlocking = false, path = "/data/secret.bin"),
                pathOperand = null,
                pollHasNonZeroTimeout = false,
                correlation = activeCarrier(),
                eventMeta = NonBlockingEventMeta(tid = 101, notifId = 1L),
            ),
        )
        evaluator.evaluateSyscall(
            NonBlockingObservation(
                syscall = ObservedTestSyscall.RECVFROM,
                syscallNumber = 45,
                fdMeta = fdMeta(fd = 13, kind = FdKind.DB_SOCKET, nonBlocking = false, peer = NetworkEndpoint("127.0.0.1", 5432)),
                pathOperand = null,
                pollHasNonZeroTimeout = false,
                correlation = activeCarrier(),
                eventMeta = NonBlockingEventMeta(tid = 101, notifId = 2L),
            ),
        )
        evaluator.evaluateSyscall(
            NonBlockingObservation(
                syscall = ObservedTestSyscall.CLOCK_NANOSLEEP,
                syscallNumber = 230,
                fdMeta = null,
                pathOperand = null,
                pollHasNonZeroTimeout = false,
                correlation = activeCarrier(),
                eventMeta = NonBlockingEventMeta(tid = 101, notifId = 3L),
            ),
        )
        evaluator.evaluateSyscall(
            NonBlockingObservation(
                syscall = ObservedTestSyscall.PPOLL,
                syscallNumber = 271,
                fdMeta = null,
                pathOperand = null,
                pollHasNonZeroTimeout = true,
                correlation = activeCarrier(),
                eventMeta = NonBlockingEventMeta(tid = 101, notifId = 4L),
            ),
        )
        evaluator.evaluateSyscall(
            NonBlockingObservation(
                syscall = ObservedTestSyscall.FUTEX,
                syscallNumber = 202,
                fdMeta = null,
                pathOperand = null,
                pollHasNonZeroTimeout = false,
                correlation = activeCarrier(),
                eventMeta = NonBlockingEventMeta(tid = 101, notifId = 5L),
            ),
        )
        // Stale notifId=6 must be discarded on commit(false)
        evaluator.evaluateSyscall(
            NonBlockingObservation(
                syscall = ObservedTestSyscall.NANOSLEEP,
                syscallNumber = 35,
                fdMeta = null,
                pathOperand = null,
                pollHasNonZeroTimeout = false,
                correlation = activeCarrier(),
                eventMeta = NonBlockingEventMeta(tid = 101, notifId = 6L),
            ),
        )

        // Nothing visible before commit
        assertTrue(evaluator.violations().isEmpty())
        for (id in 1L..5L) evaluator.onCommit(id, valid = true)
        evaluator.onCommit(6L, valid = false)

        val rules = evaluator.violations().map { it.rule }.toSet()
        assertEquals(
            setOf(
                ViolationRule.BLOCKING_FILE_IO_ON_NONBLOCKING_THREAD,
                ViolationRule.BLOCKING_SOCKET_ON_NONBLOCKING_THREAD,
                ViolationRule.BLOCKING_SLEEP_ON_NONBLOCKING_THREAD,
                ViolationRule.BLOCKING_POLL_ON_NONBLOCKING_THREAD,
                ViolationRule.CONTENDED_FUTEX_ON_NONBLOCKING_THREAD,
            ),
            rules,
        )
    }

    @Test
    fun `forbidContendedFutex zero-arg builder call defaults to true while unset stays false`() {
        val unset = NonBlockingSpec.builder().build()
        val enabled = NonBlockingSpec.builder().forbidContendedFutex().build()
        val disabled = NonBlockingSpec.builder().forbidContendedFutex(false).build()
        assertTrue(!unset.forbidContendedFutex)
        assertTrue(enabled.forbidContendedFutex)
        assertTrue(!disabled.forbidContendedFutex)
    }

    @Test
    fun `includeUnboundMatchingThreads flags blocking sleep without enterTask while ignoring idle futex park`() {
        val spec =
            NonBlockingSpec
                .builder()
                .includeUnboundMatchingThreads()
                .forbidContendedFutex()
                .build()
        val evaluator = NonBlockingPurityEvaluator(spec)
        val unboundCarrier = corr(threadName = "ForkJoinPool-1-worker-2", osThreadName = "ForkJoinPool-1-", carrierName = null, active = false)

        evaluator.evaluateSyscall(
            NonBlockingObservation(
                syscall = ObservedTestSyscall.FUTEX,
                syscallNumber = 202,
                fdMeta = null,
                pathOperand = null,
                pollHasNonZeroTimeout = false,
                correlation = unboundCarrier,
            ),
        )
        assertTrue(evaluator.violations().isEmpty(), "Idle unbound worker futex park must not trip forbidContendedFutex")

        evaluator.evaluateSyscall(
            NonBlockingObservation(
                syscall = ObservedTestSyscall.CLOCK_NANOSLEEP,
                syscallNumber = 230,
                fdMeta = null,
                pathOperand = null,
                pollHasNonZeroTimeout = false,
                correlation = unboundCarrier,
            ),
        )
        assertEquals(listOf(ViolationRule.BLOCKING_SLEEP_ON_NONBLOCKING_THREAD), evaluator.violations().map { it.rule })

        val truncatedOnly = corr(threadName = "ForkJoinPool-1-", osThreadName = "ForkJoinPool-1-", carrierName = null, active = false)
        evaluator.evaluateSyscall(
            NonBlockingObservation(
                syscall = ObservedTestSyscall.CLOCK_NANOSLEEP,
                syscallNumber = 230,
                fdMeta = null,
                pathOperand = null,
                pollHasNonZeroTimeout = false,
                correlation = truncatedOnly,
            ),
        )
        assertEquals(
            listOf(ViolationRule.BLOCKING_SLEEP_ON_NONBLOCKING_THREAD, ViolationRule.BLOCKING_SLEEP_ON_NONBLOCKING_THREAD),
            evaluator.violations().map { it.rule },
        )
    }

    private fun activeCarrier(): TaskCorrelation =
        corr(
            threadName = "vt-worker",
            osThreadName = "ForkJoinPool-1-",
            carrierName = "ForkJoinPool-1-worker-2",
            active = true,
        )

    private fun corr(
        threadName: String,
        osThreadName: String?,
        carrierName: String?,
        active: Boolean,
    ): TaskCorrelation =
        TaskCorrelation(
            scopeId = 1L,
            logicalThreadId = 77L,
            threadName = threadName,
            isVirtual = carrierName != null,
            isTaskActive = active,
            stackTrace = emptyList(),
            osThreadName = osThreadName,
            carrierThreadName = carrierName,
        )

    private fun fdMeta(
        fd: Int,
        kind: FdKind,
        nonBlocking: Boolean,
        path: String? = null,
        peer: NetworkEndpoint? = null,
    ): ObservedFdMetadata = ObservedFdMetadata(fd, kind, nonBlocking, path, peer, 123L, 1L, fd.toLong())
}
