package dev.mazewall.core

import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.platform.fd.FdEpoch
import dev.mazewall.platform.lifecycle.MazewallInternal

/**
 * Automatic Nth-fault-injection matrix oracle.
 *
 * Pass 0 runs [operation] with no injected fault to discover `N` checkpoint steps.
 * Subsequent passes `k = 1..N` fail step `k` with each fault in [faults] (defaulting to
 * `IllegalStateException` and `OutOfMemoryError` to exercise both ordinary rollback and fatal
 * `Error` precedence), asserting after every fault pass that:
 * 1. Zero [NativeArena] instances leaked relative to pre-call baseline.
 * 2. Zero owned [FdEpoch] descriptors leaked relative to pre-call baseline.
 * 3. Calling thread's interrupt flag is preserved.
 * 4. Fatal [Error] faults are never demoted beneath a non-fatal [Exception].
 */
@OptIn(MazewallInternal::class)
public object FaultMatrix {
    public interface FaultControl {
        /** Call before each fallible acquisition or handoff step. */
        public fun checkpoint(label: String)
    }

    public data class FaultCase(
        val name: String,
        val createThrowable: () -> Throwable,
    )

    public val DEFAULT_FAULTS: List<FaultCase> =
        listOf(
            FaultCase("IllegalStateException") { IllegalStateException("injected fault") },
            FaultCase("OutOfMemoryError") { OutOfMemoryError("injected fatal error") },
        )

    public data class MatrixReport(
        val discoveredCheckpoints: List<String>,
        val executedFaultRuns: Int,
    )

    public fun verifyRollback(
        faults: List<FaultCase> = DEFAULT_FAULTS,
        operation: (FaultControl) -> AutoCloseable?,
    ): MatrixReport {
        val discovered = ArrayList<String>()
        val probe =
            object : FaultControl {
                override fun checkpoint(label: String) {
                    discovered.add(label)
                }
            }
        operation(probe)?.close()
        check(discovered.isNotEmpty()) { "FaultMatrix discovered zero checkpoints" }

        var runs = 0
        for (targetIndex in discovered.indices) {
            val targetLabel = discovered[targetIndex]
            for (fault in faults) {
                runs++
                val beforeArenas = NativeArena.snapshotLive().map { it.id }.toSet()
                val beforeFds = FdEpoch.snapshotOwned().map { it.generation }.toSet()
                val wasInterrupted = Thread.currentThread().isInterrupted
                var step = 0
                val injected = fault.createThrowable()
                val controller =
                    object : FaultControl {
                        override fun checkpoint(label: String) {
                            if (step++ == targetIndex) throw injected
                        }
                    }
                val thrown =
                    try {
                        operation(controller)?.close()
                        null
                    } catch (failure: Throwable) {
                        failure
                    }
                if (thrown == null) {
                    throw AssertionError("FaultMatrix step #$targetIndex ($targetLabel, ${fault.name}) did not fail")
                }
                if (injected is Error && thrown !is Error) {
                    throw AssertionError(
                        "FaultMatrix step #$targetIndex ($targetLabel, ${fault.name}) demoted fatal Error to ${thrown.javaClass.name}",
                        thrown,
                    )
                }
                val leakedArenas = NativeArena.snapshotLive().filter { it.id !in beforeArenas }
                val leakedFds = FdEpoch.snapshotOwned().filter { it.generation !in beforeFds }
                if (leakedArenas.isNotEmpty() || leakedFds.isNotEmpty()) {
                    throw AssertionError(
                        ResourceLeakAssertions.formatLeakReport(
                            "FaultMatrix step #$targetIndex ($targetLabel, ${fault.name})",
                            leakedArenas,
                            leakedFds,
                        ),
                    )
                }
                val nowInterrupted = Thread.currentThread().isInterrupted
                if (wasInterrupted != nowInterrupted) {
                    if (wasInterrupted) Thread.currentThread().interrupt() else Thread.interrupted()
                    throw AssertionError(
                        "FaultMatrix step #$targetIndex ($targetLabel, ${fault.name}) altered thread interrupt flag: was=$wasInterrupted now=$nowInterrupted",
                    )
                }
            }
        }
        return MatrixReport(discoveredCheckpoints = discovered, executedFaultRuns = runs)
    }
}
