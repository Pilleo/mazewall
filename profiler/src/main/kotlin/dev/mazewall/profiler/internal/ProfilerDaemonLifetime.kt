package dev.mazewall.profiler.internal

import java.time.Duration
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

/** JVM hooks run concurrently; a child must outlive sessions owned by application shutdown. */
internal class ProfilerDaemonLifetime {
    private enum class Admission { OPEN, CLOSING }

    private data class State(
        val admission: Admission,
        val sessions: Int,
    ) {
        fun acquire(): State =
            when (admission) {
                Admission.OPEN -> copy(sessions = Math.incrementExact(sessions))
                Admission.CLOSING -> error("Profiler daemon is shutting down")
            }

        fun release(): State {
            check(sessions > 0) { "Profiler session lease already retired" }
            return copy(sessions = sessions - 1)
        }
    }

    private val gate = Any()
    private val drained = CountDownLatch(1)
    private var state = State(Admission.OPEN, 0)

    fun acquire(): AutoCloseable =
        synchronized(gate) {
            state = state.acquire()
            var released = false
            AutoCloseable {
                synchronized(gate) {
                    if (!released) {
                        state = state.release()
                        released = true
                        if (state.admission == Admission.CLOSING && state.sessions == 0) {
                            drained.countDown()
                        }
                    }
                }
            }
        }

    fun awaitSessions(timeout: Duration): Boolean {
        require(!timeout.isNegative)
        synchronized(gate) {
            state = state.copy(admission = Admission.CLOSING)
            if (state.sessions == 0) {
                drained.countDown()
                return true
            }
        }
        return try {
            drained.await(timeout.toNanos(), TimeUnit.NANOSECONDS)
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            false
        }
    }
}
