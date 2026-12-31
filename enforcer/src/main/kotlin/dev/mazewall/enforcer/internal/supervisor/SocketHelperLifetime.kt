package dev.mazewall.enforcer.internal.supervisor

import dev.mazewall.platform.fd.ResourceRetirement
import dev.mazewall.platform.fd.Retireable
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

private const val IO_QUIESCENCE_TIMEOUT_SECONDS = 5L

/** Cleanup owns the deadline even when interrupted; restore the flag after draining. */
internal fun awaitCleanupDeadline(
    timeoutNanos: Long,
    timeoutMessage: String = "Socket helper cleanup timed out",
    wait: (Long) -> Boolean,
) {
    var interrupted = Thread.interrupted()
    val deadline = System.nanoTime() + timeoutNanos
    try {
        while (true) {
            val remaining = deadline - System.nanoTime()
            check(remaining > 0) { timeoutMessage }
            try {
                check(wait(remaining)) { timeoutMessage }
                return
            } catch (_: InterruptedException) {
                interrupted = true
            }
        }
    } finally {
        if (interrupted) Thread.currentThread().interrupt()
    }
}

/** Stop admission immediately; commit each independent release only after it succeeds. */
internal class SocketHelperLifetime(
    private val reap: () -> Unit,
    private val closeChannel: () -> Unit,
) : Retireable {
    private enum class ConfinedIo { NotStarted, Active, Quiesced }

    private enum class ReleaseStep { Reap, Channel }

    private val ioGate = Any()
    private var confinedIo = ConfinedIo.NotStarted
    private val ioQuiesced = CountDownLatch(1)

    fun runConfinedIo(action: () -> Unit) {
        synchronized(ioGate) {
            check(accepting && confinedIo == ConfinedIo.NotStarted) { "Confined helper I/O owner already started or retired" }
            confinedIo = ConfinedIo.Active
        }
        try {
            action()
        } finally {
            synchronized(ioGate) { confinedIo = ConfinedIo.Quiesced }
            ioQuiesced.countDown()
        }
    }

    @Volatile
    var accepting: Boolean = true
        private set

    private var released: Set<ReleaseStep> = emptySet()
    private var closingAttempt: CountDownLatch? = null

    private fun retireStep(
        cleanup: ResourceRetirement,
        step: ReleaseStep,
        action: () -> Unit,
    ) {
        if (step in released) return
        cleanup.attempt {
            action()
            released = released + step
        }
    }

    override fun retire() {
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(IO_QUIESCENCE_TIMEOUT_SECONDS)
        val (attempt, active) = acquireCloseSlot(deadline)
        try {
            if (active) awaitCleanupDeadline(deadline - System.nanoTime()) { ioQuiesced.await(it, TimeUnit.NANOSECONDS) }
            val cleanup = ResourceRetirement()
            retireStep(cleanup, ReleaseStep.Reap, reap)
            retireStep(cleanup, ReleaseStep.Channel, closeChannel)
            cleanup.finish()
        } finally {
            synchronized(ioGate) {
                if (closingAttempt === attempt) closingAttempt = null
            }
            attempt.countDown()
        }
    }

    private fun acquireCloseSlot(deadline: Long): Pair<CountDownLatch, Boolean> {
        while (true) {
            val existing = synchronized(ioGate) {
                accepting = false
                val activeClose = closingAttempt
                if (activeClose == null) {
                    val next = CountDownLatch(1)
                    closingAttempt = next
                    return next to (confinedIo == ConfinedIo.Active)
                }
                activeClose
            }
            awaitCleanupDeadline(deadline - System.nanoTime(), "Concurrent socket helper lifetime close timed out") {
                existing.await(it, TimeUnit.NANOSECONDS)
            }
        }
    }
}
