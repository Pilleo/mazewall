package io.mazewall.enforcer.internal.supervisor

import io.mazewall.platform.fd.Retireable
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

private const val IO_QUIESCENCE_TIMEOUT_SECONDS = 5L

/** Stop admission immediately; commit each independent release only after it succeeds. */
internal class SocketHelperLifetime(
    private val reap: () -> Unit,
    private val closeChannel: () -> Unit,
    private val closeEndpoint: () -> Unit,
) : Retireable {
    private enum class ConfinedIo { NotStarted, Active, Quiesced }

    private enum class ReleaseStep { Reap, Channel, Endpoint }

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
        cleanup: SocketCleanup,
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
            if (active) SocketCleanup.await(deadline - System.nanoTime()) { ioQuiesced.await(it, TimeUnit.NANOSECONDS) }
            val cleanup = SocketCleanup()
            retireStep(cleanup, ReleaseStep.Reap, reap)
            retireStep(cleanup, ReleaseStep.Channel, closeChannel)
            retireStep(cleanup, ReleaseStep.Endpoint, closeEndpoint)
            cleanup.rethrow()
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
            SocketCleanup.await(deadline - System.nanoTime(), "Concurrent socket helper lifetime close timed out") {
                existing.await(it, TimeUnit.NANOSECONDS)
            }
        }
    }
}
