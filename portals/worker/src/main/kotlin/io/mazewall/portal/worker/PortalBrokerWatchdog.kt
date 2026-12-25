package io.mazewall.portal.worker

import io.mazewall.portal.spi.PortalChannel
import java.util.concurrent.atomic.AtomicBoolean

internal object PortalBrokerWatchdog {
    private const val POLL_INTERVAL_MS = 50L
    private const val THREAD_NAME = "portal-broker-watchdog"

    fun start(
        channel: PortalChannel,
        active: AtomicBoolean,
    ): Thread =
        Thread
            .ofPlatform()
            .daemon(true)
            .name(THREAD_NAME)
            .start {
                while (active.get() && !Thread.currentThread().isInterrupted) {
                    if (pollDisconnected(channel, active) && active.get()) {
                        Runtime.getRuntime().halt(1)
                    }
                    if (!awaitNextTick(active)) return@start
                }
            }

    // SUPPRESSION-RATIONALE: [watchdog-boundary] Any unexpected poll error while active must fail closed via Runtime.halt(1) rather than leaving an orphaned worker alive.
    @Suppress("TooGenericExceptionCaught")
    private fun pollDisconnected(
        channel: PortalChannel,
        active: AtomicBoolean,
    ): Boolean =
        try {
            channel.pollPeerDisconnected()
        } catch (_: Throwable) {
            active.get()
        }

    private fun awaitNextTick(active: AtomicBoolean): Boolean =
        try {
            Thread.sleep(POLL_INTERVAL_MS)
            true
        } catch (_: InterruptedException) {
            if (active.get()) Thread.currentThread().interrupt()
            false
        }
}
