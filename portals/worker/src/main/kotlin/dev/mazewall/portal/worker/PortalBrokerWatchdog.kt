package dev.mazewall.portal.worker

import dev.mazewall.portal.spi.PortalChannel
import java.util.concurrent.atomic.AtomicBoolean

internal object PortalBrokerWatchdog {
    private const val POLL_INTERVAL_MS = 20L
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
                        haltAfterBrokerDisconnect(channel)
                    }
                    if (!awaitNextTick(active)) return@start
                }
            }

    // SUPPRESSION-RATIONALE: [watchdog-boundary] Stop the shared epoll daemon before Runtime.halt(1) so HotSpot does not wait ~300ms on epoll_wait in _thread_in_native; always halt even if cleanup fails.
    @Suppress("TooGenericExceptionCaught")
    private fun haltAfterBrokerDisconnect(channel: PortalChannel) {
        try {
            channel.stopPollerForHalt()
        } catch (_: Throwable) {
            Runtime.getRuntime().halt(1)
        } finally {
            Runtime.getRuntime().halt(1)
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
        } catch (failure: Error) {
            if (active.get()) Runtime.getRuntime().halt(1)
            throw failure
        } catch (_: Exception) {
            if (active.get()) Runtime.getRuntime().halt(1)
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
