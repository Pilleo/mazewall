// @ref: docs/architecture/portals.md
@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.portal

import dev.mazewall.portal.wire.PortalMethod
import java.util.concurrent.TimeUnit

/** Test/diagnostics view of live (tracked) worker slots. */
internal fun ProcessBroker.trackedWorkers(): Int = registries.trackedSlots.size

internal fun ProcessBroker.provisionalWorkers(): Int = registries.provisionalSlots.size + registries.provisionalAttempts.size

internal fun ProcessBroker.isRestartCooldownActive(): Boolean = workerOwnership.isRestartCooldownActive()

internal fun ProcessBroker.activeHandleCount(): Int = handleRegistry.activeHandleCount()

internal fun ProcessBroker.leakedHandleCount(): Long = handleRegistry.leakedHandleCount()

internal fun ProcessBroker.sleep(millis: Int) {
    val buf = byteArrayOf((millis ushr 24).toByte(), (millis ushr 16).toByte(), (millis ushr 8).toByte(), millis.toByte())
    val _ = call(PortalMethod.Sleep, buf, emptyList())
}

internal fun ProcessBroker.crashIdleWorkerProcess() {
    val slot = idle.poll(limits.callTimeoutMs, TimeUnit.MILLISECONDS) ?: throw PortalCallException("no idle worker to crash")
    slot.process.terminate()
    idle.put(slot)
}
