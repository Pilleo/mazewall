package dev.mazewall.enforcer.subprocess

import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

/**
 * Tracks active host-side [dev.mazewall.enforcer.api.SealedProcessSpawner] channels separately from
 * [dev.mazewall.enforcer.state.ContainmentStateRegistry] so Tier 1 attestation reads
 * `spawnerChannelOpen` linearly under the process lock without widening PITest state targets.
 */
internal object SealedSpawnerRegistry {
    private val openCount = AtomicInteger(0)

    fun registerOpen() {
        openCount.incrementAndGet()
    }

    fun unregisterOpen() {
        openCount.updateAndGet { current -> maxOf(0, current - 1) }
    }

    fun hasOpenChannel(): Boolean = openCount.get() > 0

    internal fun resetForTests() {
        openCount.set(0)
    }
}

/**
 * Tracks helper-side Zone 0 ceiling state (`PR_SET_DUMPABLE=0` + Landlock probe + `TSYNC` Layer 1
 * Seccomp installed), gating `SubprocessLauncher.startFromSealedHelper`.
 */
internal object SealedSpawnerHelperState {
    private val helperSealed = AtomicBoolean(false)

    fun markSealed() {
        helperSealed.set(true)
    }

    fun isHelperSealed(): Boolean = helperSealed.get()

    internal fun resetForTests() {
        helperSealed.set(false)
    }
}
