package dev.mazewall.enforcer.internal.supervisor

import java.util.concurrent.CountDownLatch

internal enum class PoolProvisioning { Legacy, PrestartedConfined }

internal sealed interface ConfinedSessionState {
    data object Unreserved : ConfinedSessionState

    data class SettingUp(
        val binding: ConfinedBinding,
        val slot: SocketHelper,
    ) : ConfinedSessionState

    data class ConfinedReady(
        val binding: ConfinedBinding,
        val slot: SocketHelper,
    ) : ConfinedSessionState

    data class Retiring(
        val binding: ConfinedBinding,
        val slot: SocketHelper,
    ) : ConfinedSessionState

    data class Retired(
        val binding: ConfinedBinding,
    ) : ConfinedSessionState

    fun retiring(): ConfinedSessionState =
        when (this) {
            is SettingUp -> Retiring(binding, slot)
            is ConfinedReady -> Retiring(binding, slot)
            Unreserved, is Retiring, is Retired -> this
        }

    fun afterSetup(result: ConfinedSetupResult): ConfinedSessionState =
        when (this) {
            is SettingUp -> when (result) {
                is ConfinedSetupResult.Ready -> {
                    check(result.binding == binding)
                    ConfinedReady(binding, slot)
                }
                is ConfinedSetupResult.Rejected -> Retiring(binding, slot)
            }
            Unreserved, is ConfinedReady, is Retiring, is Retired -> this
        }
}

internal sealed interface PoolPhase {
    val isClosed: Boolean get() = false
    val isPrewarmed: Boolean get() = false
    val isSpent: Boolean get() = false

    data object Initial : PoolPhase

    data object Prewarmed : PoolPhase {
        override val isPrewarmed: Boolean = true
    }

    data object ConfinedSpent : PoolPhase {
        override val isPrewarmed: Boolean = true
        override val isSpent: Boolean = true
    }

    data class Closing(
        val attempt: CountDownLatch,
        override val isSpent: Boolean,
    ) : PoolPhase {
        override val isClosed: Boolean = true
    }

    data class Closed(
        override val isSpent: Boolean,
    ) : PoolPhase {
        override val isClosed: Boolean = true
    }
}

internal sealed interface ReapState {
    val latchOrNull: CountDownLatch? get() = null
    val failureObserved: Boolean get() = false

    data object None : ReapState

    data class InFlight(
        override val latchOrNull: CountDownLatch,
    ) : ReapState

    data class Failed(
        override val latchOrNull: CountDownLatch,
        val failure: Throwable,
        override val failureObserved: Boolean = false,
    ) : ReapState

    data class Succeeded(
        override val latchOrNull: CountDownLatch,
    ) : ReapState
}
