package dev.mazewall.enforcer.internal.execution

import dev.mazewall.ffi.enforcer.internal.PreparedPath
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.fd.CleanupFailures
import java.nio.file.Path

internal class HelperSupportCapture private constructor(
    private val native: NativeEngine,
    private val owner: Owner,
) {
    private sealed interface CarrierState {
        data object Capturing : CarrierState

        class Prepared(
            val domain: OwnedDomain,
        ) : CarrierState

        class Cleaning(
            val cleanupActor: Thread,
        ) : CarrierState
    }

    private sealed interface Owner {
        class Domain(
            val domain: OwnedDomain,
        ) : Owner

        class Carrier(
            val carrier: ScopingPreparation.ClaimProgress,
            val actor: Thread,
        ) : Owner {
            @Volatile
            var state: CarrierState = CarrierState.Capturing
        }
    }

    constructor(domain: OwnedDomain, native: NativeEngine) : this(native, Owner.Domain(domain))
    constructor(carrier: ScopingPreparation.ClaimProgress, native: NativeEngine) : this(native, Owner.Carrier(carrier, Thread.currentThread()))

    private val slots = mutableListOf<PreparedPath.TrackedOPathSlot>()

    internal val ownerIdentityForTest: Any
        get() = owner

    internal val claimCarrierForTest: ScopingPreparation.ClaimProgress
        get() = (owner as Owner.Carrier).carrier

    fun prepareTransfer(
        carrier: ScopingPreparation.ClaimProgress,
        domain: OwnedDomain,
    ) {
        val current = owner as? Owner.Carrier
        check(current != null && current.carrier === carrier && current.actor === Thread.currentThread()) { "Foreign helper support carrier" }
        check(current.state === CarrierState.Capturing)
        current.state = CarrierState.Prepared(domain)
    }

    fun open(path: Path): PreparedPath {
        check(permitsActor(cleanup = false)) { "Foreign helper support open" }
        val slot = PreparedPath.TrackedOPathSlot(native, path, "close helper support $path", "Helper support close is in progress")
        slots.add(slot)
        return slot.open()
    }

    fun permits(
        slot: PreparedPath.TrackedOPathSlot,
        source: NativeEngine,
        cleanup: Boolean,
    ): Boolean = slots.any { it === slot } && source === native && permitsActor(cleanup)

    fun authorizeCarrierCleanup(preparation: ScopingPreparation) {
        val current = owner as? Owner.Carrier ?: error("Helper support is not carrier owned")
        val state = preparation.state as? ScopingPreparation.State.Retiring
        check(state != null && state.progress.inFlight && state.helperCapture === this)
        check(current.carrier.helperCapture === this)
        check(current.actor === Thread.currentThread() || preparation.claimFinished.isDone)
        current.state = CarrierState.Cleaning(Thread.currentThread())
    }

    private fun permitsActor(cleanup: Boolean): Boolean =
        when (val current = owner) {
            is Owner.Domain -> current.domain.permitsHelperCapture(this, native, cleanup)
            is Owner.Carrier ->
                current.carrier.helperCapture === this &&
                    when (val carrierState = current.state) {
                        CarrierState.Capturing -> !cleanup && current.actor === Thread.currentThread()
                        is CarrierState.Prepared -> cleanup && carrierState.domain.permitsHelperCapture(this, native, true)
                        is CarrierState.Cleaning -> cleanup && carrierState.cleanupActor === Thread.currentThread()
                    }
        }

    fun requireCleanupActor() {
        check(permitsActor(cleanup = true)) { "Foreign helper support cleanup" }
    }

    fun close() {
        requireCleanupActor()
        var interrupted = Thread.interrupted()
        var failure: Throwable? = null
        try {
            slots.asReversed().forEach { slot ->
                val observed = slot.closeOwned()
                if (observed != null) {
                    if (observed.newlyDispatched && observed.cause is InterruptedException) {
                        interrupted = true
                        Thread.interrupted()
                    }
                    failure = CleanupFailures.merge(failure, observed.cause)
                }
            }
            failure?.let { throw it }
        } finally {
            if (interrupted) Thread.currentThread().interrupt()
        }
    }
}
