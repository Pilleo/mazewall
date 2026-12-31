// @ref: docs/architecture/portals.md
@file:OptIn(
    dev.mazewall.enforcer.api.MazewallExperimental::class,
    dev.mazewall.platform.lifecycle.MazewallInternal::class,
)

package dev.mazewall.portal

import dev.mazewall.platform.fd.CleanupFailures
import dev.mazewall.platform.lifecycle.MazewallInternal
import dev.mazewall.portal.wire.PortalCallbackScope
import dev.mazewall.portal.wire.PortalHandleProxy
import java.lang.ref.Cleaner
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference
import java.util.function.Consumer

/**
 * Marks a worker-side session interface that crosses the portal boundary as an
 * opaque epoch-pinned remote handle rather than a serialized value.
 *
 * Annotated contracts must be `public` top-level or `public static` nested, non-generic
 * interfaces extending [AutoCloseable], and are supported strictly as direct non-null return
 * types of root service methods (not as parameters, nullable returns, DTO fields, collections,
 * or sub-handles).
 *
 * **Multi-tenant note:** cross-tenant handle invocation is always blocked (`NOT_STARTED`),
 * but multi-tenant worker heap isolation requires [PortalRecyclePolicy.TenantLease]; under
 * [PortalRecyclePolicy.Reuse], a worker pool remains a single confidentiality domain.
 */
@MustBeDocumented
@Target(AnnotationTarget.CLASS)
@Retention(AnnotationRetention.RUNTIME)
public annotation class PortalHandle

/**
 * Immutable 64-bit opaque remote handle token packing `(workerEpoch: Int, slotId: Int)`.
 *
 * Both components are strictly positive (`> 0`) so negative and zero wire sentinels are rejected.
 */
@MazewallInternal
public class PortalHandleToken(
    public val raw: Long,
) {
    init {
        require(workerEpoch > 0) { "portal handle workerEpoch must be positive: $workerEpoch" }
        require(slotId > 0) { "portal handle slotId must be positive: $slotId" }
    }

    public val workerEpoch: Int
        get() = (raw ushr Int.SIZE_BITS).toInt()

    public val slotId: Int
        get() = raw.toInt()

    public fun isSameEpoch(expectedEpoch: Int): Boolean = workerEpoch == expectedEpoch

    override fun equals(other: Any?): Boolean = other is PortalHandleToken && raw == other.raw

    override fun hashCode(): Int = raw.hashCode()

    override fun toString(): String = "PortalHandleToken(epoch=$workerEpoch, slot=$slotId)"

    @MazewallInternal
    public companion object {
        private const val SLOT_ID_MASK: Long = 0xFFFF_FFFFL

        @JvmStatic
        public fun pack(
            workerEpoch: Int,
            slotId: Int,
        ): PortalHandleToken {
            require(workerEpoch > 0) { "portal handle workerEpoch must be positive: $workerEpoch" }
            require(slotId > 0) { "portal handle slotId must be positive: $slotId" }
            return PortalHandleToken((workerEpoch.toLong() shl Int.SIZE_BITS) or (slotId.toLong() and SLOT_ID_MASK))
        }

        @JvmStatic
        public fun fromRaw(raw: Long): PortalHandleToken = PortalHandleToken(raw)
    }
}

/**
 * Host-side ref-counted lifecycle pin for a single remote [@PortalHandle] instance.
 *
 * State word layout (64-bit [AtomicLong]):
 * - bit 63: `CLOSED` (irreversible once [close] or GC leak cleanup claims closure)
 * - bit 62: `RELEASE_SENT` (irreversible once `HANDLE_RELEASE` is dispatched)
 * - bits 0..30: `inFlightCount` (active RPCs currently referencing this handle)
 *
 * Concurrent [close] during an in-flight RPC flips `CLOSED` immediately and defers
 * `HANDLE_RELEASE` to the last exiting call so worker-side `AutoCloseable.close()` never
 * races an active invocation. When [PortalCallbackScope.isInsideWorkerCallback] is `true`,
 * release is always enqueued non-blockingly via [onReleaseDeferred] to prevent callback-thread
 * self-deadlock on single-worker pools (H-1).
 */
@MazewallInternal
public class PortalHandlePin(
    public val token: PortalHandleToken,
    public val isolationGroup: String = "default",
    public val contractName: String = "",
    public val ownerTenantId: String? = null,
    private val isEpochLive: () -> Boolean,
    private val onReleaseSync: (PortalHandleToken) -> Unit,
    private val onReleaseDeferred: (PortalHandleToken) -> Unit = onReleaseSync,
) : AutoCloseable {
    internal val stateWord: AtomicLong = AtomicLong(0L)
    private val cleanableRef = AtomicReference<Cleaner.Cleanable?>(null)

    public val isClosed: Boolean
        get() = (stateWord.get() and CLOSED_BIT) != 0L

    public val isLive: Boolean
        get() = !isClosed && isEpochLive()

    internal fun attachCleanable(cleanable: Cleaner.Cleanable) {
        if (!cleanableRef.compareAndSet(null, cleanable)) {
            cleanable.clean()
            return
        }
        if (isClosed) {
            cleanableRef.getAndSet(null)?.clean()
        }
    }

    public fun requireLive(): PortalHandleToken {
        if (isClosed) {
            throw PortalCallException(
                "portal handle $token is closed",
                PortalInvocationEvidence.NOT_STARTED,
            )
        }
        checkTenantMatch()
        if (!isEpochLive()) {
            throw stateLostException()
        }
        return token
    }

    public fun enterCall(): PortalHandleToken {
        if (isClosed) {
            failNotStarted("portal handle $token is closed")
        }
        checkTenantMatch()
        while (true) {
            val cur = stateWord.get()
            if ((cur and CLOSED_BIT) != 0L) {
                failNotStarted("portal handle $token is closed")
            }
            val inFlight = cur and IN_FLIGHT_MASK
            if (inFlight >= MAX_IN_FLIGHT) {
                failNotStarted("portal handle in-flight call limit exceeded")
            }
            if (stateWord.compareAndSet(cur, cur + 1L)) {
                break
            }
        }
        if (!isEpochLive()) {
            exitCall()
            throw stateLostException()
        }
        return token
    }

    public fun exitCall() {
        var shouldReleaseNow = false
        while (true) {
            val cur = stateWord.get()
            val inFlight = cur and IN_FLIGHT_MASK
            check(inFlight > 0L) { "portal handle exitCall without matching enterCall" }
            val nextInFlight = inFlight - 1L
            val closed = (cur and CLOSED_BIT) != 0L
            val releaseNotSent = (cur and RELEASE_SENT_BIT) == 0L
            val trigger = closed && nextInFlight == 0L && releaseNotSent
            val next =
                (cur and IN_FLIGHT_MASK.inv()) or
                    nextInFlight or
                    (if (trigger) RELEASE_SENT_BIT else 0L)
            if (stateWord.compareAndSet(cur, next)) {
                shouldReleaseNow = trigger
                break
            }
        }
        if (shouldReleaseNow) {
            dispatchRelease()
        }
    }

    // SUPPRESSION-RATIONALE: [cleanup-boundary] Preserve primary RPC failure while releasing in-flight ref-count and promoting fatal Errors via CleanupFailures.merge.
    @Suppress("TooGenericExceptionCaught")
    public fun <T> withPinnedCall(block: (PortalHandleToken) -> T): T {
        val liveToken = enterCall()
        var primary: Throwable? = null
        return try {
            block(liveToken)
        } catch (failure: Throwable) {
            primary = failure
            throw failure
        } finally {
            finishPinnedCall(primary)
        }
    }

    public override fun close() {
        var shouldReleaseNow = false
        while (true) {
            val cur = stateWord.get()
            if ((cur and CLOSED_BIT) != 0L) return
            val inFlight = cur and IN_FLIGHT_MASK
            val trigger = inFlight == 0L && (cur and RELEASE_SENT_BIT) == 0L
            val next = cur or CLOSED_BIT or (if (trigger) RELEASE_SENT_BIT else 0L)
            if (stateWord.compareAndSet(cur, next)) {
                shouldReleaseNow = trigger
                break
            }
        }
        cleanableRef.getAndSet(null)?.clean()
        if (shouldReleaseNow) {
            dispatchRelease()
        }
    }

    // SUPPRESSION-RATIONALE: [cleanup-boundary] Fold secondary exitCall failures onto primary Throwable without masking it while promoting fatal Errors.
    @Suppress("TooGenericExceptionCaught")
    private fun finishPinnedCall(primary: Throwable?) {
        try {
            exitCall()
        } catch (fatal: Error) {
            throw if (primary != null) CleanupFailures.merge(primary, fatal) else fatal
        } catch (secondary: Exception) {
            if (primary != null) {
                if (secondary !== primary) primary.addSuppressed(secondary)
            } else {
                throw secondary
            }
        }
    }

    private fun failNotStarted(message: String): Nothing = throw PortalCallException(message, PortalInvocationEvidence.NOT_STARTED)

    private fun dispatchRelease() {
        if (!isEpochLive()) return
        if (PortalCallbackScope.isInsideWorkerCallback()) {
            onReleaseDeferred(token)
        } else {
            onReleaseSync(token)
        }
    }

    private fun checkTenantMatch() {
        if (PortalTenantContext.currentTenant() != ownerTenantId) {
            throw PortalCallException("portal handle tenant mismatch", PortalInvocationEvidence.NOT_STARTED)
        }
    }

    private fun stateLostException(): PortalStateLostException =
        PortalStateLostException(
            group = isolationGroup,
            reason = "portal worker epoch ${token.workerEpoch} is no longer live",
            workerEpoch = token.workerEpoch,
            cause = null,
        )

    @MazewallInternal
    public companion object {
        internal const val CLOSED_BIT: Long = Long.MIN_VALUE
        internal const val RELEASE_SENT_BIT: Long = 1L shl 62
        private const val IN_FLIGHT_MASK: Long = 0x7FFF_FFFFL
        private const val MAX_IN_FLIGHT: Long = IN_FLIGHT_MASK
    }
}

/** Public inspection and worker-death observation helpers for remote [@PortalHandle] proxies. */
public object PortalHandles {
    /** Registers a broker-authoritative worker death listener on a [PortalRuntime]. */
    @JvmStatic
    public fun onDeath(
        runtime: PortalRuntime,
        listener: Consumer<PortalDeathEvent>,
    ): AutoCloseable = runtime.registerDeathListener(listener)

    /** Registers a broker-authoritative worker death listener on an [IsolatedPortal]. */
    @JvmStatic
    public fun onDeath(
        portal: IsolatedPortal<*>,
        listener: Consumer<PortalDeathEvent>,
    ): AutoCloseable = portal.registerDeathListener(listener)

    /**
     * Returns `true` if [handle] is a Mazewall remote handle proxy whose pin has not been closed
     * and whose owning worker epoch is still live.
     */
    @Suppress("MissingUseCall") // SUPPRESSION-RATIONALE: [borrowed-reference] Inspecting handle pin liveness does not transfer or close pin ownership.
    @JvmStatic
    public fun isLive(handle: AutoCloseable): Boolean = (handle as? PortalHandleProxy)?.portalHandlePin()?.isLive == true

    /**
     * Returns the broker-authoritative `workerEpoch` owning [handle] (correlating with
     * [PortalDeathEvent.workerEpoch]). Throws [IllegalArgumentException] if [handle] is not
     * a Mazewall remote handle proxy.
     */
    @Suppress("MissingUseCall") // SUPPRESSION-RATIONALE: [borrowed-reference] Reading handle pin workerEpoch does not transfer or close pin ownership.
    @JvmStatic
    public fun workerEpoch(handle: AutoCloseable): Int {
        val proxy =
            handle as? PortalHandleProxy
                ?: throw IllegalArgumentException("object is not a Mazewall @PortalHandle proxy: ${handle.javaClass.name}")
        return proxy.portalHandlePin().token.workerEpoch
    }
}
