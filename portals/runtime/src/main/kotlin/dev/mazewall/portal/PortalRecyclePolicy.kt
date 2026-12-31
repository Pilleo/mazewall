package dev.mazewall.portal

import java.time.Duration
import java.util.function.Supplier

/**
 * Deterministic worker recycling policy for stateless portal worker pools.
 *
 * Unlike crash recovery, deterministic recycles bypass [PortalRestartBudget] and do not
 * emit worker crash diagnostics.
 */
public sealed interface PortalRecyclePolicy {
    /** Reuse healthy workers until failure, caller timeout, or broker close. */
    public data object Reuse : PortalRecyclePolicy

    /** Recycle the worker after every completed invocation. */
    public data object OneShot : PortalRecyclePolicy

    /** Recycle the worker after completing [maxCalls] invocations. */
    public data class MaxCalls(
        public val maxCalls: Int,
    ) : PortalRecyclePolicy {
        init {
            require(maxCalls >= 1) { "maxCalls must be at least 1" }
        }
    }

    /** Recycle the worker once its uptime reaches [maxUptime]. */
    public data class MaxUptime(
        public val maxUptime: Duration,
    ) : PortalRecyclePolicy {
        init {
            require(!maxUptime.isZero && !maxUptime.isNegative) { "maxUptime must be positive" }
        }
    }

    /**
     * Bind each worker to the calling tenant from [PortalTenantContext] and prevent
     * cross-tenant reuse. Idle workers older than [idleTimeout] are recycled.
     */
    public data class TenantLease(
        public val idleTimeout: Duration,
    ) : PortalRecyclePolicy {
        init {
            require(!idleTimeout.isZero && !idleTimeout.isNegative) { "idleTimeout must be positive" }
        }
    }
}

/**
 * Scoped-value carrier for the active portal tenant identity used by [PortalRecyclePolicy.TenantLease].
 */
public object PortalTenantContext {
    private val currentTenantValue: ScopedValue<String> = ScopedValue.newInstance()

    /** Returns the tenant bound to the current dynamic scope, or `null` if none is bound. */
    @JvmStatic
    public fun currentTenant(): String? = if (currentTenantValue.isBound) currentTenantValue.get() else null

    /** Executes [block] with [tenantId] bound as the current tenant. */
    @JvmSynthetic
    public fun <T> withTenant(
        tenantId: String,
        block: () -> T,
    ): T {
        require(tenantId.isNotBlank()) { "tenantId must not be blank" }
        return ScopedValue.where(currentTenantValue, tenantId).call<T, Throwable>(block)
    }

    /** Executes [supplier] with [tenantId] bound as the current tenant. */
    @JvmStatic
    public fun <T> withTenant(
        tenantId: String,
        supplier: Supplier<T>,
    ): T {
        require(tenantId.isNotBlank()) { "tenantId must not be blank" }
        return ScopedValue.where(currentTenantValue, tenantId).call<T, RuntimeException> { supplier.get() }
    }

    /** Executes [action] with [tenantId] bound as the current tenant. */
    @JvmStatic
    public fun withTenant(
        tenantId: String,
        action: Runnable,
    ) {
        require(tenantId.isNotBlank()) { "tenantId must not be blank" }
        ScopedValue.where(currentTenantValue, tenantId).run(action)
    }

    internal fun <T> withCaptured(
        tenantId: String?,
        action: () -> T,
    ): T =
        if (tenantId != null) {
            ScopedValue.where(currentTenantValue, tenantId).call<T, Throwable>(action)
        } else {
            action()
        }
}
