package dev.mazewall.portal.internal
import dev.mazewall.platform.lifecycle.Deadline
import dev.mazewall.portal.PortalCallException
import dev.mazewall.portal.PortalInvocationEvidence
import dev.mazewall.portal.PortalRuntimeLimits
import dev.mazewall.portal.wire.PortalCallbackScope
import dev.mazewall.portal.wire.PortalReplyBudget
import dev.mazewall.portal.wire.ReplyBudgetProfile
import java.util.concurrent.Semaphore
import java.util.concurrent.atomic.AtomicBoolean

/** Carries a single non-resetting call deadline across stateful lock waits into direct broker RPCs. */
internal object PortalCallDeadline {
    fun currentOrNull(): Deadline? = PortalCallbackScope.currentDeadlineOrNull()

    /**
     * Resolves the monotonic deadline for an entry with configured [callTimeoutMs], clamping
     * against any enclosing [PortalInvocationRetirement] or [PortalCallDeadline] so nested
     * portal calls can never extend an outer call's deadline.
     */
    fun effectiveDeadline(callTimeoutMs: Long): Deadline {
        val inherited = PortalInvocationRetirement.activeDeadlineOrNull() ?: currentOrNull()
        val own = Deadline.afterMillis(callTimeoutMs)
        return if (inherited != null && inherited.remainingNanos() < own.remainingNanos()) inherited else own
    }

    fun <T> withDeadline(
        deadline: Deadline,
        action: () -> T,
    ): T = PortalCallbackScope.withBoundDeadline(deadline, action)

    fun <T> withCaptured(
        deadline: Deadline?,
        action: () -> T,
    ): T = PortalCallbackScope.withCapturedDeadline(deadline, action)
}

/** Logical admission spans checkout and RPC delivery; physical worker retirement stays broker-owned. */
internal class PortalCallAdmission(
    private val limits: PortalRuntimeLimits,
    private val replies: PortalReplyBudget.Group = PortalReplyBudget().group(),
    private val checkBroker: () -> Unit = {},
) {
    private val capacity = Semaphore(limits.maxAdmissions)

    fun <T> withReplyLease(
        profile: ReplyBudgetProfile = ReplyBudgetProfile.STRUCTURED,
        deadline: Deadline,
        action: (PortalReplyBudget.ReplyLease) -> T,
    ): T {
        val lease = replies.newLease(profile = profile, deadline = deadline, evidence = PortalInvocationEvidence.UNKNOWN_COMPLETION)
        return try {
            action(lease)
        } finally {
            lease.retire()
        }
    }

    fun <T> withAdmission(
        payloadBytes: Int,
        capabilities: Int,
        ownedDeadline: Deadline?,
        action: (Deadline) -> T,
    ): T {
        val deadline = ownedDeadline ?: PortalCallDeadline.effectiveDeadline(limits.callTimeoutMs)
        checkBroker()
        return if (ownedDeadline == null) {
            enter(payloadBytes, capabilities).use { action(deadline) }
        } else {
            validate(payloadBytes, capabilities)
            action(deadline)
        }
    }

    fun enter(
        payloadBytes: Int,
        capabilities: Int,
    ): AutoCloseable {
        validate(payloadBytes, capabilities)
        if (!capacity.tryAcquire()) {
            throw PortalCallException("Portal admission limit reached", PortalInvocationEvidence.NOT_STARTED).apply {
                retryableNotStarted = true
            }
        }
        val released = AtomicBoolean()
        return AutoCloseable { if (released.compareAndSet(false, true)) capacity.release() }
    }

    fun validate(
        payloadBytes: Int,
        capabilities: Int,
    ) {
        if (payloadBytes !in 0..limits.maxRequestBytes || capabilities !in 0..limits.maxCapabilities) {
            throw PortalCallException("Portal request exceeds configured payload/capability bounds", PortalInvocationEvidence.NOT_STARTED)
        }
    }
}
