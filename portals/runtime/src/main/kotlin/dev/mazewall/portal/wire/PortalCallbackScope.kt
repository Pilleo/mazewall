// @ref: docs/architecture/portals.md
package dev.mazewall.portal.wire

import dev.mazewall.platform.lifecycle.Deadline
import dev.mazewall.platform.lifecycle.MazewallInternal
import dev.mazewall.portal.PortalCallException
import dev.mazewall.portal.PortalCallbackLimits
import dev.mazewall.portal.PortalInvocationEvidence
import java.util.Collections

/**
 * `ScopedValue`-backed dynamic scope shared by `ProcessBroker`, `PortalCallbackContext`,
 * `PortalSuspendBridge`, and `PortalLoopbackHarness`.
 *
 * Enforces two invariants on every portal call entry:
 * 1. **Unconditional acyclic guard**: re-entering any group in [CallbackFrame.activeGroups] fails
 *    immediately with [PortalInvocationEvidence.NOT_STARTED] at every depth (deadlock immunity).
 * 2. **Dual-consent depth cap**: when [CallbackFrame.depth] > 0, both the enclosing portal's
 *    `allowedMaxDepth` AND the target portal's `maxCallbackDepth` must strictly exceed `depth`
 *    (default `1` denies ALL nested portal calls from inside a worker callback).
 */
@MazewallInternal
public object PortalCallbackScope {
    @MazewallInternal
    public data class CallbackFrame(
        public val depth: Int,
        public val allowedMaxDepth: Int,
        public val activeGroups: Set<String>,
    ) {
        init {
            require(depth >= 0) { "callback depth must be non-negative: $depth" }
            require(allowedMaxDepth >= 1) { "allowedMaxDepth must be positive: $allowedMaxDepth" }
        }
    }

    private val activeFrame: ScopedValue<CallbackFrame> = ScopedValue.newInstance()
    private val activeDeadline: ScopedValue<Deadline> = ScopedValue.newInstance()

    /** Returns `true` when executing inside a worker-initiated host callback. */
    @JvmStatic
    public fun isInsideWorkerCallback(): Boolean = currentCallbackDepth() > 0

    /** Returns the active callback nesting depth (`0` outside any worker callback). */
    @JvmStatic
    public fun currentCallbackDepth(): Int = if (activeFrame.isBound) activeFrame.get().depth else 0

    /** Captures the current [CallbackFrame] for propagation across structured virtual-thread boundaries. */
    @JvmStatic
    public fun capture(): CallbackFrame? = if (activeFrame.isBound) activeFrame.get() else null

    /** Re-binds a previously captured [CallbackFrame] around [action]. */
    public fun <T> withCaptured(
        frame: CallbackFrame?,
        action: () -> T,
    ): T =
        if (frame != null) {
            ScopedValue.where(activeFrame, frame).call<T, Throwable>(action)
        } else {
            action()
        }

    /**
     * Verifies that calling [targetGroupId] (with configured [targetMaxCallbackDepth]) is allowed
     * in the current dynamic scope, failing closed with [PortalInvocationEvidence.NOT_STARTED].
     */
    public fun checkCallEntry(
        targetGroupId: String,
        targetMaxCallbackDepth: Int = PortalCallbackLimits.DEFAULT_MAX_CALLBACK_DEPTH,
    ) {
        val frame = capture() ?: return
        if (targetGroupId in frame.activeGroups) {
            throw PortalCallException(
                "re-entrant call into active portal group '$targetGroupId' is forbidden",
                PortalInvocationEvidence.NOT_STARTED,
            )
        }
        if (frame.depth > 0 && (frame.depth >= frame.allowedMaxDepth || frame.depth >= targetMaxCallbackDepth)) {
            throw PortalCallException(
                "nested portal call into '$targetGroupId' is forbidden at callback depth ${frame.depth} " +
                    "(outer allowedMaxDepth=${frame.allowedMaxDepth}, target maxCallbackDepth=$targetMaxCallbackDepth)",
                PortalInvocationEvidence.NOT_STARTED,
            )
        }
    }

    /** Enters an active portal call for [groupId], enforcing acyclic and dual-consent depth rules. */
    public fun <T> withActivePortalCall(
        groupId: String,
        portalMaxCallbackDepth: Int = PortalCallbackLimits.DEFAULT_MAX_CALLBACK_DEPTH,
        action: () -> T,
    ): T {
        checkCallEntry(groupId, portalMaxCallbackDepth)
        val parent = capture()
        val nextDepth = parent?.depth ?: 0
        val nextAllowed =
            if (parent == null) {
                portalMaxCallbackDepth
            } else {
                minOf(parent.allowedMaxDepth, portalMaxCallbackDepth)
            }
        val nextGroups =
            Collections.unmodifiableSet(
                if (parent == null) setOf(groupId) else parent.activeGroups + groupId,
            )
        return ScopedValue.where(activeFrame, CallbackFrame(nextDepth, nextAllowed, nextGroups)).call<T, Throwable>(action)
    }

    /** Enters a worker-initiated host callback frame, incrementing callback depth by `1`. */
    public fun <T> withWorkerCallback(action: () -> T): T {
        val parent = capture()
        val next =
            if (parent != null) {
                parent.copy(depth = parent.depth + 1)
            } else {
                CallbackFrame(
                    depth = 1,
                    allowedMaxDepth = PortalCallbackLimits.DEFAULT_MAX_CALLBACK_DEPTH,
                    activeGroups = emptySet(),
                )
            }
        return ScopedValue.where(activeFrame, next).call<T, Throwable>(action)
    }

    /** Returns the enclosing ambient call [Deadline], if one is bound on this thread. */
    public fun currentDeadlineOrNull(): Deadline? = if (activeDeadline.isBound) activeDeadline.get() else null

    /**
     * Resolves the monotonic effective call deadline clamped by any enclosing ambient deadline
     * and binds it around [action] (shared by `PortalLoopbackHarness`).
     */
    public fun <T> withMonotonicDeadline(
        callTimeoutMs: Long,
        action: (Deadline) -> T,
    ): T {
        val inherited = currentDeadlineOrNull()
        val own = Deadline.afterMillis(callTimeoutMs)
        val deadline = if (inherited != null && inherited.remainingNanos() < own.remainingNanos()) inherited else own
        return withBoundDeadline(deadline) { action(deadline) }
    }

    /** Binds an already-resolved [deadline] around [action]. */
    public fun <T> withBoundDeadline(
        deadline: Deadline,
        action: () -> T,
    ): T = ScopedValue.where(activeDeadline, deadline).call<T, Throwable>(action)

    /** Re-binds a previously captured [deadline] around [action] when non-null. */
    public fun <T> withCapturedDeadline(
        deadline: Deadline?,
        action: () -> T,
    ): T = if (deadline != null) withBoundDeadline(deadline, action) else action()
}
