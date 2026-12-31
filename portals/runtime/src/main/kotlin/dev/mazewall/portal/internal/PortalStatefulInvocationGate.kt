package dev.mazewall.portal.internal
import dev.mazewall.platform.lifecycle.Deadline
import dev.mazewall.portal.PortalCallException
import dev.mazewall.portal.PortalInstanceMode
import dev.mazewall.portal.PortalInvocationEvidence
import dev.mazewall.portal.PortalServiceHealth
import dev.mazewall.portal.PortalServiceHealthState
import dev.mazewall.portal.PortalServiceManifest
import dev.mazewall.portal.PortalStateLostException
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit
import java.util.concurrent.locks.ReentrantLock

/** Tracks stateful groups that cannot safely continue after an unknown-completion failure. */
internal class PortalStatefulInvocationGate {
    private class Group {
        val lock = ReentrantLock(true)

        @Volatile
        var phase = StatefulGroupPhase.AVAILABLE

        fun transition(event: StatefulGroupEvent) {
            phase = PortalStatefulAdmission.evaluate(phase, event)
        }
    }

    private val groups = ConcurrentHashMap<String, Group>()

    fun <T> invoke(
        manifest: PortalServiceManifest,
        deadline: Deadline? = null,
        call: () -> T,
    ): T = invoke(manifest.isolationGroup, manifest.instanceMode, deadline, call)

    fun <T> invoke(
        isolationGroup: String,
        instanceMode: PortalInstanceMode,
        deadline: Deadline? = null,
        call: () -> T,
    ): T {
        if (instanceMode == PortalInstanceMode.STATELESS) return call()
        val effectiveDeadline = deadline ?: Deadline.afterMillis(DEFAULT_WAIT_TIMEOUT_MS)
        val group = acquire(isolationGroup, effectiveDeadline)
        return try {
            admitAndRun(isolationGroup, group, call)
        } finally {
            group.lock.unlock()
        }
    }

    private fun acquire(
        isolationGroup: String,
        deadline: Deadline,
    ): Group {
        val group = groups.computeIfAbsent(isolationGroup) { Group() }
        if (group.phase == StatefulGroupPhase.STATE_LOST) throw PortalStateLostException(isolationGroup)
        if (group.lock.isHeldByCurrentThread) {
            rejectNotStarted("Stateful isolation group already has an active invocation on the current thread")
        }
        val remainingMs = deadline.remainingMillis().toLong()
        if (remainingMs <= 0L) {
            rejectNotStarted("Timed out waiting for stateful isolation group $isolationGroup")
        }
        val locked =
            try {
                group.lock.tryLock(remainingMs, TimeUnit.MILLISECONDS)
            } catch (interrupted: InterruptedException) {
                Thread.currentThread().interrupt()
                rejectNotStarted("Interrupted while waiting for stateful isolation group $isolationGroup", interrupted)
            }
        if (!locked) {
            rejectNotStarted("Timed out waiting for stateful isolation group $isolationGroup")
        }
        return group
    }

    @Suppress("TooGenericExceptionCaught") // SUPPRESSION-RATIONALE: [state-boundary] Fatal Errors terminally mark stateful group STATE_LOST while business Exceptions keep it AVAILABLE.
    private fun <T> admitAndRun(
        isolationGroup: String,
        group: Group,
        call: () -> T,
    ): T {
        ensureAdmitted(isolationGroup, group)
        return try {
            call()
        } catch (failure: PortalCallException) {
            if (failure.evidence == PortalInvocationEvidence.UNKNOWN_COMPLETION) group.transition(StatefulGroupEvent.LOST)
            throw failure
        } catch (fatal: Error) {
            group.transition(StatefulGroupEvent.LOST)
            throw fatal
        } finally {
            group.transition(StatefulGroupEvent.COMPLETED)
        }
    }

    private fun ensureAdmitted(
        isolationGroup: String,
        group: Group,
    ) {
        when (group.phase) {
            StatefulGroupPhase.STATE_LOST -> throw PortalStateLostException(isolationGroup)
            StatefulGroupPhase.ACTIVE -> rejectNotStarted("Stateful isolation group already has an active invocation")
            StatefulGroupPhase.AVAILABLE -> group.transition(StatefulGroupEvent.ADMIT)
        }
    }

    private fun rejectNotStarted(
        message: String,
        cause: Throwable? = null,
    ): Nothing = throw PortalCallException(message, PortalInvocationEvidence.NOT_STARTED, cause)

    fun reset(
        isolationGroup: String,
        retireBroker: () -> Unit,
    ) {
        val group = groups.computeIfAbsent(isolationGroup) { Group() }
        if (!group.lock.tryLock()) {
            throw PortalCallException(
                "cannot reset stateful isolation group while an invocation is active: $isolationGroup",
                PortalInvocationEvidence.NOT_STARTED,
            )
        }
        try {
            retireBroker()
            group.phase = StatefulGroupPhase.AVAILABLE
        } finally {
            group.lock.unlock()
        }
    }

    fun health(manifest: PortalServiceManifest): PortalServiceHealth = health(manifest.isolationGroup, manifest.instanceMode)

    fun health(
        isolationGroup: String,
        instanceMode: PortalInstanceMode,
    ): PortalServiceHealth =
        PortalServiceHealth(
            isolationGroup = isolationGroup,
            instanceMode = instanceMode,
            state =
                if (instanceMode == PortalInstanceMode.STATEFUL_SINGLETON &&
                    groups[isolationGroup]?.phase == StatefulGroupPhase.STATE_LOST
                ) {
                    PortalServiceHealthState.STATE_LOST
                } else {
                    PortalServiceHealthState.AVAILABLE
                },
        )

    private companion object {
        const val DEFAULT_WAIT_TIMEOUT_MS = 30_000L
    }
}
