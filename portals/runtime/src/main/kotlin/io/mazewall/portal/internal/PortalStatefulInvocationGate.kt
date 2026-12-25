package io.mazewall.portal.internal
import io.mazewall.platform.lifecycle.Deadline
import io.mazewall.portal.PortalCallException
import io.mazewall.portal.PortalInstanceMode
import io.mazewall.portal.PortalInvocationEvidence
import io.mazewall.portal.PortalServiceHealth
import io.mazewall.portal.PortalServiceHealthState
import io.mazewall.portal.PortalServiceManifest
import io.mazewall.portal.PortalStateLostException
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
    ): T {
        if (manifest.instanceMode == PortalInstanceMode.STATELESS) return call()
        val effectiveDeadline = deadline ?: Deadline.afterMillis(DEFAULT_WAIT_TIMEOUT_MS)
        val group = acquire(manifest, effectiveDeadline)
        return try {
            admitAndRun(manifest, group, call)
        } finally {
            group.lock.unlock()
        }
    }

    private fun acquire(
        manifest: PortalServiceManifest,
        deadline: Deadline,
    ): Group {
        val group = groups.computeIfAbsent(manifest.isolationGroup) { Group() }
        if (group.phase == StatefulGroupPhase.STATE_LOST) throw PortalStateLostException(manifest.isolationGroup)
        if (group.lock.isHeldByCurrentThread) {
            rejectNotStarted("Stateful isolation group already has an active invocation on the current thread")
        }
        val remainingMs = deadline.remainingMillis().toLong()
        if (remainingMs <= 0L) {
            rejectNotStarted("Timed out waiting for stateful isolation group ${manifest.isolationGroup}")
        }
        val locked =
            try {
                group.lock.tryLock(remainingMs, TimeUnit.MILLISECONDS)
            } catch (interrupted: InterruptedException) {
                Thread.currentThread().interrupt()
                rejectNotStarted("Interrupted while waiting for stateful isolation group ${manifest.isolationGroup}", interrupted)
            }
        if (!locked) {
            rejectNotStarted("Timed out waiting for stateful isolation group ${manifest.isolationGroup}")
        }
        return group
    }

    @Suppress("TooGenericExceptionCaught") // SUPPRESSION-RATIONALE: [state-boundary] Fatal Errors terminally mark stateful group STATE_LOST while business Exceptions keep it AVAILABLE.
    private fun <T> admitAndRun(
        manifest: PortalServiceManifest,
        group: Group,
        call: () -> T,
    ): T {
        ensureAdmitted(manifest, group)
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
        manifest: PortalServiceManifest,
        group: Group,
    ) {
        when (group.phase) {
            StatefulGroupPhase.STATE_LOST -> throw PortalStateLostException(manifest.isolationGroup)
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

    fun health(manifest: PortalServiceManifest): PortalServiceHealth =
        PortalServiceHealth(
            isolationGroup = manifest.isolationGroup,
            instanceMode = manifest.instanceMode,
            state =
                if (manifest.instanceMode == PortalInstanceMode.STATEFUL_SINGLETON &&
                    groups[manifest.isolationGroup]?.phase == StatefulGroupPhase.STATE_LOST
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
