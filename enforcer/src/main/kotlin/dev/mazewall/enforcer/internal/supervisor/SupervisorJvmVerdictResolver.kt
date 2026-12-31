package dev.mazewall.enforcer.internal.supervisor

import dev.mazewall.platform.lifecycle.SyscallNumber
import dev.mazewall.platform.syscall.Arch

/** Pure validation and route selection for one JVM verdict frame. */
internal object SupervisorJvmVerdictResolver {
    fun route(
        expectedId: Long,
        nr: Int,
        arch: Arch,
        responseId: Long,
        decision: Int,
        errorNr: Int,
    ): SupervisorRoute? {
        if (responseId != expectedId) return null
        val kind = SupervisorNotificationRouter.classify(SyscallNumber(nr), arch)
        val verdict = SupervisorNotificationRouter.parseJvmVerdict(decision, errorNr)
        return SupervisorNotificationRouter.evaluateJvm(kind, verdict)
    }
}
